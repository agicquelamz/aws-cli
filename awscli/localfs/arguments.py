# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License"). You
# may not use this file except in compliance with the License. A copy of
# the License is located at
#
#     http://aws.amazon.com/apache2.0/
#
# or in the "license" file accompanying this file. This file is
# distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF
# ANY KIND, either express or implied. See the License for the specific
# language governing permissions and limitations under the License.
"""Shared argument definitions and session wiring for the localfs layer."""

import dataclasses
import functools
import os
import sys

from awscli.arguments import CustomArgument
from awscli.localfs.core import LocalFS
from awscli.localfs.policy import (
    SYMLINKS_ENV_VAR,
    FileSystemPolicy,
    PathKind,
    SymlinkMode,
    symlink_mode_from_environment,
)
from awscli.localfs.roots import default_internal_roots  # noqa: F401

COMPONENT_NAME = 'localfs'

_FILE_PREFIXES = ('file://', 'fileb://')


def policy_from_environment(environ=None):
    """The bootstrap policy: what the environment alone says.

    This is the policy for code that runs without a session (or before
    command options are parsed): config and credential loading, the
    credential chain, shorthand ``@=`` files, help rendering. Command
    options (``--symlinks``, ``--no-follow-symlinks``) can't reach it;
    only the environment (``AWS_CLI_FILE_SYMLINKS``) can, and command
    options can then only narrow it. Shipped data folders are internal
    roots.

    Raises:
        ConfigurationError: ``AWS_CLI_FILE_SYMLINKS`` is not a mode. The
            driver checks this at startup (``lazy.check_environment``).
    """
    environ = os.environ if environ is None else environ
    return _environment_policy(environ.get(SYMLINKS_ENV_VAR) or None)


@functools.lru_cache(maxsize=8)
def _environment_policy(mode):
    # Keyed on the only environment value the policy reads, so a changed
    # AWS_CLI_FILE_SYMLINKS gives a new policy. Sharing one is safe:
    # FileSystemPolicy is frozen and narrow() returns a copy.
    overrides = {'internal_roots': default_internal_roots()}
    if mode:
        overrides['symlinks'] = symlink_mode_from_environment(
            {SYMLINKS_ENV_VAR: mode}
        )
        if overrides['symlinks'] is not SymlinkMode.FOLLOW:
            # An opt-in mode judges junctions as links (see
            # FileSystemPolicy.junctions_are_links).
            overrides['junctions_are_links'] = True
    return FileSystemPolicy(**overrides)


def get_localfs(session=None):
    """Return the invocation's ``LocalFS``.

    Registered as a session component the first time it is asked for, so
    commands (which have parsed arguments) and deeper code (which only
    has a session) share one policy.

    ``get_localfs(None)`` is the documented bootstrap entry point: a
    ``LocalFS`` with :func:`policy_from_environment`. It is also the
    fallback when ``session`` has no usable component, including a
    session whose ``localfs`` component is not a ``LocalFS`` (a
    ``mock.Mock`` session in tests), so file operations never silently
    become mock calls.
    """
    if session is None:
        return LocalFS(policy_from_environment())
    try:
        fs = session.get_component(COMPONENT_NAME)
    except (ValueError, AttributeError, KeyError):
        fs = None
    if isinstance(fs, LocalFS):
        return fs
    fs = LocalFS(policy_from_environment())
    if _is_mock(session):
        # Don't register a real component on a mock session.
        return fs
    try:
        session.register_component(COMPONENT_NAME, fs)
    except AttributeError:
        pass
    return fs


def _is_mock(session):
    return type(session).__module__.startswith('unittest.mock')


def localfs_for_command(session, parsed_args, report_explicit=True):
    """Return the command's ``LocalFS`` and register it on ``session``.

    The command's layer is the session's narrowed by the command's
    symlink options (:meth:`LocalFS.with_command_args`). It is
    registered as the session's component, so code below the command
    that only has the session (``get_localfs(session)``: caches, model
    loading, ``file://`` parameters) sees the command's policy: a field
    the command or a sandbox narrowed reaches it.

    The link handling the options choose (``symlinks`` and
    ``symlinks_also``, ``junctions_are_links``, ``skip_reporting``) is the exception: it
    applies to the command's folder walks and hand-offs, which is what
    the options mean ("when reading local folders"), and not to the
    files deeper code reads by name. v2's ``--no-follow-symlinks`` never
    changed how a credential cache or a model file was opened.
    """
    base = get_localfs(session)
    fs = base.with_command_args(parsed_args, report_explicit=report_explicit)
    if session is not None and fs is not base and not _is_mock(session):
        policy = dataclasses.replace(
            fs.policy,
            symlinks=base.policy.symlinks,
            symlinks_also=base.policy.symlinks_also,
            junctions_are_links=base.policy.junctions_are_links,
            skip_reporting=base.policy.skip_reporting,
        )
        if policy != base.policy:
            registered = LocalFS(
                policy, stderr=base._stderr, is_junction=base._is_junction
            )
            try:
                session.register_component(COMPONENT_NAME, registered)
            except AttributeError:
                pass
    return fs


class PathArgument(CustomArgument):
    """A command parameter whose value is a local path.

    Resolves the value with ``LocalFS.resolve`` and gives the command a
    ``LocalPath``. ``file_prefix`` says what a leading ``file://`` or
    ``fileb://`` does:

    * ``'legacy'`` (default): exactly what every string parameter does
      today: the prefix loads the file and its contents become the
      value (``file://p.txt`` where ``p.txt`` holds a path passes that
      path). Existing parameters keep this, so adopting ``PathArgument``
      doesn't change them.
    * ``'strip'``: the prefix is removed with a warning, and the rest is
      the path.
    * ``'reject'``: the prefix is an error.

    Expansion, normalization and existence checks are opt-in, because
    the commands that adopt this type differ today.
    """

    is_path = True
    FILE_PREFIX_MODES = ('legacy', 'strip', 'reject')

    def __init__(
        self,
        name,
        kind=PathKind.INPUT_FILE,
        expand_user=False,
        expand_vars=False,
        must_exist=False,
        normalize=False,
        file_prefix='legacy',
        **kwargs,
    ):
        super().__init__(name, **kwargs)
        if file_prefix not in self.FILE_PREFIX_MODES:
            raise ValueError(f'Unknown file_prefix mode: {file_prefix}')
        self.kind = kind
        self._expand_user = expand_user
        self._expand_vars = expand_vars
        self._must_exist = must_exist
        self._normalize = normalize
        self.file_prefix = file_prefix

    def resolve_value(self, session, value, stderr=None):
        if value is None:
            return None
        if isinstance(value, list):
            return [self._resolve_one(session, v, stderr) for v in value]
        return self._resolve_one(session, value, stderr)

    def _resolve_one(self, session, value, stderr):
        if not isinstance(value, str):
            return value
        value = self._apply_file_prefix(session, value, stderr)
        if not isinstance(value, str):
            return value
        fs = get_localfs(session)
        return fs.resolve(
            value,
            kind=self.kind,
            expand_user=self._expand_user,
            expand_vars=self._expand_vars,
            must_exist=self._must_exist,
            normalize=self._normalize,
        )

    def _apply_file_prefix(self, session, value, stderr):
        prefix = next((p for p in _FILE_PREFIXES if value.startswith(p)), None)
        if prefix is None:
            return value
        if self.file_prefix == 'legacy':
            # Already substituted by the command's argument processing
            # (the load-cli-arg event), as for every other parameter.
            return value
        if self.file_prefix == 'reject':
            from awscli.customizations.exceptions import ParamValidationError

            raise ParamValidationError(
                f'--{self.name} takes a path; remove the "{prefix}" prefix.'
            )
        (stderr or sys.stderr).write(
            f'Warning: --{self.name} takes a path; the "{prefix}" '
            'prefix is not needed and is ignored.\n'
        )
        return value[len(prefix) :]


def path_arg(name, *, kind, **kwargs):
    """Return an ARG_TABLE entry for a path parameter."""
    entry = {'name': name, 'argument_class': PathArgument, 'kind': kind}
    entry.update(kwargs)
    return entry


FOLLOW_SYMLINKS_HELP = (
    'Follow symbolic links when reading local folders. This is the '
    'default. Same meaning on every command that reads local folders.'
)
NO_FOLLOW_SYMLINKS_HELP = (
    'Do not follow symbolic links when reading local folders; links are '
    'left out. Short form of ``--symlinks skip``.'
)
SYMLINKS_HELP = (
    'How symbolic links found while reading local folders are handled: '
    '``follow`` follows every link (the default), ``within-root`` '
    'follows links that stay inside the folder, ``skip`` leaves links '
    'out, and ``error`` stops on a link that points outside the folder. '
    'Skipped links are listed on standard error.'
)


class SymlinkFlagArgument(CustomArgument):
    """A ``--follow-symlinks``-style flag whose absent value is ``None``.

    ``CustomArgument`` doesn't pass a ``None`` default to argparse, so a
    ``store_true``/``store_false`` pair would default to ``False`` and an
    absent flag would read as ``--no-follow-symlinks``. This sets the
    default explicitly.
    """

    def add_to_parser(self, parser):
        super().add_to_parser(parser)
        parser.set_defaults(**{self._dest or self.py_name: None})


def symlink_args(group_name='follow_symlinks', include_mode=True):
    """Return the shared symlink options as ARG_TABLE entries.

    ``--follow-symlinks`` / ``--no-follow-symlinks`` store
    ``follow_symlinks`` as ``True``/``False`` (``None`` when absent);
    ``--symlinks MODE`` stores ``symlinks``.
    """
    args = [
        {
            'name': 'follow-symlinks',
            'argument_class': SymlinkFlagArgument,
            'action': 'store_true',
            'dest': 'follow_symlinks',
            'default': None,
            'group_name': group_name,
            'help_text': FOLLOW_SYMLINKS_HELP,
        },
        {
            'name': 'no-follow-symlinks',
            'argument_class': SymlinkFlagArgument,
            'action': 'store_false',
            'dest': 'follow_symlinks',
            'default': None,
            'group_name': group_name,
            'help_text': NO_FOLLOW_SYMLINKS_HELP,
        },
    ]
    if include_mode:
        args.append(
            {
                'name': 'symlinks',
                'choices': [m.value for m in SymlinkMode],
                'help_text': SYMLINKS_HELP,
            }
        )
    return args
