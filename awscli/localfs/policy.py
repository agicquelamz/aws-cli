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
"""File-system policy for one CLI invocation."""

import dataclasses
import enum
import os
from typing import Optional


class SymlinkMode(enum.Enum):
    """What a folder walk does when it meets a symbolic link.

    The modes are only partly ordered: :meth:`tightens` says when one
    refuses at least what another refuses.
    """

    FOLLOW = 'follow'
    # os.walk's default: follow links to files, never enter links to
    # folders. For commands whose historical walk was a plain os.walk.
    FOLLOW_FILES = 'follow-files'
    WITHIN_ROOT = 'within-root'
    SKIP = 'skip'
    ERROR = 'error'

    def tightens(self, than):
        """Return whether moving from ``than`` to this mode loosens
        nothing: for every kind of link, this mode follows it only if
        ``than`` does, and lets the walk go on past it only if ``than``
        does.

        Following is looser than leaving out, which is looser than
        failing. ``follow`` is the loosest mode. ``within-root`` is
        tighter than ``follow``, and both ``skip`` and ``error`` are
        tighter than it. ``follow-files`` is tighter than ``follow`` and
        looser than ``skip``. No other pair is ordered: ``skip`` leaves
        out a link inside the root that ``error`` follows, and ``error``
        fails on one that ``skip`` only leaves out; ``follow-files``
        leaves out a link to a folder inside the root that
        ``within-root`` and ``error`` follow.
        """
        return all(a >= b for a, b in zip(_handling(self), _handling(than)))


# What a mode does with a link, loosest first.
_FOLLOW, _LEAVE_OUT, _FAIL = 0, 1, 2

# What each mode does with each kind of link: one inside the root to a
# file, one inside to a folder, one outside to a file, one outside to a
# folder, and a broken one.
_HANDLING = {
    SymlinkMode.FOLLOW: (_FOLLOW,) * 5,
    SymlinkMode.FOLLOW_FILES: (
        _FOLLOW,
        _LEAVE_OUT,
        _FOLLOW,
        _LEAVE_OUT,
        _FOLLOW,
    ),
    SymlinkMode.WITHIN_ROOT: (_FOLLOW, _FOLLOW) + (_LEAVE_OUT,) * 3,
    SymlinkMode.SKIP: (_LEAVE_OUT,) * 5,
    SymlinkMode.ERROR: (_FOLLOW, _FOLLOW) + (_FAIL,) * 3,
}


def _handling(*modes):
    # The handling of every mode in ``modes`` applied together: for each
    # kind of link, the tightest.
    return tuple(
        max(_HANDLING[m][kind] for m in modes if m is not None)
        for kind in range(5)
    )


class LinkAtWriteTarget(enum.Enum):
    """What a write does when the target path is a symbolic link."""

    WRITE_THROUGH = 'write-through'
    REPLACE = 'replace'
    REFUSE = 'refuse'


class SkipReporting(enum.Enum):
    SILENT = 'silent'
    WARN = 'warn'
    REPORT = 'report'


class PathKind(enum.Enum):
    INPUT_FILE = 'input-file'
    INPUT_DIR = 'input-dir'
    INPUT_ANY = 'input-any'
    OUTPUT_FILE = 'output-file'
    OUTPUT_DIR = 'output-dir'

    @property
    def is_input(self):
        return self in (
            PathKind.INPUT_FILE,
            PathKind.INPUT_DIR,
            PathKind.INPUT_ANY,
        )


# Experiment only: an invocation-wide default, standing in for a global
# flag or profile setting. How each mode treats a path the customer named
# is in FileSystemPolicy's docstring.
SYMLINKS_ENV_VAR = 'AWS_CLI_FILE_SYMLINKS'


class PolicyViolation(Exception):
    """An operation was refused because of the file-system policy."""


class PathOutsideRoot(PolicyViolation):
    """A path falls outside the policy's root or allowed roots."""


class PolicyNotEnforceable(PolicyViolation):
    """The policy asks for something the consumer cannot honor."""


class ArchiveLimitExceeded(PolicyViolation):
    """An archive exceeds an extraction limit (entries, size, ratio)."""


# Fields a sandbox can fix. Once fixed, ``narrow`` may only tighten them.
# ``symlinks`` is only partly ordered (SymlinkMode.tightens).
_TIGHTENING_ORDER = {
    'link_at_write_target': [
        LinkAtWriteTarget.WRITE_THROUGH,
        LinkAtWriteTarget.REPLACE,
        LinkAtWriteTarget.REFUSE,
    ],
}


@dataclasses.dataclass(frozen=True)
class FileSystemPolicy:
    """Immutable description of how the CLI touches the local file system.

    The defaults reproduce the CLI's historical behavior: follow every
    link, write through links, no containment, special files allowed,
    and each call site keeps its own atomic-write behavior.

    Precedence of the link mode: ``AWS_CLI_FILE_SYMLINKS`` sets the
    invocation's mode, and a command's flags can only narrow it, never
    loosen it (:meth:`LocalFS.with_command_args`). For example, with
    ``AWS_CLI_FILE_SYMLINKS=skip``, ``--follow-symlinks`` does not make
    ``s3`` follow links again, while ``--no-follow-symlinks`` under the
    default policy still means ``skip``. Where the flag's mode and the
    policy's are not ordered (:meth:`SymlinkMode.tightens`), both apply:
    under ``error``, ``--no-follow-symlinks`` leaves out every link and
    still fails on one that ``error`` refuses.

    The mode is about what a folder walk meets. A path the customer
    names directly (a CA bundle, a key file, a command's operand) is
    judged against itself as the root, so a link there resolves inside
    it: every mode follows it, and only ``skip`` leaves out an operand
    link (as ``--no-follow-symlinks`` always did for ``s3 cp <link>``);
    a file handed to another program, such as a CA bundle, is followed
    under ``skip`` too. The exceptions are a link to a folder under
    ``follow-files``, and a broken link under ``within-root`` (left out)
    or ``error`` (refused). In a named folder, such as an OpenSSL
    ``capath`` or an ``scp`` source, only the entries are judged.
    """

    symlinks: SymlinkMode = SymlinkMode.FOLLOW
    # A second mode every link must also pass, set when a flag asks for a
    # mode not ordered with ``symlinks`` (see stricter_symlink_modes). It
    # can only leave out more links; ``symlinks`` is the one that fails.
    # Narrowing ``symlinks`` alone clears it.
    symlinks_also: Optional[SymlinkMode] = None
    link_at_write_target: LinkAtWriteTarget = LinkAtWriteTarget.WRITE_THROUGH
    root: Optional[str] = None
    allow_special_files: bool = True
    atomic_writes: Optional[bool] = None
    skip_reporting: SkipReporting = SkipReporting.SILENT
    read_only: bool = False
    allowed_roots: tuple[str, ...] = ()
    # Folders of files the CLI ships (service models, CLI data). They
    # are readable under any containment policy and never writable.
    internal_roots: tuple[str, ...] = ()
    # Whether walks treat a Windows junction as a link. CPython does
    # not (``os.path.islink``, ``DirEntry.is_symlink()`` and ``os.walk``
    # see an ordinary folder), and neither did the CLI, so the default
    # policy and the pre-existing ``--no-follow-symlinks`` flag leave it
    # off. A mode chosen with ``AWS_CLI_FILE_SYMLINKS`` or ``--symlinks``
    # (other than ``follow``) turns it on, so the opt-in modes judge
    # junctions as they judge symlinks. No effect off Windows.
    junctions_are_links: bool = False
    # Names of fields a sandbox has fixed; ``narrow`` may only tighten them.
    locked: frozenset = frozenset()

    def narrow(self, **overrides):
        """Return a copy of this policy with ``overrides`` applied.

        Locks can only be added, never removed. ``root`` and
        ``allowed_roots`` are stored as real paths, and a locked root
        can only be narrowed to a folder whose real path is inside it.

        Raises:
            PolicyViolation: an override would loosen a locked field or
                remove a lock.
        """
        if 'locked' in overrides:
            locked = frozenset(overrides['locked'])
            dropped = self.locked - locked
            if dropped:
                names = ', '.join(f'"{n}"' for n in sorted(dropped))
                raise PolicyViolation(
                    f'File-system policy fields {names} are fixed and '
                    'cannot be unlocked.'
                )
            overrides['locked'] = locked
        if 'root' in overrides and overrides['root'] is not None:
            overrides['root'] = os.path.realpath(overrides['root'])
        if 'allowed_roots' in overrides:
            overrides['allowed_roots'] = tuple(
                os.path.realpath(r) for r in overrides['allowed_roots']
            )
        if 'internal_roots' in overrides:
            overrides['internal_roots'] = tuple(
                os.path.abspath(r) for r in overrides['internal_roots']
            )
        if 'symlinks' in overrides and 'symlinks_also' not in overrides:
            overrides['symlinks_also'] = None
        if 'symlinks' in self.locked and (
            'symlinks' in overrides or 'symlinks_also' in overrides
        ):
            new = (
                overrides.get('symlinks', self.symlinks),
                overrides.get('symlinks_also', self.symlinks_also),
            )
            current = (self.symlinks, self.symlinks_also)
            if not all(
                a >= b for a, b in zip(_handling(*new), _handling(*current))
            ):
                raise PolicyViolation(
                    'File-system policy field "symlinks" is fixed at '
                    f'{_display_modes(current)} and cannot be changed to '
                    f'{_display_modes(new)}.'
                )
        for name, value in overrides.items():
            if name not in self.locked or name == 'symlinks':
                continue
            current = getattr(self, name)
            if not _is_tightening(name, current, value):
                raise PolicyViolation(
                    f'File-system policy field "{name}" is fixed at '
                    f'{_display(current)} and cannot be changed to '
                    f'{_display(value)}.'
                )
        return dataclasses.replace(self, **overrides)

    @property
    def follows_links(self):
        return self.symlinks is SymlinkMode.FOLLOW


def _display(value):
    return getattr(value, 'value', value)


def _display_modes(modes):
    return ' and '.join(m.value for m in modes if m is not None)


def _is_tightening(name, current, new):
    if current == new:
        return True
    if name in _TIGHTENING_ORDER:
        order = _TIGHTENING_ORDER[name]
        return order.index(new) >= order.index(current)
    if name == 'read_only':
        return bool(new) or not current
    if name == 'allow_special_files':
        return not new or not current
    if name == 'junctions_are_links':
        return bool(new) or not current
    # Roots compare real paths, as containment checks do: narrowing to a
    # link inside the root that points elsewhere is refused.
    if name == 'allowed_roots':
        if not current:
            return True
        return bool(new) and all(
            any(_is_within_real(r, c) for c in current) for r in new
        )
    if name == 'root':
        return current is None or (
            new is not None and _is_within_real(new, current)
        )
    return False


def _is_within_real(path, root):
    path = os.path.normcase(os.path.realpath(path))
    root = os.path.normcase(os.path.realpath(root))
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def stricter_symlink_modes(current, requested, current_also=None):
    """Return ``(symlinks, symlinks_also)`` for ``requested`` applied on
    top of ``current`` (and ``current_also``) without loosening them.

    A mode that another one tightens (:meth:`SymlinkMode.tightens`) adds
    nothing and is dropped. Two modes that are not ordered both apply,
    and ``symlinks`` is the one that can fail or check the root:
    ``error`` with ``skip`` leaves out every link and fails on the ones
    ``error`` refuses.
    """
    modes = []
    for mode in (current, current_also, requested):
        if mode is not None and mode not in modes:
            modes.append(mode)
    kept = [
        m
        for m in modes
        if not any(o is not m and o.tightens(m) for o in modes)
    ]
    if len(kept) == 1:
        return kept[0], None
    # The unordered pairs are skip or follow-files with error, and
    # follow-files with within-root.
    first = next(
        m for m in kept if m in (SymlinkMode.ERROR, SymlinkMode.WITHIN_ROOT)
    )
    second = next(m for m in kept if m is not first)
    return first, second


def symlink_mode_from_string(value):
    try:
        return SymlinkMode(value)
    except ValueError:
        choices = ', '.join(m.value for m in SymlinkMode)
        raise ValueError(
            f'Invalid symlink mode "{value}". Valid values: {choices}.'
        )


def symlink_mode_from_environment(environ=None):
    """Return the mode ``AWS_CLI_FILE_SYMLINKS`` sets, or ``None``.

    Raises:
        ConfigurationError: the value is not a mode.
    """
    environ = os.environ if environ is None else environ
    value = environ.get(SYMLINKS_ENV_VAR)
    if not value:
        return None
    try:
        return symlink_mode_from_string(value)
    except ValueError as e:
        from awscli.customizations.exceptions import ConfigurationError

        raise ConfigurationError(f'{SYMLINKS_ENV_VAR}: {e}') from None
