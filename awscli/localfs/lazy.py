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
"""``get_localfs`` for modules that load on every command.

``from awscli.localfs import get_localfs`` at module level imports the
whole layer. Modules on the startup path import this one instead; the
layer is loaded the first time a command actually touches a local file.
"""

import os
import sys


def get_localfs(session=None):
    """Same as :func:`awscli.localfs.get_localfs`, imported on first call."""
    from awscli.localfs.arguments import get_localfs as _get_localfs

    return _get_localfs(session)


def check_native_tls_paths_at_startup(session, verify=None):
    """Check the TLS files botocore will hand to OpenSSL.

    See ``awscli.localfs_adapters.native.check_native_tls_paths``. The
    files are named paths (see ``FileSystemPolicy``): ``follow`` and
    ``skip`` follow them, while ``follow-files``, ``within-root`` and
    ``error`` refuse a broken link or a link to a folder, and a policy
    with containment, read-only or special-file rules can refuse them
    too. Without ``AWS_CLI_FILE_SYMLINKS`` set to one of those modes or
    such a policy on the session, this returns without reading the
    configuration and imports nothing, so startup is unchanged.

    Raises:
        PolicyViolation: a path is refused by the invocation's policy.
    """
    try:
        fs = session.get_component('localfs')
    except (ValueError, AttributeError, KeyError):
        fs = None
    core = sys.modules.get('awscli.localfs.core')
    if core is None or not isinstance(fs, core.LocalFS):
        if os.environ.get(_SYMLINKS_ENV_VAR) not in _NAMED_REFUSING_MODES:
            return
        fs = get_localfs(session)
    from awscli.localfs_adapters.native import (
        check_native_tls_paths,
        may_refuse_named_native,
    )

    if may_refuse_named_native(fs.policy):
        check_native_tls_paths(session, verify, localfs=fs)


# awscli.localfs.policy.SYMLINKS_ENV_VAR, spelled out here so the common
# case (unset) imports nothing.
_SYMLINKS_ENV_VAR = 'AWS_CLI_FILE_SYMLINKS'
_NAMED_REFUSING_MODES = ('follow-files', 'within-root', 'error')


def check_environment(environ=None):
    """Fail early on an invalid ``AWS_CLI_FILE_SYMLINKS``.

    Called by the driver at startup, so every command (including
    ``configure``) refuses a bad value with a configuration error,
    instead of the first file access failing. Imports nothing unless
    the variable is set.

    Raises:
        ConfigurationError: the value is not a symlink mode.
    """
    environ = os.environ if environ is None else environ
    if environ.get(_SYMLINKS_ENV_VAR):
        from awscli.localfs.policy import symlink_mode_from_environment

        symlink_mode_from_environment(environ)
