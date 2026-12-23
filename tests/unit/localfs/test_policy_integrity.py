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
import io
import os
import sys
import types

import pytest

from awscli.customizations.exceptions import ConfigurationError
from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PolicyViolation,
    SymlinkMode,
)
from awscli.localfs.arguments import (
    localfs_for_command,
    policy_from_environment,
)
from awscli.localfs.lazy import check_environment
from awscli.localfs.policy import SYMLINKS_ENV_VAR
from awscli.testutils import create_clidriver

needs_symlinks = pytest.mark.skipif(
    sys.platform == 'win32', reason='symlinks need privileges on Windows'
)


class TestLocks:
    def test_locks_cannot_be_removed(self):
        policy = FileSystemPolicy(
            symlinks=SymlinkMode.ERROR, locked=frozenset({'symlinks'})
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(locked=frozenset())

    def test_locks_can_be_added(self):
        policy = FileSystemPolicy(locked=frozenset({'symlinks'}))
        narrowed = policy.narrow(locked={'symlinks', 'read_only'})
        assert narrowed.locked == {'symlinks', 'read_only'}

    def test_locked_mode_cannot_loosen(self):
        policy = FileSystemPolicy(
            symlinks=SymlinkMode.ERROR, locked=frozenset({'symlinks'})
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(symlinks=SymlinkMode.FOLLOW)


@needs_symlinks
class TestRootsCompareRealPaths:
    @pytest.fixture
    def root(self, tmp_path):
        root = tmp_path / 'root'
        (root / 'inner').mkdir(parents=True)
        os.symlink(os.sep, str(root / 'up'))
        return root

    def test_narrowing_root_to_in_root_link_is_refused(self, root):
        policy = FileSystemPolicy(root=str(root), locked=frozenset({'root'}))
        with pytest.raises(PolicyViolation):
            policy.narrow(root=str(root / 'up'))

    def test_narrowing_allowed_roots_to_in_root_link_is_refused(self, root):
        policy = FileSystemPolicy(
            allowed_roots=(str(root),), locked=frozenset({'allowed_roots'})
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(allowed_roots=(str(root / 'up'),))

    def test_real_subfolder_is_accepted_and_stored_resolved(self, root):
        policy = FileSystemPolicy(root=str(root), locked=frozenset({'root'}))
        os.symlink(str(root / 'inner'), str(root / 'alias'))
        narrowed = policy.narrow(root=str(root / 'alias'))
        assert narrowed.root == os.path.realpath(str(root / 'inner'))


class TestEnvironmentValidation:
    def test_invalid_value_is_a_configuration_error(self):
        with pytest.raises(ConfigurationError) as e:
            policy_from_environment({SYMLINKS_ENV_VAR: 'bogus'})
        assert str(e.value).startswith(
            'AWS_CLI_FILE_SYMLINKS: Invalid symlink mode "bogus". '
            'Valid values: follow,'
        )

    def test_startup_check(self):
        check_environment({})
        check_environment({SYMLINKS_ENV_VAR: 'skip'})
        with pytest.raises(ConfigurationError):
            check_environment({SYMLINKS_ENV_VAR: 'bogus'})

    def test_driver_fails_before_running_the_command(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'bogus')
        stderr = io.StringIO()
        monkeypatch.setattr(sys, 'stderr', stderr)
        driver = create_clidriver()
        rc = driver.main(['configure', 'get', 'region'])
        assert rc == 253
        assert 'Invalid symlink mode "bogus"' in stderr.getvalue()


def _args(**kwargs):
    kwargs.setdefault('symlinks', None)
    kwargs.setdefault('follow_symlinks', None)
    return types.SimpleNamespace(**kwargs)


def _env_fs(mode):
    return LocalFS(policy_from_environment({SYMLINKS_ENV_VAR: mode}))


class TestFlagsOnlyNarrowTheEnvironment:
    @pytest.mark.parametrize(
        'args',
        [_args(follow_symlinks=True), _args(symlinks='follow')],
    )
    def test_follow_flags_keep_skip(self, args):
        fs = _env_fs('skip').with_command_args(args)
        assert fs.policy.symlinks is SymlinkMode.SKIP

    def test_no_follow_narrows_follow(self):
        fs = _env_fs('follow').with_command_args(_args(follow_symlinks=False))
        assert fs.policy.symlinks is SymlinkMode.SKIP

    def test_no_follow_keeps_stricter_error(self):
        fs = _env_fs('error').with_command_args(_args(follow_symlinks=False))
        assert fs.policy.symlinks is SymlinkMode.ERROR

    def test_default_policy_takes_the_flag(self):
        fs = LocalFS().with_command_args(_args(symlinks='within-root'))
        assert fs.policy.symlinks is SymlinkMode.WITHIN_ROOT


class TestLocalFSForCommand:
    class Session:
        def __init__(self, fs):
            self.components = {'localfs': fs}

        def get_component(self, name):
            return self.components[name]

        def register_component(self, name, value):
            self.components[name] = value

    def test_link_options_stay_with_the_command(self):
        base = LocalFS()
        session = self.Session(base)
        fs = localfs_for_command(session, _args(follow_symlinks=False))
        assert fs.policy.symlinks is SymlinkMode.SKIP
        assert session.components['localfs'] is base

    def test_other_narrowing_reaches_the_session(self):
        base = LocalFS()
        session = self.Session(base)
        args = _args(symlinks='skip')
        narrowed = base.with_policy(read_only=True)
        session.components['localfs'] = narrowed
        fs = localfs_for_command(session, args)
        assert fs.policy.read_only
        assert session.components['localfs'] is narrowed
