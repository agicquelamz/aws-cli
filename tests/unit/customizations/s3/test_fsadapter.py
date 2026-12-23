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
import argparse
import os

import pytest
from s3transfer.crt import CRTTransferManager

from awscli.arguments import CustomArgument
from awscli.customizations.s3.filegenerator import FileGenerator
from awscli.customizations.s3.fsadapter import (
    LocalFSOSUtils,
    localfs_from_params,
    localfs_with_follow,
    refuse_link_root,
)
from awscli.customizations.s3.subcommands import (
    FOLLOW_SYMLINKS,
    NO_FOLLOW_SYMLINKS,
    CommandParameters,
)
from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PolicyViolation,
    SymlinkMode,
)
from awscli.localfs.arguments import SYMLINKS_ENV_VAR
from awscli.testutils import mock, skip_if_windows


@pytest.fixture
def no_env_policy(monkeypatch):
    monkeypatch.delenv(SYMLINKS_ENV_VAR, raising=False)


def _parse(args):
    parser = argparse.ArgumentParser()
    for arg in (FOLLOW_SYMLINKS, NO_FOLLOW_SYMLINKS):
        kwargs = {k: v for k, v in arg.items() if k != 'argument_class'}
        arg['argument_class'](**kwargs).add_to_parser(parser)
    return vars(parser.parse_args(args))


class TestFollowSymlinkArgs:
    def test_absent_flag_leaves_no_value(self):
        assert 'follow_symlinks' not in _parse([])

    def test_explicit_flags(self):
        assert _parse(['--follow-symlinks'])['follow_symlinks'] is True
        assert _parse(['--no-follow-symlinks'])['follow_symlinks'] is False

    def test_arguments_are_custom_arguments(self):
        assert issubclass(FOLLOW_SYMLINKS['argument_class'], CustomArgument)


class TestLocalFSWithFollow:
    def test_absent_uses_invocation_policy(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'within-root')
        fs = localfs_with_follow(None)
        assert fs.policy.symlinks is SymlinkMode.WITHIN_ROOT

    def test_flag_only_narrows_invocation_policy(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'skip')
        assert localfs_with_follow(True).policy.symlinks is SymlinkMode.SKIP
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'error')
        assert localfs_with_follow(False).policy.symlinks is SymlinkMode.ERROR
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'follow')
        assert localfs_with_follow(False).policy.symlinks is SymlinkMode.SKIP

    def test_skip_reports_stay_silent(self, no_env_policy):
        fs = localfs_with_follow(False)
        assert fs.policy.skip_reporting.value == 'silent'

    def test_mock_session_falls_back_to_default(self, no_env_policy):
        fs = localfs_with_follow(None, mock.Mock())
        assert isinstance(fs, LocalFS)

    def test_params_without_localfs(self, no_env_policy):
        fs = localfs_from_params({'follow_symlinks': False})
        assert fs.policy.symlinks is SymlinkMode.SKIP
        fs = localfs_from_params({})
        assert fs.policy.symlinks is SymlinkMode.FOLLOW


class TestCommandParametersPolicy:
    def test_absent_flag_records_true_and_keeps_policy(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'skip')
        params = CommandParameters('cp', {}, '').parameters
        assert params['follow_symlinks'] is True
        assert params['localfs'].policy.symlinks is SymlinkMode.SKIP

    def test_explicit_flag_cannot_loosen_policy(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'skip')
        params = CommandParameters(
            'cp', {'follow_symlinks': True}, ''
        ).parameters
        assert params['localfs'].policy.symlinks is SymlinkMode.SKIP

    def test_params_without_value_keep_policy(self, monkeypatch):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'within-root')
        fs = localfs_from_params({})
        assert fs.policy.symlinks is SymlinkMode.WITHIN_ROOT


def _fs(mode):
    return LocalFS(FileSystemPolicy(symlinks=mode))


@skip_if_windows('Symlink tests only supported on mac/linux')
class TestFileGeneratorWithinRoot:
    def _list(self, root, mode):
        gen = FileGenerator(None, '', localfs=_fs(mode))
        return [
            os.path.relpath(path, root)
            for path, _ in gen.list_files(root + os.sep, True)
        ]

    def test_keeps_links_inside_and_skips_links_outside(self, tmp_path):
        root = tmp_path / 'src'
        (root / 'sub').mkdir(parents=True)
        (root / 'a.txt').write_text('a')
        (root / 'sub' / 'b.txt').write_text('b')
        outside = tmp_path / 'outside.txt'
        outside.write_text('x')
        os.symlink(root / 'a.txt', root / 'inlink')
        os.symlink(outside, root / 'outlink')
        os.symlink(root / 'sub', root / 'indir')
        listed = self._list(str(root), SymlinkMode.WITHIN_ROOT)
        assert listed == [
            'a.txt',
            os.path.join('indir', 'b.txt'),
            'inlink',
            os.path.join('sub', 'b.txt'),
        ]

    def test_does_not_follow_link_loops(self, tmp_path):
        root = tmp_path / 'src'
        (root / 'd').mkdir(parents=True)
        (root / 'd' / 'z.txt').write_text('z')
        os.symlink('..', root / 'd' / 'up')
        report = []
        gen = FileGenerator(
            None, '', localfs=_fs(SymlinkMode.WITHIN_ROOT), skip_report=None
        )
        gen._skip_report = mock.Mock(add=lambda p, r: report.append(r))
        listed = list(gen.list_files(str(root) + os.sep, True))
        assert [os.path.basename(p) for p, _ in listed] == ['z.txt']
        assert report == ['symbolic link loop']

    def test_skip_matches_no_follow_symlinks(self, tmp_path):
        root = tmp_path / 'src'
        root.mkdir()
        (root / 'a.txt').write_text('a')
        os.symlink(root / 'a.txt', root / 'inlink')
        assert self._list(str(root), SymlinkMode.SKIP) == ['a.txt']


class TestRefuseLinkRoot:
    @pytest.fixture
    def junction_root(self, tmp_path):
        # A junction modeled with the injectable test, on any platform.
        real = tmp_path / 'real'
        real.mkdir()
        (real / 'a.txt').write_text('a')
        return str(real)

    def _fs(self, mode, root, junctions=True):
        return LocalFS(
            FileSystemPolicy(symlinks=mode, junctions_are_links=junctions),
            is_junction=lambda p: os.fspath(p).rstrip(os.sep) == root,
        )

    @pytest.mark.parametrize('mode', ['skip', 'follow-files'])
    def test_env_mode_refuses_a_junction_root(
        self, monkeypatch, junction_root, mode
    ):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, mode)
        fs = self._fs(SymlinkMode(mode), junction_root)
        with pytest.raises(PolicyViolation, match='empty folder'):
            refuse_link_root(fs, junction_root + os.sep)

    @pytest.mark.parametrize('mode', ['within-root', 'error'])
    def test_modes_that_keep_the_root(self, monkeypatch, junction_root, mode):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, mode)
        refuse_link_root(
            self._fs(SymlinkMode(mode), junction_root), junction_root
        )

    def test_no_follow_symlinks_keeps_v2(self, no_env_policy, junction_root):
        # v2's --no-follow-symlinks lists nothing for a link root, and
        # never sees a junction.
        fs = self._fs(SymlinkMode.SKIP, junction_root, junctions=False)
        refuse_link_root(fs, junction_root)

    @skip_if_windows('Symlink tests only supported on mac/linux')
    def test_env_skip_refuses_a_symlink_root(self, monkeypatch, tmp_path):
        monkeypatch.setenv(SYMLINKS_ENV_VAR, 'skip')
        (tmp_path / 'real').mkdir()
        link = tmp_path / 'link'
        os.symlink(tmp_path / 'real', link)
        fs = LocalFS(FileSystemPolicy(symlinks=SymlinkMode.SKIP))
        with pytest.raises(PolicyViolation):
            refuse_link_root(fs, str(link) + os.sep)


@skip_if_windows('Symlink tests only supported on mac/linux')
class TestLocalFSOSUtils:
    def test_reads_through_osutils(self, tmp_path):
        path = tmp_path / 'f.txt'
        path.write_bytes(b'0123456789')
        osutil = LocalFSOSUtils(_fs(SymlinkMode.FOLLOW), str(tmp_path))
        with osutil.open(str(path), 'rb') as f:
            assert f.read() == b'0123456789'
        chunk = osutil.open_file_chunk_reader(str(path), 2, 3, [])
        assert chunk.read() == b'234'
        chunk.close()
        assert osutil.get_file_size(str(path)) == 10

    def test_open_applies_link_decision_relative_to_root(self, tmp_path):
        root = tmp_path / 'src'
        root.mkdir()
        (root / 'a.txt').write_bytes(b'a')
        outside = tmp_path / 'outside.txt'
        outside.write_bytes(b'x')
        os.symlink(root / 'a.txt', root / 'inlink')
        os.symlink(outside, root / 'outlink')
        osutil = LocalFSOSUtils(_fs(SymlinkMode.WITHIN_ROOT), str(root))
        with osutil.open(str(root / 'inlink'), 'rb') as f:
            assert f.read() == b'a'
        with pytest.raises(PolicyViolation):
            osutil.open(str(root / 'outlink'), 'rb')

    @pytest.mark.parametrize(
        'mode',
        [
            SymlinkMode.FOLLOW,
            SymlinkMode.FOLLOW_FILES,
            SymlinkMode.WITHIN_ROOT,
            SymlinkMode.ERROR,
        ],
    )
    def test_operand_link_is_followed(self, tmp_path, mode):
        # s3 cp <link> s3://...: the operand is its own root.
        outside = tmp_path / 'outside.txt'
        outside.write_bytes(b'x')
        link = tmp_path / 'operand'
        os.symlink(outside, link)
        gen = FileGenerator(None, '', localfs=_fs(mode))
        assert [p for p, _ in gen.list_files(str(link), False)] == [str(link)]
        osutil = LocalFSOSUtils(_fs(mode), str(link))
        with osutil.open(str(link), 'rb') as f:
            assert f.read() == b'x'

    def test_operand_link_is_left_out_under_skip(self, tmp_path):
        outside = tmp_path / 'outside.txt'
        outside.write_bytes(b'x')
        link = tmp_path / 'operand'
        os.symlink(outside, link)
        gen = FileGenerator(None, '', localfs=_fs(SymlinkMode.SKIP))
        assert list(gen.list_files(str(link), False)) == []

    def test_remove_file_ignores_missing(self, tmp_path):
        osutil = LocalFSOSUtils(_fs(SymlinkMode.FOLLOW))
        osutil.remove_file(str(tmp_path / 'missing'))


def test_crt_transfer_manager_keeps_injected_osutil():
    osutil = LocalFSOSUtils(_fs(SymlinkMode.FOLLOW))
    manager = CRTTransferManager(
        crt_client_factory=mock.Mock(),
        crt_request_serializer=mock.Mock(),
        osutil=osutil,
    )
    assert manager._osutil is osutil
