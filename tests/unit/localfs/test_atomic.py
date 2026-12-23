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
import os
import stat
import sys

import pytest

from awscli.localfs import LocalFS, core

posix_only = pytest.mark.skipif(sys.platform == 'win32', reason='POSIX modes')


def _mode(path):
    return stat.S_IMODE(os.stat(str(path)).st_mode)


@posix_only
class TestUmask:
    @pytest.fixture
    def umask_027(self):
        old = os.umask(0o027)
        yield
        os.umask(old)

    def test_new_file_gets_the_current_umask(self, tmp_path, umask_027):
        target = tmp_path / 'new.txt'
        LocalFS().write_bytes(str(target), b'x', atomic=True)
        assert _mode(target) == 0o640

    def test_write_does_not_touch_the_process_umask(
        self, tmp_path, umask_027, monkeypatch
    ):
        def umask(_):
            raise AssertionError('os.umask called during a write')

        monkeypatch.setattr(core.os, 'umask', umask)
        target = tmp_path / 'new.txt'
        LocalFS().write_bytes(str(target), b'x', atomic=True)
        assert _mode(target) == 0o640

    def test_preserved_mode_is_kept(self, tmp_path, umask_027):
        target = tmp_path / 'tool'
        target.write_bytes(b'old')
        os.chmod(str(target), 0o755)
        LocalFS().write_bytes(
            str(target), b'x', atomic=True, preserve_mode=True
        )
        assert _mode(target) == 0o755


@posix_only
class TestModesSetOnTheHandle:
    def test_secret(self, tmp_path):
        target = tmp_path / 'secret'
        LocalFS().write_bytes(str(target), b'x', atomic=True, secret=True)
        assert _mode(target) == 0o600

    def test_explicit_mode(self, tmp_path):
        target = tmp_path / 'script'
        LocalFS().write_bytes(str(target), b'x', atomic=True, mode=0o750)
        assert _mode(target) == 0o750


class TestReplaceWithRetry:
    def test_retries_then_succeeds(self):
        calls = []

        def replace(src, dst):
            calls.append((src, dst))
            if len(calls) < 3:
                raise PermissionError('in use')

        core._replace_with_retry(
            'a', 'b', retry=True, replace=replace, sleep=lambda _: None
        )
        assert len(calls) == 3

    def test_raises_after_the_deadline(self):
        now = [0.0]

        def replace(src, dst):
            raise PermissionError('in use')

        def sleep(seconds):
            now[0] += seconds

        with pytest.raises(PermissionError):
            core._replace_with_retry(
                'a',
                'b',
                retry=True,
                replace=replace,
                sleep=sleep,
                clock=lambda: now[0],
            )
        assert now[0] >= core._REPLACE_RETRY_TIMEOUT

    def test_no_retry_raises_at_once(self):
        calls = []

        def replace(src, dst):
            calls.append(1)
            raise PermissionError('denied')

        with pytest.raises(PermissionError):
            core._replace_with_retry('a', 'b', retry=False, replace=replace)
        assert calls == [1]


@posix_only
class TestCommitFailure:
    def test_rename_failure_keeps_target_and_removes_temp(self, tmp_path):
        # A folder at the target makes the rename fail after the data was
        # written; the target is untouched and no temp file is left.
        target = tmp_path / 'target'
        target.mkdir()
        (target / 'keep').write_text('k')
        with pytest.raises(OSError):
            LocalFS().write_bytes(str(target), b'new', atomic=True)
        assert sorted(os.listdir(str(tmp_path))) == ['target']
        assert (target / 'keep').read_text() == 'k'

    def test_folder_fsync_is_best_effort(self, tmp_path):
        core._fsync_dir(str(tmp_path))
        core._fsync_dir(str(tmp_path / 'missing'))
