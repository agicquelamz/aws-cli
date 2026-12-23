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
import errno
import io
import os
import sys
import warnings
import zipfile

import pytest

from awscli.localfs import ArchiveLimitExceeded, LocalFS, PolicyViolation, core


class Boom(Exception):
    pass


class TestBuildZipDest:
    def test_error_in_callers_block_keeps_dest(self, tmp_path):
        (tmp_path / 'src').mkdir()
        (tmp_path / 'src' / 'a.txt').write_text('a')
        dest = tmp_path / 'out.zip'
        with pytest.raises(Boom):
            with LocalFS().build_zip(str(tmp_path / 'src'), dest=str(dest)):
                raise Boom()
        with zipfile.ZipFile(str(dest)) as zf:
            assert zf.namelist() == ['a.txt']

    def test_failure_while_zipping_keeps_existing_dest(self, tmp_path):
        dest = tmp_path / 'out.zip'
        dest.write_bytes(b'previous')

        def entries():
            yield str(tmp_path / 'missing.txt'), 'missing.txt'

        with pytest.raises(OSError):
            with LocalFS().build_zip(None, entries=entries(), dest=str(dest)):
                pass
        assert dest.read_bytes() == b'previous'
        assert sorted(os.listdir(str(tmp_path))) == ['out.zip']

    def test_temp_archive_removed_after_use(self, tmp_path):
        (tmp_path / 'a.txt').write_text('a')
        with LocalFS().build_zip(str(tmp_path / 'a.txt')) as archive:
            assert os.path.exists(archive)
        assert not os.path.exists(archive)


class TestReplaceDir:
    def test_failed_move_aside_does_not_leak_new(self, tmp_path, monkeypatch):
        target = tmp_path / 'target'
        target.mkdir()
        (target / 'old.txt').write_text('old')
        real_replace = os.replace

        def replace(src, dst):
            if '.old-' in os.path.basename(dst):
                raise PermissionError(errno.EACCES, 'denied', src)
            return real_replace(src, dst)

        monkeypatch.setattr(core.os, 'replace', replace)
        with pytest.raises(PermissionError):
            with LocalFS().replace_dir(str(target)) as ctx:
                (tmp_path / ctx.path / 'new.txt').write_text('new')
        assert sorted(os.listdir(str(tmp_path))) == ['target']
        assert os.listdir(str(target)) == ['old.txt']

    def test_old_cleanup_failure_is_not_an_error(self, tmp_path, monkeypatch):
        target = tmp_path / 'target'
        target.mkdir()
        (target / 'old.txt').write_text('old')
        real_rmtree = core._rmtree

        def rmtree(path, **kwargs):
            if '.old-' in os.path.basename(path):
                raise OSError(errno.EBUSY, 'busy', path)
            return real_rmtree(path, **kwargs)

        monkeypatch.setattr(core, '_rmtree', rmtree)
        with LocalFS().replace_dir(str(target)) as ctx:
            with open(os.path.join(ctx.path, 'new.txt'), 'w') as f:
                f.write('new')
        assert os.listdir(str(target)) == ['new.txt']


class TestLockErrors:
    def test_non_contention_error_is_raised(self, tmp_path):
        fd = os.open(str(tmp_path / 'lock'), os.O_RDWR | os.O_CREAT)
        os.close(fd)
        with pytest.raises(OSError) as e:
            core._try_lock(fd)
        assert e.value.errno not in core._LOCK_BUSY


def _zip(entries):
    buf = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter('ignore')  # zipfile warns on duplicates
        with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
            for name, data in entries:
                zf.writestr(name, data)
    buf.seek(0)
    return buf


class TestExtractZipChecks:
    @pytest.mark.parametrize(
        'names',
        [
            ['a.txt', 'a.txt'],
            ['dir/A.txt', 'dir/a.txt'],
            ['x/./y', 'x/y'],
        ],
    )
    def test_duplicates_refused(self, tmp_path, names):
        archive = _zip([(n, b'x') for n in names])
        with pytest.raises(PolicyViolation):
            LocalFS().extract_zip(archive, tmp_path)
        assert os.listdir(str(tmp_path)) == []

    @pytest.mark.parametrize(
        'name',
        [
            'CON',
            'con.txt',
            'dir/NUL',
            'COM1.log',
            'LPT9',
            'aux .txt',
            'x.',
            'y ',
        ],
    )
    def test_windows_reserved_names_refused(self, tmp_path, name):
        with pytest.raises(PolicyViolation):
            LocalFS().extract_zip(_zip([(name, b'x')]), tmp_path)
        assert os.listdir(str(tmp_path)) == []

    @pytest.mark.parametrize('name', ['console.txt', 'com10', 'a.b.c'])
    def test_ordinary_names_accepted(self, tmp_path, name):
        written = LocalFS().extract_zip(_zip([(name, b'x')]), tmp_path)
        assert written == [str(tmp_path / name)]

    def test_default_ratio_limit(self, tmp_path):
        with pytest.raises(ArchiveLimitExceeded):
            LocalFS().extract_zip(
                _zip([('bomb', b'\0' * 2_000_000)]), tmp_path
            )

    def test_limits_can_be_lifted(self, tmp_path):
        written = LocalFS().extract_zip(
            _zip([('bomb', b'\0' * 2_000_000)]), tmp_path, max_ratio=None
        )
        assert len(written) == 1

    @pytest.mark.skipif(sys.platform == 'win32', reason='needs symlinks')
    def test_link_at_file_is_not_written_through(self, tmp_path):
        victim = tmp_path / 'victim'
        victim.write_text('keep')
        dest = tmp_path / 'out'
        dest.mkdir()
        fs = LocalFS()
        # The plan check sees no link; one appears before the write.
        os.symlink(str(victim), str(dest / 'f'))
        with pytest.raises(PolicyViolation):
            with fs.open_write(
                str(dest / 'f'), link_at_target=core.LinkAtWriteTarget.REFUSE
            ) as f:
                f.write(b'x')
        assert victim.read_text() == 'keep'
