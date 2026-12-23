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
"""The strict modes resist a concurrent writer swapping files for links.

Each test plays the writer at a fixed point (a walk hook, or between
the walk and the read), so the race is deterministic.
"""

import contextlib
import io
import os
import shutil
import zipfile

import pytest

from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PolicyViolation,
    SkipReport,
    SymlinkMode,
    core,
)

pytestmark = pytest.mark.skipif(
    not core._FD_WALK, reason='descriptor-based walks are POSIX only'
)

STRICT = [SymlinkMode.SKIP, SymlinkMode.WITHIN_ROOT, SymlinkMode.ERROR]


@pytest.fixture
def tree(tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'secret.txt').write_text('SECRET')
    (outside / 'ok.txt').write_text('SECRET')
    root = tmp_path / 'root'
    (root / 'sub').mkdir(parents=True)
    (root / 'sub' / 'ok.txt').write_text('ok')
    (root / 'a.txt').write_text('a')
    return root, outside


def _swap_for_link(path, target):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(str(path))
    else:
        path.unlink()
    os.symlink(str(target), str(path))


def _fs(mode):
    return LocalFS(FileSystemPolicy(symlinks=mode))


class TestFolderSwappedDuringWalk:
    # The reproduction from the security review: the listing saw 'sub'
    # as a folder, then it became a link to a folder outside the root.
    def _walk(self, fs, root, outside, report=None):
        def prune_dir(rel):
            if rel == 'sub':
                _swap_for_link(root / 'sub', outside)
            return False

        return [
            (e.relative_path, fs.read_text(e))
            for e in fs.walk(str(root), prune_dir=prune_dir, report=report)
        ]

    @pytest.mark.parametrize(
        'mode', [SymlinkMode.SKIP, SymlinkMode.WITHIN_ROOT]
    )
    def test_swapped_folder_is_left_out(self, tree, mode):
        root, outside = tree
        report = SkipReport()
        got = self._walk(_fs(mode), root, outside, report)
        assert got == [('a.txt', 'a')]
        assert [p for p, _ in report] == [str(root / 'sub')]

    def test_error_mode_stops(self, tree):
        root, outside = tree
        with pytest.raises(PolicyViolation):
            self._walk(_fs(SymlinkMode.ERROR), root, outside)

    def test_follow_mode_is_unchanged(self, tree):
        # follow keeps the plain walk: it reads where the link points,
        # as v2 did.
        root, outside = tree
        got = self._walk(_fs(SymlinkMode.FOLLOW), root, outside)
        assert ('sub/secret.txt', 'SECRET') in got


@pytest.mark.parametrize('mode', STRICT)
class TestSwappedAfterListing:
    def test_parent_folder_swapped_before_read(self, tree, mode):
        root, outside = tree
        fs = _fs(mode)
        entries = {e.relative_path: e for e in fs.walk(str(root))}
        _swap_for_link(root / 'sub', outside)
        with pytest.raises(PolicyViolation):
            fs.read_text(entries[os.path.join('sub', 'ok.txt')])

    def test_file_swapped_before_read(self, tree, mode):
        root, outside = tree
        fs = _fs(mode)
        entries = {e.relative_path: e for e in fs.walk(str(root))}
        _swap_for_link(root / 'a.txt', outside / 'secret.txt')
        with pytest.raises(PolicyViolation):
            fs.read_text(entries['a.txt'])

    def test_unchanged_files_read(self, tree, mode):
        root, _ = tree
        fs = _fs(mode)
        got = {e.relative_path: fs.read_text(e) for e in fs.walk(str(root))}
        assert got == {'a.txt': 'a', os.path.join('sub', 'ok.txt'): 'ok'}


class TestKeptLinks:
    def test_in_root_link_is_read(self, tree):
        root, _ = tree
        os.symlink(str(root / 'a.txt'), str(root / 'alias'))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        entries = {e.relative_path: e for e in fs.walk(str(root))}
        assert fs.read_text(entries['alias']) == 'a'

    def test_in_root_link_retargeted_before_read(self, tree):
        root, outside = tree
        os.symlink(str(root / 'a.txt'), str(root / 'alias'))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        entries = {e.relative_path: e for e in fs.walk(str(root))}
        _swap_for_link(root / 'alias', outside / 'secret.txt')
        with pytest.raises(PolicyViolation):
            fs.read_text(entries['alias'])

    def test_in_root_folder_link_retargeted_during_walk(self, tree):
        root, outside = tree
        os.symlink(str(root / 'sub'), str(root / 'alias'))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        report = SkipReport()

        def prune_dir(rel):
            if rel == 'alias':
                _swap_for_link(root / 'alias', outside)
            return False

        names = [
            e.relative_path
            for e in fs.walk(str(root), prune_dir=prune_dir, report=report)
        ]
        assert os.path.join('alias', 'secret.txt') not in names
        assert str(root / 'alias') in [p for p, _ in report]


class TestOpenReadWithRoot:
    def test_outside_parent_refused_in_strict_mode(self, tree):
        root, outside = tree
        os.symlink(str(outside), str(root / 'out'))
        path = str(root / 'out' / 'secret.txt')
        with pytest.raises(PolicyViolation):
            _fs(SymlinkMode.WITHIN_ROOT).read_text(path, root=str(root))

    def test_default_policy_is_unchanged(self, tree):
        root, outside = tree
        os.symlink(str(outside), str(root / 'out'))
        path = str(root / 'out' / 'secret.txt')
        assert LocalFS().read_text(path, root=str(root)) == 'SECRET'


class TestBuildZip:
    def _names_and_bytes(self, fs, root, dest):
        with fs.build_zip(str(root), dest=str(dest)):
            pass
        with zipfile.ZipFile(str(dest)) as zf:
            return sorted(zf.namelist()), dest.read_bytes()

    @pytest.mark.parametrize('mode', STRICT)
    def test_legacy_archive_is_byte_identical(self, tree, tmp_path, mode):
        root, _ = tree
        default = self._names_and_bytes(LocalFS(), root, tmp_path / 'a.zip')
        strict = self._names_and_bytes(_fs(mode), root, tmp_path / 'b.zip')
        assert strict == default

    def test_swapped_file_is_not_archived(self, tree, tmp_path):
        root, outside = tree
        fs = _fs(SymlinkMode.SKIP)
        entries = [(e, e.relative_path) for e in fs.walk(str(root))]
        _swap_for_link(root / 'a.txt', outside / 'secret.txt')
        with pytest.raises(PolicyViolation):
            with fs.build_zip(
                None, entries=entries, dest=str(tmp_path / 'c.zip')
            ):
                pass


class TestFastPath:
    @pytest.mark.parametrize(
        'mode', [SymlinkMode.FOLLOW, SymlinkMode.FOLLOW_FILES]
    )
    def test_plain_entries(self, tree, mode):
        root, _ = tree
        for entry in _fs(mode).walk(str(root)):
            assert type(entry) is core.Entry  # noqa: E721

    def test_follow_files_default_mode_is_plain(self, tree):
        root, _ = tree
        walk = LocalFS().walk(str(root), default_mode=SymlinkMode.FOLLOW_FILES)
        assert all(type(e) is core.Entry for e in walk)  # noqa: E721


def _rename_swap(path):
    # A build tool writing dist.new and renaming it over dist.
    new = path.with_name(path.name + '.new')
    new.mkdir()
    (new / 'x.txt').write_text('new')
    shutil.rmtree(str(path))
    os.rename(str(new), str(path))


class TestFolderReplacedByFolder:
    def _walk(self, fs, root, report=None):
        # The parent is listed, then sub is replaced before the walk
        # descends into it.
        trav = fs.traversal(str(root), report=report)
        got = []
        for entry in trav.children(str(root)):
            if entry.is_dir:
                _rename_swap(root / 'sub')
                got.extend(
                    (e.relative_path, fs.read_text(e))
                    for e in trav.children(entry.path)
                )
            else:
                got.append((entry.relative_path, fs.read_text(entry)))
        return sorted(got)

    @pytest.mark.parametrize(
        'mode', [SymlinkMode.SKIP, SymlinkMode.WITHIN_ROOT]
    )
    def test_new_folder_is_walked_and_reported(self, tree, mode):
        root, _ = tree
        stderr = io.StringIO()
        fs = LocalFS(FileSystemPolicy(symlinks=mode), stderr=stderr)
        report = SkipReport()
        got = self._walk(fs, root, report)
        assert got == [('a.txt', 'a'), (os.path.join('sub', 'x.txt'), 'new')]
        assert not report
        # Reported even though skip reporting is silent.
        assert 'was replaced by another folder' in stderr.getvalue()

    def test_error_mode_names_the_replacement(self, tree):
        root, _ = tree
        with pytest.raises(
            PolicyViolation, match='replaced by another folder'
        ):
            self._walk(_fs(SymlinkMode.ERROR), root)

    def test_follow_mode_walks_the_new_folder(self, tree):
        root, _ = tree
        got = self._walk(_fs(SymlinkMode.FOLLOW), root)
        assert (os.path.join('sub', 'x.txt'), 'new') in got


@pytest.mark.parametrize('mode', STRICT)
class TestVanishedEntries:
    def _vanish_after_listing(self, monkeypatch, path):
        real_scandir = os.scandir
        done = []

        def scandir(target):
            if done:
                return real_scandir(target)
            done.append(True)
            with real_scandir(target) as it:
                listing = list(it)
            if os.path.exists(str(path)):
                if path.is_dir():
                    shutil.rmtree(str(path))
                else:
                    path.unlink()
            return contextlib.nullcontext(iter(listing))

        monkeypatch.setattr(core.os, 'scandir', scandir)

    def test_vanished_file_fails_the_walk(self, tree, mode, monkeypatch):
        root, _ = tree
        self._vanish_after_listing(monkeypatch, root / 'a.txt')
        with pytest.raises(FileNotFoundError):
            list(_fs(mode).walk(str(root)))

    def test_vanished_folder_goes_to_onerror(self, tree, mode, monkeypatch):
        root, _ = tree
        self._vanish_after_listing(monkeypatch, root / 'sub')
        errors = []
        trav = _fs(mode).traversal(str(root), onerror=errors.append)
        names = [e.name for e in trav.children(str(root))]
        assert names == ['a.txt']
        assert [type(e) for e in errors] == [FileNotFoundError]
