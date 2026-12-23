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
import sys
import types

import pytest

from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PolicyViolation,
    SymlinkMode,
)
from awscli.localfs.policy import stricter_symlink_modes

needs_symlinks = pytest.mark.skipif(
    sys.platform == 'win32', reason='symlinks need privileges on Windows'
)

M = SymlinkMode


class TestTightens:
    @pytest.mark.parametrize('mode', list(SymlinkMode))
    def test_every_mode_tightens_itself_and_follow(self, mode):
        assert mode.tightens(mode)
        assert mode.tightens(M.FOLLOW)

    @pytest.mark.parametrize(
        'tighter, looser',
        [
            (M.WITHIN_ROOT, M.FOLLOW),
            (M.SKIP, M.WITHIN_ROOT),
            (M.ERROR, M.WITHIN_ROOT),
            (M.SKIP, M.FOLLOW_FILES),
            (M.FOLLOW_FILES, M.FOLLOW),
        ],
    )
    def test_ordered_pairs(self, tighter, looser):
        assert tighter.tightens(looser)
        assert not looser.tightens(tighter)

    @pytest.mark.parametrize(
        'a, b',
        [
            (M.SKIP, M.ERROR),
            (M.FOLLOW_FILES, M.WITHIN_ROOT),
            (M.FOLLOW_FILES, M.ERROR),
        ],
    )
    def test_unordered_pairs(self, a, b):
        assert not a.tightens(b)
        assert not b.tightens(a)


class TestStricterModes:
    def test_ordered_keeps_the_tighter(self):
        assert stricter_symlink_modes(M.SKIP, M.FOLLOW) == (M.SKIP, None)
        assert stricter_symlink_modes(M.FOLLOW, M.SKIP) == (M.SKIP, None)
        assert stricter_symlink_modes(M.WITHIN_ROOT, M.ERROR) == (
            M.ERROR,
            None,
        )

    def test_error_and_skip_both_apply(self):
        assert stricter_symlink_modes(M.ERROR, M.SKIP) == (M.ERROR, M.SKIP)

    def test_follow_files_and_within_root_both_apply(self):
        assert stricter_symlink_modes(M.FOLLOW_FILES, M.WITHIN_ROOT) == (
            M.WITHIN_ROOT,
            M.FOLLOW_FILES,
        )

    def test_a_third_mode_that_tightens_both_replaces_them(self):
        assert stricter_symlink_modes(M.ERROR, M.SKIP, M.SKIP) == (
            M.ERROR,
            M.SKIP,
        )
        assert stricter_symlink_modes(
            M.WITHIN_ROOT, M.SKIP, M.FOLLOW_FILES
        ) == (M.SKIP, None)


class TestLockedMode:
    def test_locked_error_cannot_become_skip(self):
        policy = FileSystemPolicy(
            symlinks=M.ERROR, locked=frozenset({'symlinks'})
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(symlinks=M.SKIP)

    def test_locked_skip_cannot_become_error(self):
        policy = FileSystemPolicy(
            symlinks=M.SKIP, locked=frozenset({'symlinks'})
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(symlinks=M.ERROR)

    def test_locked_error_accepts_both(self):
        policy = FileSystemPolicy(
            symlinks=M.ERROR, locked=frozenset({'symlinks'})
        )
        narrowed = policy.narrow(symlinks=M.ERROR, symlinks_also=M.SKIP)
        assert (narrowed.symlinks, narrowed.symlinks_also) == (M.ERROR, M.SKIP)

    def test_locked_pair_cannot_drop_its_second_mode(self):
        policy = FileSystemPolicy(
            symlinks=M.ERROR,
            symlinks_also=M.SKIP,
            locked=frozenset({'symlinks'}),
        )
        with pytest.raises(PolicyViolation):
            policy.narrow(symlinks=M.ERROR)

    def test_narrowing_the_mode_alone_clears_the_second(self):
        policy = FileSystemPolicy(symlinks=M.ERROR, symlinks_also=M.SKIP)
        assert policy.narrow(symlinks=M.FOLLOW).symlinks_also is None


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / 'root'
    (root / 'inner').mkdir(parents=True)
    (root / 'inner' / 'f').write_text('f')
    (root / 'a').write_text('a')
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'secret').write_text('s')
    return root, outside


def _walked(fs, root):
    return sorted(e.relative_path for e in fs.walk(str(root)) if not e.is_dir)


def _no_follow(fs):
    return fs.with_command_args(
        types.SimpleNamespace(symlinks=None, follow_symlinks=False)
    )


@needs_symlinks
class TestErrorWithNoFollowSymlinks:
    def test_in_root_links_are_left_out(self, tree):
        root, _ = tree
        os.symlink(root / 'inner', root / 'inlink')
        os.symlink(root / 'a', root / 'alink')
        fs = _no_follow(LocalFS(FileSystemPolicy(symlinks=M.ERROR)))
        assert _walked(fs, root) == ['a', os.path.join('inner', 'f')]

    def test_escaping_link_still_fails(self, tree):
        root, outside = tree
        os.symlink(outside / 'secret', root / 'out')
        fs = _no_follow(LocalFS(FileSystemPolicy(symlinks=M.ERROR)))
        with pytest.raises(PolicyViolation):
            _walked(fs, root)

    def test_broken_link_still_fails(self, tree):
        root, _ = tree
        os.symlink(root / 'missing', root / 'broken')
        fs = _no_follow(LocalFS(FileSystemPolicy(symlinks=M.ERROR)))
        with pytest.raises(PolicyViolation):
            _walked(fs, root)

    def test_link_decision_matches_the_walk(self, tree):
        root, _ = tree
        os.symlink(root / 'a', root / 'alink')
        fs = _no_follow(LocalFS(FileSystemPolicy(symlinks=M.ERROR)))
        assert fs.link_decision(str(root / 'alink'), str(root)) is not None

    def test_follow_files_with_within_root(self, tree):
        root, outside = tree
        os.symlink(root / 'inner', root / 'inlink')
        os.symlink(outside / 'secret', root / 'out')
        os.symlink(root / 'a', root / 'alink')
        fs = LocalFS(FileSystemPolicy(symlinks=M.FOLLOW_FILES))
        fs = fs.with_command_args(
            types.SimpleNamespace(symlinks='within-root', follow_symlinks=None)
        )
        # within-root leaves out the escaping file link, follow-files the
        # in-root folder link.
        assert _walked(fs, root) == ['a', 'alink', os.path.join('inner', 'f')]
