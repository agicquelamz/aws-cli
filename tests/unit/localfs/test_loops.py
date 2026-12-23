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
"""Loop detection only cuts real cycles: links to the folder being
listed or one of its parents. Sibling aliases of one folder, and a link
to a folder the walk excluded, are kept."""

import os
import sys

import pytest

from awscli.customizations.s3.filegenerator import FileGenerator
from awscli.localfs import FileSystemPolicy, LocalFS, SkipReport, SymlinkMode

pytestmark = pytest.mark.skipif(
    sys.platform == 'win32', reason='symlinks need privileges on Windows'
)

MODES = [SymlinkMode.WITHIN_ROOT, SymlinkMode.ERROR]


def _fs(mode):
    return LocalFS(FileSystemPolicy(symlinks=mode))


@pytest.fixture
def siblings(tmp_path):
    root = tmp_path / 'root'
    (root / 'real').mkdir(parents=True)
    (root / 'real' / 'f').write_text('f')
    os.symlink('real', str(root / 'l1'))
    os.symlink('real', str(root / 'l2'))
    return root


@pytest.fixture
def excluded_target(tmp_path):
    root = tmp_path / 'root'
    (root / 'build').mkdir(parents=True)
    (root / 'build' / 'index.html').write_text('x')
    os.symlink('build', str(root / 'www'))
    return root


def _files(entries):
    return sorted(e.relative_path for e in entries if not e.is_dir)


def _listed(mode, root):
    gen = FileGenerator(None, '', localfs=_fs(mode))
    return sorted(
        os.path.relpath(p, str(root))
        for p, _ in gen.list_files(str(root) + os.sep, True)
    )


@pytest.mark.parametrize('mode', MODES)
class TestWalk:
    def test_sibling_aliases_are_kept(self, siblings, mode):
        report = SkipReport()
        got = _files(_fs(mode).walk(str(siblings), report=report))
        assert got == [
            os.path.join('l1', 'f'),
            os.path.join('l2', 'f'),
            os.path.join('real', 'f'),
        ]
        assert not report

    def test_link_to_an_excluded_folder_is_kept(self, excluded_target, mode):
        report = SkipReport()
        got = _files(
            _fs(mode).walk(
                str(excluded_target), exclude=['build/*'], report=report
            )
        )
        assert got == [os.path.join('www', 'index.html')]
        assert not report

    def test_link_to_a_parent_is_cut(self, siblings, mode):
        os.symlink('..', str(siblings / 'real' / 'up'))
        report = SkipReport()
        got = _files(_fs(mode).walk(str(siblings), report=report))
        assert os.path.join('real', 'up', 'f') not in got
        assert list(report.by_kind()) == ['loop']
        assert sorted(report.by_kind()['loop']) == [
            str(siblings / 'l1' / 'up'),
            str(siblings / 'l2' / 'up'),
            str(siblings / 'real' / 'up'),
        ]


@pytest.mark.parametrize('mode', MODES)
class TestS3Listing:
    def test_sibling_aliases_are_kept(self, siblings, mode):
        assert _listed(mode, siblings) == [
            os.path.join('l1', 'f'),
            os.path.join('l2', 'f'),
            os.path.join('real', 'f'),
        ]

    def test_link_to_an_excluded_folder_is_kept(self, excluded_target, mode):
        # s3 applies --exclude after the listing, so the listing keeps
        # both spellings and the filter drops build/*.
        assert _listed(mode, excluded_target) == [
            os.path.join('build', 'index.html'),
            os.path.join('www', 'index.html'),
        ]
