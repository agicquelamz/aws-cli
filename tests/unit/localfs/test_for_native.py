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

import pytest

from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PolicyNotEnforceable,
    PolicyViolation,
    SymlinkMode,
)

pytestmark = pytest.mark.skipif(
    sys.platform == 'win32', reason='symlinks need privileges on Windows'
)

STRICT = [SymlinkMode.SKIP, SymlinkMode.WITHIN_ROOT, SymlinkMode.ERROR]


def _fs(mode):
    return LocalFS(FileSystemPolicy(symlinks=mode))


@pytest.fixture
def outside(tmp_path):
    target = tmp_path / 'outside.pem'
    target.write_text('x')
    return target


class TestNamedPath:
    @pytest.mark.parametrize('mode', list(SymlinkMode))
    def test_named_link_is_followed(self, tmp_path, outside, mode):
        key = tmp_path / 'key.pem'
        os.symlink(str(outside), str(key))
        assert _fs(mode).for_native(str(key), consumer='scp') == str(key)

    @pytest.mark.parametrize('mode', [SymlinkMode.FOLLOW, SymlinkMode.SKIP])
    def test_broken_named_link_is_left_to_the_consumer(self, tmp_path, mode):
        key = tmp_path / 'key.pem'
        os.symlink(str(tmp_path / 'missing'), str(key))
        assert _fs(mode).for_native(str(key)) == str(key)

    def test_broken_named_link_within_root(self, tmp_path):
        key = tmp_path / 'key.pem'
        os.symlink(str(tmp_path / 'missing'), str(key))
        with pytest.raises(PolicyNotEnforceable, match='broken'):
            _fs(SymlinkMode.WITHIN_ROOT).for_native(str(key))

    def test_broken_named_link_error(self, tmp_path):
        key = tmp_path / 'key.pem'
        os.symlink(str(tmp_path / 'missing'), str(key))
        with pytest.raises(PolicyViolation, match='broken'):
            _fs(SymlinkMode.ERROR).for_native(str(key))

    def test_named_folder_link_under_follow_files(self, tmp_path):
        folder = tmp_path / 'certs'
        folder.mkdir()
        link = tmp_path / 'certs-link'
        os.symlink(str(folder), str(link))
        with pytest.raises(PolicyNotEnforceable, match='folder'):
            _fs(SymlinkMode.FOLLOW_FILES).for_native(str(link))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        assert fs.for_native(str(link)) == str(link)

    def test_default_policy_follows(self, tmp_path, outside):
        key = tmp_path / 'key.pem'
        os.symlink(str(outside), str(key))
        assert LocalFS().for_native(str(key)) == str(key)


class TestRecursive:
    @pytest.fixture
    def capath(self, tmp_path, outside):
        folder = tmp_path / 'certs'
        folder.mkdir()
        (folder / 'ca.pem').write_text('x')
        os.symlink('ca.pem', str(folder / 'abcd1234.0'))
        os.symlink(str(outside), str(folder / 'ef567890.0'))
        return folder

    @pytest.mark.parametrize(
        'mode', [SymlinkMode.SKIP, SymlinkMode.WITHIN_ROOT]
    )
    def test_folder_with_refused_link(self, capath, mode):
        with pytest.raises(PolicyNotEnforceable):
            _fs(mode).for_native(str(capath), recursive=True)

    def test_error_mode_stops(self, capath):
        with pytest.raises(PolicyViolation):
            _fs(SymlinkMode.ERROR).for_native(str(capath), recursive=True)

    def test_within_root_keeps_in_root_links(self, capath):
        os.unlink(str(capath / 'ef567890.0'))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        assert fs.for_native(str(capath), recursive=True) == str(capath)

    def test_default_policy_does_not_walk(self, capath):
        fs = LocalFS()
        assert fs.for_native(str(capath), recursive=True) == str(capath)

    def test_linked_folder_is_followed_and_its_entries_judged(
        self, tmp_path, capath
    ):
        link = tmp_path / 'certs-link'
        os.symlink(str(capath), str(link))
        with pytest.raises(PolicyNotEnforceable):
            _fs(SymlinkMode.WITHIN_ROOT).for_native(str(link), recursive=True)
        os.unlink(str(capath / 'ef567890.0'))
        fs = _fs(SymlinkMode.WITHIN_ROOT)
        assert fs.for_native(str(link), recursive=True) == str(link)

    def test_system_style_capath_link(self, tmp_path):
        # /etc/ssl/certs -> /etc/pki/tls/certs, whose entries link into
        # the same tree.
        real = tmp_path / 'pki' / 'certs'
        real.mkdir(parents=True)
        (real / 'ca-bundle.crt').write_text('x')
        os.symlink('ca-bundle.crt', str(real / 'abcd1234.0'))
        link = tmp_path / 'ssl-certs'
        os.symlink(str(real), str(link))
        for mode in (SymlinkMode.WITHIN_ROOT, SymlinkMode.ERROR):
            assert _fs(mode).for_native(str(link), recursive=True) == str(link)
