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
    @pytest.mark.parametrize('mode', STRICT)
    def test_named_link_is_refused(self, tmp_path, outside, mode):
        key = tmp_path / 'key.pem'
        os.symlink(str(outside), str(key))
        with pytest.raises(PolicyNotEnforceable):
            _fs(mode).for_native(str(key), consumer='scp')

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

    def test_linked_folder_is_refused(self, tmp_path, capath):
        link = tmp_path / 'certs-link'
        os.symlink(str(capath), str(link))
        os.unlink(str(capath / 'ef567890.0'))
        with pytest.raises(PolicyNotEnforceable):
            _fs(SymlinkMode.WITHIN_ROOT).for_native(str(link), recursive=True)
