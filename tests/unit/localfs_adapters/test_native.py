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
from unittest import mock

import pytest

from awscli.localfs import (
    FileSystemPolicy,
    LocalFS,
    PathOutsideRoot,
    PolicyNotEnforceable,
    PolicyViolation,
    SymlinkMode,
)
from awscli.localfs.lazy import check_native_tls_paths_at_startup
from awscli.localfs_adapters.native import (
    check_native_tls_paths,
    native_tls_paths,
    resolve_ca_bundle,
)
from awscli.testutils import create_clidriver

needs_symlinks = pytest.mark.skipif(
    sys.platform == 'win32', reason='symlinks need privileges on Windows'
)


def make_session(config):
    session = mock.Mock()
    session.get_config_variable.side_effect = config.get
    return session


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv('REQUESTS_CA_BUNDLE', raising=False)
    monkeypatch.delenv('SSLKEYLOGFILE', raising=False)


class TestResolveCABundle:
    def test_explicit_verify_wins(self, monkeypatch):
        monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/env.pem')
        session = make_session({'ca_bundle': '/config.pem'})
        assert resolve_ca_bundle(session, '/arg.pem') == '/arg.pem'

    def test_config_then_env(self, monkeypatch):
        monkeypatch.setenv('REQUESTS_CA_BUNDLE', '/env.pem')
        assert resolve_ca_bundle(make_session({'ca_bundle': '/c.pem'})) == (
            '/c.pem'
        )
        assert resolve_ca_bundle(make_session({})) == '/env.pem'

    @pytest.mark.parametrize('verify', [False, True, '  '])
    def test_no_bundle(self, verify):
        assert resolve_ca_bundle(make_session({}), verify) is None


def test_native_tls_paths(monkeypatch):
    monkeypatch.setenv('SSLKEYLOGFILE', '/keys.log')
    session = make_session(
        {
            'ca_bundle': '/ca.pem',
            'proxies_config': {
                'proxy_ca_bundle': '/proxy-ca.pem',
                'proxy_client_cert': ('/cert.pem', '/key.pem'),
            },
        }
    )
    assert native_tls_paths(session) == [
        ('/ca.pem', False, 'OpenSSL (CA bundle)'),
        ('/proxy-ca.pem', False, 'OpenSSL (proxy CA bundle)'),
        ('/cert.pem', False, 'OpenSSL (proxy client certificate)'),
        ('/key.pem', False, 'OpenSSL (proxy client certificate)'),
        ('/keys.log', True, 'OpenSSL (SSLKEYLOGFILE)'),
    ]


def test_default_policy_never_refuses(tmp_path):
    session = make_session({'ca_bundle': str(tmp_path / 'missing.pem')})
    check_native_tls_paths(session, localfs=LocalFS())


def test_strict_policy_refuses_outside_root(tmp_path, tmp_path_factory):
    root = tmp_path_factory.mktemp('root')
    fs = LocalFS(FileSystemPolicy(root=str(root)))
    session = make_session({'ca_bundle': str(tmp_path / 'ca.pem')})
    with pytest.raises(PathOutsideRoot):
        check_native_tls_paths(session, localfs=fs)


def test_calls_for_native_per_path():
    fs = mock.Mock()
    session = make_session({'ca_bundle': '/ca.pem'})
    check_native_tls_paths(session, localfs=fs)
    fs.for_native.assert_called_once_with(
        '/ca.pem', write=False, consumer='OpenSSL (CA bundle)'
    )


@needs_symlinks
class TestNamedFilesFollowLinks:
    @pytest.fixture
    def linked_bundle(self, tmp_path):
        target = tmp_path / 'ca-bundle.trust.crt'
        target.write_text('x')
        link = tmp_path / 'ca-bundle.crt'
        os.symlink(str(target), str(link))
        return str(link)

    def test_symlink_mode_does_not_refuse(self, linked_bundle):
        fs = LocalFS(FileSystemPolicy(symlinks=SymlinkMode.SKIP))
        session = make_session({'ca_bundle': linked_bundle})
        check_native_tls_paths(session, localfs=fs)

    @pytest.mark.parametrize('mode', list(SymlinkMode))
    def test_no_mode_refuses_a_linked_bundle(self, linked_bundle, mode):
        fs = LocalFS(FileSystemPolicy(symlinks=mode))
        session = make_session({'ca_bundle': linked_bundle})
        check_native_tls_paths(session, localfs=fs)

    def test_error_refuses_a_broken_bundle(self, tmp_path):
        link = tmp_path / 'ca-bundle.crt'
        os.symlink(str(tmp_path / 'missing'), str(link))
        fs = LocalFS(FileSystemPolicy(symlinks=SymlinkMode.ERROR))
        session = make_session({'ca_bundle': str(link)})
        with pytest.raises(PolicyViolation, match='broken'):
            check_native_tls_paths(session, localfs=fs)


class TestStartupCheck:
    def _session(self, component, config=None):
        session = make_session(config or {})
        if component is None:
            session.get_component.side_effect = ValueError('localfs')
        else:
            session.get_component.return_value = component
        return session

    def test_no_registered_layer_reads_nothing(self):
        session = self._session(None)
        check_native_tls_paths_at_startup(session)
        session.get_config_variable.assert_not_called()

    @pytest.mark.parametrize(
        'policy',
        [FileSystemPolicy(), FileSystemPolicy(symlinks=SymlinkMode.SKIP)],
    )
    def test_link_mode_only_reads_nothing(self, policy):
        session = self._session(LocalFS(policy))
        check_native_tls_paths_at_startup(session)
        session.get_config_variable.assert_not_called()

    def test_env_mode_that_may_refuse_checks(self, monkeypatch, tmp_path):
        link = tmp_path / 'ca-bundle.crt'
        os.symlink(str(tmp_path / 'missing'), str(link))
        monkeypatch.setenv('AWS_CLI_FILE_SYMLINKS', 'error')
        session = self._session(None, {'ca_bundle': str(link)})
        with pytest.raises(PolicyViolation, match='broken'):
            check_native_tls_paths_at_startup(session)

    def test_env_skip_reads_nothing(self, monkeypatch):
        monkeypatch.setenv('AWS_CLI_FILE_SYMLINKS', 'skip')
        session = self._session(None)
        check_native_tls_paths_at_startup(session)
        session.get_config_variable.assert_not_called()

    def test_read_only_policy_refuses_keylog(self, monkeypatch, tmp_path):
        monkeypatch.setenv('SSLKEYLOGFILE', str(tmp_path / 'keys.log'))
        session = self._session(LocalFS(FileSystemPolicy(read_only=True)))
        with pytest.raises(PolicyViolation):
            check_native_tls_paths_at_startup(session)

    def test_driver_runs_the_check(self, monkeypatch, tmp_path):
        monkeypatch.setenv('SSLKEYLOGFILE', str(tmp_path / 'keys.log'))
        monkeypatch.setattr(sys, 'stderr', io.StringIO())
        driver = create_clidriver()
        driver.session.register_component(
            'localfs', LocalFS(FileSystemPolicy(read_only=True))
        )
        assert driver.main(['configure', 'get', 'region']) == 255
        assert 'keys.log: the file-system policy is read-only' in (
            sys.stderr.getvalue()
        )
