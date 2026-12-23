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
"""Checked hand-off of the TLS file paths botocore gives to OpenSSL.

botocore never opens these files: urllib3 and the ``ssl`` module pass the
paths to OpenSSL, which opens them (again for every new connection). The
CLI can only check the paths before the hand-off, with
``LocalFS.for_native``. Under the default policy the checks never fail.

The driver runs :func:`check_native_tls_paths` once, after the session
and global arguments are set up and before the command runs (see
``awscli.localfs.lazy.check_native_tls_paths_at_startup``).
"""

import os
import sys

from awscli.localfs import (
    LinkAtWriteTarget,
    PolicyViolation,
    SymlinkMode,
    get_localfs,
)


def may_refuse_named_native(policy):
    """Whether :func:`for_named_native` can refuse a path under ``policy``.

    False for the default policy and for any policy that only changes
    the symlink mode, which named files ignore unless it is locked.
    """
    return bool(
        policy.root is not None
        or policy.allowed_roots
        or policy.read_only
        or not policy.allow_special_files
        or policy.link_at_write_target is LinkAtWriteTarget.REFUSE
        or (
            'symlinks' in policy.locked
            and policy.symlinks is not SymlinkMode.FOLLOW
        )
    )


def for_named_native(fs, path, *, write=False, consumer=None):
    """``for_native`` for a file named in configuration or the
    environment (a CA bundle, a proxy certificate, ``SSLKEYLOGFILE``).

    The symlink mode is about reading folders, so a link at a file the
    configuration names is followed, as it always was, unless a sandbox
    has fixed the mode. Refusing it would fail every command on hosts
    whose CA bundle is a link (``/etc/pki/tls/certs/ca-bundle.crt`` on
    Fedora and Amazon Linux). Containment, read-only and special-file
    checks still apply.
    """
    try:
        fs = fs.with_policy(symlinks=SymlinkMode.FOLLOW)
    except PolicyViolation:
        pass
    return fs.for_native(path, write=write, consumer=consumer)


def resolve_ca_bundle(session, verify=None):
    """Return the CA bundle path botocore will use, or ``None``.

    Mirrors ``Session.create_client`` (``verify`` then the ``ca_bundle``
    config variable, which covers ``AWS_CA_BUNDLE``) and
    ``EndpointCreator._get_verify_value`` (then ``REQUESTS_CA_BUNDLE``).
    ``verify=False`` or ``True`` without a bundle give ``None``.
    """
    if verify is None:
        verify = session.get_config_variable('ca_bundle')
    if verify is None:
        verify = os.environ.get('REQUESTS_CA_BUNDLE')
    if isinstance(verify, str) and verify.strip():
        return verify
    return None


def native_tls_paths(session, verify=None):
    """Return ``(path, write, consumer)`` for each TLS file in use."""
    paths = []
    ca_bundle = resolve_ca_bundle(session, verify)
    if ca_bundle is not None:
        paths.append((ca_bundle, False, 'OpenSSL (CA bundle)'))
    proxies_config = session.get_config_variable('proxies_config') or {}
    proxy_ca = proxies_config.get('proxy_ca_bundle')
    if proxy_ca:
        paths.append((proxy_ca, False, 'OpenSSL (proxy CA bundle)'))
    proxy_cert = proxies_config.get('proxy_client_cert')
    if isinstance(proxy_cert, (tuple, list)):
        for p in proxy_cert:
            paths.append((p, False, 'OpenSSL (proxy client certificate)'))
    elif proxy_cert:
        paths.append((proxy_cert, False, 'OpenSSL (proxy client certificate)'))
    keylog = os.environ.get('SSLKEYLOGFILE')
    if keylog and not sys.flags.ignore_environment:
        paths.append((keylog, True, 'OpenSSL (SSLKEYLOGFILE)'))
    return paths


def check_native_tls_paths(session, verify=None, localfs=None):
    """Run ``LocalFS.for_native`` on every TLS path botocore hands off.

    Call after global arguments are resolved (``verify`` is the resolved
    ``--ca-bundle`` / ``--no-verify-ssl`` value) and before the first
    client is created. Each path is checked with :func:`for_named_native`.

    Raises:
        PolicyViolation: a path is refused by the invocation's policy.
    """
    fs = localfs or get_localfs(session)
    for path, write, consumer in native_tls_paths(session, verify):
        for_named_native(fs, path, write=write, consumer=consumer)
