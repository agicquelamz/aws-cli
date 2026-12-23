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
"""Glue between the s3 commands, s3transfer and ``awscli.localfs``.

The s3 commands keep their own listing (``FileGenerator``) and open files
by path, so in the strict link modes (``skip``, ``within-root``,
``error``) they are best effort against a concurrent writer: a link is
judged when the folder is listed and again when the file is opened, but
a folder or file swapped for a link between that check and the open is
not detected. ``LocalFS.walk`` and ``build_zip``, which other commands
use, check what they open against the listing on POSIX.
"""

import os
import types

from s3transfer.utils import OSUtils, ReadFileChunk

from awscli.customizations.s3.utils import create_warning, relative_path
from awscli.localfs import (
    LocalFS,
    PolicyViolation,
    SymlinkMode,
    get_localfs,
    localfs_for_command,
)
from awscli.localfs.policy import SYMLINKS_ENV_VAR

CRT_CONSUMER = 'the CRT S3 client'
CRT_TLS_CONSUMER = 'the CRT TLS context'


def localfs_with_follow(follow_symlinks, session=None):
    """Return a ``LocalFS`` for an s3 command's ``follow_symlinks`` value.

    ``None`` (neither flag given) keeps the invocation's policy; ``True``
    or ``False`` apply the flag, which can only narrow the mode
    ``AWS_CLI_FILE_SYMLINKS`` set (with ``skip``, ``True`` keeps
    ``skip``). Skip reports stay silent so the command's output does not
    change.
    """
    args = types.SimpleNamespace(follow_symlinks=follow_symlinks)
    if session is not None and not isinstance(get_localfs(session), LocalFS):
        # get_localfs returns whatever the session's component is; a mock
        # session (unit tests) hands back a mock.
        session = None
    return localfs_for_command(session, args, report_explicit=False)


def localfs_from_params(params, session=None):
    """Return the ``LocalFS`` stored in an s3 command's parameters.

    Callers that build the parameters themselves (tests, other
    customizations) may not have one; derive it from
    ``follow_symlinks`` as the commands did before. A missing value
    keeps the invocation's policy.
    """
    fs = params.get('localfs')
    if fs is None:
        follow = params.get('follow_symlinks')
        fs = localfs_with_follow(
            None if follow is None else bool(follow), session
        )
    return fs


def refuse_unfollowable_link(fs, path, root, error_cls=PolicyViolation):
    """Raise ``error_cls`` if the policy would leave out the link at ``path``.

    ``root`` is the folder the command was given, so a link the listing
    kept (for example one that stays inside the folder) is not refused
    when it is opened.
    """
    # LOCALFS-GAP: open_read(follow=None) re-applies the link policy
    # without a root, so it refuses links a root-relative walk kept.
    # open_read should take ``root=`` like for_native does.
    if fs.policy.follows_links or not fs.is_link(path):
        return
    if fs.link_decision(path, root) is not None:
        raise error_cls(f'{path} is a symbolic link.')


def refuse_link_root(fs, path, session=None):
    """Refuse a local folder operand that is a link the policy leaves out.

    Under ``AWS_CLI_FILE_SYMLINKS=skip`` or ``follow-files``, a folder
    operand that is itself a link (or, on Windows, a junction) would be
    left out, so the listing would be empty and ``sync --delete`` would
    remove every object under the prefix. Only the env modes refuse it:
    v2's ``--no-follow-symlinks`` lists nothing for such a root, and
    still does.

    Raises:
        PolicyViolation: the env mode leaves out the root.
    """
    env_mode = env_link_mode(session)
    if env_mode is None:
        return
    root = path.rstrip('/\\') or path
    if not os.path.isdir(root):
        return
    reason = fs.link_decision(root, root)
    if reason is not None:
        raise PolicyViolation(
            f'{root} is a {reason}, which {SYMLINKS_ENV_VAR}='
            f'{env_mode.value} leaves out, so the command would see an '
            'empty folder. Name the folder it points to instead.'
        )


def env_link_mode(session=None):
    """The mode ``AWS_CLI_FILE_SYMLINKS`` set, or ``None`` for ``follow``.

    Read from the session's layer, whose link mode is the invocation's
    (a command's flag narrows only the command's own copy).
    """
    mode = get_localfs(session).policy.symlinks
    if not isinstance(mode, SymlinkMode) or mode is SymlinkMode.FOLLOW:
        return None
    return mode


class AliasedDeleteGuard:
    """Keeps a ``sync --delete`` download from removing a paired file.

    Under the opt-in link modes the local listing can name one file
    twice: ``dir/alias -> dir/real`` lists ``alias/f`` and ``real/f``.
    When S3 holds only ``alias/f``, ``real/f`` is destination-only, and
    deleting it would delete the file ``alias/f`` was just paired with;
    when S3 holds only ``real/f``, deleting ``alias/f`` goes through the
    link and deletes it too. v2 deletes both ways, and so do the default
    policy and ``--no-follow-symlinks`` (whose listing names no link).

    Wraps the sync ``Comparator``: local deletes wait until both listings
    have been read, then each is kept, with a warning (exit status 2, as
    for other skips), when it goes through a link to a folder below
    ``root`` or its real path is that of a paired local file. Real paths,
    not inodes, so a hard link elsewhere is still deleted, as in the Rust
    layer.
    """

    THROUGH_LINK = 'It is reached through a symbolic link to a folder.'
    SAME_FILE = 'It is the same file as one the sync pairs.'

    def __init__(self, comparator, root, result_queue, fs):
        self._comparator = comparator
        self._root = os.path.abspath(root)
        self._result_queue = result_queue
        self._fs = fs

    def call(self, src_files, dest_files):
        s3_keys = set()
        local = []

        def record_s3(files):
            for f in files:
                s3_keys.add(f.compare_key)
                yield f

        def record_local(files):
            for f in files:
                local.append((f.compare_key, f.src))
                yield f

        deferred = []
        for f in self._comparator.call(
            record_s3(src_files), record_local(dest_files)
        ):
            if f.operation_name == 'delete' and f.src_type == 'local':
                deferred.append(f)
            else:
                yield f
        paired = {
            os.path.realpath(path) for key, path in local if key in s3_keys
        }
        for f in deferred:
            reason = None
            if self._through_link(f.src):
                reason = self.THROUGH_LINK
            elif os.path.realpath(f.src) in paired:
                reason = self.SAME_FILE
            if reason is None:
                yield f
                continue
            self._result_queue.put(
                create_warning(
                    None,
                    f'Skipping delete of {relative_path(f.src)}. {reason}',
                    skip_file=False,
                )
            )

    def _through_link(self, path):
        # A link named as the path itself is removed, which leaves its
        # target alone; only its parents below the root count.
        parent = os.path.dirname(os.path.abspath(path))
        root = os.path.normcase(self._root.rstrip(os.sep) or os.sep)
        while os.path.normcase(parent) != root:
            if self._fs.is_link(parent, junctions=True):
                return True
            up = os.path.dirname(parent)
            if up == parent:
                return False
            parent = up
        return False


def for_native_config_file(fs, path, consumer):
    """``for_native`` for a file named in configuration (a CA bundle).

    A named path: followed in every mode, but for the exceptions in
    :class:`FileSystemPolicy`'s docstring.
    """
    return fs.for_native(path, consumer=consumer)


class LocalFSOSUtils(OSUtils):
    """s3transfer ``OSUtils`` whose file access goes through ``LocalFS``.

    ``root`` is the local path the command was given (the upload source
    or the download destination); link decisions are made relative to
    it, as the file listing does.
    """

    def __init__(self, localfs, root=None):
        self._fs = localfs
        self._root = root

    def get_file_size(self, filename):
        return self._fs.getsize(filename)

    def open_file_chunk_reader(self, filename, start_byte, size, callbacks):
        # Same as ReadFileChunk.from_filename, with the open routed here.
        f = self.open(filename, 'rb')
        f.seek(start_byte)
        file_size = os.fstat(f.fileno()).st_size
        return ReadFileChunk(
            f, size, file_size, callbacks, enable_callbacks=False
        )

    def open(self, filename, mode):
        if 'r' in mode and '+' not in mode:
            refuse_unfollowable_link(self._fs, filename, self._root)
            return self._fs.open_read(
                filename, binary='b' in mode, follow=True
            )
        # LOCALFS-GAP: open_write is a context manager that commits on
        # exit; s3transfer needs a plain handle it opens, seeks, writes
        # and closes itself (DeferredOpenFile, once per part). Proposed:
        # fs.open_write_handle(path, *, binary, truncate=True) -> file.
        # Until then, apply the path checks and open as before.
        self._fs.for_native(filename, write=True, consumer='s3transfer')
        return open(filename, mode)

    def remove_file(self, filename):
        """Remove a file, noop if file does not exist."""
        try:
            self._fs.remove(filename)
        except OSError:
            pass

    # LOCALFS-GAP: rename_file is inherited. Under the default policy
    # LocalFS.rename resolves a link at the destination and replaces its
    # target (and fails across file systems), while s3transfer replaces
    # the link itself. Proposed: rename(src, dst, *, link_at_dst=None)
    # whose default is os.replace semantics.


class CRTLocalFSOSUtils(LocalFSOSUtils):
    """``OSUtils`` for the CRT transfer manager.

    The CRT opens ``send_filepath`` and ``recv_filepath`` natively. The
    paths are checked with ``LocalFS.for_native`` where CRTTransferManager
    asks for them: the size of the upload source just before it is handed
    off, and the temp file the download is written to.
    """

    def get_file_size(self, filename):
        path = self._fs.for_native(
            filename, root=self._root, consumer=CRT_CONSUMER
        )
        return super().get_file_size(path)

    def get_temp_filename(self, filename):
        temp_filename = super().get_temp_filename(filename)
        return self._fs.for_native(
            temp_filename, write=True, consumer=CRT_CONSUMER
        )
