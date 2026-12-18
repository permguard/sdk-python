# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

"""The files a credential is read from: a private one only its owner reads, read again when it
changes."""

from __future__ import annotations

import os
import stat
from typing import Callable, Generic, List, Optional, Sequence, Tuple, TypeVar

from permguard.errors import Refusal

#: The largest credential file read.
FILE_MAX = 64 * 1024

T = TypeVar('T')


def usage(message: str) -> Refusal:
    return Refusal('validation', 'usage', message)


def _refusal(owner: int, mode: int, reader: int, linked: bool) -> Optional[str]:
    """Why a private file is refused, by its owner, its mode, the reader and whether its path named
    a link; ``None`` when it is read. The reader's own file, which nobody else reads and which is
    named, not linked to; or a file root owns that its group may only read, as an orchestrator
    mounts a secret for a process that is not root, reached through the volume's own links."""
    if owner == reader:
        if linked:
            return 'is a link: name the file itself'
        if mode & 0o077:
            return 'may be read by others than its owner: chmod 600 it'
        return None
    if owner == 0:
        if mode & 0o037:
            return "is root's and may be written by its group or read by others: chmod 440 it"
        return None
    return 'belongs to another user'


def read(path: str, what: str, private: bool = False) -> bytes:
    """The bytes of the regular file at ``path``, at most :data:`FILE_MAX`; a ``private`` one only
    as :func:`_refusal` allows, on POSIX."""
    try:
        named = os.lstat(path)
        linked = stat.S_ISLNK(named.st_mode)
        if not linked and not stat.S_ISREG(named.st_mode):
            raise usage(f'{what} {path} is not a regular file')
        target = os.stat(path)
        with open(path, 'rb') as file:
            opened = os.fstat(file.fileno())
            if (opened.st_dev, opened.st_ino) != (target.st_dev, target.st_ino):
                raise usage(f'{what} {path} changed while it was read')
            if private and os.name == 'posix':
                why = _refusal(opened.st_uid, opened.st_mode, os.getuid(), linked)
                if why is not None:
                    raise usage(f'{what} {path}: {why}')
            if not stat.S_ISREG(opened.st_mode) or opened.st_size > FILE_MAX:
                raise usage(f'{what} {path} is not a file of at most 64 KiB')
            return file.read(FILE_MAX + 1)
    except OSError as error:
        raise usage(f'{what} {path} cannot be read: {error.strerror or error}') from error


def _signature(paths: Sequence[str]) -> Tuple[Tuple[int, ...], ...]:
    held: List[Tuple[int, ...]] = []
    for path in paths:
        try:
            status = os.stat(path)
            held.append((status.st_dev, status.st_ino, status.st_mtime_ns, status.st_size))
        except OSError:
            held.append(())
    return tuple(held)


class Watched(Generic[T]):
    """What ``load`` reads from ``paths``, read again only once one of them changes."""

    def __init__(self, paths: Sequence[str], load: Callable[[], T]) -> None:
        self._paths = tuple(paths)
        self._load = load
        self._held: Optional[Tuple[Tuple[Tuple[int, ...], ...], T]] = None

    def current(self) -> T:
        signature = _signature(self._paths)
        if self._held is not None and self._held[0] == signature:
            return self._held[1]
        loaded = self._load()
        self._held = (signature, loaded)
        return loaded
