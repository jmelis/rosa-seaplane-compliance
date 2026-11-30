"""Coordinate readers and writers of the generated output directory on POSIX."""
import fcntl
import os
from contextlib import contextmanager


@contextmanager
def directory_lock(path, exclusive=False):
    fd = os.open(path, os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)
