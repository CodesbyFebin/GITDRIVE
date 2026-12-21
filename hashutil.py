"""Portable incremental file hashing (Python 3.10+; bounded memory)."""
import hashlib

def file_digest(stream, algorithm="sha256"):
    digest = hashlib.new(algorithm)
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest
