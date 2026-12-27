"""
ffx - NIST SP 800-38G FF1 format-preserving encryption.

FF1 encrypts a 16-digit number to another 16-digit number. A DNA string
over "ACGT" encrypts to another DNA string of the same length.

Example:
    >>> from ffx import FF1
    >>> cipher = FF1(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
    ...              radix=10)
    >>> ciphertext = cipher.encrypt("0123456789")
    >>> ciphertext
    '2433477484'
    >>> cipher.decrypt(ciphertext)
    '0123456789'
"""

from .exceptions import (
    AlphabetError,
    DomainError,
    FFXError,
    KeyLengthError,
)
from .ff1 import FF1

__all__ = [
    "FF1",
    "AlphabetError",
    "DomainError",
    "FFXError",
    "KeyLengthError",
    "__version__",
]

__version__ = "3.0.0"
