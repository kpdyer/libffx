"""NIST SP 800-38G FF1 format-preserving encryption.

Implements Algorithm 7 (FF1.Encrypt) and Algorithm 8 (FF1.Decrypt) of
NIST SP 800-38G with AES-128/192/256 as the underlying block cipher.

FF1 is a 10-round Feistel network over numeral strings in an arbitrary
radix. The round function is an AES-CBC-MAC (zero IV) over a fixed header
block P and a per-round block sequence Q, extended with counter-mode-style
blocks when more output bytes are needed.

This module also provides an integer-domain construction (``encrypt_int`` /
``decrypt_int``): FF1 over radix-2 numeral strings of minimal length for
the domain, with cycle walking to stay inside the domain. That construction
is a wire contract; do not change it.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from functools import lru_cache, partial
from typing import NamedTuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ._numerals import Numerals
from .exceptions import AlphabetError, DomainError, KeyLengthError

_NUM_ROUNDS = 10

#: Minimum domain size (radix**n or the integer domain N) per
#: Draft SP 800-38G Rev 1.
_MIN_DOMAIN = 1_000_000

#: Relaxed minimum domain size (the original SP 800-38G floor), opted into
#: with allow_small_domain=True.
_MIN_DOMAIN_SMALL = 100

_MAX_TWEAK_BYTES = 2 ** 32  # exclusive: len(tweak) must be < 2**32

#: Maximum message length (numeral characters) for the string API and
#: maximum Feistel-state bit length for the integer API. SP 800-38G sets
#: no maximum, but the NUM/STR conversions are superlinear in n, so without
#: a cap a caller-supplied long message can burn unbounded CPU in one call
#: (seconds for a 512 KiB input). 8192 numerals keeps the worst
#: case under a fraction of a second while covering every practical
#: format-preserving use.
_MAX_MESSAGE_LEN = 2 ** 13


class _FParams(NamedTuple):
    """Round parameters for one key, radix, message length and tweak length."""

    e_p: int          # AES(P) as an int: the CBC-MAC chain value after block P
    b_bytes: int      # width, in bytes, of the NUM(B) field appended to Q
    d: int            # number of S bytes consumed before reduction (SP 800-38G d)
    q_zero_pad: int   # zero bytes between the tweak and the round byte in Q
    mod_even: int     # radix ** u, the modulus on even rounds
    mod_odd: int      # radix ** v, the modulus on odd rounds


class _PerThreadECB(threading.local):
    """One persistent AES-ECB encryptor per thread.

    Cipher contexts cannot be used concurrently. Even on builds with
    the GIL, the backend can release it during an update.
    """

    def __init__(self, cipher: Cipher[modes.ECB]) -> None:
        self.encrypt = cipher.encryptor().update


class _PerThreadCBC(threading.local):
    """One persistent zero-IV AES-CBC encryptor per thread.

    Each update() chains from the previous ciphertext block. XORing that
    block into the first plaintext block of the next call cancels the
    chaining value, matching a fresh zero-IV CBC encryptor without
    re-running the AES key schedule. Any exception drops the thread-local
    encryptor and chain value so no stale state survives.
    """

    def __init__(self, cipher: Cipher[modes.CBC]) -> None:
        self._cipher = cipher
        self.update: Callable[[bytes], bytes] | None = None
        self.chain = 0

    def mac(self, x: int, blocks: int) -> int:
        update = self.update
        if update is None:
            update = self._cipher.encryptor().update
            self.update = update
            self.chain = 0
        else:
            x ^= self.chain << (128 * (blocks - 1))
        data = x.to_bytes(16 * blocks, "big")
        try:
            ct = update(data)
        except BaseException:
            self.update = None
            self.chain = 0
            raise
        r_int = int.from_bytes(ct[-16:], "big")
        self.chain = r_int
        return r_int


@lru_cache(maxsize=128)
def _extension_masks(blocks: int) -> tuple[int, int]:
    """Return ``(rep_pattern, counter_offset_int)`` for ``blocks`` lanes.

    For a 128-bit ``r_int``, ``(r_int * rep_pattern) ^ counter_offset_int``
    packs ``(r_int ^ 1) || ... || (r_int ^ blocks)`` into one big-endian
    ``16 * blocks``-byte integer.
    """
    rep = 0
    offsets = 0
    for j in range(1, blocks + 1):
        rep = (rep << 128) | 1
        offsets = (offsets << 128) | j
    return rep, offsets


def _make_params(ecb: _PerThreadECB, radix: int, n: int, t: int) -> _FParams:
    """Compute the FF1 header and moduli for n numerals and t tweak bytes."""
    u = n // 2
    mod_even: int = radix ** u
    mod_odd = mod_even * radix if n % 2 else mod_even
    # b is the number of bytes needed to represent the widest half.
    b_bytes = ((mod_odd - 1).bit_length() + 7) // 8
    d = 4 * ((b_bytes + 3) // 4) + 4

    # P is the fixed 16-byte header. Cache the CBC-MAC chain after P.
    P = (
        b"\x01\x02\x01"
        + radix.to_bytes(3, "big")
        + bytes((_NUM_ROUNDS, u % 256))
        + n.to_bytes(4, "big")
        + t.to_bytes(4, "big")
    )
    # codeql[py/weak-cryptographic-algorithm] One-block CIPH_K; see FF1.__init__.
    e_p = int.from_bytes(ecb.encrypt(P), "big")
    return _FParams(
        e_p=e_p,
        b_bytes=b_bytes,
        d=d,
        # Pad between the tweak and round byte so Q fills whole blocks.
        q_zero_pad=(-t - b_bytes - 1) % 16,
        mod_even=mod_even,
        mod_odd=mod_odd,
    )


class FF1:
    """NIST SP 800-38G FF1 format-preserving encryption.

    Args:
        key: AES key; exactly 16, 24, or 32 bytes (AES-128/192/256).
        radix: Base for the message alphabet, 2-36. The alphabet is
            ``"0123456789abcdefghijklmnopqrstuvwxyz"[:radix]``.
        alphabet: Explicit alphabet string (any unique Unicode characters,
            length 2-65536). At most one of ``radix``/``alphabet`` may be
            given; with neither, only ``encrypt_int``/``decrypt_int`` work.
        allow_small_domain: Relax the minimum domain size from 1,000,000
            (Draft SP 800-38G Rev 1) to 100 (original SP 800-38G).

    Instances keep no per-call state. You can share them across threads.

    Messages are limited to 8192 numerals and integer domains to
    ``2**8192``; larger values raise :class:`DomainError`.

    Example:
        >>> cipher = FF1(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
        ...              radix=10)
        >>> cipher.encrypt("0123456789")
        '2433477484'
        >>> cipher.decrypt("2433477484")
        '0123456789'
    """

    # For a single 16-byte block, going through the persistent ECB context
    # avoids the chaining XOR. For 2 or more blocks, the persistent CBC
    # context runs the chain in C without re-running the AES key schedule.
    _MAC_INLINE_MAX_BLOCKS = 1

    def __init__(
        self,
        key: bytes | bytearray,
        *,
        radix: int | None = None,
        alphabet: str | None = None,
        allow_small_domain: bool = False,
    ):
        if not isinstance(key, (bytes, bytearray)):
            raise TypeError(f"key must be bytes, got {type(key).__name__}")
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise KeyLengthError(
                "key must be exactly 16, 24, or 32 bytes "
                f"(AES-128/192/256), got {len(key)}"
            )

        if not isinstance(allow_small_domain, bool):
            raise TypeError("allow_small_domain must be a bool")
        self._min_domain = (
            _MIN_DOMAIN_SMALL if allow_small_domain else _MIN_DOMAIN
        )

        self._numerals = Numerals.from_config(radix, alphabet, self._min_domain)

        # ECB here is the raw single-block AES primitive, which SP 800-38G
        # builds FF1 from (the CBC-MAC chain in F and the S-extension
        # blocks are each one-block CIPH_K calls). No multi-block data is
        # ever encrypted in ECB mode. Each thread's encryptor context is
        # persistent: ECB has no chaining state, so update() calls encrypt
        # each aligned block independently and the OpenSSL key schedule
        # runs once per thread.
        aes = algorithms.AES(key)
        self._ecb = _PerThreadECB(Cipher(aes, modes.ECB()))
        # One persistent zero-IV CBC encryptor per thread per FF1 instance;
        # chain compensation lets multi-block MACs reuse the key schedule.
        self._cbc = _PerThreadCBC(Cipher(aes, modes.CBC(b"\x00" * 16)))
        # Limit retained length combinations. Bind only the thread-local
        # context so no global cache or reference cycle keeps the key alive.
        self._params = lru_cache(maxsize=128)(partial(_make_params, self._ecb))

    # String API

    def encrypt(self, plaintext: str, *, tweak: bytes | bytearray = b"") -> str:
        """Encrypt a numeral string, preserving its length and alphabet."""
        return self._crypt_str(plaintext, tweak, encrypt=True)

    def decrypt(self, ciphertext: str, *, tweak: bytes | bytearray = b"") -> str:
        """Decrypt a numeral string with the same key and tweak used by
        :meth:`encrypt`."""
        return self._crypt_str(ciphertext, tweak, encrypt=False)

    def _crypt_str(
        self, message: str, tweak: bytes | bytearray, *, encrypt: bool
    ) -> str:
        tweak = self._check_tweak(tweak)
        numerals = self._numerals
        if numerals is None:
            raise AlphabetError(
                "this FF1 instance was built without a numeral alphabet; "
                "pass radix= or alphabet= to FF1() to work with strings"
            )
        if not isinstance(message, str):
            raise TypeError(
                f"message must be a str, got {type(message).__name__}"
            )

        radix = numerals.radix
        n = len(message)
        if n > _MAX_MESSAGE_LEN:
            raise DomainError(
                f"message of length {n} exceeds the maximum supported "
                f"length of {_MAX_MESSAGE_LEN} numerals"
            )
        if n < numerals.min_length:
            raise DomainError(
                f"message of length {n} over radix {radix} gives a domain "
                f"below the minimum (need length >= 2 and radix**length >= "
                f"{self._min_domain})"
            )

        u = n // 2
        a = numerals.to_int(message[:u])
        b = numerals.to_int(message[u:])
        params = self._params(radix, n, len(tweak))
        core = _encrypt_core if encrypt else _decrypt_core
        a, b = core(a, b, params, self._round_function(params, tweak))
        return numerals.to_str(a, u) + numerals.to_str(b, n - u)

    # Integer API (normative wire contract; see module docstring)

    def encrypt_int(
        self, x: int, *, domain: int, tweak: bytes | bytearray = b""
    ) -> int:
        """Encrypt an integer 0 <= x < domain to another integer in the
        same range, via FF1 at radix 2 over (domain-1).bit_length() bits
        with cycle walking."""
        return self._crypt_int(x, domain, tweak, encrypt=True)

    def decrypt_int(
        self, y: int, *, domain: int, tweak: bytes | bytearray = b""
    ) -> int:
        """Inverse of :meth:`encrypt_int` for the same key, domain, and
        tweak."""
        return self._crypt_int(y, domain, tweak, encrypt=False)

    def _crypt_int(
        self, value: int, domain: int, tweak: bytes | bytearray, *, encrypt: bool
    ) -> int:
        tweak = self._check_tweak(tweak)
        if not isinstance(domain, int) or isinstance(domain, bool):
            raise TypeError(f"domain must be an int, got {type(domain).__name__}")
        if domain < self._min_domain:
            raise DomainError(f"domain is below the minimum {self._min_domain}")
        if not isinstance(value, int) or isinstance(value, bool):
            raise TypeError(f"value must be an int, got {type(value).__name__}")
        if not 0 <= value < domain:
            raise DomainError("value must satisfy 0 <= value < domain")
        n = (domain - 1).bit_length()
        if n > _MAX_MESSAGE_LEN:
            raise DomainError(
                f"domain of {n} bits exceeds the maximum supported "
                f"domain of 2**{_MAX_MESSAGE_LEN}"
            )

        # Cycle walk over the smallest power-of-two domain that contains
        # the requested range, keeping the wider half on the right.
        params = self._params(2, n, len(tweak))
        round_function = self._round_function(params, tweak)
        core = _encrypt_core if encrypt else _decrypt_core
        v = n - n // 2
        mask = (1 << v) - 1
        while True:
            a, b = core(value >> v, value & mask, params, round_function)
            value = (a << v) | b
            if value < domain:
                return value

    # Shared validation

    @staticmethod
    def _check_tweak(tweak: bytes | bytearray) -> bytes:
        if not isinstance(tweak, (bytes, bytearray)):
            raise TypeError(
                f"tweak must be bytes, got {type(tweak).__name__}"
            )
        if len(tweak) >= _MAX_TWEAK_BYTES:
            raise DomainError("tweak must be shorter than 2**32 bytes")
        return bytes(tweak)

    # FF1 core (SP 800-38G Algorithms 7 and 8)

    def _cbc_mac(self, x: int, blocks: int) -> int:
        """The final block of the zero-IV AES-CBC-MAC over x encoded as
        ``blocks`` big-endian 16-byte blocks."""
        if blocks > self._MAC_INLINE_MAX_BLOCKS:
            return self._cbc.mac(x, blocks)
        data = x.to_bytes(16 * blocks, "big")
        r_int = 0
        for off in range(0, len(data), 16):
            blk = int.from_bytes(data[off:off + 16], "big") ^ r_int
            # codeql[py/weak-cryptographic-algorithm] One-block CIPH_K; see FF1.__init__.
            r_int = int.from_bytes(self._ecb.encrypt(blk.to_bytes(16, "big")), "big")
        return r_int

    def _round_function(
        self, params: _FParams, tweak: bytes
    ) -> Callable[[int, int], int]:
        """Return the FF1 round function for one call: F(i, NUM(B)) = y =
        NUM(S) for round i (not yet reduced modulo radix**m)."""
        # R = CBC-MAC_K(P || Q) with a zero IV, where
        # Q = tweak || zero pad || [i] || NUM(B) as b bytes. The chain value
        # after P is cached as AES(P), and the leading blocks of Q, which
        # hold only tweak bytes and padding, are folded in once per call.
        pad, b_bytes = params.q_zero_pad, params.b_bytes
        fixed = (len(tweak) + pad) // 16
        tail = (len(tweak) + pad + 1 + b_bytes) // 16 - fixed
        chain = params.e_p
        if fixed:
            prefix = tweak[:16 * fixed].ljust(16 * fixed, b"\x00")
            chain = self._cbc_mac(
                (chain << (128 * (fixed - 1))) ^ int.from_bytes(prefix, "big"), fixed
            )
        # The remaining blocks of Q, as one integer with the chain value
        # XORed into the first, are base ^ [i] ^ NUM(B): the rest of the
        # tweak, [i], and NUM(B) occupy disjoint bits.
        base = (
            int.from_bytes(tweak[16 * fixed:], "big") << (8 * (pad + 1 + b_bytes))
        ) ^ (chain << (128 * (tail - 1)))
        i_shift = 8 * b_bytes
        d = params.d
        ext_blocks = (d - 1) // 16
        ext_rep, ext_offsets = _extension_masks(ext_blocks) if ext_blocks > 1 else (0, 0)
        ext_width = 16 * ext_blocks
        ecb_encrypt = self._ecb.encrypt
        cbc_mac = self._cbc_mac

        def F(i: int, b: int) -> int:
            x = base ^ (i << i_shift) ^ b
            if tail == 1:
                # codeql[py/weak-cryptographic-algorithm] One-block CIPH_K; see __init__.
                rb = ecb_encrypt(x.to_bytes(16, "big"))
                r_int = int.from_bytes(rb, "big")
                r_bytes: bytes | None = rb
            else:
                r_int = cbc_mac(x, tail)
                r_bytes = None

            # S = first d bytes of R || AES(R xor [1]) || AES(R xor [2]) || ...
            # The extension blocks are independent, so one ECB call
            # encrypts them all.
            if d <= 16:
                return r_int >> (8 * (16 - d))
            if d <= 32:
                # codeql[py/weak-cryptographic-algorithm] Independent S-extension block.
                ext1 = ecb_encrypt((r_int ^ 1).to_bytes(16, "big"))
                return (
                    (r_int << (8 * (d - 16)))
                    | (int.from_bytes(ext1, "big") >> (8 * (32 - d)))
                )
            # codeql[py/weak-cryptographic-algorithm] Independent S-extension blocks.
            extension = ecb_encrypt(
                ((r_int * ext_rep) ^ ext_offsets).to_bytes(ext_width, "big")
            )
            S = (r_int.to_bytes(16, "big") if r_bytes is None else r_bytes) + extension
            return int.from_bytes(S[:d], "big")

        return F


def _encrypt_core(
    a: int, b: int, params: _FParams, F: Callable[[int, int], int]
) -> tuple[int, int]:
    """SP 800-38G Algorithm 7 on integer halves (a, b) = (NUM(A), NUM(B))."""
    mod_even, mod_odd = params.mod_even, params.mod_odd
    for i in range(_NUM_ROUNDS):
        y = F(i, b)
        a, b = b, (a + y) % (mod_odd if i & 1 else mod_even)
    return a, b


def _decrypt_core(
    a: int, b: int, params: _FParams, F: Callable[[int, int], int]
) -> tuple[int, int]:
    """SP 800-38G Algorithm 8 on integer halves (a, b) = (NUM(A), NUM(B))."""
    mod_even, mod_odd = params.mod_even, params.mod_odd
    for i in range(_NUM_ROUNDS - 1, -1, -1):
        c, b = b, a
        y = F(i, b)
        a = (c - y) % (mod_odd if i & 1 else mod_even)
    return a, b
