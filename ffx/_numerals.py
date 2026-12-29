"""Alphabet validation and fixed-width FF1 numeral conversions."""

from __future__ import annotations

import string
from functools import lru_cache
from typing import NamedTuple

from .exceptions import AlphabetError

_BASE36_ALPHABET = string.digits + string.ascii_lowercase
_MAX_ALPHABET = 65536

# Python handles these exact alphabets directly. Power-of-two bases have
# no digit limit. Keep decimal chunks below Python's lowest limit (640).
# For other alphabets, split into short chunks to bound per-digit work.
_BUILTINS: dict[str, tuple[str, int | None]] = {
    "01": ("b", None),
    "01234567": ("o", None),
    "0123456789": ("d", 512),
    "0123456789abcdef": ("x", None),
}


@lru_cache(maxsize=256)
def _radix_power(radix: int, k: int) -> int:
    result: int = radix ** k
    return result


class Numerals(NamedTuple):
    alphabet: str
    radix: int
    char_to_digit: dict[str, int]
    min_length: int
    format_spec: str | None
    chunk_size: int | None
    use_builtin_int: bool = False
    int_chunk_size: int | None = 64

    @classmethod
    def from_config(
        cls, radix: int | None, alphabet: str | None, min_domain: int
    ) -> Numerals | None:
        if radix is not None:
            if alphabet is not None:
                raise AlphabetError("pass at most one of radix= and alphabet=")
            if not isinstance(radix, int) or isinstance(radix, bool):
                raise TypeError(f"radix must be an int, got {type(radix).__name__}")
            if not 2 <= radix <= 36:
                raise AlphabetError("radix must be in [2, 36]")
            alphabet = _BASE36_ALPHABET[:radix]
        elif alphabet is None:
            return None  # Integer-only instance.
        elif not isinstance(alphabet, str):
            raise TypeError(f"alphabet must be a str, got {type(alphabet).__name__}")
        else:
            # Match built-ins by exact characters, even when a str subclass
            # overrides equality or hashing.
            alphabet = str.__str__(alphabet)

        radix = len(alphabet)
        if radix < 2:
            raise AlphabetError("alphabet must contain at least 2 characters")
        if radix > _MAX_ALPHABET:
            raise AlphabetError(f"alphabet must contain at most {_MAX_ALPHABET} characters")
        lookup = {c: i for i, c in enumerate(alphabet)}
        if len(lookup) != radix:
            raise AlphabetError("alphabet characters must be unique")

        min_length = 2
        while radix ** min_length < min_domain:
            min_length += 1
        spec, chunk_size = _BUILTINS.get(alphabet, (None, 64))
        use_builtin_int = radix <= 36 and alphabet == _BASE36_ALPHABET[:radix]
        if spec is not None:
            int_chunk_size = chunk_size
        elif use_builtin_int:
            # Power-of-two bases are exempt from Python's int_max_str_digits limit.
            int_chunk_size = None if radix in (4, 32) else 512
        else:
            int_chunk_size = 64
        return cls(
            alphabet,
            radix,
            lookup,
            min_length,
            spec,
            chunk_size,
            use_builtin_int,
            int_chunk_size,
        )

    def to_int(self, s: str) -> int:
        """NUM_radix(s): fold a numeral string to an integer."""
        if self.int_chunk_size and len(s) > self.int_chunk_size:
            k = len(s) // 2
            scale = _radix_power(self.radix, k)
            return self.to_int(s[:-k]) * scale + self.to_int(s[-k:])
        # int() also accepts signs, whitespace, underscores and uppercase.
        # Only use it if stripping the exact alphabet leaves nothing.
        if self.use_builtin_int and not s.strip(self.alphabet):
            return int(s, self.radix) if s else 0
        radix = self.radix
        lookup = self.char_to_digit
        x = 0
        try:
            for ch in s:
                x = x * radix + lookup[ch]
        except KeyError as exc:
            bad = exc.args[0]
            raise AlphabetError(
                f"character {bad!r} is not in the alphabet"
            ) from None
        return x

    def to_str(self, x: int, width: int) -> str:
        """STR_radix(x, width): unfold an integer to a fixed-width numeral
        string."""
        if self.chunk_size and width > self.chunk_size:
            k = width // 2
            high, low = divmod(x, _radix_power(self.radix, k))
            return self.to_str(high, width - k) + self.to_str(low, k)
        if self.format_spec is not None:
            return format(x, self.format_spec).zfill(width)
        radix = self.radix
        alphabet = self.alphabet
        out: list[str] = []
        for _ in range(width):
            x, digit = divmod(x, radix)
            out.append(alphabet[digit])
        out.reverse()
        return "".join(out)
