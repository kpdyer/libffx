"""Round-trip sweeps across key sizes, radices, alphabets, lengths, tweaks."""

import random
import sys

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from ffx import FF1
from ffx.ff1 import _extension_masks

KEY16 = bytes(range(16))
KEY24 = bytes(range(24))
KEY32 = bytes(range(32))

TWEAKS = [
    b"",
    b"\x01",
    b"seven b",
    b"thirteen byte",
    b"twenty bytes exactly",
    bytes(range(100)),
]

GREEK = "αβγδεζηθικλμ"  # 12 unique non-ASCII characters


def min_length(radix):
    """Smallest n >= 2 with radix**n >= 1_000_000 (the default floor)."""
    n = 2
    while radix ** n < 1_000_000:
        n += 1
    return n


def random_message(rng, alphabet, length):
    return "".join(rng.choice(alphabet) for _ in range(length))


@pytest.mark.parametrize("key", [KEY16, KEY24, KEY32], ids=["aes128", "aes192", "aes256"])
def test_key_sizes_roundtrip(key):
    cipher = FF1(key, radix=10)
    rng = random.Random(1234)
    for length in (6, 13, 40):
        for tweak in TWEAKS:
            message = random_message(rng, "0123456789", length)
            ciphertext = cipher.encrypt(message, tweak=tweak)
            assert len(ciphertext) == length
            assert cipher.decrypt(ciphertext, tweak=tweak) == message


@pytest.mark.parametrize("radix", [2, 10, 16, 36])
def test_radix_sweep_roundtrip(radix):
    cipher = FF1(KEY16, radix=radix)
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"[:radix]
    rng = random.Random(radix)
    for length in range(min_length(radix), 41):
        for tweak in TWEAKS:
            message = random_message(rng, alphabet, length)
            ciphertext = cipher.encrypt(message, tweak=tweak)
            assert len(ciphertext) == length
            assert set(ciphertext) <= set(alphabet)
            assert cipher.decrypt(ciphertext, tweak=tweak) == message


@pytest.mark.parametrize("alphabet", ["ACGT", GREEK], ids=["dna", "greek"])
def test_custom_alphabet_roundtrip(alphabet):
    cipher = FF1(KEY24, alphabet=alphabet)
    rng = random.Random(len(alphabet))
    lo = min_length(len(alphabet))
    for length in (lo, lo + 3, 40):
        for tweak in TWEAKS:
            message = random_message(rng, alphabet, length)
            ciphertext = cipher.encrypt(message, tweak=tweak)
            assert len(ciphertext) == length
            assert set(ciphertext) <= set(alphabet)
            assert cipher.decrypt(ciphertext, tweak=tweak) == message


@pytest.mark.parametrize("radix", [2, 8, 10, 16])
def test_long_builtin_conversions_match_custom_alphabet(radix):
    # Odd length with both halves above Python's lowest decimal digit limit.
    alphabet = "0123456789abcdef"[:radix]
    reversed_alphabet = alphabet[::-1]
    swap = str.maketrans(alphabet, reversed_alphabet)
    message = random_message(random.Random(radix), alphabet, 1283)
    custom = FF1(KEY16, alphabet=reversed_alphabet)
    expected = custom.encrypt(message.translate(swap)).translate(swap)
    for cipher in (FF1(KEY16, radix=radix), FF1(KEY16, alphabet=alphabet)):
        assert cipher.encrypt(message) == expected
        assert cipher.decrypt(expected) == message


def test_different_tweaks_give_different_ciphertexts():
    cipher = FF1(KEY16, radix=10)
    message = "01234567890123456789"  # domain 10**20: collisions implausible
    ciphertexts = [cipher.encrypt(message, tweak=t) for t in TWEAKS]
    assert len(set(ciphertexts)) == len(TWEAKS)


def test_deterministic_across_instances():
    a = FF1(KEY32, radix=16)
    b = FF1(KEY32, radix=16)
    assert a.encrypt("deadbeef01", tweak=b"t") == b.encrypt("deadbeef01", tweak=b"t")


def _reference_ff1_encrypt(key, alphabet, plaintext, tweak):
    """Independent SP 800-38G FF1 using fresh CBC and single-block ECB calls."""
    radix = len(alphabet)
    n = len(plaintext)
    t = len(tweak)
    u = n // 2
    v = n - u
    mod_even = radix ** u
    mod_odd = radix ** v
    b_bytes = ((mod_odd - 1).bit_length() + 7) // 8
    d = 4 * ((b_bytes + 3) // 4) + 4
    lookup = {c: i for i, c in enumerate(alphabet)}
    a = 0
    for ch in plaintext[:u]:
        a = a * radix + lookup[ch]
    b = 0
    for ch in plaintext[u:]:
        b = b * radix + lookup[ch]
    aes = algorithms.AES(key)
    q_pad = (-t - b_bytes - 1) % 16
    P = (
        b"\x01\x02\x01"
        + radix.to_bytes(3, "big")
        + bytes((10, u % 256))
        + n.to_bytes(4, "big")
        + t.to_bytes(4, "big")
    )
    for i in range(10):
        Q = tweak + b"\x00" * q_pad + bytes((i,)) + b.to_bytes(b_bytes, "big")
        R = Cipher(aes, modes.CBC(b"\x00" * 16)).encryptor().update(P + Q)[-16:]
        r_int = int.from_bytes(R, "big")
        blocks = [R]
        ecb = Cipher(aes, modes.ECB()).encryptor()
        for j in range(1, (d + 15) // 16):
            # codeql[py/weak-cryptographic-algorithm] NIST SP 800-38G FF1 reference S-extension requires single-block AES-ECB.
            blocks.append(ecb.update((r_int ^ j).to_bytes(16, "big")))
        y = int.from_bytes(b"".join(blocks)[:d], "big")
        a, b = b, (a + y) % (mod_odd if i & 1 else mod_even)
    out = []
    for val, width in ((a, u), (b, v)):
        chunk = []
        for _ in range(width):
            val, digit = divmod(val, radix)
            chunk.append(alphabet[digit])
        out.extend(reversed(chunk))
    return "".join(out)


@pytest.mark.parametrize("n", [112, 113, 120, 121])
@pytest.mark.parametrize("tweak", [b"", b"t", b"sixteen bytes!!!", b"twenty-five byte tweak!!!"])
def test_d28_and_d32_boundaries_match_reference(n, tweak):
    # n=112,113 -> d=28; n=120,121 -> d=32.
    alphabet = "0123456789"
    cipher = FF1(KEY16, radix=10)
    message = random_message(random.Random(n * 1000 + len(tweak)), alphabet, n)
    expected = _reference_ff1_encrypt(KEY16, alphabet, message, tweak)
    actual = cipher.encrypt(message, tweak=tweak)
    assert actual == expected
    assert cipher.decrypt(actual, tweak=tweak) == message


@pytest.mark.parametrize("n", [16, 112, 400])
def test_tail_boundaries_t0_to_t64_match_reference(n):
    alphabet = "0123456789"
    cipher = FF1(KEY24, radix=10)
    message = random_message(random.Random(n), alphabet, n)
    for t in range(65):
        tweak = bytes((13 * i + t) % 256 for i in range(t))
        expected = _reference_ff1_encrypt(KEY24, alphabet, message, tweak)
        actual = cipher.encrypt(message, tweak=tweak)
        assert actual == expected
        assert cipher.decrypt(actual, tweak=tweak) == message


def test_d_gt_32_n2000_matches_reference():
    alphabet = "0123456789"
    cipher = FF1(KEY16, radix=10)
    message = random_message(random.Random(2000), alphabet, 2000)
    for tweak in (b"", b"1234567", bytes(range(64))):
        expected = _reference_ff1_encrypt(KEY16, alphabet, message, tweak)
        actual = cipher.encrypt(message, tweak=tweak)
        assert actual == expected
        assert cipher.decrypt(actual, tweak=tweak) == message


def test_extension_masks_match_per_block_encoding():
    r_values = [0, 1, (1 << 128) - 1, 0x0123456789ABCDEF_FEDCBA9876543210]
    for blocks in (1, 2, 3, 16, 128, 513):
        rep, offsets = _extension_masks(blocks)
        for r_int in r_values:
            packed = ((r_int * rep) ^ offsets).to_bytes(16 * blocks, "big")
            expected = b"".join((r_int ^ j).to_bytes(16, "big") for j in range(1, blocks + 1))
            assert packed == expected


def test_base36_long_strings_and_power_of_two_radices():
    cipher36 = FF1(KEY16, radix=36)
    numerals36 = cipher36._numerals
    assert numerals36 is not None
    assert numerals36.chunk_size == 64
    assert numerals36.int_chunk_size == 512
    assert numerals36.use_builtin_int is True

    alphabet36 = "0123456789abcdefghijklmnopqrstuvwxyz"
    msg36 = random_message(random.Random(36), alphabet36, 1000)
    old_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        manual = 0
        lookup = {c: i for i, c in enumerate(alphabet36)}
        for ch in msg36:
            manual = manual * 36 + lookup[ch]
        assert numerals36.to_int(msg36) == manual
        assert numerals36.to_str(manual, 1000) == msg36
        encrypted = cipher36.encrypt(msg36, tweak=b"b36")
        assert cipher36.decrypt(encrypted, tweak=b"b36") == msg36

        # Power-of-two radices 4 and 32 have no int_max_str_digits limit.
        for radix in (4, 32):
            cipher = FF1(KEY16, radix=radix)
            numerals = cipher._numerals
            assert numerals is not None
            assert numerals.int_chunk_size is None
            assert numerals.chunk_size == 64
            msg = random_message(random.Random(radix), alphabet36[:radix], 1000)
            assert numerals.to_int(msg) == int(msg, radix)
            assert cipher.decrypt(cipher.encrypt(msg)) == msg
    finally:
        sys.set_int_max_str_digits(old_limit)
