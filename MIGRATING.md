# Migrating between libffx versions

## Migrating from v2 to v3

Before upgrading, check the lengths of stored strings and the domain sizes
used for stored integers. Starting with 3.0.0, both encryption and decryption
raise `DomainError` for strings longer than 8,192 characters or integer
domains larger than `2**8192`. The domain limit applies even if the integer
itself is small.

If any records exceed these limits, keep a working v2 environment to read
those records until you finish the migration. Check indirect dependencies
too. For example, `fte` 0.4.1 allows `libffx>=2.0.0`, so a fresh install can
select v3.

Pass `True` or `False` for `allow_small_domain`. Other types, including
integers and strings, now raise `TypeError`.

## Migrating from v1 (FFX[radix])

If you're upgrading directly to v3, also check the
[v3 limits](#migrating-from-v2-to-v3).

v2 is a rewrite with a new API. In v1, the FFX[radix] addendum profile
used FF1 with a numeral string as the tweak. In v2, FF1 takes raw bytes.
Encode the old tweak string as ASCII bytes to reproduce v1 FFX[radix]
ciphertexts exactly, except for the zero-valued tweaks described below.
`tests/test_legacy_compat.py` verifies every vector in
[aes-ffx-vectors.txt](https://github.com/kpdyer/libffx/blob/master/aes-ffx-vectors.txt) against the new API.

```python
from ffx import FF1

key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
# v1 encrypted "0123456789" under the tweak string "9876543210"; in v2:
FF1(key, radix=10).encrypt("0123456789", tweak=b"9876543210")  # '6124200773'
```

Check these changes in behaviour before decrypting v1 data with v2.

- For zero-valued tweaks, use `tweak=b""` (the default). v1 treated `"0"`,
  `"0000000000"`, the integer `0`, and any other tweak with a numeric value
  of zero as *no tweak*. Encoding the zero string as bytes won't work.
- Convert v1 ciphertexts to lowercase before passing them to v2. For
  radix > 10, v1 accepted uppercase input and returned lowercase output. v2 is
  case-sensitive and uses lowercase radix-N alphabets.
- Check message lengths. v1 enforced no minimum. v2 requires `n >= 2` and
  `radix**n >= 1_000_000` by default. For `100 <= radix**n < 1_000_000`,
  set `allow_small_domain=True`. v2 cannot decrypt data with `radix**n < 100`
  (including every one-numeral message). Use v1 to re-encrypt that data in
  a larger format before upgrading.
- Python 3.9 is no longer supported.

### API changes

| v1 | v2 |
| --- | --- |
| `ffx.new(key, radix)`, `FFXEncrypter` | `FF1(key, radix=...)` |
| `enc.encrypt(tweak, FFXInteger)` / `enc.decrypt(tweak, FFXInteger)` | `cipher.encrypt(str, tweak=bytes)` / `cipher.decrypt(str, tweak=bytes)` |
| `FFXInteger` | `str` for numeral strings, `int` with `encrypt_int` / `decrypt_int` |
| `FFXException` | `FFXError` |
| `InvalidRadixException` | `AlphabetError` |
| `UnknownTypeException` | `TypeError` |
| `long_to_bytes`, `bytes_to_long` | Removed. Use `int.to_bytes` / `int.from_bytes` |
| `pycryptodome` dependency | `cryptography` |
