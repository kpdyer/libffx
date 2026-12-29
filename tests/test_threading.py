"""One FF1 instance shared between threads, with or without the GIL."""

import random
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from ffx import FF1

KEY = bytes(range(16))
KEY_ALT = bytes(range(16, 32))
BIG_ALPHABET = "".join(map(chr, range(65536)))


def run_in_threads(work, n_threads=8):
    ready = threading.Barrier(n_threads, timeout=10)

    def worker():
        ready.wait()
        work()

    with ThreadPoolExecutor(max_workers=n_threads) as pool:
        futures = [pool.submit(worker) for _ in range(n_threads)]
        for future in futures:
            future.result()


def test_shared_instance_short_messages():
    cipher = FF1(KEY, radix=10)
    plaintext = "4111111111111111"
    expected = cipher.encrypt(plaintext, tweak=b"t")

    def work():
        for _ in range(500):
            assert cipher.encrypt(plaintext, tweak=b"t") == expected
            assert cipher.decrypt(expected, tweak=b"t") == plaintext

    run_in_threads(work)


def test_shared_instance_long_messages():
    # radix 65536, n = 2200: d = 2204, so each round's S-extension is one
    # 2192-byte ECB call, large enough for the backend to release the GIL.
    cipher = FF1(KEY, alphabet=BIG_ALPHABET)
    rng = random.Random(2200)
    plaintext = "".join(rng.choices(BIG_ALPHABET, k=2200))
    expected = cipher.encrypt(plaintext, tweak=b"long")

    def work():
        for _ in range(5):
            assert cipher.encrypt(plaintext, tweak=b"long") == expected
            assert cipher.decrypt(expected, tweak=b"long") == plaintext

    run_in_threads(work)


def test_shared_instances_mixed_tails_and_keys():
    # Exercise tail=1 (ECB), tail=2..5 (formerly inline ECB, now persistent
    # CBC), and multi-block fixed/tail CBC calls (up to 137 blocks) across two keys.
    cipher_a = FF1(KEY, radix=10)
    cipher_b = FF1(KEY_ALT, radix=10)
    cases = [
        (cipher_a, "0123456789012345", b""),             # fixed=0, tail=1
        (cipher_a, "0123456789012345", b"x" * 40),       # fixed=2, tail=1
        (cipher_a, "1" * 112, b""),                      # fixed=0, tail=2, d=28
        (cipher_a, "2" * 120, b"z" * 45),                # fixed=3, tail=2, d=32
        (cipher_a, "3" * 240, b"w" * 10),                # fixed=0, tail=4, d>32
        (cipher_a, "4" * 400, b"v" * 200),               # fixed=12, tail=6, d>32
        (cipher_a, "5" * 2000, b"u" * 2200),             # fixed=137, tail=27, d>32
        (cipher_b, "6" * 16, b"a" * 50),                 # fixed=3, tail=1, alt key
        (cipher_b, "7" * 120, b"b" * 2200),              # fixed=138, tail=2, alt key
    ]
    expected = [(c, pt, tw, c.encrypt(pt, tweak=tw)) for c, pt, tw in cases]

    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-5)
    try:
        def work(worker_id):
            rng = random.Random(worker_id)
            for _ in range(60):
                cipher, pt, tw, ct = expected[rng.randrange(len(expected))]
                assert cipher.encrypt(pt, tweak=tw) == ct
                assert cipher.decrypt(ct, tweak=tw) == pt

        with ThreadPoolExecutor(max_workers=16) as pool:
            ready = threading.Barrier(16, timeout=10)

            def runner(idx):
                ready.wait()
                work(idx)

            for future in [pool.submit(runner, i) for i in range(16)]:
                future.result()
    finally:
        sys.setswitchinterval(old_interval)


def test_per_thread_cbc_recovers_after_exception():
    cipher = FF1(KEY, radix=10)
    plaintext = "0123456789012345"
    tweak = b"t" * 40  # Forces multi-block CBC-MAC (blocks >= 2).
    expected = cipher.encrypt(plaintext, tweak=tweak)
    assert cipher._cbc.update is not None

    def boom(_data):
        raise RuntimeError("injected failure")

    cipher._cbc.update = boom
    cipher._cbc.chain = 0xDEADBEEF
    with pytest.raises(RuntimeError, match="injected failure"):
        cipher.encrypt(plaintext, tweak=tweak)

    assert cipher._cbc.update is None
    assert cipher._cbc.chain == 0
    assert cipher.encrypt(plaintext, tweak=tweak) == expected
    assert cipher.decrypt(expected, tweak=tweak) == plaintext
