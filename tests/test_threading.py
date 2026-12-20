"""One FF1 instance shared between threads, with or without the GIL."""

import random
import threading
from concurrent.futures import ThreadPoolExecutor

from ffx import FF1

KEY = bytes(range(16))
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
