"""Check benchmark statistics, round trips, and CLI behavior."""

import random
import sys

import pytest

import benchmark
from ffx import FF1


def test_stats_use_nearest_rank():
    stats = benchmark._stats(range(20, 0, -1))
    assert stats["p95_us"] == 19
    assert stats["median_us"] == 10.5
    assert stats["min_us"] == 1
    assert stats["ops_per_sec"] == pytest.approx(1e6 / 10.5)
    assert benchmark._stats([3, 1, 2])["median_us"] == 2
    assert benchmark._stats([0])["ops_per_sec"] == float("inf")


@pytest.mark.parametrize("warmup", [0, 1])
def test_first_roundtrip_failure_stops_benchmark(monkeypatch, warmup):
    cipher = FF1(bytes(16), radix=10)
    results = iter(["incorrect"])
    monkeypatch.setattr(cipher, "decrypt", lambda text, *, tweak: next(results))
    with pytest.raises(AssertionError, match="round-trip failed"):
        benchmark.time_config(cipher, 10, 0, 16, 1, warmup, rng=random.Random(42))


@pytest.mark.parametrize("warmup", [0, 2, 10])
def test_seeded_inputs_and_warmup(monkeypatch, warmup):
    runs = []

    class RecordingFF1(FF1):
        def __init__(self, key, **kwargs):
            super().__init__(key, **kwargs)
            self.calls = []
            runs.append((key, self.calls))

        def encrypt(self, plaintext, *, tweak=b""):
            self.calls.append((plaintext, tweak))
            return super().encrypt(plaintext, tweak=tweak)

    monkeypatch.setattr(benchmark, "FF1", RecordingFF1)
    monkeypatch.setattr(sys, "argv", [
        "benchmark.py", "--seed", "123", "--iterations", "3",
        "--warmup", str(warmup), "--tweaksize", "0",
    ])
    benchmark.main()
    benchmark.main()

    # --tweaksize alone selects one configuration; the seed covers all its inputs.
    assert len(runs) == 2
    assert runs[0] == runs[1]
    calls = runs[0][1]
    assert len(calls) == 3 + min(warmup, 3)
    assert all(tweak == b"" for _, tweak in calls)


@pytest.mark.parametrize("options", [
    ("--iterations", "0"), ("--iterations", "-1"),
    ("--warmup", "-1"), ("--tweaksize", "-1"),
    ("--tweaksize", str(2**32)),
    ("--radix", "1"), ("--radix", "37"),
    ("--messagesize", "1"), ("--messagesize", "8193"),
    ("--messagesize", "6", "--radix", "2"),
])
def test_invalid_options_fail_before_sampling(monkeypatch, capsys, options):
    def unexpected_run(*args, **kwargs):
        pytest.fail("Invalid options reached sample generation")

    monkeypatch.setattr(benchmark, "time_config", unexpected_run)
    monkeypatch.setattr(sys, "argv", ["benchmark.py", *options])
    with pytest.raises(SystemExit) as exc:
        benchmark.main()
    assert exc.value.code == 2
    output = capsys.readouterr()
    assert options[0] in output.err.splitlines()[-1]
    assert output.out == ""
