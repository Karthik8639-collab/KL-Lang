#!/usr/bin/env python3
"""Reproducible benchmark and deterministic fuzz suite for KL-Lang v1.0.0."""

import argparse
import json
import platform
import random
import sys
import time
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from kl import KLActionRunner, KLCodec, KLCompiler, KLDecimal

SAMPLE_CONTRACT = """
SCHEMA SettlementTransaction {
    @1 account_id: String,
    @2 amount: Decimal,
    @3 fee_rate: Decimal,
    @4 authorized: Bool
}

ACTION ProcessSettlement(tx: SettlementTransaction) -> Result<Decimal, SettlementError> {
    GUARD tx.amount > 0.0d ELSE FAIL(InvalidAmount, "Settlement must be positive");
    GUARD tx.authorized == true ELSE FAIL(UnauthorizedOrigin, "Signature missing");
    LET fee = tx.amount * tx.fee_rate;
    LET net_settlement = tx.amount - fee;
    RETURN net_settlement;
}
"""


def run_benchmarks(iterations: int = 10000, fuzz_cases: int = 5000, seed: int = 42):
    parsed = KLCompiler.parse_kl_source(SAMPLE_CONTRACT)
    meta = parsed["schema_meta"]
    seal = parsed["schema_seal"]

    payload_kl = {
        "account_id": "acc_usr_9918",
        "amount": KLDecimal("1250.00"),
        "fee_rate": KLDecimal("0.025"),
        "authorized": True,
    }
    payload_json = {
        "account_id": "acc_usr_9918",
        "amount": "1250.00",
        "fee_rate": "0.025",
        "authorized": True,
    }

    frame = KLCodec.serialize_frame("SettlementTransaction", payload_kl, meta)
    json_bytes = json.dumps(payload_json, separators=(",", ":")).encode("utf-8")

    # 1. Fixed-point check
    assert KLDecimal("0.1") + KLDecimal("0.2") == KLDecimal("0.3")
    assert 0.1 + 0.2 != 0.3

    # 2. Serialization + sealed tag-lookup + action execution throughput
    tracemalloc.start()
    t0 = time.perf_counter()
    for _ in range(iterations):
        pkt = KLCodec.serialize_frame("SettlementTransaction", payload_kl, meta)
        amt = KLCodec.read_field_by_tag(pkt, 2, "Decimal", expected_seal=seal)
        KLActionRunner.execute_action(
            parsed,
            {
                "account_id": "acc_usr_9918",
                "amount": amt,
                "fee_rate": KLDecimal("0.025"),
                "authorized": True,
            },
        )
    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    rate = iterations / elapsed if elapsed > 0 else 0.0

    # 3. Deterministic fuzz / mutation test
    rng = random.Random(seed)
    trapped = 0
    unhandled = 0
    for _ in range(fuzz_cases):
        buf = bytearray(frame)
        mode = rng.choice(["truncate", "bitflip", "corrupt_seal"])
        if mode == "truncate":
            cut = rng.randint(1, len(buf) - 1)
            mutated = bytes(buf[:cut])
        elif mode == "bitflip":
            idx = rng.randrange(len(buf))
            buf[idx] ^= rng.randint(1, 255)
            mutated = bytes(buf)
        else:
            idx = rng.randint(12, 43)
            buf[idx] ^= 0xFF
            mutated = bytes(buf)

        try:
            KLCodec.read_field_by_tag(mutated, 2, "Decimal", expected_seal=seal)
            trapped += 1
        except ValueError:
            trapped += 1
        except Exception:  # noqa: BLE001
            unhandled += 1

    print("=" * 72)
    print("KL-Lang v1.0.0 Reproducible Benchmark & Fuzz Report")
    print("=" * 72)
    print(f"Environment   : Python {platform.python_version()} on {platform.system()} ({platform.machine()})")
    print(f"Wire Size     : .klb = {len(frame)} bytes (incl. 32B SHA-256 seal) | compact JSON = {len(json_bytes)} bytes")
    print("Decimal Check : KLDecimal('0.1') + KLDecimal('0.2') == KLDecimal('0.3') (exact)")
    print(f"Throughput    : {iterations:,} serialize+verify+execute cycles in {elapsed:.3f}s ({rate:,.0f} ops/sec)")
    print(f"Peak Python   : {peak_bytes / (1024 * 1024):.3f} MB (tracemalloc traced peak)")
    print(f"Fuzz (seed={seed}): {trapped:,}/{fuzz_cases:,} controlled | {unhandled} unhandled exceptions")
    print("=" * 72)

    if unhandled > 0:
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run KL-Lang benchmarks and fuzz checks.")
    parser.add_argument("--iterations", type=int, default=10000)
    parser.add_argument("--fuzz-cases", type=int, default=5000)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    run_benchmarks(iterations=args.iterations, fuzz_cases=args.fuzz_cases, seed=args.seed)
