#!/usr/bin/env python3
"""Simple TPS model for the v9 live transaction pipeline.

TPS = min(CPU verification, network bandwidth, block size/interval).

All timings are measured p50 on the reference i5-14400F, release mode,
prepared contexts. Change `EFFICIENCY` for cloud/8-core derating.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Shape:
    name: str
    wire_bytes: int
    verify_ms: float
    outputs: int


SHAPES = [
    Shape("v9 1-in-2-out", 135_824, 1.48, 2),
    Shape("v9 2-in-2-out", 182_964, 2.04, 2),
    Shape("v9 8-in-8-out", 731_364, 7.56, 8),
    Shape("v8 1-in-2-out (frozen)", 24_325, 0.433, 2),
]

CORES = 8
EFFICIENCY = 0.70       # scheduler, block hashing, state, mempool, I/O
BLOCK_SECONDS = 10
NETWORK_GBPS = 1.0
NOTE_RECORD_BYTES = 15_392  # v9 NoteRecord (cv + cm + pk + leaf)


def tps(shape: Shape, block_bytes: int, network_gbps: float) -> dict[str, float]:
    cpu = CORES * EFFICIENCY / (shape.verify_ms / 1000.0)
    net = network_gbps * 1e9 / 8.0 / shape.wire_bytes
    block = block_bytes / shape.wire_bytes / BLOCK_SECONDS
    final = min(cpu, net, block)
    return {
        "cpu": cpu,
        "net": net,
        "block": block,
        "tps": final,
        "wire_MB_s": final * shape.wire_bytes / 1e6,
        "notes_MB_s": final * shape.outputs * NOTE_RECORD_BYTES / 1e6,
    }


def main() -> None:
    print(f"cores={CORES} efficiency={EFFICIENCY:.0%} block={BLOCK_SECONDS}s "
          f"network={NETWORK_GBPS:g} Gb/s")
    print("\nrollup settlement (96 B diff + 141 B header / batch):")
    for mb in (1, 10, 100):
        per_tx = 96.0 + 141.0 / 10_000.0
        rollup = mb * 1_000_000 / per_tx / BLOCK_SECONDS
        print(f"  {mb:>4} MB block: {rollup:>10.0f} TPS "
              f"(~{mb * 1_000_000 / per_tx:,.0f} tx/block)")

    for shape in SHAPES:
        print(f"\n{shape.name}: live {shape.wire_bytes} B, verify {shape.verify_ms} ms")
        for mb in (1, 10, 100, 1000):
            r = tps(shape, mb * 1_000_000, NETWORK_GBPS)
            print(f"  {mb:>4} MB block: CPU {r['cpu']:>7.0f}  net {r['net']:>7.0f}  "
                  f"block {r['block']:>7.0f}  => {r['tps']:>7.0f} TPS  "
                  f"(wire {r['wire_MB_s']:>5.1f} MB/s, notes {r['notes_MB_s']:>5.1f} MB/s)")
        for gbps in (1.0, 2.5, 10.0):
            r = tps(shape, 10_000_000_000, gbps)
            print(f"  net {gbps:>4.1f} Gb/s, 10 GB block: => {r['tps']:>7.0f} TPS")


if __name__ == "__main__":
    main()
