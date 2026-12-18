# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

"""Recheck the stored six-product certificate with exact rational arithmetic."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import stat
from fractions import Fraction
from math import comb
from pathlib import Path


F = Fraction
Interval = tuple[Fraction, Fraction]
Schedule = tuple[int, ...]
MIXED: Schedule = (3, 9)
FIXED: tuple[Schedule, ...] = ((1,), (3, 3, 3), (5, 5), (19,))
SCHEDULES: tuple[Schedule, ...] = (MIXED, *FIXED)
FILES: tuple[str, ...] = (
    ".github/workflows/replay.yml",
    "CODE_OF_CONDUCT.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "gate_certificates.json",
    "method_b_summary.txt",
    "replay.py",
    "tests/test_replay.py",
)
MANIFEST: str = "MANIFEST.tsv"
DIRECTORIES: tuple[str, ...] = (".github", ".github/workflows", "tests")


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def directory(path: Path) -> bool:
    info = path.lstat()
    return stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o755


def verify(root: Path, pin: str) -> dict[str, bytes]:
    require(directory(root), "root type/mode")
    inventory: dict[Path, set[str]] = {}
    for name in (*FILES, MANIFEST, *DIRECTORIES):
        path = Path(name)
        inventory.setdefault(path.parent, set()).add(path.name)
    require({p.name for p in root.iterdir()} == inventory[Path(".")], "member inventory")
    for name in DIRECTORIES:
        path = root / name
        require(directory(path), f"directory type/mode: {name}")
        require({p.name for p in path.iterdir()} == inventory[Path(name)], f"{name} inventory")
    payload = {}
    for name in (*FILES, MANIFEST):
        path = root / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o644, f"file type/mode: {name}")
        payload[name] = path.read_bytes()
    manifest = payload.pop(MANIFEST)
    require(hashlib.sha256(manifest).hexdigest() == pin, "manifest pin")
    canonical = b"".join(
        f"{name}\tfile\t0644\t{len(payload[name])}\t{hashlib.sha256(payload[name]).hexdigest()}\n".encode("ascii")
        for name in FILES
    )
    require(manifest == canonical, "manifest canonical inventory or member digest")
    return payload


def unique_object(items: list[tuple[str, object]]) -> dict[str, object]:
    out = {}
    for key, val in items:
        require(key not in out, "duplicate certificate key")
        out[key] = val
    return out


def ps_cost(degree: int) -> int:
    q = (degree - 1) // 2
    return min((s + (q + s - 1) // s for s in range(1, q + 1)), default=0)


def check_schedule_costs() -> None:
    budget = 6
    max_degree = 2 * (budget**2 // 4) + 1
    repeats = {d: budget // ps_cost(d) for d in range(3, max_degree + 1, 2)}
    repeated = {tuple([d] * n) for d, n in repeats.items() if n > 1}
    require(repeats[max_degree] == 1, "one-step degree ceiling")
    require(set(FIXED) == {(1,), (max_degree,), *repeated}, "fixed schedule reduction")
    require(sum(map(ps_cost, MIXED)) == budget, "mixed PS cost")


def bernstein(coeffs: list[Fraction], lo: Fraction) -> list[Fraction]:
    # Change variables x = lo + (1-lo)t, then convert 1-p(x) to Bernstein form.
    degree = 2 * len(coeffs) - 1
    power = [F(1)] + [F(0)] * degree
    span = 1 - lo
    for j, coefficient in enumerate(coeffs):
        m = 2 * j + 1
        for k in range(m + 1):
            power[k] -= coefficient * comb(m, k) * lo ** (m - k) * span**k
    return [sum((power[j] * F(comb(k, j), comb(degree, j)) for j in range(k + 1)), F(0)) for k in range(degree + 1)]


def halves(values: list[Fraction]) -> tuple[list[Fraction], list[Fraction]]:
    left, right = [], []
    while values:
        left.append(values[0])
        right.append(values[-1])
        values = [(v + w) / 2 for v, w in zip(values, values[1:])]
    return left, right[::-1]


def upper_bound(coeffs: list[Fraction], lo: Fraction, upper: Fraction) -> None:
    pending = [(bernstein(coeffs, lo), 0)]
    for _ in range(50000):
        if not pending:
            return
        values, depth = pending.pop()
        if max(map(abs, values)) <= upper:
            continue
        require(max(abs(values[0]), abs(values[-1])) <= upper, "upper bound violated")
        require(depth < 60, "upper bound not certified within subdivision depth")
        left, right = halves(values)
        pending.extend(((left, depth + 1), (right, depth + 1)))
    raise ValueError("upper bound not certified within subdivision limit")


def replay(certificate: bytes) -> dict[Schedule, Interval]:
    cert = json.loads(certificate, object_pairs_hook=unique_object)
    a = F(3, 4)
    require(cert["a0"] == str(a) and cert["budget"] == 6, "wrong gate cell")
    schedules = cert["schedules"]
    require(set(schedules) == {str(s) for s in SCHEDULES if s != (1,)}, "certificate schedule coverage")
    check_schedule_costs()
    linear = (1 - a) / (1 + a)
    out: dict[Schedule, Interval] = {(1,): (linear, linear)}
    for schedule in SCHEDULES:
        if schedule == (1,):
            continue
        prev = None
        steps = schedules[str(schedule)]
        require(tuple(s["degree"] for s in steps) == schedule, "step order")
        for degree, step in zip(schedule, steps, strict=True):
            lo, hi = F(step["r_lo"]), F(step["r_hi"])
            lower, upper = F(step["claimed_L"]), F(step["claimed_U"])
            require(0 < lo <= hi < 1 and 0 < lower <= upper < 1, "invalid envelope")
            if prev is None:
                require(lo == hi == a, "initial ratio")
            else:
                pl, pu = prev
                require(lo <= (1 - pu) / (1 + pu) <= (1 - pl) / (1 + pl) <= hi, "ratio propagation")
            lower_coeffs = list(map(F, step["lower_candidate"]))
            upper_coeffs = list(map(F, step["upper_candidate"]))
            points = list(map(F, step["lower_points"]))
            n = (degree + 1) // 2
            require(len(lower_coeffs) == len(upper_coeffs) == n and len(points) == n + 1, "certificate dimensions")
            require(points[0] == hi and points[-1] == 1 and all(p < q for p, q in zip(points, points[1:])), "ordered alternation points")
            errors = [1 - sum(c * x ** (2 * j + 1) for j, c in enumerate(lower_coeffs)) for x in points]
            require(all(v * w < 0 for v, w in zip(errors, errors[1:])), "alternation")
            require(lower <= min(map(abs, errors)), "lower bound violated")
            upper_bound(upper_coeffs, lo, upper)
            prev = (lower, upper)
        if prev is None:
            raise ValueError("empty schedule")
        out[schedule] = prev
    return out


def strict_order(bounds: dict[Schedule, Interval]) -> list[Schedule]:
    require(set(bounds) == set(SCHEDULES), "result schedule coverage")
    order = sorted(bounds, key=lambda s: bounds[s][0])
    require(all(bounds[s][1] < bounds[t][0] for s, t in zip(order, order[1:])), "unresolved strict schedule order")
    return order


def compare(bounds: dict[Schedule, Interval], receipt: bytes) -> Fraction:
    summary = {}
    for line in receipt.decode("ascii").splitlines():
        match = re.fullmatch(r"SUMMARY GATE (\([0-9, ]+\)) decimal=\[([^,]+), ([^\]]+)\]", line)
        if match is None:
            raise ValueError("bad reference row")
        label, lo, hi = match.groups()
        schedule = tuple(map(int, re.findall(r"[0-9]+", label)))
        require(label == str(schedule) and schedule not in summary, "duplicate or noncanonical reference schedule")
        summary[schedule] = (F(lo), F(hi))
    for schedule, (lower, upper) in bounds.items():
        require(schedule in summary, "missing reference schedule")
        other_l, other_u = summary[schedule]
        require(0 < other_l <= other_u < 1 and max(lower, other_l) <= min(upper, other_u), "independent reference mismatch")
    order = strict_order(bounds)
    require(order == strict_order(summary), "independent reference order")
    require(order[:2] == [MIXED, (19,)], "mixed winner or best fixed schedule not certified")
    return bounds[order[1]][0] / bounds[MIXED][1]


def run(root: Path, pin: str) -> str:
    payload = verify(root, pin)
    bounds = replay(payload["gate_certificates.json"])
    ratio = compare(bounds, payload["method_b_summary.txt"])
    verify(root, pin)
    floor = ratio * 10**11
    quotient = floor.numerator // floor.denominator
    return (
        f"a=3/4, B=6: {' < '.join(map(str, strict_order(bounds)))}\n"
        f"Certified fixed/mixed error ratio >= {quotient // 10**11}.{quotient % 10**11:011d}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pin", help="SHA-256 of MANIFEST.tsv from the trusted delivery record")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).parent
    if args.verify_only:
        verify(root, args.pin)
        print("Integrity verified")
    else:
        print(run(root, args.pin))


if __name__ == "__main__":
    main()
