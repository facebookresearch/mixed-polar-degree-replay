# When Mixed Polar Degrees Beat Every Fixed Degree

This reader checks one stored certificate: at **a = 3/4** and **at most six Paterson–Stockmeyer (PS) matrix products**, the ordered schedule **(3, 9)** has smaller minimax error than every fixed-degree schedule in the model. It also certifies that **(19,)** is the best fixed-degree schedule. It does not verify the extension to all `a`, the 92-cell grid, any optimum over mixed schedules, or any numerical implementation, runtime or encryption claim.

## Offline replay

Requires Linux, `unshare` with user and network namespaces, tar, and CPython 3.12 (tested with 3.12.16). There are no third-party dependencies. Obtain the qualified reader tar and the trusted SHA-256 pin of `MANIFEST.tsv` from the delivery record. This pin is not calculated from the archive being verified. Run the following with `archive` set to the absolute path of that trusted tar and `pin` set to the delivered digest:

```sh
unshare -Urn bash -eu -c '
    umask 022
    root=$(mktemp -d)
    trap '\''rm -rf -- "$root"'\'' EXIT
    chmod 0755 "$root"
    tar --same-permissions -xf "$1" -C "$root"
    cd "$root"
    python3.12 -I -B replay.py "$2" --verify-only
    python3.12 -I -B replay.py "$2"
    python3.12 -I -B tests/test_replay.py "$2"
    python3.12 -I -B replay.py "$2" --verify-only
' bash "$archive" "$pin"
```

Successful replay exits zero and prints the increasing error order `(3, 9) < (19,) < (5, 5) < (3, 3, 3) < (1,)` and a certified lower bound of `2.95880113623` on best-fixed error divided by mixed error. The bound is rounded down by integer division. Overlapping or touching intervals cannot establish a strict order. The checker uses verified byte buffers, not files reopened for arithmetic, and writes no output files. A failed integrity or mathematical check exits nonzero. The archive is a trusted transport, not a sandbox for untrusted Python; verify its published SHA-256 before extraction or execution.

## What is checked

For each prescribed odd step, an `n`-term polynomial and `n+1` ordered alternating errors give the lower bound by the Haar-space alternation bound. A separate polynomial gives the upper bound: Bernstein coefficients bound `1-p(x)` on each subinterval, with exact de Casteljau bisection where needed. The two ratio endpoints for the next step come from the certified error interval via `(1-e)/(1+e)`. The first ratio is exactly `3/4`; the free linear-only error is exactly `1/7`.

The reduction of fixed schedules assumes the exact positive-interval minimax model: the one-step optimum has a symmetric full image by alternation; the next error is monotone in the normalized input ratio. Free linear steps can be absorbed, extra same-degree steps cannot worsen the optimum, and the greatest affordable degree dominates other one-step choices. For Gram degree `q > 0`, width `s` costs `s + ceil(q/s)` products. Thus the most affordable one-step degree ceiling at six products is 19, and only degrees 3 and 5 can repeat, giving the four fixed representatives including the free linear case. This is not a lower bound for arbitrary polynomial evaluation circuits.

`gate_certificates.json` is the unmodified recorded Method A certificate. `method_b_summary.txt` is the verbatim set of five final `SUMMARY GATE` rows from the separate Method B receipt (exact critical-point isolation and dual bounds). The reader compares all five rational intervals for overlap and identical strict order. It does not rerun Method B or compare the two different methods' lower-bound numbers as though they were the same quantity. `MANIFEST.tsv` binds the finite inventory, file bytes, types and modes; the root and `tests` directories must be mode 0755, with no extras. The `.github` and `.github/workflows` directories also have mode 0755. The ten portable controls exercise the same reader code. The checkout-based workflow checks consistency with the committed tree; for provenance, use the independently obtained review pin. For review guidance, see [Contributing](CONTRIBUTING.md) and the draft [Code of Conduct](CODE_OF_CONDUCT.md).

The reader includes the [MIT License](LICENSE). The Python files carry the project-specific copyright notice. This is a technical review copy, not a release; do not redistribute it.
