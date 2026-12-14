# twinwit

**Find twin witnesses in Noir circuits.** `twinwit` checks whether the outputs of a compiled Noir program are uniquely determined by its inputs. If they are not, it gives you two complete witnesses that both satisfy every ACIR constraint, with the same inputs and different outputs. That pair is a ready-made proof of concept for an under-constrained circuit.

It is the Noir counterpart of what [Picus](https://github.com/Veridise/Picus) does for Circom, and it works on the ACIR that `nargo compile` already produces. No annotations are needed.

```
$ twinwit check tests/circuits/div_vuln
div_vuln: NOT_UNIQUE
  two witnesses satisfy every constraint with the same inputs but different outputs
  same inputs:
    n = 0
    d = 0
  outputs (witness A vs witness B):
    return: 0 vs 1  <-- differs
  unconstrained hints whose values differ between the two witnesses:
    div_hint at tests/circuits/div_vuln/src/main.nr:11:27  let (q, r) = unsafe { div_hint(n, d) };
```

`nargo`'s own soundness checks accept this circuit, because the hint result does take part in a constraint (`q * d + r == n`). The constraint is just too weak.

## Why another tool

| Tool | Approach | What you get |
|---|---|---|
| `nargo` built-in checks | two graph heuristics | a warning, no evidence |
| aztec-lint (Nethermind) | AST rules | pattern warnings |
| noirspect | SSA rules for hints | pattern warnings |
| noir-scan | lexical rules | pattern warnings |
| NAVe | formal verification of ACIR | needs hand-written `verify_assert` properties; Brillig is not modelled |
| **twinwit** | SMT over two copies of the ACIR | a **proof** of uniqueness, or **two concrete witnesses** |

The linters are fast and cover many patterns, and `twinwit` complements them: it does not guess from the shape of the code, it decides a precise property of the constraint system.

## How it works

1. Read `target/<name>.json` (base64, gzip, msgpack) into a small ACIR model.
2. Propagate uniqueness without a solver, as Picus does: a witness that is the only unknown in a linear position of a constraint, an `AND`/`XOR` or hash output of known inputs, a memory read from a fully known block, or the output of a folded function that is itself unique, follows from the inputs. If every output follows, the circuit is proved unique at once; otherwise the known witnesses are fixed as equal in both copies.
3. Encode the constraints twice, for witness A and witness B, with the same inputs and at least one different output.
   - Field elements are integers in `[0, p)`; every `AssertZero` must be 0 mod p.
   - Results of `unconstrained` (Brillig) calls are free variables: a malicious prover controls them.
   - `RANGE`, `AND`, `XOR`, memory (`MemoryInit`/`MemoryOp`) and `Call` (folded functions) are modelled exactly.
   - Other black boxes (Poseidon2, Pedersen/MSM, Keccak, SHA-256, Blake, ECDSA, ...) are uninterpreted functions: deterministic, but otherwise unknown. Input ranges that the backend enforces (for example 128-bit MSM scalar limbs, bytes for hashes) are included.
4. Add field lemmas the integer solver would not find on its own (P is prime): zero products, cancellation, square roots, the boolean pattern `x*x - x == 0`.
5. Solve with z3. First a linear over-approximation that often proves uniqueness in milliseconds, then the exact encoding.
6. Replay any counterexample with an independent, solver-free ACIR evaluator before reporting it.

Verdicts:

- `UNIQUE`: proved, for every input.
- `NOT_UNIQUE`: two witnesses found and replayed. If black boxes were involved, the report says so, because the counterexample then assumes those functions can take the values the solver chose.
- `UNKNOWN`: timeout or unsupported input.
- `NO_OUTPUTS`: `main` returns nothing, so there is nothing to compare (see Limitations).

## Install and run

Requires Python 3.10+, `nargo` 1.0.0-rc.7 on `PATH`, and `pip install z3-solver msgpack`.

```
python3 -m twinwit check path/to/noir/project          # compiles with nargo, then checks
python3 -m twinwit check target/circuit.json --no-compile
python3 -m twinwit check . --format sarif --output twinwit.sarif   # GitHub code scanning
python3 -m twinwit check . --format json
```

Each check runs in a child process with a hard deadline, because z3 does not always stop at its own timeout.

Exit code: 0 all unique, 1 a non-unique output was found, 2 something could not be decided.

## Tests

```
python3 -m unittest -v
```

`tests/circuits/` holds pairs of vulnerable and fixed circuits: weak division hint, one-sided is-zero, unchecked bit decomposition, square root without sign choice, unconstrained output, comparison hint, a weak check inside a `#[fold]` function, plus safe circuits with hashes, bitwise ops, dynamic arrays and structs. Every `*_vuln` must come out `NOT_UNIQUE` and every `*_safe` must come out `UNIQUE`.

`bench/run_bench.py <dir>` runs `nargo`'s built-in checks and `twinwit` on every Nargo project in a directory.

## Benchmarks (13.12.2026, nargo 1.0.0-rc.7, 60 s per circuit)

**Test corpus** (`tests/circuits`, 17 circuits): all verdicts correct, each under 2.1 s. Four vulnerable circuits (`div_vuln`, `bits_vuln`, `sqrt_vuln`, `fold_vuln`) compile without any `bug:` warning from `nargo`'s built-in checks; `twinwit` returns two witnesses for each.

**Noir standard library** (`bench/stdlib`, 17 small wrappers around std functions, all correct by design): 7 `UNIQUE` (equality, field division, signed negation, dynamic arrays, Poseidon2, `pow_32`, checked `u32` multiplication), 10 `UNKNOWN`, **0 `NOT_UNIQUE`**, so no false positives. `sort` is proved in about 100 s with a 120 s limit. The `UNKNOWN` cases are integer division, comparisons, shifts, casts and bit or byte decomposition: they are unique only because range checks stop products from wrapping around p, and z3's integer arithmetic does not find that argument in time. Bound propagation for that pattern is the first item of the roadmap.

**noir-sec** (50 projects): every `main` returns nothing, so `twinwit` reports `NO_OUTPUTS`; those bugs are about what the circuit should prove, not about determinism. `nargo` flags 2 of them.

Results: `bench/stdlib_results.json`. Reproduce with `python3 bench/run_bench.py bench/stdlib --timeout 60 --out results.json`.

## Limitations (v0.1)

- Only the output-uniqueness property. Circuits that prove knowledge of a secret and return nothing (most "assert"-style circuits) need a specification of intent that no automatic tool has; there `twinwit` reports `NO_OUTPUTS`.
- Reads artifacts of nargo 1.0.0-rc.7 (bytecode format marker 3).
- Program artifacts only; Aztec contract artifacts are not read yet.
- Large circuits with many products can time out; the exact encoding uses non-linear integer arithmetic.

## Roadmap

- Bound propagation: range-checked values whose products cannot wrap around p, so integer division, comparisons and decompositions are decided quickly.
- Map every differing witness, not only hint calls, back to source lines.
- Benchmarks on popular Noir libraries (bignum, sha, ecdsa, merkle, zk-email parts) and comparison with the linters above.
- A finite-field backend (cvc5) for large circuits, and incremental checks per function.
- Rust port as a `nargo` plugin and a GitHub Action.

## License

MIT OR Apache-2.0
