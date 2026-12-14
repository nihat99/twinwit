# Demo: a bug that nargo's own checks accept

Requires `nargo` 1.0.0-rc.7 and `pip install z3-solver msgpack`.

```noir
// tests/circuits/div_vuln/src/main.nr
// Division hint checked only with q*d + r == n: q and r are not range-checked
// and r < d is missing, so a malicious prover can pick another (q, r).
unconstrained fn div_hint(n: Field, d: Field) -> (Field, Field) {
    let nn = n as u64;
    let dd = d as u64;
    ((nn / dd) as Field, (nn % dd) as Field)
}

fn main(n: Field, d: pub Field) -> pub Field {
    // Safety: q * d + r == n is asserted below
    let (q, r) = unsafe { div_hint(n, d) };
    assert(q * d + r == n);
    q
}
```

1. `nargo compile` in `tests/circuits/div_vuln` prints no `bug:` warning: the hint results take part in a constraint, so both built-in checks are satisfied.
2. `python3 -m twinwit check tests/circuits/div_vuln` prints `NOT_UNIQUE` with two witnesses: same `n` and `d`, different `q`, for example n = 0, d = 0 with q = 0 and q = 1. The pair has already been replayed by the solver-free ACIR evaluator.
3. `python3 -m twinwit check tests/circuits/div_safe` (u64 types, `d != 0` and `r < d` asserted) prints `UNIQUE`: proved for every input.

Same story for `bits_vuln` (bit decomposition without a range check), `sqrt_vuln` (square root without fixing the sign) and `fold_vuln` (a weak check inside a `#[fold]` function): nargo's built-in checks are silent and twinwit returns two witnesses.
