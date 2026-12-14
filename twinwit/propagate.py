"""Uniqueness propagation (the first stage of Picus), without a solver.

A witness is *determined* when its value is a function of the circuit inputs in
every satisfying assignment. We start from the inputs and apply sound rules
until nothing changes:

- AssertZero: if exactly one witness w is not yet determined, w occurs only in
  the linear part, and its total coefficient is non-zero mod p, then w equals a
  function of the others.
- AND / XOR and deterministic hash black boxes: outputs are determined when all
  inputs are.
- Memory: a read is determined when its index is determined and every value
  written to the block so far (initial values included) is determined.
- Call: outputs are determined when the inputs are, the predicate is a non-zero
  constant, and the callee's own outputs are determined by its inputs.

Brillig results are never determined by a rule: a malicious prover picks them.
Determined witnesses are equal in both copies, which the SMT encoding then uses.
"""

from __future__ import annotations

from . import acir
from .field import P

# Black boxes without a predicate whose outputs are pure functions of their inputs.
_DETERMINISTIC = {
    "Blake2s", "Blake3", "Keccakf1600", "Poseidon2Permutation", "Sha256Compression",
}


def _const_nonzero(expr: acir.Expression) -> bool:
    return expr.is_const() and expr.const % P != 0


def _input_known(inp: acir.FnInput, known: set[int]) -> bool:
    return inp.witness is None or inp.witness in known


def determined(program: acir.Program, func_index: int = 0, _stack: frozenset = frozenset()) -> set[int]:
    func = program.functions[func_index]
    known = set(func.private_params) | set(func.public_params)
    callee_ok: dict[int, bool] = {}

    def callee_unique(idx: int) -> bool:
        if idx in _stack or idx == func_index:
            return False
        if idx not in callee_ok:
            sub = determined(program, idx, _stack | {func_index})
            callee_ok[idx] = set(program.functions[idx].return_values) <= sub
        return callee_ok[idx]

    changed = True
    while changed:
        changed = False
        blocks_ok: dict[int, bool] = {}
        for op in func.opcodes:
            new: set[int] = set()
            if isinstance(op, acir.AssertZero):
                e = op.expr
                unknown = e.witnesses() - known
                if len(unknown) == 1:
                    (w,) = unknown
                    in_mul = any(w in (a, b) for _, a, b in e.mul)
                    coef = sum(c for c, x in e.linear if x == w) % P
                    if not in_mul and coef != 0:
                        new.add(w)
            elif isinstance(op, acir.Bitwise):
                if _input_known(op.lhs, known) and _input_known(op.rhs, known):
                    new.add(op.output)
            elif isinstance(op, acir.BlackBox):
                if op.name in _DETERMINISTIC and all(_input_known(i, known) for i in op.inputs):
                    new.update(op.outputs)
            elif isinstance(op, acir.MemoryInit):
                blocks_ok[op.block] = all(w in known for w in op.init)
            elif isinstance(op, acir.MemoryOp):
                ok = blocks_ok.get(op.block, False) and op.index in known
                if op.write:
                    blocks_ok[op.block] = ok and op.value in known
                elif ok:
                    new.add(op.value)
            elif isinstance(op, acir.Call):
                if (_const_nonzero(op.predicate) and all(w in known for w in op.inputs)
                        and callee_unique(op.func)):
                    new.update(op.outputs)
            new -= known
            if new:
                known |= new
                changed = True
    return known
