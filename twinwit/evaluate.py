"""Independent, solver-free check of a counterexample.

Given concrete values for every witness of every instance, replay each opcode
with plain Python integers. A counterexample is reported as verified only if
this replay accepts both copies of the witness.
"""

from __future__ import annotations

from . import acir
from .field import P


class Rejected(Exception):
    pass


def _expr(e: acir.Expression, val) -> int:
    t = e.const
    for c, a, b in e.mul:
        t += c * val(a) * val(b)
    for c, w in e.linear:
        t += c * val(w)
    return t % P


def check_instance(func: acir.Function, values: dict[int, int], active: bool, calls, uf_table, ns: str):
    """Raise Rejected if `values` violate a constraint of `func`."""

    def val(w: int) -> int:
        if w not in values:
            raise Rejected(f"{ns}: witness w{w} has no value")
        v = values[w]
        if not 0 <= v < P:
            raise Rejected(f"{ns}: w{w} is not a field element")
        return v

    def inp(i: acir.FnInput) -> int:
        return val(i.witness) if i.witness is not None else i.const

    if not active:
        return
    memory: dict[int, list[int]] = {}
    for k, op in enumerate(func.opcodes):
        where = f"{ns} opcode {k}"
        if isinstance(op, acir.AssertZero):
            if _expr(op.expr, val) != 0:
                raise Rejected(f"{where}: AssertZero fails")
        elif isinstance(op, acir.Range):
            if inp(op.input) >= 1 << op.bits:
                raise Rejected(f"{where}: RANGE({op.bits}) fails")
        elif isinstance(op, acir.Bitwise):
            lhs, rhs = inp(op.lhs), inp(op.rhs)
            if lhs >= 1 << op.bits or rhs >= 1 << op.bits:
                raise Rejected(f"{where}: {op.kind} input out of range")
            want = (lhs & rhs) if op.kind == "AND" else (lhs ^ rhs)
            if val(op.output) != want:
                raise Rejected(f"{where}: {op.kind} output wrong")
        elif isinstance(op, acir.BlackBox):
            for i, bits in op.implied:
                if inp(i) >= 1 << bits:
                    raise Rejected(f"{where}: {op.name} input out of its {bits}-bit range")
            if op.out_bits is not None and any(val(w) >= 1 << op.out_bits for w in op.outputs):
                raise Rejected(f"{where}: {op.name} output out of range")
            key = (op.name, tuple(inp(i) for i in op.inputs))
            outs = tuple(val(w) for w in op.outputs)
            prev = uf_table.setdefault(key, outs)
            if prev != outs:
                raise Rejected(f"{where}: {op.name} gives two different outputs for the same inputs")
        elif isinstance(op, acir.MemoryInit):
            memory[op.block] = [val(w) for w in op.init]
        elif isinstance(op, acir.MemoryOp):
            state = memory[op.block]
            idx = val(op.index)
            if idx >= len(state):
                raise Rejected(f"{where}: memory index out of bounds")
            if op.write:
                state[idx] = val(op.value)
            elif state[idx] != val(op.value):
                raise Rejected(f"{where}: memory read mismatch")
        elif isinstance(op, acir.BrilligCall):
            continue
        elif isinstance(op, acir.Call):
            continue  # links are checked by the caller of check_instance
    return


def verify(instances, values_by_ns: dict[str, dict[int, int]]) -> None:
    """Replay every instance. Raises Rejected on the first violated constraint."""
    uf_table: dict = {}
    active_by_ns: dict[str, bool] = {}
    for inst in instances:
        # The guard of an instance is decided by its parent's call predicate.
        active = active_by_ns.get(inst.ns, True)
        values = values_by_ns[inst.ns]
        check_instance(inst.func, values, active, inst.calls, uf_table, inst.ns)
        for call, callee in inst.calls:
            pred_val = _expr(call.predicate, lambda w: values[w])
            child_active = active and pred_val != 0
            active_by_ns[callee.ns] = child_active
            if child_active:
                cvals = values_by_ns[callee.ns]
                for i, w in enumerate(call.inputs):
                    if cvals.get(i) != values[w]:
                        raise Rejected(f"{callee.ns}: call input {i} mismatch")
                for out_w, ret_w in zip(call.outputs, callee.func.return_values):
                    if values[out_w] != cvals[ret_w]:
                        raise Rejected(f"{callee.ns}: call output mismatch")
