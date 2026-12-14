"""Encode ACIR constraints into z3.

Field elements are z3 integers in [0, P). An AssertZero holds when its value is
0 modulo P. Brillig (unconstrained) outputs get fresh variables with no
constraint, because a malicious prover can put any value there. Black boxes
other than RANGE/AND/XOR become uninterpreted functions shared by both copies,
which models them as deterministic functions of their inputs.

Every product x*y gets its own variable m (the product reduced mod P). Integer
arithmetic does not know that P is prime, so we add the field facts it needs as
lemmas, each one true in any prime field:

* zero product:       m == 0  <=>  x == 0 or y == 0
* cancellation:       across the two copies, if x is the same and non-zero and
                      m is the same, then y is the same
* square roots:       across the two copies, x*x the same => x == x' or x == -x'
* boolean pattern:    c*(x*x - x) == 0  =>  x in {0, 1}

In "abstract" mode the definition m == x*y mod P is left out. The result is a
linear problem that over-approximates the circuit: if it has no solution, the
circuit is proved to have unique outputs. In "full" mode the definition is
kept, so a solution is a real counterexample (and is replayed independently).
"""

from __future__ import annotations

from dataclasses import dataclass, field

import z3

from . import acir
from .field import P, signed

MAX_CALL_DEPTH = 16


@dataclass
class Instance:
    """One instantiation of an ACIR function inside one copy of the witness."""

    ns: str
    func: acir.Function
    func_id: int = 0
    env: dict[int, z3.ArithRef] = field(default_factory=dict)
    guard: z3.BoolRef | bool = True
    calls: list[tuple[acir.Call, "Instance"]] = field(default_factory=list)
    products: dict[tuple[int, int], z3.ArithRef] = field(default_factory=dict)


class Encoder:
    def __init__(self, program: acir.Program, mode: str = "full"):
        assert mode in ("full", "abstract")
        self.program = program
        self.mode = mode
        self.constraints: list[z3.BoolRef] = []
        self._ufs: dict[tuple[str, int, int], z3.FuncDeclRef] = {}
        self.instances: list[Instance] = []
        self.uses_blackbox = False

    # ------------------------------------------------------------ helpers

    def _var(self, inst: Instance, w: int) -> z3.ArithRef:
        v = inst.env.get(w)
        if v is None:
            v = z3.Int(f"{inst.ns}.w{w}")
            inst.env[w] = v
            self.constraints.append(z3.And(v >= 0, v < P))
        return v

    def _prod(self, inst: Instance, a: int, b: int) -> z3.ArithRef:
        key = (min(a, b), max(a, b))
        m = inst.products.get(key)
        if m is not None:
            return m
        x, y = self._var(inst, key[0]), self._var(inst, key[1])
        m = z3.Int(f"{inst.ns}.m{key[0]}_{key[1]}")
        inst.products[key] = m
        self.constraints.append(z3.And(m >= 0, m < P))
        if self.mode == "full":
            self.constraints.append((x * y - m) % P == 0)
        # Zero-product property of a field (holds whatever the guard is,
        # because it is a fact about the values, not a circuit constraint).
        self.constraints.append((m == 0) == z3.Or(x == 0, y == 0))
        if key[0] == key[1]:
            self.constraints.append((m == 1) == z3.Or(x == 1, x == P - 1))
        return m

    def _expr(self, inst: Instance, e: acir.Expression):
        terms = []
        for c, a, b in e.mul:
            terms.append(signed(c) * self._prod(inst, a, b))
        for c, w in e.linear:
            terms.append(signed(c) * self._var(inst, w))
        terms.append(z3.IntVal(signed(e.const)))
        return z3.Sum(terms) if len(terms) > 1 else terms[0]

    def _input(self, inst: Instance, i: acir.FnInput):
        if i.witness is not None:
            return self._var(inst, i.witness)
        return z3.IntVal(i.const)

    def _guarded(self, guard, c):
        self.constraints.append(c if guard is True else z3.Implies(guard, c))

    def _uf(self, name: str, arity: int, j: int) -> z3.FuncDeclRef:
        key = (name, arity, j)
        f = self._ufs.get(key)
        if f is None:
            f = z3.Function(f"bb.{name}.{arity}.{j}", *([z3.IntSort()] * arity), z3.IntSort())
            self._ufs[key] = f
        return f

    def _predicate(self, inst: Instance, pred: acir.Expression):
        if pred.is_const():
            return pred.const != 0
        return self._expr(inst, pred) % P != 0

    @staticmethod
    def _boolean_target(e: acir.Expression):
        """Witness x if e is c*x*x - c*x (the 'x is a bit' pattern), else None."""
        if len(e.mul) != 1 or len(e.linear) != 1 or e.const != 0:
            return None
        c, a, b = e.mul[0]
        c2, w = e.linear[0]
        if a == b == w and (c + c2) % P == 0 and c % P != 0:
            return a
        return None

    # ------------------------------------------------------------ main

    def instantiate(self, tag: str, func_id: int = 0) -> Instance:
        inst = Instance(ns=tag, func=self.program.functions[func_id], func_id=func_id)
        self._encode(inst, depth=0)
        return inst

    def _encode(self, inst: Instance, depth: int) -> None:
        if depth > MAX_CALL_DEPTH:
            raise acir.UnsupportedArtifact("ACIR call depth limit reached (recursive calls?)")
        self.instances.append(inst)
        g = inst.guard
        memory: dict[int, list] = {}
        for k, op in enumerate(inst.func.opcodes):
            if isinstance(op, acir.AssertZero):
                self._guarded(g, self._expr(inst, op.expr) % P == 0)
                bit = self._boolean_target(op.expr)
                if bit is not None:
                    x = self._var(inst, bit)
                    self._guarded(g, z3.Or(x == 0, x == 1))
            elif isinstance(op, acir.Range):
                x = self._input(inst, op.input)
                self._guarded(g, x < (1 << op.bits))
            elif isinstance(op, acir.Bitwise):
                lhs, rhs = self._input(inst, op.lhs), self._input(inst, op.rhs)
                out = self._var(inst, op.output)
                bound = 1 << op.bits
                if op.bits == 0:
                    self._guarded(g, out == 0)
                    continue
                bl, br = z3.Int2BV(lhs, op.bits), z3.Int2BV(rhs, op.bits)
                res = (bl & br) if op.kind == "AND" else (bl ^ br)
                self._guarded(g, z3.And(lhs < bound, rhs < bound, out == z3.BV2Int(res)))
            elif isinstance(op, acir.BlackBox):
                self.uses_blackbox = True
                for i, bits in op.implied:
                    self._guarded(g, self._input(inst, i) < (1 << bits))
                args = [self._input(inst, i) for i in op.inputs]
                for j, w in enumerate(op.outputs):
                    f = self._uf(op.name, len(args), j)
                    out = self._var(inst, w)
                    self._guarded(g, out == (f(*args) % P if args else f() % P))
                    if op.out_bits is not None:
                        self._guarded(g, out < (1 << op.out_bits))
            elif isinstance(op, acir.MemoryInit):
                memory[op.block] = [self._var(inst, w) for w in op.init]
            elif isinstance(op, acir.MemoryOp):
                state = memory.get(op.block)
                if state is None:
                    raise acir.UnsupportedArtifact(f"memory block {op.block} used before init")
                idx = self._var(inst, op.index)
                val = self._var(inst, op.value)
                in_bounds = idx < len(state)
                if op.write:
                    self._guarded(g, in_bounds)
                    cond_g = g if g is not True else z3.BoolVal(True)
                    memory[op.block] = [
                        z3.If(z3.And(cond_g, idx == i), val, s) for i, s in enumerate(state)
                    ]
                else:
                    sel = state[-1]
                    for i in range(len(state) - 2, -1, -1):
                        sel = z3.If(idx == i, state[i], sel)
                    self._guarded(g, z3.And(in_bounds, val == sel))
            elif isinstance(op, acir.BrilligCall):
                # Outputs are free: the prover chooses them.
                for w in op.outputs:
                    self._var(inst, w)
            elif isinstance(op, acir.Call):
                callee_fn = self.program.functions[op.func]
                pred = self._predicate(inst, op.predicate)
                if pred is False:
                    for w in op.outputs:
                        self._var(inst, w)
                    continue
                if pred is True:
                    sub_g = g
                else:
                    sub_g = pred if g is True else z3.And(g, pred)
                callee = Instance(ns=f"{inst.ns}/c{k}", func=callee_fn, func_id=op.func, guard=sub_g)
                # ACVM puts the call inputs into callee witnesses 0..n-1.
                for i, w in enumerate(op.inputs):
                    callee.env[i] = self._var(inst, w)
                self._encode(callee, depth + 1)
                rets = callee_fn.return_values
                if len(rets) != len(op.outputs):
                    raise acir.UnsupportedArtifact("call output arity mismatch")
                for out_w, ret_w in zip(op.outputs, rets):
                    self._guarded(sub_g, self._var(inst, out_w) == self._var(callee, ret_w))
                inst.calls.append((op, callee))
            else:  # pragma: no cover - acir.load rejects unknown opcodes
                raise acir.UnsupportedArtifact(f"cannot encode {type(op).__name__}")
        f = inst.func
        for w in f.private_params + f.public_params + f.return_values:
            self._var(inst, w)

    # ------------------------------------------------------------ two copies

    def cross_lemmas(self, a: Instance, b: Instance) -> None:
        """Field facts that relate the two copies of the same instance."""
        by_ns_b = {i.ns: i for i in self.instances if i.ns.startswith(b.ns)}
        for ia in [i for i in self.instances if i.ns.startswith(a.ns)]:
            ib = by_ns_b.get(b.ns + ia.ns[len(a.ns):])
            if ib is None:
                continue
            for (x, y), ma in ia.products.items():
                mb = ib.products.get((x, y))
                if mb is None:
                    continue
                xa, ya, xb, yb = ia.env[x], ia.env[y], ib.env[x], ib.env[y]
                same_m = ma == mb
                if x == y:
                    self.constraints.append(z3.Implies(same_m, z3.Or(xa == xb, xa + xb == P)))
                    continue
                self.constraints.append(z3.Implies(z3.And(same_m, xa == xb, xa != 0), ya == yb))
                self.constraints.append(z3.Implies(z3.And(same_m, ya == yb, ya != 0), xa == xb))
                self.constraints.append(z3.Implies(z3.And(xa == xb, ya == yb), same_m))
