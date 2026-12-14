"""The uniqueness check: can the same inputs lead to different outputs?"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import z3

from . import acir, evaluate, propagate
from .encode import Encoder
from .field import fmt
from .names import opcode_location, witness_names

UNIQUE = "UNIQUE"
NOT_UNIQUE = "NOT_UNIQUE"
UNKNOWN = "UNKNOWN"
NO_OUTPUTS = "NO_OUTPUTS"


@dataclass
class Result:
    circuit: str
    status: str
    noir_version: str = "?"
    detail: str = ""
    seconds: float = 0.0
    opcodes: int = 0
    witnesses: int = 0
    blackbox_modelled: bool = False
    verified: bool = False
    inputs: dict[str, str] = field(default_factory=dict)
    outputs: list[dict] = field(default_factory=list)
    free_hints: list[dict] = field(default_factory=list)

    def to_json(self) -> dict:
        return dict(self.__dict__)


def _differing_hints(program: acir.Program, enc, values_by_ns) -> list[dict]:
    """Brillig calls whose outputs differ between copy a and copy b."""
    hints, seen = [], set()
    for inst in enc.instances:
        if not inst.ns.startswith("a"):
            continue
        other = values_by_ns.get("b" + inst.ns[1:])
        mine = values_by_ns[inst.ns]
        if other is None:
            continue
        for k, op in enumerate(inst.func.opcodes):
            if not isinstance(op, acir.BrilligCall):
                continue
            if all(mine.get(w) == other.get(w) for w in op.outputs):
                continue
            key = (inst.func_id, k)
            if key in seen:
                continue
            seen.add(key)
            name = program.brillig_names[op.func] if op.func < len(program.brillig_names) else f"brillig#{op.func}"
            hint = {"function": name, "acir_function": inst.func.name, "opcode": k}
            loc = opcode_location(program, inst.func_id, k)
            if loc:
                hint.update(path=loc[0], line=loc[1], column=loc[2], code=loc[3])
            hints.append(hint)
    return hints


def check_program(program: acir.Program, name: str, timeout_ms: int = 30_000) -> Result:
    t0 = time.time()
    main = program.functions[0]
    res = Result(
        circuit=name,
        status=UNKNOWN,
        noir_version=program.noir_version,
        opcodes=sum(len(f.opcodes) for f in program.functions),
        witnesses=main.max_witness() + 1,
    )
    if not main.return_values:
        res.status = NO_OUTPUTS
        res.detail = "main returns nothing, so there is no output to compare"
        res.seconds = time.time() - t0
        return res

    inputs = sorted(set(main.private_params + main.public_params))

    # 0. Uniqueness propagation: often a proof on its own, and it simplifies the SMT queries.
    known = propagate.determined(program)
    if set(main.return_values) <= known:
        res.status = UNIQUE
        res.verified = True
        res.detail = "proved: every output follows from the inputs by propagation"
        res.seconds = time.time() - t0
        return res

    def build(mode: str):
        enc = Encoder(program, mode)
        a = enc.instantiate("a")
        b = enc.instantiate("b")
        enc.cross_lemmas(a, b)
        solver = z3.Solver()
        solver.add(*enc.constraints)
        for w in sorted(known):
            if w in a.env and w in b.env:
                solver.add(a.env[w] == b.env[w])
        solver.add(z3.Or([a.env[r] != b.env[r] for r in main.return_values]))
        return enc, a, b, solver

    try:
        # 1. Linear over-approximation with field lemmas: a quick proof of uniqueness.
        enc, a, b, solver = build("abstract")
        solver.set(timeout=max(1000, timeout_ms // 3))
        if solver.check() == z3.unsat:
            res.status = UNIQUE
            res.verified = True
            res.blackbox_modelled = enc.uses_blackbox
            res.detail = "proved: for every input, all constraints force a single output"
            res.seconds = time.time() - t0
            return res
        # 2. Exact encoding: a solution is a real pair of witnesses.
        enc, a, b, solver = build("full")
    except acir.UnsupportedArtifact as e:
        res.detail = str(e)
        res.seconds = time.time() - t0
        return res
    res.blackbox_modelled = enc.uses_blackbox
    remaining = max(1000, timeout_ms - int((time.time() - t0) * 1000))
    solver.set(timeout=remaining)

    verdict = solver.check()
    res.seconds = time.time() - t0
    if verdict == z3.unsat:
        res.status = UNIQUE
        res.verified = True
        res.detail = "proved: for every input, all constraints force a single output"
        return res
    if verdict == z3.unknown:
        res.detail = f"solver gave up: {solver.reason_unknown()}"
        return res

    model = solver.model()
    values_by_ns: dict[str, dict[int, int]] = {}
    for inst in enc.instances:
        values_by_ns[inst.ns] = {
            w: model.eval(v, model_completion=True).as_long() for w, v in inst.env.items()
        }
    try:
        evaluate.verify(enc.instances, values_by_ns)
    except evaluate.Rejected as e:
        res.detail = f"solver model did not survive replay ({e}); please report this circuit"
        return res

    names = witness_names(program)
    va, vb = values_by_ns["a"], values_by_ns["b"]
    res.status = NOT_UNIQUE
    res.verified = True
    res.detail = (
        "two witnesses satisfy every constraint with the same inputs but different outputs"
        + (" (black boxes such as hashes were modelled as deterministic functions)" if enc.uses_blackbox else "")
    )
    res.inputs = {names.get(w, f"w{w}"): fmt(va[w]) for w in inputs}
    for r in main.return_values:
        res.outputs.append({"name": names.get(r, f"w{r}"), "a": fmt(va[r]), "b": fmt(vb[r]), "differs": va[r] != vb[r]})

    res.free_hints = _differing_hints(program, enc, values_by_ns)
    return res


def _worker(conn, program, name, timeout_ms):
    try:
        conn.send(check_program(program, name, timeout_ms))
    except Exception as e:  # report, never hang the parent
        conn.send(Result(circuit=name, status=UNKNOWN, detail=f"internal error: {e!r}"))
    finally:
        conn.close()


def check_with_deadline(program: acir.Program, name: str, timeout_ms: int = 30_000) -> Result:
    """check_program in a child process that is killed if z3 ignores its own timeout."""
    import multiprocessing as mp

    ctx = mp.get_context("fork")
    parent, child = ctx.Pipe(duplex=False)
    t0 = time.time()
    proc = ctx.Process(target=_worker, args=(child, program, name, timeout_ms), daemon=True)
    proc.start()
    child.close()
    grace = timeout_ms / 1000 + 15
    res = parent.recv() if parent.poll(grace) else None
    if proc.is_alive():
        proc.kill()
    proc.join()
    if res is None:
        main = program.functions[0]
        res = Result(circuit=name, status=UNKNOWN, noir_version=program.noir_version,
                     detail="solver gave up: hard deadline",
                     opcodes=sum(len(f.opcodes) for f in program.functions),
                     witnesses=main.max_witness() + 1)
        res.seconds = time.time() - t0
    return res
