"""Read a nargo compile artifact (target/<name>.json) into a small ACIR model.

The bytecode is base64 -> gzip -> a one-byte format marker -> msgpack in the
"compact" layout, where every Rust struct is a positional array and every enum
is a one-key map. The layout below follows acvm-repo/acir in Noir v1.0.0-rc.7.
"""

from __future__ import annotations

import base64
import gzip
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import msgpack

from .field import from_bytes

SUPPORTED_FORMAT_MARKERS = {3}


class UnsupportedArtifact(Exception):
    pass


# ---------------------------------------------------------------- model


@dataclass
class Expression:
    """sum(c * a * b) + sum(c * w) + q == value of the expression."""

    mul: list[tuple[int, int, int]]
    linear: list[tuple[int, int]]
    const: int

    def witnesses(self) -> set[int]:
        out = {w for _, w in self.linear}
        for _, a, b in self.mul:
            out.update((a, b))
        return out

    def is_const(self) -> bool:
        return not self.mul and not self.linear


@dataclass
class FnInput:
    """A black-box input: a witness or a constant."""

    witness: int | None = None
    const: int | None = None


@dataclass
class AssertZero:
    expr: Expression


@dataclass
class Range:
    input: FnInput
    bits: int


@dataclass
class Bitwise:
    kind: str  # "AND" | "XOR"
    lhs: FnInput
    rhs: FnInput
    bits: int
    output: int


@dataclass
class BlackBox:
    """Any other black box: treated as a deterministic (uninterpreted) function.

    `implied` lists range constraints that the backend enforces on inputs, and
    `out_bits` bounds every output. The compiler relies on both and removes
    explicit RANGE opcodes that they make redundant.
    """

    name: str
    inputs: list[FnInput]
    outputs: list[int]
    implied: list[tuple[FnInput, int]] = field(default_factory=list)
    out_bits: int | None = None


@dataclass
class MemoryInit:
    block: int
    init: list[int]


@dataclass
class MemoryOp:
    block: int
    write: bool
    index: int
    value: int


@dataclass
class BrilligCall:
    func: int
    outputs: list[int]
    predicate: Expression


@dataclass
class Call:
    func: int
    inputs: list[int]
    outputs: list[int]
    predicate: Expression


@dataclass
class Function:
    name: str
    opcodes: list[Any]
    private_params: list[int]
    public_params: list[int]
    return_values: list[int]

    def max_witness(self) -> int:
        m = -1
        for w in self.private_params + self.public_params + self.return_values:
            m = max(m, w)
        for op in self.opcodes:
            for w in defined_or_used(op):
                m = max(m, w)
        return m


@dataclass
class Program:
    functions: list[Function]
    brillig_names: list[str]
    abi: dict
    noir_version: str
    debug: dict | None = None
    file_map: dict = field(default_factory=dict)
    path: str = ""


def defined_or_used(op) -> set[int]:
    if isinstance(op, AssertZero):
        return op.expr.witnesses()
    if isinstance(op, Range):
        return {op.input.witness} if op.input.witness is not None else set()
    if isinstance(op, Bitwise):
        s = {op.output}
        for i in (op.lhs, op.rhs):
            if i.witness is not None:
                s.add(i.witness)
        return s
    if isinstance(op, BlackBox):
        s = set(op.outputs)
        s.update(i.witness for i in op.inputs if i.witness is not None)
        s.update(i.witness for i, _ in op.implied if i.witness is not None)
        return s
    if isinstance(op, MemoryInit):
        return set(op.init)
    if isinstance(op, MemoryOp):
        return {op.index, op.value}
    if isinstance(op, BrilligCall):
        return set(op.outputs) | op.predicate.witnesses()
    if isinstance(op, Call):
        return set(op.inputs) | set(op.outputs) | op.predicate.witnesses()
    return set()


# ---------------------------------------------------------------- decoding


def _expr(raw) -> Expression:
    mul, lin, q = raw
    return Expression(
        mul=[(from_bytes(c), int(a), int(b)) for c, a, b in mul],
        linear=[(from_bytes(c), int(w)) for c, w in lin],
        const=from_bytes(q),
    )


def _fn_input(raw) -> FnInput:
    (kind, val), = raw.items()
    if kind == "Witness":
        return FnInput(witness=int(val))
    if kind == "Constant":
        return FnInput(const=from_bytes(val))
    raise UnsupportedArtifact(f"unknown function input {kind}")


def _flatten_inputs(raw) -> list[FnInput]:
    """Collect every FunctionInput inside a (possibly nested) list."""
    out: list[FnInput] = []
    if isinstance(raw, dict) and len(raw) == 1 and next(iter(raw)) in ("Witness", "Constant"):
        return [_fn_input(raw)]
    if isinstance(raw, (list, tuple)):
        for item in raw:
            out.extend(_flatten_inputs(item))
    return out


def _witness_list(raw) -> list[int]:
    if isinstance(raw, int):
        return [raw]
    if isinstance(raw, (list, tuple)):
        out: list[int] = []
        for item in raw:
            out.extend(_witness_list(item))
        return out
    raise UnsupportedArtifact(f"unexpected output shape {raw!r}")


# Black boxes with no output witness. Their inputs are only constrained.
_NO_OUTPUT = {"RANGE", "RecursiveAggregation"}

# Black boxes over bytes or machine words: (input bits, output bits).
_BYTE_IO = {
    "AES128Encrypt": (8, 8),
    "Blake2s": (8, 8),
    "Blake3": (8, 8),
    "EcdsaSecp256k1": (8, 1),
    "EcdsaSecp256r1": (8, 1),
    "Keccakf1600": (64, 64),
    "Sha256Compression": (32, 32),
}


def _blackbox(raw):
    (name, fields), = raw.items()
    if name == "RANGE":
        return Range(_fn_input(fields[0]), int(fields[1]))
    if name in ("AND", "XOR"):
        return Bitwise(name, _fn_input(fields[0]), _fn_input(fields[1]), int(fields[2]), int(fields[3]))
    if name in _NO_OUTPUT:
        # Recursive aggregation: the inputs are checked by the backend; we keep
        # them as an output-less black box so that nothing is left out.
        return BlackBox(name, _flatten_inputs(fields), [])
    # Every other black box keeps its output witnesses in the last field.
    *ins, outs = fields
    bb = BlackBox(name, _flatten_inputs(ins), _witness_list(outs))
    if name == "MultiScalarMul":
        # Scalars are (lo, hi) limbs; the solver rejects limbs >= 2^128.
        bb.implied = [(i, 128) for i in _flatten_inputs(fields[1])]
    elif name in _BYTE_IO:
        in_bits, out_bits = _BYTE_IO[name]
        # Predicates (ECDSA) are boolean, so an 8-bit bound holds for them too.
        bb.implied = [(i, in_bits) for i in bb.inputs]
        bb.out_bits = out_bits
    return bb


def _opcode(raw):
    (kind, body), = raw.items()
    if kind == "AssertZero":
        return AssertZero(_expr(body))
    if kind == "BlackBoxFuncCall":
        return _blackbox(body)
    if kind == "MemoryInit":
        return MemoryInit(int(body[0]), [int(w) for w in body[1]])
    if kind == "MemoryOp":
        block, (write, index, value) = body
        return MemoryOp(int(block), bool(write), int(index), int(value))
    if kind == "BrilligCall":
        func, _inputs, outputs, predicate = body
        outs: list[int] = []
        for o in outputs:
            (okind, oval), = o.items()
            outs.extend(_witness_list(oval))
        return BrilligCall(int(func), outs, _expr(predicate))
    if kind == "Call":
        func, inputs, outputs, predicate = body
        return Call(int(func), [int(w) for w in inputs], [int(w) for w in outputs], _expr(predicate))
    raise UnsupportedArtifact(f"unsupported opcode {kind}")


def _function(raw) -> Function:
    name, opcodes, priv, pub, ret = raw[:5]
    return Function(
        name=name,
        opcodes=[_opcode(o) for o in opcodes],
        private_params=sorted(int(w) for w in priv),
        public_params=sorted(int(w) for w in pub),
        return_values=sorted(int(w) for w in ret),
    )


def decode_bytecode(b64: str):
    data = gzip.decompress(base64.b64decode(b64))
    marker, payload = data[0], data[1:]
    if marker not in SUPPORTED_FORMAT_MARKERS:
        raise UnsupportedArtifact(
            f"bytecode format marker {marker} is not supported (twinwit reads nargo 1.0.0-rc.7 artifacts)"
        )
    return msgpack.unpackb(payload, raw=False, strict_map_key=False)


def _debug(b64: str | None):
    if not b64:
        return None
    import zlib

    raw = base64.b64decode(b64)
    try:
        raw = zlib.decompress(raw, -15)
    except zlib.error:
        try:
            raw = gzip.decompress(raw)
        except OSError:
            return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


def load(path: str | Path) -> Program:
    path = Path(path)
    art = json.loads(path.read_text())
    if "bytecode" not in art or "abi" not in art:
        raise UnsupportedArtifact(f"{path} is not a nargo program artifact (contracts are not supported yet)")
    prog = decode_bytecode(art["bytecode"])
    funcs, brillig = prog[0], prog[1]
    return Program(
        functions=[_function(f) for f in funcs],
        brillig_names=[b[0] for b in brillig],
        abi=art["abi"],
        noir_version=art.get("noir_version", "?"),
        debug=_debug(art.get("debug_symbols")),
        file_map=art.get("file_map", {}),
        path=str(path),
    )
