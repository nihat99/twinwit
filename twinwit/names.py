"""Human-readable names for witnesses (from the ABI) and source locations (from debug symbols)."""

from __future__ import annotations

from . import acir


def _flatten(typ: dict, prefix: str) -> list[str]:
    kind = typ.get("kind")
    if kind in ("field", "integer", "boolean"):
        return [prefix]
    if kind == "array":
        out = []
        for i in range(typ["length"]):
            out.extend(_flatten(typ["type"], f"{prefix}[{i}]"))
        return out
    if kind == "string":
        return [f"{prefix}[{i}]" for i in range(typ["length"])]
    if kind == "struct":
        out = []
        for f in typ["fields"]:
            out.extend(_flatten(f["type"], f"{prefix}.{f['name']}"))
        return out
    if kind == "tuple":
        out = []
        for i, t in enumerate(typ["fields"]):
            out.extend(_flatten(t, f"{prefix}.{i}"))
        return out
    return [prefix]


def witness_names(program: acir.Program) -> dict[int, str]:
    """Names for main's parameter and return witnesses."""
    names: dict[int, str] = {}
    main = program.functions[0]
    flat: list[str] = []
    for p in program.abi.get("parameters", []):
        flat.extend(_flatten(p["type"], p["name"]))
    params = sorted(main.private_params + main.public_params)
    if len(flat) == len(params):
        for w, n in zip(params, flat):
            names[w] = n
    rt = program.abi.get("return_type")
    if rt:
        rflat = _flatten(rt["abi_type"], "return")
        if len(rflat) == len(main.return_values):
            for w, n in zip(main.return_values, rflat):
                names.setdefault(w, n)
    return names


def opcode_location(program: acir.Program, func_index: int, opcode_index: int):
    """(path, line, column, source line text) of an ACIR opcode, or None."""
    dbg = program.debug
    if not dbg:
        return None
    infos = dbg.get("debug_infos", [])
    if func_index >= len(infos):
        return None
    info = infos[func_index]
    loc_id = info.get("acir_locations", {}).get(str(opcode_index))
    if loc_id is None:
        return None
    nodes = info.get("location_tree", {}).get("locations", [])
    if loc_id >= len(nodes):
        return None
    value = nodes[loc_id]["value"]
    fmeta = program.file_map.get(str(value["file"]))
    if not fmeta:
        return None
    src = fmeta.get("source", "")
    start = value["span"]["start"]
    line = src.count("\n", 0, start) + 1
    col = start - (src.rfind("\n", 0, start) + 1) + 1
    text = src.splitlines()[line - 1].strip() if src else ""
    return fmeta.get("path", "?"), line, col, text
