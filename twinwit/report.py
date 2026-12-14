"""Text, JSON and SARIF output."""

from __future__ import annotations

import json

from . import __version__
from .check import NOT_UNIQUE, UNIQUE, Result

RULE_ID = "TWW001"
RULE = {
    "id": RULE_ID,
    "name": "NonUniqueOutput",
    "shortDescription": {"text": "Circuit output is not uniquely determined by its inputs"},
    "fullDescription": {
        "text": "Two different witnesses satisfy every ACIR constraint for the same inputs but give "
        "different return values. A malicious prover can choose the output, which usually means an "
        "unconstrained (Brillig) hint is checked too weakly."
    },
    "defaultConfiguration": {"level": "error"},
    "helpUri": "https://noir-lang.org/docs/noir/concepts/unconstrained",
}


def text(results: list[Result]) -> str:
    lines = []
    for r in results:
        head = f"{r.circuit}: {r.status}"
        lines.append(head)
        lines.append(f"  {r.detail}" if r.detail else "")
        lines.append(f"  opcodes={r.opcodes} witnesses={r.witnesses} time={r.seconds:.2f}s noir={r.noir_version}")
        if r.status == NOT_UNIQUE:
            lines.append("  same inputs:")
            for k, v in r.inputs.items():
                lines.append(f"    {k} = {v}")
            lines.append("  outputs (witness A vs witness B):")
            for o in r.outputs:
                mark = "  <-- differs" if o["differs"] else ""
                lines.append(f"    {o['name']}: {o['a']} vs {o['b']}{mark}")
            if r.free_hints:
                lines.append("  unconstrained hints whose values differ between the two witnesses:")
                for h in r.free_hints:
                    where = f"{h.get('path', '?')}:{h.get('line', '?')}:{h.get('column', '?')}"
                    lines.append(f"    {h['function']} at {where}  {h.get('code', '')}")
        lines.append("")
    return "\n".join(l for l in lines if l is not None)


def as_json(results: list[Result]) -> str:
    return json.dumps({"tool": "twinwit", "version": __version__, "results": [r.to_json() for r in results]}, indent=2)


def sarif(results: list[Result]) -> str:
    sres = []
    for r in results:
        if r.status != NOT_UNIQUE:
            continue
        outs = ", ".join(f"{o['name']}: {o['a']} vs {o['b']}" for o in r.outputs if o["differs"])
        msg = f"{r.circuit}: output not unique for the same inputs ({outs})."
        locs = []
        for h in r.free_hints:
            if "path" in h:
                locs.append(
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": h["path"]},
                            "region": {"startLine": h["line"], "startColumn": h["column"]},
                        },
                        "message": {"text": f"hint {h['function']} is not pinned down"},
                    }
                )
        entry = {"ruleId": RULE_ID, "level": "error", "message": {"text": msg}}
        if locs:
            entry["locations"] = locs[:1]
            entry["relatedLocations"] = locs[1:]
        sres.append(entry)
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "twinwit", "version": __version__, "rules": [RULE]}},
                "results": sres,
            }
        ],
    }
    return json.dumps(doc, indent=2)
