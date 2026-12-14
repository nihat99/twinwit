"""Run nargo's built-in soundness checks and twinwit on every Nargo project under a directory.

usage: python3 bench/run_bench.py <corpus dir> [--nargo PATH] [--timeout S] [--out results.json]
"""

import argparse
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from twinwit import acir  # noqa: E402
from twinwit.check import check_with_deadline  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("corpus", type=Path)
    ap.add_argument("--nargo", default="nargo")
    ap.add_argument("--timeout", type=int, default=60)
    ap.add_argument("--out", type=Path)
    args = ap.parse_args()

    rows = []
    for toml in sorted(args.corpus.rglob("Nargo.toml")):
        proj = toml.parent
        rel = str(proj.relative_to(args.corpus))
        t = time.time()
        p = subprocess.run([args.nargo, "compile", "--force"], cwd=proj, capture_output=True, text=True, timeout=600)
        log = p.stdout + p.stderr
        row = {"project": rel, "compiled": p.returncode == 0,
               "nargo_bugs": log.count("bug:"), "compile_s": round(time.time() - t, 2)}
        if p.returncode != 0:
            row["error"] = next((l for l in log.splitlines() if "error" in l.lower()), "")[:160]
            rows.append(row)
            print(f"{rel:80} COMPILE-ERROR", flush=True)
            continue
        arts = sorted((proj / "target").glob("*.json"))
        statuses = []
        for art in arts:
            try:
                r = check_with_deadline(acir.load(art), art.stem, args.timeout * 1000)
                statuses.append({"status": r.status, "seconds": round(r.seconds, 2), "detail": r.detail,
                                 "hints": [h.get("function") for h in r.free_hints],
                                 "blackbox": r.blackbox_modelled, "opcodes": r.opcodes})
            except acir.UnsupportedArtifact as e:
                statuses.append({"status": "UNKNOWN", "detail": str(e)})
        row["twinwit"] = statuses
        rows.append(row)
        s = ",".join(x["status"] for x in statuses)
        print(f"{rel:80} nargo_bugs={row['nargo_bugs']} twinwit={s}", flush=True)
        if args.out:
            args.out.write_text(json.dumps(rows, indent=2))
    if args.out:
        args.out.write_text(json.dumps(rows, indent=2))


if __name__ == "__main__":
    main()
