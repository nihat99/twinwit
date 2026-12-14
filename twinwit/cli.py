"""Command line: twinwit check <project dir | artifact.json> ..."""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, acir, report
from .check import NOT_UNIQUE, UNIQUE, Result, check_with_deadline


def _artifacts(target: Path, nargo: str, compile_first: bool) -> list[Path]:
    if target.is_file() and target.suffix == ".json":
        return [target]
    if not (target / "Nargo.toml").exists():
        raise SystemExit(f"{target}: not a Nargo project or artifact")
    if compile_first:
        exe = shutil.which(nargo) or nargo
        proc = subprocess.run([exe, "compile"], cwd=target, capture_output=True, text=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stdout + proc.stderr)
            raise SystemExit(f"{target}: nargo compile failed")
    found = sorted((target / "target").glob("*.json"))
    if not found:
        raise SystemExit(f"{target}: no artifact in target/ (run nargo compile)")
    return found


def _relative(path: str) -> str:
    """Show paths relative to the working directory when they are under it."""
    try:
        rel = os.path.relpath(os.path.realpath(path), os.path.realpath(os.getcwd()))
    except ValueError:
        return path
    return path if rel.startswith("..") else rel


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="twinwit", description=__doc__)
    ap.add_argument("--version", action="version", version=f"twinwit {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="check that circuit outputs are uniquely determined by inputs")
    c.add_argument("paths", nargs="+", type=Path)
    c.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    c.add_argument("--output", type=Path)
    c.add_argument("--timeout", type=int, default=30, help="solver timeout per circuit, seconds")
    c.add_argument("--nargo", default="nargo")
    c.add_argument("--no-compile", action="store_true", help="use existing target/*.json")
    args = ap.parse_args(argv)

    results: list[Result] = []
    for p in args.paths:
        for art in _artifacts(p, args.nargo, not args.no_compile):
            try:
                prog = acir.load(art)
            except acir.UnsupportedArtifact as e:
                results.append(Result(circuit=art.stem, status="UNKNOWN", detail=str(e)))
                continue
            r = check_with_deadline(prog, art.stem, args.timeout * 1000)
            for h in r.free_hints:
                if "path" in h:
                    h["path"] = _relative(h["path"])
            results.append(r)

    out = {"text": report.text, "json": report.as_json, "sarif": report.sarif}[args.format](results)
    if args.output:
        args.output.write_text(out)
    else:
        print(out)
    if any(r.status == NOT_UNIQUE for r in results):
        return 1
    if any(r.status not in (UNIQUE, NOT_UNIQUE, "NO_OUTPUTS") for r in results):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
