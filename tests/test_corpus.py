"""Every circuit named *_vuln must be NOT_UNIQUE and every *_safe must be UNIQUE."""

import os
import shutil
import subprocess
import unittest
from pathlib import Path

from twinwit import acir, evaluate, propagate
from twinwit.check import NOT_UNIQUE, UNIQUE, check_program
from twinwit.encode import Encoder

CIRCUITS = Path(__file__).parent / "circuits"
NARGO = os.environ.get("NARGO", shutil.which("nargo") or "nargo")


def artifact(name: str) -> Path:
    d = CIRCUITS / name
    art = d / "target" / f"{name}.json"
    if not art.exists():
        subprocess.run([NARGO, "compile"], cwd=d, check=True, capture_output=True)
    return art


class Corpus(unittest.TestCase):
    def test_expected_verdicts(self):
        names = sorted(p.name for p in CIRCUITS.iterdir() if (p / "Nargo.toml").exists())
        self.assertGreaterEqual(len(names), 10)
        for name in names:
            want = NOT_UNIQUE if name.endswith("_vuln") else UNIQUE
            with self.subTest(circuit=name):
                res = check_program(acir.load(artifact(name)), name, timeout_ms=60_000)
                self.assertEqual(res.status, want, res.detail)
                if want == NOT_UNIQUE:
                    self.assertTrue(res.verified)
                    self.assertTrue(any(o["differs"] for o in res.outputs))
                    self.assertTrue(res.free_hints, "should point at the weak hint")


class Replay(unittest.TestCase):
    def test_replay_rejects_a_broken_witness(self):
        prog = acir.load(artifact("div_safe"))
        enc = Encoder(prog)
        a = enc.instantiate("a")
        # n = 7, d = 2 -> q = 3, r = 1; then break r.
        import z3

        s = z3.Solver()
        s.add(*enc.constraints)
        s.add(a.env[0] == 7, a.env[1] == 2)
        self.assertEqual(s.check(), z3.sat)
        m = s.model()
        values = {inst.ns: {w: m.eval(v, True).as_long() for w, v in inst.env.items()} for inst in enc.instances}
        evaluate.verify(enc.instances, values)  # the honest witness passes
        self.assertEqual(values["a"][2], 3)
        values["a"][2] = 4
        with self.assertRaises(evaluate.Rejected):
            evaluate.verify(enc.instances, values)


class Propagation(unittest.TestCase):
    def test_never_marks_a_free_hint_as_determined(self):
        # In every *_vuln circuit some output is not determined, so propagation must not claim it.
        for d in sorted(CIRCUITS.iterdir()):
            if d.name.endswith("_vuln") and (d / "Nargo.toml").exists():
                with self.subTest(circuit=d.name):
                    prog = acir.load(artifact(d.name))
                    known = propagate.determined(prog)
                    self.assertFalse(set(prog.functions[0].return_values) <= known)

    def test_proves_simple_circuits_without_a_solver(self):
        for name in ("bitwise_safe", "blake3_safe", "fold_safe"):
            with self.subTest(circuit=name):
                prog = acir.load(artifact(name))
                self.assertTrue(set(prog.functions[0].return_values) <= propagate.determined(prog))


if __name__ == "__main__":
    unittest.main()
