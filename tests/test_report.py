import json
import unittest

from twinwit import report
from twinwit.check import Result


class Sarif(unittest.TestCase):
    def test_sarif_has_finding_with_location(self):
        r = Result(circuit="c", status="NOT_UNIQUE")
        r.outputs = [{"name": "return", "a": "0", "b": "1", "differs": True}]
        r.free_hints = [{"function": "h", "path": "src/main.nr", "line": 3, "column": 5, "code": "x"}]
        doc = json.loads(report.sarif([r, Result(circuit="d", status="UNIQUE")]))
        self.assertEqual(doc["version"], "2.1.0")
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        loc = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(loc["artifactLocation"]["uri"], "src/main.nr")
        self.assertEqual(loc["region"]["startLine"], 3)


if __name__ == "__main__":
    unittest.main()
