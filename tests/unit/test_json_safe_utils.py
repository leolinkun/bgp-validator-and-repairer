from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

from pybatfish.datamodel.primitives import FileLines
from pydantic import BaseModel

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from bgp_validator.utils import assert_json_safe, to_json_safe


class DemoModel(BaseModel):
    value: int


class UnknownObject:
    def __repr__(self) -> str:
        return "<unknown-object>"


class JsonSafeUtilsTests(unittest.TestCase):
    def test_to_json_safe_handles_pydantic_and_filelines(self):
        payload = {
            "model": DemoModel(value=7),
            "lines": FileLines(filename="configs/R1.cfg", lines=[3, 8]),
        }
        safe = to_json_safe(payload)
        self.assertEqual(safe["model"]["value"], 7)
        self.assertEqual(safe["lines"]["_type"], "FileLines")
        self.assertEqual(safe["lines"]["filename"], "configs/R1.cfg")
        self.assertEqual(safe["lines"]["lines"], [3, 8])
        json.dumps(safe, ensure_ascii=False)

    def test_to_json_safe_handles_unknown_object(self):
        safe = to_json_safe({"obj": UnknownObject()})
        self.assertEqual(safe["obj"]["_type"], "UnknownObject")
        self.assertIn("_repr", safe["obj"])
        json.dumps(safe, ensure_ascii=False)

    def test_assert_json_safe_rejects_non_safe_payload(self):
        with self.assertRaises(TypeError):
            assert_json_safe({"obj": UnknownObject()}, "payload")


if __name__ == "__main__":
    unittest.main()
