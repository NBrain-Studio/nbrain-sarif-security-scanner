import tempfile
import unittest
from pathlib import Path
from nbrain_sarif.scanner import render_sarif_210, scan_path


class TestSarifScanner(unittest.TestCase):
    def test_detects_bidi_and_float_tax_and_emits_valid_sarif(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "invoice.py"
            p.write_text("vat_total = float(invoice_vat)\n# \u202e hidden bidi\n", encoding="utf-8")
            hits = scan_path(Path(tmp))
            rule_ids = {h["ruleId"] for h in hits}
            self.assertIn("NBRAIN001", rule_ids)
            self.assertIn("NBRAIN002", rule_ids)
            sarif = render_sarif_210(hits)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 2)
            self.assertIn("primaryLocationLineHash", sarif["runs"][0]["results"][0]["partialFingerprints"])


if __name__ == "__main__":
    unittest.main()
