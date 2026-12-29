"""Tests of report boundaries and gate decisions; no injected vulnerability or secret."""
import copy
import unittest

from scan import gate_status, validate_report


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.report = {"tool": "secret-scan", "version": "8.30.1", "status": "pass",
                       "scans": {scope: {"exit_code": 0, "findings": 0, "errors": 0,
                                         "scanned": None, "rules": {}}
                                 for scope in ("files", "history")}}

    def test_accepts_only_public_schema(self):
        validate_report(self.report, "secret-scan")

    def test_rejects_raw_fields_at_each_boundary(self):
        for container in (self.report, self.report["scans"]["files"]):
            container["Match"] = "text must not be published"
            with self.assertRaises(ValueError):
                validate_report(self.report, "secret-scan")
            del container["Match"]

    def test_rejects_uncontrolled_strings_in_counters(self):
        self.report["scans"]["history"]["findings"] = "not a number"
        with self.assertRaises(ValueError):
            validate_report(self.report, "secret-scan")

    def test_finding_in_either_scope_blocks(self):
        for scope in ("files", "history"):
            report = copy.deepcopy(self.report)
            report["scans"][scope]["findings"] = 1
            self.assertEqual(gate_status(report["scans"]), "findings")
            with self.assertRaises(ValueError):
                validate_report(report, "secret-scan")  # Cannot claim pass.

    def test_nonzero_detection_code_blocks_even_without_findings(self):
        self.report["scans"]["files"]["exit_code"] = 1
        self.assertEqual(gate_status(self.report["scans"]), "findings")

    def test_tool_error_blocks(self):
        for code in (2, 3, 127):
            self.report["scans"]["files"]["exit_code"] = code
            self.assertEqual(gate_status(self.report["scans"]), "error")

    def test_parse_errors_block(self):
        self.report["scans"]["history"]["errors"] = 1
        self.assertEqual(gate_status(self.report["scans"]), "error")

    def test_rejects_uncontrolled_rule_names(self):
        self.report["scans"]["files"]["rules"] = {"unreviewed": 1}
        with self.assertRaises(ValueError):
            validate_report(self.report, "secret-scan")


if __name__ == "__main__":
    unittest.main()
