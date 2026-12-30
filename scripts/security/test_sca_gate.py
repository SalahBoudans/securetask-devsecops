"""Synthetic gate records only; no vulnerable dependency is introduced."""
import unittest
from sca_gate import decide, packages


def report(severity=None, fixed=''):
    findings = [] if severity is None else [{
        'VulnerabilityID': 'TEST-ADVISORY', 'PkgName': 'test:component',
        'InstalledVersion': '1', 'FixedVersion': fixed, 'Severity': severity}]
    return {'SchemaVersion': 2, 'Results': [{'Type': 'jar', 'Class': 'lang-pkgs',
            'Packages': [{'Name': 'test:component', 'Version': '1'}], 'Vulnerabilities': findings}]}


class ScaGateTests(unittest.TestCase):
    def test_detected_components_without_vulnerabilities_pass(self):
        self.assertTrue(packages(report(), 'jar'))
        self.assertEqual(decide([report()])['status'], 'pass')

    def test_fixable_critical_blocks(self):
        result = decide([report('CRITICAL', '2')])
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['critical_fixable'], 1)

    def test_unfixed_critical_needs_explicit_decision(self):
        self.assertEqual(decide([report('CRITICAL')])['status'], 'risk-decision-required')

    def test_high_is_reported_without_becoming_critical(self):
        result = decide([report('HIGH', '2')])
        self.assertEqual(result['status'], 'pass')
        self.assertEqual(result['severity_counts']['HIGH'], 1)

    def test_empty_scan_fails_closed(self):
        for data in ({}, {'SchemaVersion': 2, 'Results': []},
                     {'SchemaVersion': 2, 'Results': [{'Type': 'jar', 'Class': 'lang-pkgs'}]}):
            with self.assertRaises(ValueError):
                packages(data, 'jar')

    def test_wrong_ecosystem_fails_closed(self):
        with self.assertRaises(ValueError):
            packages(report(), 'pom')

    def test_malformed_finding_fails_closed(self):
        data = report('CRITICAL')
        del data['Results'][0]['Vulnerabilities'][0]['InstalledVersion']
        with self.assertRaises(ValueError):
            decide([data])

    def test_deduplicates_same_finding_across_reports(self):
        data = report('CRITICAL', '2')
        self.assertEqual(decide([data, data])['unique_component_vulnerabilities'], 1)

    def test_different_severity_never_weakens_decision(self):
        result = decide([report('CRITICAL', '2'), report('LOW')])
        self.assertEqual(result['status'], 'blocked')
        self.assertEqual(result['severity_counts']['CRITICAL'], 1)


if __name__ == '__main__':
    unittest.main()
