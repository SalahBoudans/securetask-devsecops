"""Regression: a fresh consumer reuses the producer's scan without resolving Maven again."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import sca


class ScaRunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.out = Path(self.directory.name)
        self.patch = patch.object(sca, 'OUT', self.out)
        self.patch.start()
        self.addCleanup(self.patch.stop)
        tree = {'children': [{'groupId': 'example', 'artifactId': 'library',
                             'version': '1', 'scope': 'compile'}]}
        (self.out / 'dependency-tree.json').write_text(json.dumps(tree))
        self.report = {'SchemaVersion': 2, 'Results': [{'Class': 'lang-pkgs', 'Type': 'pom',
                       'Packages': [{'Name': 'example:library', 'Version': '1'}]}]}
        self.path = self.out / 'trivy-fs.json'
        self.path.write_text(json.dumps(self.report))

    def test_consumer_validates_transferred_report_without_network_commands(self):
        original = self.path.read_bytes()
        with patch.object(sca, 'command') as command:
            sca.prepare_maven_report(reuse_report=True)
        command.assert_not_called()
        self.assertEqual(self.path.read_bytes(), original)

    def test_missing_transferred_report_still_blocks(self):
        self.path.unlink()
        with self.assertRaisesRegex(sca.ScaFailure, 'Maven report coverage'):
            sca.prepare_maven_report(reuse_report=True)

    def test_incomplete_transferred_report_still_blocks(self):
        self.report['Results'][0]['Packages'][0]['Name'] = 'example:other'
        self.path.write_text(json.dumps(self.report))
        with self.assertRaisesRegex(sca.ScaFailure, 'Maven report coverage'):
            sca.prepare_maven_report(reuse_report=True)

    def test_command_error_identifies_stage_and_code_without_tool_output(self):
        failure = subprocess.CalledProcessError(1, ['trivy'], stderr='private tool diagnostic')
        with patch.object(sca.subprocess, 'run', side_effect=failure):
            with self.assertRaises(sca.ScaFailure) as raised:
                sca.command(['trivy', 'fs'], self.out / 'maven.log')
        self.assertIn('maven: command exited 1', str(raised.exception))
        self.assertNotIn('private tool diagnostic', str(raised.exception))

    def test_rate_limit_has_safe_fixed_reason_without_url_or_payload(self):
        def failed_command(*args, **kwargs):
            kwargs['stdout'].write('429 Too Many Requests; private URL and payload')
            kwargs['stdout'].flush()
            raise subprocess.CalledProcessError(1, ['trivy'])
        with patch.object(sca.subprocess, 'run', side_effect=failed_command):
            with self.assertRaises(sca.ScaFailure) as raised:
                sca.command(['trivy', 'fs'], self.out / 'maven.log')
        self.assertIn('Maven repository rate limited (HTTP 429)', str(raised.exception))
        self.assertNotIn('private URL and payload', str(raised.exception))

    def test_command_timeout_is_blocking_and_stage_specific(self):
        with patch.object(sca.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['trivy'], 900)):
            with self.assertRaisesRegex(sca.ScaFailure, 'maven: command timeout'):
                sca.command(['trivy', 'fs'], self.out / 'maven.log')

    def test_cli_preserves_error_exit_code_and_safe_message(self):
        with patch('sys.argv', ['sca.py', '--maven-only']), \
                patch.object(sca, 'scan_maven', side_effect=sca.ScaFailure('maven: command exited 1')), \
                redirect_stdout(StringIO()) as output:
            self.assertEqual(sca.main(), 2)
        self.assertIn('G04 failed at maven: command exited 1', output.getvalue())


if __name__ == '__main__':
    unittest.main()
