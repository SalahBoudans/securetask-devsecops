"""Container report validation uses synthetic metadata, without Docker or tool downloads."""
import copy
import unittest
from unittest.mock import patch
from container_security import image_summary, image_metadata, wait_for_api


class ContainerReportTests(unittest.TestCase):
    def setUp(self):
        self.report = {'SchemaVersion': 2, 'Metadata': {'OS': {'Family': 'alpine'}}, 'Results': [
            {'Class': 'os-pkgs', 'Type': 'alpine', 'Packages': [{'Name': 'musl', 'Version': '1'}]},
            {'Class': 'lang-pkgs', 'Type': 'jar', 'Packages': [
                {'Name': 'example:library', 'Version': '1', 'FilePath': 'app/app.jar/BOOT-INF/lib/library-1.jar'}]}]}
        self.archives = ['BOOT-INF/lib/library-1.jar']

    def test_initial_docker_image_can_omit_default_root_user(self):
        # Docker 29 omits Config.User when the Dockerfile does not set USER.
        info = {'Id': 'image-id', 'Size': 100, 'Config': {'Entrypoint': ['java', '-jar', '/app/app.jar']}}
        result = image_metadata(info, 0, hardened=False)
        self.assertEqual(result['uid'], 0)
        self.assertEqual(result['configured_user'], '')

    def test_hardened_image_must_not_rely_on_default_user(self):
        info = {'Id': 'image-id', 'Size': 100, 'Config': {'Entrypoint': ['java', '-jar', '/app/app.jar']}}
        with self.assertRaises(ValueError):
            image_metadata(info, 0, hardened=True)

    def test_both_ecosystems_and_embedded_archive_are_required(self):
        result = image_summary(self.report, self.archives)
        self.assertEqual(result['os_packages'], 1)
        self.assertEqual(result['java_packages'], 1)
        self.assertEqual(result['g04']['status'], 'pass')

    def test_missing_os_cannot_be_treated_as_zero_vulnerabilities(self):
        del self.report['Results'][0]
        with self.assertRaises(ValueError):
            image_summary(self.report, self.archives)

    def test_empty_os_package_identity_blocks(self):
        self.report['Results'][0]['Packages'][0]['Version'] = ''
        with self.assertRaises(ValueError):
            image_summary(self.report, self.archives)

    def test_missing_java_cannot_be_treated_as_zero_vulnerabilities(self):
        self.report['Results'].pop()
        with self.assertRaises(ValueError):
            image_summary(self.report, self.archives)

    def test_missing_embedded_archive_blocks(self):
        with self.assertRaises(ValueError):
            image_summary(self.report, ['BOOT-INF/lib/missing.jar'])

    def test_g04_applies_to_os_and_application(self):
        for index in (0, 1):
            report = copy.deepcopy(self.report)
            report['Results'][index]['Vulnerabilities'] = [{
                'VulnerabilityID': 'TEST-ADVISORY', 'PkgName': 'example',
                'InstalledVersion': '1', 'FixedVersion': '2', 'Severity': 'CRITICAL'}]
            self.assertEqual(image_summary(report, self.archives)['g04']['status'], 'blocked')

    def test_unfixed_critical_requires_decision(self):
        self.report['Results'][0]['Vulnerabilities'] = [{
            'VulnerabilityID': 'TEST-ADVISORY', 'PkgName': 'example',
            'InstalledVersion': '1', 'Severity': 'CRITICAL'}]
        self.assertEqual(image_summary(self.report, self.archives)['g04']['status'], 'risk-decision-required')

    @patch('container_security.time.sleep')
    @patch('container_security.capture', return_value='[{"State":{"Running":true}}]')
    @patch('container_security.request', side_effect=[ConnectionResetError(), []])
    def test_startup_connection_reset_is_retried(self, request, capture, sleep):
        wait_for_api('container-id', 'http://127.0.0.1:8080')
        self.assertEqual(request.call_count, 2)
        sleep.assert_called_once_with(0.5)

    @patch('container_security.capture', return_value='[{"State":{"Running":true}}]')
    @patch('container_security.request', side_effect=ValueError('Unexpected API status'))
    def test_startup_http_failure_is_not_ignored(self, request, capture):
        with self.assertRaises(ValueError):
            wait_for_api('container-id', 'http://127.0.0.1:8080')
        request.assert_called_once()


if __name__ == '__main__':
    unittest.main()
