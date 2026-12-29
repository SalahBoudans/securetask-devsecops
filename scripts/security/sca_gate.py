"""Fail-closed validation and G04 decisions, independent of scanner execution."""
from collections import Counter


def packages(report, expected_type):
    if report.get('SchemaVersion') != 2 or not isinstance(report.get('Results'), list):
        raise ValueError('Invalid Trivy schema')
    results = [r for r in report['Results'] if r.get('Type') == expected_type]
    found = {}
    for result in results:
        if result.get('Class') != 'lang-pkgs':
            raise ValueError('Invalid package result class')
        for package in result.get('Packages', []):
            if not package.get('Name') or not package.get('Version'):
                raise ValueError('Missing package identity')
            found[(package['Name'], package['Version'])] = package
        if not isinstance(result.get('Vulnerabilities', []), list):
            raise ValueError('Invalid vulnerabilities')
    if not found:
        raise ValueError('No expected components scanned')
    return found


def vulnerabilities(report):
    for result in report['Results']:
        for item in result.get('Vulnerabilities', []):
            if any(not item.get(key) for key in
                   ('VulnerabilityID', 'PkgName', 'InstalledVersion', 'Severity')):
                raise ValueError('Invalid vulnerability identity')
            if item['Severity'] not in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'):
                raise ValueError('Unknown severity value')
            yield item


def decide(reports):
    """No project exceptions are approved. Unfixed criticals require a risk decision."""
    ranking = ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')
    unique = {}
    blockers = set()
    review = set()
    for report in reports:
        for item in vulnerabilities(report):
            key = (item['VulnerabilityID'], item['PkgName'], item['InstalledVersion'])
            if key not in unique or ranking.index(item['Severity']) > ranking.index(unique[key]['Severity']):
                unique[key] = item
            if item['Severity'] == 'CRITICAL':
                (blockers if item.get('FixedVersion', '').strip() else review).add(key)
    counts = Counter(v['Severity'] for v in unique.values())
    return {'status': 'blocked' if blockers else 'risk-decision-required' if review else 'pass',
            'critical_fixable': len(blockers), 'critical_unfixed': len(review),
            'unique_component_vulnerabilities': len(unique),
            'unique_advisories': len({key[0] for key in unique}),
            'severity_counts': {level: counts[level]
                                for level in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')}}
