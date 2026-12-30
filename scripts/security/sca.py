#!/usr/bin/env python3
"""Analyse the same built JAR, validate coverage, and apply G04 without filtering CVEs."""
import argparse
from contextlib import contextmanager
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from urllib.parse import unquote
from zipfile import BadZipFile, ZipFile

from sca_gate import decide, packages, vulnerabilities

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'reports/security/sca'
JAR = ROOT / 'target/securetask-0.0.1-SNAPSHOT.jar'
SCHEMA = ROOT / 'security/sca/schema'


def read(path):
    return json.loads(path.read_text())


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ScaFailure(Exception):
    """Contains only fixed stage labels and numeric return codes, never tool output."""


@contextmanager
def stage(name):
    try:
        yield
    except ScaFailure:
        raise
    except (OSError, ValueError, KeyError, TypeError, BadZipFile, StopIteration,
            subprocess.SubprocessError) as error:
        raise ScaFailure(f'{name}: {type(error).__name__}; raw diagnostic withheld') from None


def command(args, log, env=None):
    with stage(log.stem):
        with log.open('w') as stream:
            try:
                subprocess.run(args, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT,
                               timeout=900, check=True)
            except subprocess.CalledProcessError as error:
                reason = ''
                if log.stem == 'maven' and '429 Too Many Requests' in log.read_text(errors='replace'):
                    reason = '; Maven repository rate limited (HTTP 429)'
                raise ScaFailure(f'{log.stem}: command exited {error.returncode}{reason}; raw diagnostic withheld') from None
            except subprocess.TimeoutExpired:
                raise ScaFailure(f'{log.stem}: command timeout; raw diagnostic withheld') from None


def trivy_args():
    return ['--pkg-types', 'library', '--scanners', 'vuln', '--list-all-pkgs',
            '--ignorefile=', '--ignore-unfixed=false', '--severity',
            'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL', '--exit-code', '0', '--format', 'json', '--timeout', '10m']


def validate_maven_report():
    with stage('Maven report coverage'):
        nodes = tree_inventory(read(OUT / 'dependency-tree.json'))
        runtime = {(n['name'], n['version']) for n in nodes if n['scope'] in ('compile', 'runtime')}
        found = packages(read(OUT / 'trivy-fs.json'), 'pom')
        if not runtime or not runtime <= set(found):
            raise ValueError('Incomplete Maven scan')


def scan_maven():
    """Run after Maven resolution on the producing runner, or locally with a warm cache."""
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / 'trivy-fs.json').unlink(missing_ok=True)
    with stage('Trivy Maven version'):
        result = subprocess.run(['trivy', '--version'], capture_output=True, text=True, check=True)
        if result.stdout.splitlines()[0].strip() != 'Version: 0.77.0':
            raise ValueError('Wrong scanner version')
    with tempfile.TemporaryDirectory(prefix='securetask-maven-scan-') as tmp:
        command(['trivy', 'fs'] + trivy_args() + ['--skip-dirs', 'target', '--skip-dirs', '.git',
                '--output', str(OUT / 'trivy-fs.json'), '.'], Path(tmp) / 'maven.log')
    validate_maven_report()


def prepare_maven_report(reuse_report):
    if reuse_report:
        validate_maven_report()
    else:
        scan_maven()


def tree_inventory(tree):
    nodes = []
    def walk(node, depth):
        if depth:
            nodes.append({'name': node['groupId'] + ':' + node['artifactId'],
                          'version': node['version'], 'scope': node['scope'],
                          'direct': depth == 1})
        for child in node.get('children', []):
            walk(child, depth + 1)
    walk(tree, 0)
    if not nodes:
        raise ValueError('Empty Maven tree')
    return nodes


def jar_inventory(tree, nodes):
    """Match actual nested archive names to resolved Maven coordinates."""
    runtime = [n for n in nodes if n['scope'] in ('compile', 'runtime')]
    expected = {n['name'].split(':')[1] + '-' + n['version'] + '.jar': n for n in runtime}
    if len(expected) != len(runtime):
        raise ValueError('Ambiguous archive filename')
    inventory = []
    with ZipFile(JAR) as outer:
        manifest = outer.read('META-INF/MANIFEST.MF').decode()
        boot_version = next(line.split(': ', 1)[1].strip() for line in manifest.splitlines()
                            if line.startswith('Spring-Boot-Version:'))
        for path in outer.namelist():
            if not path.startswith('BOOT-INF/lib/') or not path.endswith('.jar'):
                continue
            name = Path(path).name
            entry = expected.get(name)
            if entry is None and name == f'spring-boot-jarmode-tools-{boot_version}.jar':
                with ZipFile(BytesIO(outer.read(path))) as nested:
                    tool_manifest = nested.read('META-INF/MANIFEST.MF').decode()
                    if 'Implementation-Title: Spring Boot Jarmode Tools' not in tool_manifest:
                        raise ValueError('Unexpected Boot tooling archive')
                entry = {'name': 'org.springframework.boot:spring-boot-jarmode-tools',
                         'version': boot_version, 'scope': 'packaging', 'direct': False}
            if entry is None:
                raise ValueError('Unidentified embedded archive')
            inventory.append(dict(entry, archive=path, sha256=hashlib.sha256(outer.read(path)).hexdigest()))
    if not inventory:
        raise ValueError('No nested libraries')
    return inventory


def validate_sbom(bom):
    # The Maven-only producer needs no CycloneDX validation dependencies.
    import jsonschema
    from referencing import Registry, Resource
    from referencing.exceptions import Unresolvable
    from referencing.jsonschema import DRAFT7
    for entry in read(SCHEMA / 'upstream.json')['files']:
        if digest(SCHEMA / entry['name']) != entry['sha256']:
            raise ValueError('Schema integrity mismatch')
    schema = read(SCHEMA / 'bom-1.6.schema.json')
    def reject_remote(uri):
        raise Unresolvable(ref=uri)
    registry = Registry(retrieve=reject_remote)
    for name in ('bom-1.6.schema.json', 'spdx.schema.json', 'jsf-0.82.schema.json'):
        document = read(SCHEMA / name)
        registry = registry.with_resource(document['$id'],
            Resource.from_contents(document, default_specification=DRAFT7))
    try:
        jsonschema.Draft7Validator(schema, registry=registry).validate(bom)
    except (jsonschema.ValidationError, Unresolvable):
        raise ScaFailure('CycloneDX schema validation failed; raw diagnostic withheld') from None
    if bom.get('bomFormat') != 'CycloneDX' or bom.get('specVersion') != '1.6' or not bom.get('components'):
        raise ValueError('Empty or unsupported SBOM')


def correct_identities(bom, tree, inventory):
    """Keep raw Syft evidence; correct only coordinates proven by Maven/archive inventory."""
    identities = inventory + [{'name': tree['groupId'] + ':' + tree['artifactId'],
                               'version': tree['version']}]
    known = {}
    for item in identities:
        group, artifact = item['name'].split(':')
        key = (artifact, item['version'])
        if key in known and known[key] != group:
            raise ValueError('Ambiguous Maven identity')
        known[key] = group
    corrections = []
    seen = set()
    for component in bom['components']:
        purl = component.get('purl', '')
        if not purl.startswith('pkg:maven/'):
            continue
        coordinate, version = unquote(purl.split('?', 1)[0][10:]).rsplit('@', 1)
        artifact = coordinate.rsplit('/', 1)[-1]
        group = known[(artifact, version)]
        canonical = f'pkg:maven/{group}/{artifact}@{version}'
        if purl != canonical or component.get('group') != group:
            corrections.append({'original_purl': purl, 'canonical_purl': canonical,
                                'evidence': 'Maven resolution and embedded JAR inventory'})
        component.update(group=group, name=artifact, purl=canonical)
        seen.add((group + ':' + artifact, version))
    required = {(item['name'], item['version']) for item in identities}
    if seen != required:
        raise ValueError('Incomplete SBOM component coverage')
    bom['metadata']['component']['hashes'] = [{'alg': 'SHA-256', 'content': digest(JAR)}]
    bom['metadata'].setdefault('properties', []).append(
        {'name': 'securetask:identity-evidence', 'value': 'dependency-tree.json and inventory.json; raw Syft output retained'})
    validate_sbom(bom)
    return corrections


def validate_all():
    tree = read(OUT / 'dependency-tree.json')
    nodes = tree_inventory(tree)
    inventory = jar_inventory(tree, nodes)
    expected_digest = (JAR.with_suffix('.jar.sha256')).read_text().strip()
    actual = digest(JAR)
    if expected_digest != actual or os.getenv('EXPECTED_JAR_SHA256', actual) != actual:
        raise ValueError('JAR digest mismatch')
    fs = read(OUT / 'trivy-fs.json'); jar = read(OUT / 'trivy-jar.json'); sbom = read(OUT / 'trivy-sbom.json')
    fs_packages = packages(fs, 'pom'); jar_packages = packages(jar, 'jar'); bom_packages = packages(sbom, 'jar')
    runtime = {(n['name'], n['version']) for n in nodes if n['scope'] in ('compile', 'runtime')}
    if not runtime <= set(fs_packages):
        raise ValueError('Incomplete Maven scan')
    embedded_paths = {p.get('FilePath', '').split('.jar/', 1)[-1] for p in jar_packages.values()}
    if not {item['archive'] for item in inventory} <= embedded_paths:
        raise ValueError('Incomplete archive scan')
    expected = {(item['name'], item['version']) for item in inventory}
    if not expected <= set(bom_packages):
        raise ValueError('Incomplete SBOM vulnerability scan')
    bom = read(OUT / 'sbom.cdx.json'); validate_sbom(bom)
    if bom['metadata']['component']['hashes'] != [{'alg': 'SHA-256', 'content': actual}]:
        raise ValueError('SBOM digest mismatch')
    summary = decide([fs, jar, sbom])
    summary.update(jar_sha256=actual, maven_dependencies=len(nodes),
                   maven_runtime_dependencies=len(runtime), maven_direct=sum(n['direct'] for n in nodes),
                   embedded_libraries=len(inventory), sbom_components=len(bom['components']),
                   scanned_packages={'maven': len(fs_packages), 'jar': len(jar_packages), 'sbom': len(bom_packages)})
    write(OUT / 'inventory.json', {'maven': nodes, 'embedded': inventory})
    matrix = {}
    for report in (fs, jar, sbom):
        for item in vulnerabilities(report):
            key = (item['VulnerabilityID'], item['PkgName'], item['InstalledVersion'])
            matrix[key] = {
                'advisory': item['VulnerabilityID'], 'component': item['PkgName'],
                'installed_version': item['InstalledVersion'], 'severity': item['Severity'],
                'cvss_by_source': item.get('CVSS', {}), 'fixed_version': item.get('FixedVersion') or None,
                'exposure_and_usage': None, 'exploit_conditions': None,
                'known_exploitation': None, 'cisa_kev': None, 'epss': None,
                'impact_and_priority': None, 'decision': 'manual-analysis-required',
                'references': item.get('References', [])}
    write(OUT / 'risk-matrix.json', list(matrix.values()))
    write(OUT / 'g04.json', summary)
    return summary


def scan(reuse_maven_report=False):
    OUT.mkdir(parents=True, exist_ok=True)
    # Preserve the tree and, in CI, the Maven scan transferred from the producer.
    preserved = {'dependency-tree.json', 'trivy-fs.json'} if reuse_maven_report else {'dependency-tree.json'}
    for file in OUT.iterdir():
        if file.is_file() and file.name not in preserved:
            file.unlink()
    for tool, args, version in [('trivy', ['--version'], 'Version: 0.77.0'), ('syft', ['version', '-o', 'json'], '1.58.0')]:
        result = subprocess.run([tool] + args, capture_output=True, text=True, check=True)
        actual_version = result.stdout.splitlines()[0].strip() if tool == 'trivy' else read_version(result.stdout)
        if actual_version != version:
            raise ValueError('Wrong scanner version')
    actual = digest(JAR)
    if JAR.with_suffix('.jar.sha256').read_text().strip() != actual or os.getenv('EXPECTED_JAR_SHA256', actual) != actual:
        raise ValueError('JAR digest mismatch')
    tree = read(OUT / 'dependency-tree.json'); nodes = tree_inventory(tree)
    inventory = jar_inventory(tree, nodes)
    prepare_maven_report(reuse_maven_report)
    common = trivy_args()
    with tempfile.TemporaryDirectory(prefix='securetask-sca-') as tmp:
        temp = Path(tmp); isolated = temp / 'jar'; isolated.mkdir(); shutil.copy2(JAR, isolated / JAR.name)
        command(['trivy', 'rootfs'] + common + ['--output', str(OUT / 'trivy-jar.json'), str(isolated)],
                temp / 'jar.log')
        env = dict(os.environ, SYFT_CHECK_FOR_APP_UPDATE='false')
        command(['syft', 'scan', 'file:' + str(JAR), '-o',
                 'cyclonedx-json@1.6=' + str(OUT / 'sbom.syft.raw.cdx.json')], temp / 'syft.log', env)
        bom = read(OUT / 'sbom.syft.raw.cdx.json'); validate_sbom(bom)
        corrections = correct_identities(bom, tree, inventory)
        write(OUT / 'sbom.cdx.json', bom); write(OUT / 'sbom-corrections.json', corrections)
        command(['trivy', 'sbom'] + common + ['--output', str(OUT / 'trivy-sbom.json'),
                str(OUT / 'sbom.cdx.json')], temp / 'sbom.log')
        # Freeze scanner/database metadata used in this run, without publishing private logs.
        result = subprocess.run(['trivy', '--version', '--format', 'json'], capture_output=True, text=True, check=True)
        write(OUT / 'tool-versions.json', {'trivy': json.loads(result.stdout), 'syft': '1.58.0'})
    with stage('G04 integrity and coverage validation'):
        result = validate_all()
    print(json.dumps(result, indent=2))
    return 0 if result['status'] == 'pass' else 1


def read_version(text):
    return json.loads(text)['version']


def publishable():
    # Revalidate full evidence if available, but allow safe partial outputs after a tool failure.
    files = list(OUT.glob('*.json'))
    if not files:
        raise ValueError('No reports')
    for file in files:
        read(file)
    version = subprocess.run(['gitleaks', 'version'], capture_output=True, text=True, check=True)
    if version.stdout.strip() != '8.30.1':
        raise ValueError('Wrong publication checker version')
    with tempfile.TemporaryDirectory(prefix='securetask-publish-') as tmp:
        ignore = Path(tmp) / 'ignore'; ignore.write_text('')
        command(['gitleaks', 'dir', str(OUT), '--config', 'security/gitleaks/gitleaks.toml',
                 '--redact=100', '--no-banner', '--ignore-gitleaks-allow',
                 '--gitleaks-ignore-path', str(ignore)], Path(tmp) / 'publish.log')
    print('Reports are valid JSON and publication secret check passed; no raw logs archived.')


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--verify-publishable', action='store_true')
    modes.add_argument('--maven-only', action='store_true')
    modes.add_argument('--reuse-maven-report', action='store_true')
    args = parser.parse_args()
    try:
        with stage('SCA setup and input validation'):
            if args.verify_publishable:
                with stage('Report publication validation'):
                    publishable()
                return 0
            if args.maven_only:
                scan_maven()
                return 0
            return scan(reuse_maven_report=args.reuse_maven_report)
    except ScaFailure as error:
        print(f'G04 failed at {error}. No success is inferred.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
