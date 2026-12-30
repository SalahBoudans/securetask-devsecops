#!/usr/bin/env python3
"""Build and validate the hardened image; --compare adds the LOCAL S04 baseline."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid

from sca import ROOT, JAR, ScaFailure, command, digest, read, write, stage, tree_inventory, jar_inventory
from sca_gate import decide, packages

OUT = ROOT / 'reports/security/container'
LOCK = ROOT / 'security/container/base-images.json'


def capture(args):
    result = subprocess.run(args, cwd=ROOT, capture_output=True, text=True, check=True, timeout=120)
    return result.stdout.strip()


def verify_jar():
    actual = digest(JAR)
    if JAR.with_suffix('.jar.sha256').read_text().strip() != actual:
        raise ValueError('JAR sidecar mismatch')
    if os.getenv('EXPECTED_JAR_SHA256', actual) != actual:
        raise ValueError('Producer JAR digest mismatch')
    return actual


def image_metadata(info, uid, hardened):
    configured_user = info['Config'].get('User', '')
    if hardened and (configured_user != '10001:10001' or uid != 10001):
        raise ValueError('Image must configure and execute as UID 10001')
    if not isinstance(info['Size'], int) or info['Size'] <= 0:
        raise ValueError('Invalid image size')
    return {'image_id': info['Id'], 'size_bytes': info['Size'], 'uid': uid,
            'configured_user': configured_user, 'entrypoint': info['Config']['Entrypoint']}


def image_summary(report, archives):
    if report.get('SchemaVersion') != 2 or not isinstance(report.get('Results'), list):
        raise ValueError('Invalid image report')
    os_results = [r for r in report['Results'] if r.get('Class') == 'os-pkgs']
    if not os_results or not report.get('Metadata', {}).get('OS', {}).get('Family'):
        raise ValueError('OS not scanned')
    os_packages = set()
    for result in os_results:
        for package in result.get('Packages', []):
            if not package.get('Name') or not package.get('Version'):
                raise ValueError('Missing OS package identity')
            os_packages.add((package['Name'], package['Version']))
    if not os_packages:
        raise ValueError('Empty OS scan')
    java = packages(report, 'jar')
    paths = {p.get('FilePath', '').split('.jar/', 1)[-1] for p in java.values()}
    if not archives or not set(archives) <= paths:
        raise ValueError('Incomplete embedded JAR scan')
    counts = {}
    for label, results in [('os', os_results), ('application', [r for r in report['Results'] if r.get('Class') == 'lang-pkgs'])]:
        entries = {(v['VulnerabilityID'], v['PkgName'], v['InstalledVersion']): v
                   for r in results for v in r.get('Vulnerabilities', [])}
        severity = Counter(v['Severity'] for v in entries.values())
        counts[label] = {key: severity[key] for key in ('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')}
    return {'os_packages': len(os_packages), 'java_packages': len(java),
            'os': report['Metadata']['OS'], 'vulnerabilities': counts, 'g04': decide([report])}


def database_hashes(cache):
    files = [p for folder in ('db', 'java-db') for p in (cache / folder).rglob('*') if p.is_file()]
    if not any(p.suffix == '.db' and p.parent.name == 'db' for p in files) or not any(p.suffix == '.db' and p.parent.name == 'java-db' for p in files):
        raise ValueError('Missing vulnerability or Java database')
    hashes = {}
    for path in sorted(files):
        with path.open('rb') as source:
            hashes[str(path.relative_to(cache))] = hashlib.file_digest(source, 'sha256').hexdigest()
    return hashes


def freeze_databases(cache, temp):
    source = Path(os.environ.get('TRIVY_CACHE_DIR', str(Path.home() / '.cache/trivy')))
    for folder in ('db', 'java-db'):
        if (source / folder).is_dir():
            shutil.copytree(source / folder, cache / folder)
    for flag in ('--download-db-only', '--download-java-db-only'):
        print('Preparing Trivy database: ' + flag[2:], flush=True)
        command(['trivy', 'image', '--cache-dir', str(cache), '--timeout', '12m', flag],
                temp / (flag[2:] + '.log'))
    metadata = json.loads(capture(['trivy', '--cache-dir', str(cache), '--version', '--format', 'json']))
    hashes = database_hashes(cache)
    write(OUT / 'databases.json', {'tool': metadata, 'sha256': hashes})
    return hashes


def verify_image_jar(image, expected, temp):
    container = capture(['docker', 'create', image])
    try:
        target = temp / 'image-app.jar'
        command(['docker', 'cp', container + ':/app/app.jar', str(target)], temp / 'extract-jar.log')
        if digest(target) != expected:
            raise ValueError('Embedded JAR digest mismatch')
    finally:
        capture(['docker', 'rm', container])


def request(base, method, path, expected, body=None):
    req = urllib.request.Request(base + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={'Content-Type': 'application/json'})
    try:
        response = urllib.request.urlopen(req, timeout=5)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        raw = response.read()
        if response.status != expected:
            raise ValueError('Unexpected API status')
        return json.loads(raw) if raw else None


def wait_for_api(container, base):
    for _ in range(180):
        state = json.loads(capture(['docker', 'inspect', container]))[0]['State']
        if not state['Running']:
            raise ValueError('Container exited before readiness')
        try:
            request(base, 'GET', '/api/tasks', 200)
            return
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            # Docker can accept the connection before Java has opened its socket.
            time.sleep(0.5)
    raise ValueError('Application readiness timeout')


def runtime_test(image):
    container = capture(['docker', 'run', '-d', '--read-only', '--tmpfs',
        '/tmp:rw,noexec,nosuid,nodev,size=64m,uid=10001,gid=10001,mode=0700',
        '--cap-drop=ALL', '--security-opt=no-new-privileges:true', '--pids-limit=128',
        '--memory=512m', '--cpus=1', '-p', '127.0.0.1::8080',
        '--label', 'com.securetask.experiment=S04', image])
    try:
        info = json.loads(capture(['docker', 'inspect', container]))[0]
        host = info['HostConfig']
        if not host['ReadonlyRootfs'] or host['CapDrop'] != ['ALL'] or 'no-new-privileges:true' not in host['SecurityOpt']:
            raise ValueError('Missing runtime restrictions')
        binding = info['NetworkSettings']['Ports']['8080/tcp'][0]
        if binding['HostIp'] != '127.0.0.1':
            raise ValueError('Port published outside loopback')
        base = 'http://127.0.0.1:' + binding['HostPort']
        wait_for_api(container, base)
        process = capture(['docker', 'exec', container, 'cat', '/proc/1/status'])
        fields = dict(line.split(':', 1) for line in process.splitlines() if ':' in line)
        if [int(v) for v in fields['Uid'].split()] != [10001] * 4 or int(fields['CapEff'].strip(), 16) != 0 or fields['NoNewPrivs'].strip() != '1':
            raise ValueError('Unexpected process privileges')
        capture(['docker', 'exec', container, 'sh', '-c',
                 'test ! -w /app/app.jar && test ! -w /app && touch /tmp/securetask-runtime-check'])
        if request(base, 'GET', '/api/tasks', 200) != []:
            raise ValueError('Unexpected initial H2 state')
        created = request(base, 'POST', '/api/tasks', 201, {'title': 'S04 runtime', 'description': 'Local container test'})
        path = '/api/tasks/' + str(created['id'])
        if created['status'] != 'TODO' or request(base, 'GET', path, 200) != created:
            raise ValueError('Create/read mismatch')
        if len(request(base, 'GET', '/api/tasks', 200)) != 1:
            raise ValueError('List mismatch')
        updated = request(base, 'PUT', path, 200, {'title': 'S04 done', 'status': 'DONE'})
        if updated['status'] != 'DONE' or updated['createdAt'] != created['createdAt'] or request(base, 'GET', path, 200) != updated:
            raise ValueError('Update mismatch')
        request(base, 'POST', '/api/tasks', 400, {'title': ''})
        request(base, 'DELETE', path, 204)
        for method in ('GET', 'PUT', 'DELETE'):
            request(base, method, path, 404, {'title': 'Missing', 'status': 'TODO'} if method == 'PUT' else None)
        if request(base, 'GET', '/api/tasks', 200) != []:
            raise ValueError('Delete mismatch')
        request(base, 'GET', '/h2-console/', 404)
        request(base, 'GET', '/h2-console', 404)
        return {'status': 'pass', 'http_checks': 14, 'uid': 10001, 'effective_capabilities': 0,
                'no_new_privileges': True, 'read_only_rootfs': True,
                'tmpfs': host['Tmpfs'], 'port_binding': '127.0.0.1', 'jar_not_writable': True,
                'memory_limit_bytes': host['Memory'], 'pids_limit': host['PidsLimit']}
    finally:
        capture(['docker', 'rm', '-f', container])


def run(compare):
    OUT.mkdir(parents=True, exist_ok=True)
    for file in OUT.glob('*.json'):
        file.unlink()
    expected = verify_jar()
    if capture(['trivy', '--version']).splitlines()[0] != 'Version: 0.77.0':
        raise ValueError('Wrong Trivy version')
    tree = read(ROOT / 'reports/security/sca/dependency-tree.json')
    inventory = jar_inventory(tree, tree_inventory(tree))
    archives = [item['archive'] for item in inventory]
    lock = read(LOCK)
    results = {}
    with tempfile.TemporaryDirectory(prefix='securetask-container-') as folder:
        temp = Path(folder); cache = temp / 'cache'; cache.mkdir()
        baseline_hashes = freeze_databases(cache, temp)
        for label in (['initial', 'hardened'] if compare else ['hardened']):
            print('Building and scanning ' + label + ' image.', flush=True)
            dockerfile = 'Dockerfile' if label == 'hardened' else 'docs/experiments/S04-docker/Dockerfile.initial'
            base = lock[label]
            reference = 'eclipse-temurin:' + base['tag'] + '@' + base['digest']
            if 'FROM ' + reference not in (ROOT / dockerfile).read_text():
                raise ValueError('Dockerfile base differs from verified lock')
            image = 'securetask-s04-' + label + ':' + uuid.uuid4().hex[:12]
            command(['docker', 'build', '--platform', base['platform'], '--pull', '-f', dockerfile, '-t', image, '.'], temp / (label + '-build.log'))
            verify_image_jar(image, expected, temp)
            info = json.loads(capture(['docker', 'image', 'inspect', image]))[0]
            user = capture(['docker', 'run', '--rm', '--network=none', '--entrypoint', 'id', image, '-u'])
            with stage(label + ' image metadata and user'):
                details = image_metadata(info, int(user), label == 'hardened')
            report = OUT / (label + '-trivy.json')
            command(['trivy', 'image', '--image-src', 'docker', '--cache-dir', str(cache),
                     '--skip-db-update', '--skip-java-db-update', '--offline-scan', '--scanners', 'vuln',
                     '--pkg-types', 'os,library', '--list-all-pkgs', '--ignorefile=', '--ignore-unfixed=false',
                     '--severity', 'UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL', '--exit-code', '0', '--format', 'json',
                     '--timeout', '10m', '--output', str(report), image], temp / (label + '-scan.log'))
            with stage(label + ' OS and embedded JAR coverage'):
                summary = image_summary(read(report), archives)
            summary.update(details, tag=image, base=base, jar_sha256=expected)
            config_report = OUT / (label + '-config.json')
            # An empty private checks cache selects the checks embedded in Trivy 0.77.0.
            command(['trivy', 'config', '--cache-dir', str(cache), '--skip-check-update',
                     '--ignorefile=', '--format', 'json', '--exit-code', '0',
                     '--output', str(config_report), dockerfile], temp / (label + '-config.log'))
            config = read(config_report)
            if config.get('SchemaVersion') != 2 or not config.get('Results'):
                raise ValueError('Dockerfile configuration was not scanned')
            summary['config_findings'] = [{key: finding[key] for key in ('ID', 'Severity', 'Status')}
                for result in config['Results'] for finding in result.get('Misconfigurations', [])]
            if label == 'hardened':
                print('Testing hardened container runtime and API.', flush=True)
                with stage('hardened container runtime'):
                    summary['runtime'] = runtime_test(image)
            results[label] = summary
            write(OUT / (label + '-summary.json'), summary)
            if database_hashes(cache) != baseline_hashes:
                raise ValueError('Database changed during comparison')
        if verify_jar() != expected:
            raise ValueError('Input JAR changed during builds')
        write(OUT / 'comparison.json', results)
    print(json.dumps(results, indent=2))
    return 0 if results['hardened']['g04']['status'] == 'pass' else 1


def publishable():
    files = list(OUT.glob('*.json'))
    if not files:
        raise ValueError('No image evidence')
    for file in files:
        read(file)
    if capture(['gitleaks', 'version']) != '8.30.1':
        raise ValueError('Wrong publication checker')
    with tempfile.TemporaryDirectory(prefix='securetask-image-publish-') as folder:
        temp = Path(folder); ignore = temp / 'ignore'; ignore.write_text('')
        command(['gitleaks', 'dir', str(OUT), '--config', 'security/gitleaks/gitleaks.toml',
                 '--redact=100', '--no-banner', '--ignore-gitleaks-allow', '--gitleaks-ignore-path', str(ignore)],
                temp / 'publication.log')
    print('Container evidence JSON and publication secret scan passed.')


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--compare', action='store_true', help='LOCAL S04 only: build both images')
    modes.add_argument('--verify-publishable', action='store_true')
    args = parser.parse_args()
    try:
        with stage('Docker build, image scan and G04 validation'):
            if args.verify_publishable:
                publishable(); return 0
            return run(args.compare)
    except ScaFailure as error:
        print('Container security failed at ' + str(error) + '; no success is inferred.')
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
