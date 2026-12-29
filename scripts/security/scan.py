#!/usr/bin/env python3
"""Run offline scanners, fail closed, and publish only allowlisted JSON fields."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
VERSIONS = {"sast": "1.190.0", "secret-scan": "8.30.1"}
OUTPUT = ROOT / "reports/security"


def execute(args, env=None):
    # Scanner output can contain source or Git metadata. Never forward it to logs.
    return subprocess.run(args, cwd=ROOT, env=env, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=600).returncode


def rule_ids():
    manifest = json.loads((ROOT / "security/semgrep/upstream.json").read_text())
    ids = {"securetask-h2-console-enabled", "securetask-error-details-enabled",
           "securetask-error-exception-enabled"}
    expected = set()
    for entry in manifest["files"]:
        path = ROOT / entry["path"]
        if hashlib.sha256(path.read_bytes()).hexdigest() != entry["sha256"]:
            raise ValueError("Rule integrity mismatch")
        expected.add(path.resolve())
        ids.update(entry["rule_ids"])
    actual = {p.resolve() for p in (ROOT / "security/semgrep/rules").rglob("*.yaml")}
    if expected != actual or not ids:
        raise ValueError("Unexpected rule inventory")
    return ids


def gate_status(scans):
    if any(s["exit_code"] not in (0, 1) or s["errors"] for s in scans.values()):
        return "error"
    if any(s["findings"] or s["exit_code"] == 1 for s in scans.values()):
        return "findings"
    return "pass"


def validate_report(report, tool):
    if set(report) != {"tool", "version", "status", "scans"}:
        raise ValueError("Unexpected report fields")
    if report["tool"] != tool or report["version"] != VERSIONS[tool]:
        raise ValueError("Unexpected tool")
    if report["status"] not in ("pass", "findings", "error"):
        raise ValueError("Unexpected status")
    scopes = ["java"] if tool == "sast" else ["history", "files"]
    if set(report["scans"]) != set(scopes):
        raise ValueError("Unexpected scope")
    allowed = rule_ids() if tool == "sast" else set()
    for scan in report["scans"].values():
        if set(scan) != {"exit_code", "findings", "errors", "scanned", "rules"}:
            raise ValueError("Unexpected scan fields")
        if any(type(scan[key]) is not int or scan[key] < 0
               for key in ("exit_code", "findings", "errors")):
            raise ValueError("Invalid counters")
        if tool == "sast" and (type(scan["scanned"]) is not int or scan["scanned"] < 1):
            raise ValueError("Invalid scan count")
        if tool == "secret-scan" and scan["scanned"] is not None:
            raise ValueError("Gitleaks does not provide a file count in its JSON report")
        if not isinstance(scan["rules"], dict) or not set(scan["rules"]) <= allowed:
            raise ValueError("Unexpected rule identifier")
        if any(type(count) is not int or count < 1 for count in scan["rules"].values()):
            raise ValueError("Invalid rule counts")
        if tool == "sast" and sum(scan["rules"].values()) != scan["findings"]:
            raise ValueError("Inconsistent finding counts")
    if report["status"] != gate_status(report["scans"]):
        raise ValueError("Inconsistent gate status")


def run_scan(tool):
    OUTPUT.mkdir(parents=True, exist_ok=True)
    destination = OUTPUT / (tool + ".json")
    destination.unlink(missing_ok=True)  # Never upload a stale success report.
    scans = {}
    with tempfile.TemporaryDirectory(prefix="securetask-security-") as tmp:
        temp = Path(tmp)
        env = dict(os.environ)
        for key in ("SEMGREP_APP_TOKEN", "GITLEAKS_CONFIG", "GITLEAKS_CONFIG_TOML"):
            env.pop(key, None)
        env.update(SEMGREP_SETTINGS_FILE=str(temp / "settings.yml"),
                   SEMGREP_LOG_FILE=str(temp / "semgrep.log"),
                   SEMGREP_ENABLE_VERSION_CHECK="0", SEMGREP_SEND_METRICS="off")
        executable = "semgrep" if tool == "sast" else "gitleaks"
        version = subprocess.run([executable, "--version"] if tool == "sast" else [executable, "version"],
                                 env=env, capture_output=True, text=True, timeout=30, check=True)
        if version.stdout.strip() != VERSIONS[tool]:
            raise ValueError("Wrong scanner version")
        if tool == "sast":
            allowed = rule_ids()
            raw = temp / "semgrep.json"
            code = execute(["semgrep", "scan", "--oss-only", "--metrics=off",
                            "--disable-version-check", "--disable-nosem", "--strict", "--error",
                            "--no-rewrite-rule-ids", "--config", "security/semgrep/rules",
                            "--config", "security/semgrep/securetask-config.yaml",
                            "--json-output", str(raw), "--no-git-ignore", "src/main"], env)
            data = json.loads(raw.read_text())
            counts = Counter(item["check_id"] for item in data["results"])
            if not set(counts) <= allowed:
                raise ValueError("Unknown scanner rule")
            scans["java"] = {"exit_code": code, "findings": len(data["results"]),
                             "errors": len(data["errors"]),
                             "scanned": len(data["paths"]["scanned"]), "rules": dict(counts)}
            expected = {str(p.relative_to(ROOT)) for p in (ROOT / "src/main").rglob("*")
                        if p.suffix in (".java", ".properties")}
            if not expected or not expected <= set(data["paths"]["scanned"]):
                raise ValueError("Incomplete production source scan")
        else:
            shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=ROOT,
                                     capture_output=True, text=True, check=True)
            if shallow.stdout.strip() != "false":
                raise ValueError("Full Git history required")
            ignore = temp / "empty-ignore"
            ignore.write_text("")
            for scope in ("history", "files"):
                raw = temp / (scope + ".json")
                args = ["gitleaks", "git" if scope == "history" else "dir", ".",
                        "--config", "security/gitleaks/gitleaks.toml", "--redact=100",
                        "--no-banner", "--no-color", "--ignore-gitleaks-allow",
                        "--gitleaks-ignore-path", str(ignore), "--exit-code=1",
                        "--report-format=json", "--report-path", str(raw)]
                if scope == "history":
                    args += ["--log-opts=--all --full-history"]
                code = execute(args, env)
                data = json.loads(raw.read_text())
                if not isinstance(data, list):
                    raise ValueError("Invalid Gitleaks report")
                # Do not propagate Match, Secret, File, Message, Author or Commit.
                scans[scope] = {"exit_code": code, "findings": len(data), "errors": int(code not in (0, 1)),
                                "scanned": None, "rules": {}}
    status = gate_status(scans)
    report = {"tool": tool, "version": VERSIONS[tool], "status": status, "scans": scans}
    validate_report(report, tool)
    destination.write_text(json.dumps(report, indent=2) + "\n")
    print(f"{tool}: {status}; findings={sum(s['findings'] for s in scans.values())}")
    return {"error": 2, "findings": 1, "pass": 0}[status]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("tool", choices=VERSIONS)
    parser.add_argument("--verify-report", action="store_true")
    args = parser.parse_args()
    try:
        if args.verify_report:
            validate_report(json.loads((OUTPUT / (args.tool + ".json")).read_text()), args.tool)
            print("Report schema verified: no source, secret or Git metadata fields.")
            return 0
        return run_scan(args.tool)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        # Never print exception text: it can include scanner output or private paths.
        print("Security scan/report validation failed; no raw diagnostic is published.")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
