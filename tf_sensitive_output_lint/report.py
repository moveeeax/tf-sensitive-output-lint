"""Renderers: table for humans, json/csv for pipelines, sarif for code scanning."""

from __future__ import annotations

import csv
import io
import json

from . import __version__
from .checks import Finding
from .rules import CHECKS, CHECKS_BY_ID, HIGH, INFO, LOW, MEDIUM

FORMATS = ("table", "json", "csv", "sarif")

_SARIF_LEVEL = {HIGH: "error", MEDIUM: "warning", LOW: "note", INFO: "note"}

_COLUMNS = ("SEVERITY", "CHECK", "LOCATION", "OUTPUT", "REFERENCE")


def render(findings: list[Finding], fmt: str, scanned: int, warnings: list[str]) -> str:
    if fmt == "json":
        return _json(findings, scanned, warnings)
    if fmt == "csv":
        return _csv(findings)
    if fmt == "sarif":
        return _sarif(findings)
    return _table(findings, scanned)


def _table(findings: list[Finding], scanned: int) -> str:
    if not findings:
        return f"No sensitive output leaks found in {scanned} file(s)."
    rows = [
        (f.severity, f.check, f.location, f.output, f.reference or "-") for f in findings
    ]
    widths = [
        max(len(column), *(len(row[i]) for row in rows))
        for i, column in enumerate(_COLUMNS)
    ]
    lines = ["  ".join(c.ljust(widths[i]) for i, c in enumerate(_COLUMNS)).rstrip()]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(c.ljust(widths[i]) for i, c in enumerate(row)).rstrip())
    lines.append("")
    for finding in findings:
        lines.append(f"{finding.location}: {finding.severity}: {finding.message}")
    lines.append("")
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in (HIGH, MEDIUM, LOW, INFO) if s in counts)
    lines.append(f"{len(findings)} finding(s) in {scanned} file(s): {summary}")
    return "\n".join(lines)


def _json(findings: list[Finding], scanned: int, warnings: list[str]) -> str:
    payload = {
        "tool": "tf-sensitive-output-lint",
        "version": __version__,
        "files_scanned": scanned,
        "findings": [f.as_dict() for f in findings],
        "summary": {
            "total": len(findings),
            "by_severity": _counts(findings),
            "by_check": _by_check(findings),
        },
        "warnings": warnings,
    }
    return json.dumps(payload, indent=2, sort_keys=False)


def _csv(findings: list[Finding]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["check", "severity", "file", "line", "output", "reference", "message"])
    for f in findings:
        writer.writerow([f.check, f.severity, f.file, f.line, f.output, f.reference, f.message])
    return buffer.getvalue().rstrip("\n")


def _sarif(findings: list[Finding]) -> str:
    used = [c for c in CHECKS if any(f.check == c.id for f in findings)]
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tf-sensitive-output-lint",
                        "version": __version__,
                        "informationUri": "https://github.com/moveeeax/tf-sensitive-output-lint",
                        "rules": [
                            {
                                "id": c.id,
                                "name": c.id,
                                "shortDescription": {"text": c.title},
                                "defaultConfiguration": {"level": _SARIF_LEVEL[c.severity]},
                            }
                            for c in used
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": f.check,
                        "level": _SARIF_LEVEL[f.severity],
                        "message": {"text": f.message},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": max(f.line, 1)},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    return json.dumps(payload, indent=2)


def _counts(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return counts


def _by_check(findings: list[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.check] = counts.get(f.check, 0) + 1
    return counts


def catalogue() -> str:
    """The check list, for ``--list-checks``."""
    width = max(len(c.id) for c in CHECKS_BY_ID.values())
    lines = []
    for check in CHECKS:
        suffix = "  (opt-in: --include-redundant)" if check.opt_in else ""
        lines.append(f"{check.id.ljust(width)}  {check.severity.ljust(6)}  {check.title}{suffix}")
    return "\n".join(lines)
