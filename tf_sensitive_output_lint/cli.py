"""Command line entry point.

Exit codes are the contract:

* ``0`` nothing at or above ``--fail-on`` was found
* ``1`` something was
* ``2`` a path could not be read, no ``.tf`` file was found, or the rules file is broken
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
from pathlib import Path

from . import __version__, model as model_module, report
from .checks import filter_findings, run, worst
from .rules import HIGH, INFO, LOW, MEDIUM, SEVERITY_ORDER, CHECKS_BY_ID, Rules

SEVERITIES = (HIGH, MEDIUM, LOW, INFO)
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tf-sensitive-output-lint",
        description=(
            "Find Terraform output blocks that export a secret without sensitive = true. "
            "Reads HCL as text: no terraform init, no providers, no state, no network."
        ),
    )
    parser.add_argument(
        "--path",
        action="append",
        default=None,
        metavar="PATH",
        help="file or directory to lint (repeatable, default '.'; '-' reads HCL from stdin)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching this glob (repeatable), e.g. '**/.terraform/**'",
    )
    parser.add_argument("--format", choices=report.FORMATS, default="table", help="output format")
    parser.add_argument(
        "--severity",
        choices=SEVERITIES,
        default=INFO,
        help="report only findings at this severity or above (default: all)",
    )
    parser.add_argument(
        "--fail-on",
        choices=(*SEVERITIES, "none"),
        default=MEDIUM,
        help="exit 1 when a finding at this severity or above survives filtering (default: medium)",
    )
    parser.add_argument("--only", default="", metavar="IDS", help="comma-separated check ids to keep")
    parser.add_argument("--skip", default="", metavar="IDS", help="comma-separated check ids to drop")
    parser.add_argument(
        "--rules", type=Path, default=None, metavar="FILE", help="extra known-secret attribute table (JSON)"
    )
    parser.add_argument(
        "--rules-mode",
        choices=("merge", "replace"),
        default="merge",
        help="merge --rules into the built-in table, or replace it (default: merge)",
    )
    parser.add_argument(
        "--include-redundant",
        action="store_true",
        help="also report REDUNDANT_SENSITIVE (sensitive = true with no sensitive reference)",
    )
    parser.add_argument("--list-checks", action="store_true", help="print the check catalogue and exit")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def collect_files(paths: list[str], exclude: list[str]) -> tuple[list[Path], list[str]]:
    """Expand the requested paths into .tf files, plus unreadable-path errors."""
    files: list[Path] = []
    errors: list[str] = []
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            errors.append(f"{raw}: no such file or directory")
            continue
        if path.is_dir():
            files.extend(sorted(p for p in path.rglob("*.tf") if p.is_file()))
        elif path.is_file():
            files.append(path)
        else:
            errors.append(f"{raw}: not a regular file or directory")
    kept = []
    seen: set[Path] = set()
    for path in files:
        resolved = path.resolve()
        if resolved in seen:
            continue
        seen.add(resolved)
        if _excluded(path, exclude):
            continue
        kept.append(path)
    return kept, errors


def _excluded(path: Path, patterns: list[str]) -> bool:
    text = str(path)
    posix = path.as_posix()
    for pattern in patterns:
        if fnmatch.fnmatch(text, pattern) or fnmatch.fnmatch(posix, pattern):
            return True
        if any(fnmatch.fnmatch(part, pattern) for part in path.parts):
            return True
    return False


def _ids(raw: str) -> set[str]:
    return {part.strip().upper() for part in raw.split(",") if part.strip()}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.list_checks:
        print(report.catalogue())
        return EXIT_OK

    only, skip = _ids(args.only), _ids(args.skip)
    for check_id in only | skip:
        if check_id not in CHECKS_BY_ID:
            print(f"unknown check id: {check_id}", file=sys.stderr)
            return EXIT_USAGE

    try:
        rules = Rules.load(args.rules, args.rules_mode)
    except (OSError, ValueError) as exc:
        print(f"cannot load rules: {exc}", file=sys.stderr)
        return EXIT_USAGE

    paths = args.path or ["."]
    file_models = []
    if paths == ["-"]:
        file_models.append(model_module.parse_text(sys.stdin.read(), "<stdin>"))
    else:
        files, errors = collect_files(paths, args.exclude)
        for error in errors:
            print(error, file=sys.stderr)
        if errors:
            return EXIT_USAGE
        if not files:
            print(f"no .tf files found under: {', '.join(paths)}", file=sys.stderr)
            return EXIT_USAGE
        for path in files:
            try:
                file_models.append(model_module.parse_file(path))
            except OSError as exc:
                print(f"{path}: {exc.strerror or exc}", file=sys.stderr)
                return EXIT_USAGE

    parsed = model_module.build(file_models)
    for warning in parsed.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    findings = filter_findings(
        run(parsed, rules, include_redundant=args.include_redundant),
        severity_floor=args.severity,
        only=only or None,
        skip=skip or None,
    )
    print(report.render(findings, args.format, len(file_models), parsed.warnings))

    if args.fail_on == "none":
        return EXIT_OK
    highest = worst(findings)
    if highest is not None and SEVERITY_ORDER[highest] >= SEVERITY_ORDER[args.fail_on]:
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
