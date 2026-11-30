"""The checks, as pure functions over the parsed model."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from . import references
from .model import Model, Output, resolve_refs
from .references import Reference
from .rules import (
    CHECKS_BY_ID,
    DESCRIPTION_SECRET_PATTERNS,
    SEVERITY_ORDER,
    SUSPICIOUS_NAME_RE,
    Rules,
)


@dataclass(frozen=True)
class Finding:
    check: str
    severity: str
    file: str
    line: int
    output: str
    reference: str
    message: str

    @property
    def location(self) -> str:
        return f"{self.file}:{self.line}"

    def as_dict(self) -> dict[str, object]:
        return {
            "check": self.check,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "output": self.output,
            "reference": self.reference,
            "message": self.message,
        }


@dataclass
class _Collector:
    findings: list[Finding] = field(default_factory=list)
    _seen: set[tuple[str, str, int, str, str]] = field(default_factory=set)

    def add(self, check_id: str, output: Output, reference: str, message: str) -> bool:
        key = (check_id, output.file, output.line, output.name, reference)
        if key in self._seen:
            return False
        self._seen.add(key)
        self.findings.append(
            Finding(
                check=check_id,
                severity=CHECKS_BY_ID[check_id].severity,
                file=output.file,
                line=output.line,
                output=output.name,
                reference=reference,
                message=message,
            )
        )
        return True


def run(model: Model, rules: Rules, include_redundant: bool = False) -> list[Finding]:
    """Lint every output in ``model`` and return the findings, file then line order."""
    collector = _Collector()
    sensitive_vars = model.sensitive_variables()
    declared_vars = model.variables_by_name()
    known_resources = model.known_resources

    for output in model.outputs:
        refs = _dedupe(resolve_refs(model, output))
        before = len(collector.findings)
        sensitive_ref = False
        resolvable = False

        for ref in refs:
            if ref.kind == references.VAR:
                if ref.name in declared_vars:
                    resolvable = True
                if ref.name in sensitive_vars:
                    sensitive_ref = True
                    if not output.sensitive:
                        collector.add(
                            "SENSITIVE_VAR_LEAK",
                            output,
                            ref.describe(),
                            f'output "{output.name}" exports sensitive variable {ref.address}'
                            f" without sensitive = true",
                        )
                continue

            if ref.kind in (references.RESOURCE, references.DATA):
                if (ref.type, ref.name) in known_resources:
                    resolvable = True
                if ref.attr and rules.is_secret(ref.type, ref.attr):
                    sensitive_ref = True
                    resolvable = True
                    if not output.sensitive:
                        collector.add(
                            "SECRET_ATTRIBUTE_LEAK",
                            output,
                            ref.describe(),
                            f'output "{output.name}" exports {ref.raw}, a known-secret'
                            f" attribute, without sensitive = true",
                        )
                elif not ref.attr and rules.carries_secret(ref.type):
                    sensitive_ref = True
                    resolvable = True
                    if not output.sensitive:
                        carried = ", ".join(rules.attributes_for(ref.type))
                        collector.add(
                            "WHOLE_RESOURCE_EXPORT",
                            output,
                            ref.describe(),
                            f'output "{output.name}" exports the whole {ref.address} object,'
                            f" which carries secret attribute(s): {carried}",
                        )
                continue

            if ref.kind == references.MODULE:
                inner = _module_output(model, output, ref)
                if inner is None:
                    continue
                resolvable = True
                if inner.sensitive:
                    sensitive_ref = True
                    if not output.sensitive:
                        collector.add(
                            "MODULE_OUTPUT_UNMARKED",
                            output,
                            ref.describe(),
                            f'output "{output.name}" re-exports {ref.raw}, declared'
                            f" sensitive = true in {_relative(inner.file)}, without"
                            f" sensitive = true",
                        )

        _check_description(collector, output)

        produced = len(collector.findings) > before
        if (
            not output.sensitive
            and not produced
            and not sensitive_ref
            and not resolvable
            and SUSPICIOUS_NAME_RE.search(output.name)
        ):
            collector.add(
                "SUSPICIOUS_OUTPUT_NAME",
                output,
                "",
                f'output "{output.name}" is named like a secret but carries no'
                f" sensitive = true and no reference this linter can resolve",
            )

        if include_redundant and output.sensitive and not sensitive_ref:
            collector.add(
                "REDUNDANT_SENSITIVE",
                output,
                "",
                f'output "{output.name}" is marked sensitive = true but no sensitive'
                f" reference was found in its value",
            )

    return sorted(collector.findings, key=lambda f: (f.file, f.line, f.check, f.reference))


def _check_description(collector: _Collector, output: Output) -> None:
    if not output.description:
        return
    for label, pattern in DESCRIPTION_SECRET_PATTERNS:
        if pattern.search(output.description):
            collector.add(
                "SENSITIVE_IN_DESCRIPTION",
                output,
                "description",
                f'description of output "{output.name}" contains {label}',
            )
            return


def _module_output(model: Model, output: Output, ref: Reference) -> Output | None:
    """The output a ``module.<name>.<output>`` reference points at, when visible."""
    if not ref.attr:
        return None
    call = model.modules_in(output.file).get(ref.name)
    if call is None or not call.source:
        return None
    if not call.source.startswith((".", "/")):
        return None  # registry or git source: not in the scanned tree
    directory = os.path.normpath(
        os.path.join(os.path.dirname(os.path.abspath(output.file)), call.source)
    )
    return model.outputs_in_dir(directory).get(ref.attr.split(".")[0])


def _dedupe(refs: list[Reference]) -> list[Reference]:
    seen: set[tuple[str, str, str, str]] = set()
    out: list[Reference] = []
    for ref in refs:
        key = (ref.kind, ref.type, ref.name, ref.attr)
        if key in seen:
            continue
        seen.add(key)
        out.append(ref)
    return out


def _relative(path: str) -> str:
    try:
        return os.path.relpath(path)
    except ValueError:  # pragma: no cover - different drives on Windows
        return path


def filter_findings(
    findings: list[Finding],
    severity_floor: str = "info",
    only: set[str] | None = None,
    skip: set[str] | None = None,
) -> list[Finding]:
    floor = SEVERITY_ORDER[severity_floor]
    out = []
    for finding in findings:
        if SEVERITY_ORDER[finding.severity] < floor:
            continue
        if only and finding.check not in only:
            continue
        if skip and finding.check in skip:
            continue
        out.append(finding)
    return out


def worst(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max(findings, key=lambda f: SEVERITY_ORDER[f.severity]).severity
