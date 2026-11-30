"""The known-secret attribute table and the check catalogue.

The table ships as JSON inside the package so a provider's secret attribute is a
one-file change rather than a fork: ``--rules extra.json`` merges, and
``--rules-mode replace`` swaps the table entirely.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DATA_FILE = Path(__file__).with_name("data") / "secret_attributes.json"

HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = {INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3}


@dataclass(frozen=True)
class Check:
    id: str
    severity: str
    title: str
    opt_in: bool = False


CHECKS: tuple[Check, ...] = (
    Check("SENSITIVE_VAR_LEAK", HIGH, "output exports a sensitive variable without sensitive = true"),
    Check("SECRET_ATTRIBUTE_LEAK", HIGH, "output exports a known-secret attribute without sensitive = true"),
    Check("WHOLE_RESOURCE_EXPORT", MEDIUM, "output exports a whole resource object that carries a secret attribute"),
    Check("SENSITIVE_IN_DESCRIPTION", MEDIUM, "output description contains something that looks like a secret"),
    Check("MODULE_OUTPUT_UNMARKED", MEDIUM, "output re-exports a sensitive module output without sensitive = true"),
    Check("SUSPICIOUS_OUTPUT_NAME", LOW, "output name suggests a secret and carries no sensitive marker"),
    Check("REDUNDANT_SENSITIVE", INFO, "sensitive = true on an output with no sensitive reference", opt_in=True),
)

CHECKS_BY_ID = {c.id: c for c in CHECKS}

#: Output names that read like a secret even when the expression cannot be resolved.
SUSPICIOUS_NAME_RE = re.compile(
    r"(?:^|_)(?:password|passwd|secret|token|private_key|privatekey|credential|credentials|apikey|api_key)(?:$|_)",
    re.IGNORECASE,
)

#: Literals inside a description that are almost certainly a real secret.
DESCRIPTION_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("an AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("a PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("a GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b")),
    ("an inline password", re.compile(r"(?:password|passwd|secret|token)\s*[:=]\s*\S{8,}", re.IGNORECASE)),
    ("a long opaque literal", re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")),
)


class Rules:
    """The secret-attribute table, queried by resource type and attribute path."""

    def __init__(self, secret_attributes: dict[str, list[str]]):
        self.secret_attributes = {k: list(v) for k, v in secret_attributes.items()}

    @classmethod
    def load(cls, extra: Path | None = None, mode: str = "merge") -> "Rules":
        table = _read(DATA_FILE)
        if extra is not None:
            override = _read(extra)
            if mode == "replace":
                table = override
            else:
                for resource_type, attributes in override.items():
                    merged = table.setdefault(resource_type, [])
                    for attribute in attributes:
                        if attribute not in merged:
                            merged.append(attribute)
        return cls(table)

    def attributes_for(self, resource_type: str) -> list[str]:
        return self.secret_attributes.get(resource_type, [])

    def is_secret(self, resource_type: str, attribute: str) -> bool:
        if not attribute:
            return False
        head = attribute.split(".")[0]
        return head in self.secret_attributes.get(resource_type, [])

    def carries_secret(self, resource_type: str) -> bool:
        return bool(self.secret_attributes.get(resource_type))

    def __len__(self) -> int:
        return len(self.secret_attributes)


def _read(path: Path) -> dict[str, list[str]]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: not valid JSON ({exc.msg} at line {exc.lineno})") from exc
    table = raw.get("secret_attributes", raw) if isinstance(raw, dict) else None
    if not isinstance(table, dict):
        raise ValueError(f"{path}: expected an object of resource_type -> [attribute, ...]")
    out: dict[str, list[str]] = {}
    for resource_type, attributes in table.items():
        if resource_type.startswith("$"):
            continue
        if isinstance(attributes, str):
            attributes = [attributes]
        if not isinstance(attributes, list) or not all(isinstance(a, str) for a in attributes):
            raise ValueError(f"{path}: {resource_type} must map to a list of attribute names")
        out[resource_type] = attributes
    return out
