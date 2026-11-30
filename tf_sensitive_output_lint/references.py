"""Reference extraction from an HCL expression.

An expression is just text here. What matters is which addresses it touches:
``var.x``, ``local.x``, ``aws_db_instance.main.password``, ``data.aws_ssm_parameter.k.value``
or ``module.db.password``. Index and splat segments are dropped first so
``aws_iam_access_key.ci[*].secret`` reads the same as the plain attribute.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_INDEX_RE = re.compile(r"(?<=[A-Za-z0-9_\"\)\]])\[[^\[\]]*\]")
_PATH_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_-]*(?:\.(?:[A-Za-z_][A-Za-z0-9_-]*|\*))+")

#: Addresses that never point at user data and would only add noise.
SCOPED = frozenset({"each", "count", "self", "path", "terraform", "provider"})

VAR = "var"
LOCAL = "local"
DATA = "data"
MODULE = "module"
RESOURCE = "resource"
UNKNOWN = "unknown"


@dataclass(frozen=True)
class Reference:
    """One address found inside an expression."""

    raw: str
    kind: str
    type: str = ""
    name: str = ""
    attr: str = ""
    via: str = ""

    @property
    def address(self) -> str:
        """The address without the attribute, e.g. ``aws_db_instance.main``."""
        if self.kind == DATA:
            return f"data.{self.type}.{self.name}"
        if self.kind == RESOURCE:
            return f"{self.type}.{self.name}"
        if self.kind in (VAR, LOCAL, MODULE):
            return f"{self.kind}.{self.name}"
        return self.raw

    def describe(self) -> str:
        return self.raw if not self.via else f"{self.raw} (via {self.via})"


def normalize(expression: str) -> str:
    """Drop index/splat brackets so attribute paths read uniformly."""
    previous = None
    text = expression
    while previous != text:
        previous = text
        text = _INDEX_RE.sub("", text)
    return text


def extract(expression: str, known_resources: frozenset[tuple[str, str]] = frozenset(), via: str = "") -> list[Reference]:
    """Return the references in ``expression``, in order, de-duplicated.

    ``known_resources`` are the ``(type, name)`` pairs declared in the scanned
    tree. A bare ``foo.bar.baz`` is only called a resource reference when it is
    either declared there or looks like a provider-prefixed type, which keeps
    ``jsonencode`` chains and object attribute access out of the results.
    """
    seen: set[tuple[str, str, str, str]] = set()
    refs: list[Reference] = []
    for match in _PATH_RE.finditer(normalize(expression)):
        raw = match.group(0)
        parts = [p for p in raw.split(".") if p != "*"]
        ref = _classify(raw, parts, known_resources, via)
        if ref is None:
            continue
        key = (ref.kind, ref.type, ref.name, ref.attr)
        if key in seen:
            continue
        seen.add(key)
        refs.append(ref)
    return refs


def _classify(
    raw: str,
    parts: list[str],
    known_resources: frozenset[tuple[str, str]],
    via: str,
) -> Reference | None:
    head = parts[0]
    if head in SCOPED or len(parts) < 2:
        return None
    if head == VAR:
        return Reference(raw, VAR, name=parts[1], attr=".".join(parts[2:]), via=via)
    if head in (LOCAL, "locals"):
        return Reference(raw, LOCAL, name=parts[1], attr=".".join(parts[2:]), via=via)
    if head == MODULE:
        return Reference(raw, MODULE, name=parts[1], attr=".".join(parts[2:]), via=via)
    if head == DATA:
        if len(parts) < 3:
            return None
        return Reference(raw, DATA, type=parts[1], name=parts[2], attr=".".join(parts[3:]), via=via)
    if (head, parts[1]) in known_resources or _looks_like_resource_type(head):
        return Reference(raw, RESOURCE, type=head, name=parts[1], attr=".".join(parts[2:]), via=via)
    return Reference(raw, UNKNOWN, name=raw, via=via)


def _looks_like_resource_type(head: str) -> bool:
    """A provider-prefixed type such as ``aws_db_instance`` or ``tls_private_key``."""
    return "_" in head and not head.startswith("_") and head.islower()
