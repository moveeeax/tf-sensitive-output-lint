"""The parsed model the checks run against.

One pass per file collects variables, resources, data sources, locals, module calls
and outputs. A second step joins them into a :class:`Model` with the lookups the
checks need: which variables are sensitive, which resource types exist, which
directory a module call points at.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from . import hcl, references
from .references import Reference


@dataclass
class Variable:
    name: str
    file: str
    line: int
    sensitive: bool


@dataclass
class ResourceDecl:
    type: str
    name: str
    file: str
    line: int
    mode: str  # "resource" or "data"


@dataclass
class LocalDef:
    name: str
    file: str
    line: int
    value: str


@dataclass
class ModuleCall:
    name: str
    file: str
    line: int
    source: str


@dataclass
class Output:
    name: str
    file: str
    line: int
    value: str
    sensitive: bool
    description: str | None
    description_line: int | None


@dataclass
class FileModel:
    path: str
    outputs: list[Output] = field(default_factory=list)
    variables: list[Variable] = field(default_factory=list)
    resources: list[ResourceDecl] = field(default_factory=list)
    locals: list[LocalDef] = field(default_factory=list)
    modules: list[ModuleCall] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


@dataclass
class Model:
    files: list[FileModel] = field(default_factory=list)

    @property
    def outputs(self) -> list[Output]:
        return [o for f in self.files for o in f.outputs]

    @property
    def warnings(self) -> list[str]:
        return [w for f in self.files for w in f.warnings]

    @property
    def known_resources(self) -> frozenset[tuple[str, str]]:
        return frozenset(
            (r.type, r.name) for f in self.files for r in f.resources
        )

    def sensitive_variables(self) -> set[str]:
        return {v.name for f in self.files for v in f.variables if v.sensitive}

    def variables_by_name(self) -> dict[str, Variable]:
        return {v.name: v for f in self.files for v in f.variables}

    def locals_in(self, path: str) -> dict[str, LocalDef]:
        """Locals visible from ``path``: Terraform scopes them per directory."""
        directory = os.path.dirname(os.path.abspath(path))
        out: dict[str, LocalDef] = {}
        for f in self.files:
            if os.path.dirname(os.path.abspath(f.path)) == directory:
                for local in f.locals:
                    out.setdefault(local.name, local)
        return out

    def modules_in(self, path: str) -> dict[str, ModuleCall]:
        directory = os.path.dirname(os.path.abspath(path))
        out: dict[str, ModuleCall] = {}
        for f in self.files:
            if os.path.dirname(os.path.abspath(f.path)) == directory:
                for call in f.modules:
                    out.setdefault(call.name, call)
        return out

    def outputs_in_dir(self, directory: str) -> dict[str, Output]:
        directory = os.path.abspath(directory)
        out: dict[str, Output] = {}
        for f in self.files:
            if os.path.dirname(os.path.abspath(f.path)) == directory:
                for output in f.outputs:
                    out.setdefault(output.name, output)
        return out


def parse_text(text: str, path: str) -> FileModel:
    """Parse one .tf document into a :class:`FileModel`."""
    model = FileModel(path=path)
    stripped = hcl.strip_noise(text)
    blocks, warnings = hcl.split_blocks(stripped, nested=False)
    for warning in warnings:
        model.warnings.append(f"{path}: {warning}")
    for block in blocks:
        args = hcl.parse_arguments(block.body, base_line=block.line)
        if block.type == "output" and block.labels:
            description = args.get("description")
            model.outputs.append(
                Output(
                    name=block.label,
                    file=path,
                    line=block.line,
                    value=args["value"].value if "value" in args else "",
                    sensitive="sensitive" in args and args["sensitive"].is_true(),
                    description=description.literal() if description else None,
                    description_line=description.line if description else None,
                )
            )
        elif block.type == "variable" and block.labels:
            model.variables.append(
                Variable(
                    name=block.label,
                    file=path,
                    line=block.line,
                    sensitive="sensitive" in args and args["sensitive"].is_true(),
                )
            )
        elif block.type in ("resource", "data") and len(block.labels) >= 2:
            model.resources.append(
                ResourceDecl(
                    type=block.labels[0],
                    name=block.labels[1],
                    file=path,
                    line=block.line,
                    mode=block.type,
                )
            )
        elif block.type == "locals":
            for name, arg in args.items():
                model.locals.append(LocalDef(name=name, file=path, line=arg.line, value=arg.value))
        elif block.type == "module" and block.labels:
            source = args.get("source")
            model.modules.append(
                ModuleCall(
                    name=block.label,
                    file=path,
                    line=block.line,
                    source=(source.literal() or "") if source else "",
                )
            )
    return model


def parse_file(path: Path) -> FileModel:
    text = path.read_text(encoding="utf-8", errors="replace")
    return parse_text(text, str(path))


def build(files: list[FileModel]) -> Model:
    return Model(files=list(files))


def resolve_refs(model: Model, output: Output, depth: int = 1) -> list[Reference]:
    """References of an output's value, following ``local.*`` ``depth`` levels deep."""
    known = model.known_resources
    refs = references.extract(output.value, known)
    locals_here = model.locals_in(output.file)
    seen_locals: set[str] = set()
    frontier = list(refs)
    for _ in range(max(depth, 0)):
        nxt: list[Reference] = []
        for ref in frontier:
            if ref.kind != references.LOCAL or ref.name in seen_locals:
                continue
            seen_locals.add(ref.name)
            definition = locals_here.get(ref.name)
            if definition is None:
                continue
            for derived in references.extract(definition.value, known, via=f"local.{ref.name}"):
                if derived.kind == references.LOCAL and derived.name in seen_locals:
                    continue
                refs.append(derived)
                nxt.append(derived)
        frontier = nxt
        if not frontier:
            break
    return refs
