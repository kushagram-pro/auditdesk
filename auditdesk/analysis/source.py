"""Reads a Soroban crate into a small model the rules can ask questions of."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import tree_sitter_rust
from tree_sitter import Language, Node, Parser

_PARSER = Parser(Language(tree_sitter_rust.language()))

_WRITES = re.compile(r"\.\s*(set|remove|update|try_update)\s*\(")
_MOVES_TOKENS = re.compile(r"\.\s*(transfer|transfer_from|mint|burn|burn_from|clawback)\s*\(")
# Direct calls, plus the access-control macros and helpers of OpenZeppelin's Stellar library.
_AUTH = re.compile(
    r"require_auth|only_owner|only_admin|only_role|has_role|only_any_role"
    r"|enforce_owner_auth|enforce_admin_auth|ensure_role"
)
INIT_NAMES = {"init", "initialize", "initialise", "setup"}


@dataclass(frozen=True)
class Param:
    name: str
    type: str


@dataclass
class Function:
    name: str
    params: list[Param]
    returns: str
    doc: str
    file: str
    line: int
    code: str
    """Source with comments removed, including attributes above the function."""
    module: str = "crate"
    contract: str | None = None
    """The contract this is an exported entry point of, if any."""
    writes: bool = False
    moves_tokens: bool = False
    auth: bool = False
    """Storage writes, token moves and auth checks, followed through helpers."""

    @property
    def changes_state(self) -> bool:
        return self.writes or self.moves_tokens

    @property
    def is_init(self) -> bool:
        return self.name in INIT_NAMES

    @property
    def signature(self) -> str:
        args = ", ".join(f"{p.name}: {p.type}" for p in self.params)
        return f"{self.name}({args})" + (f" -> {self.returns}" if self.returns else "")


@dataclass
class TypeDef:
    name: str
    fields: list[Param] | None = None
    """Named fields of a struct; None for an enum."""
    unit_variants: list[str] = field(default_factory=list)


@dataclass
class Crate:
    root: Path
    name: str
    functions: list[Function]
    types: dict[str, TypeDef]
    modules: list[str]
    files: dict[str, str]
    overflow_checks: bool

    @property
    def entry_points(self) -> list[Function]:
        return [f for f in self.functions if f.contract]

    @property
    def contracts(self) -> list[str]:
        return list(dict.fromkeys(f.contract for f in self.functions if f.contract))

    def entry(self, contract: str) -> list[Function]:
        return [f for f in self.functions if f.contract == contract]

    def reachable_code(self, function: Function) -> str:
        """The function's code together with every local function it can call."""
        by_name: dict[str, list[Function]] = {}
        for f in self.functions:
            by_name.setdefault(f.name, []).append(f)
        seen: list[Function] = [function]
        for current in seen:
            for called in re.findall(r"(?<!\.)\b(\w+)\s*(?:::<[^>]*>)?\(", current.code):
                seen.extend(f for f in by_name.get(called, []) if f not in seen)
            for called in re.findall(r"self\s*\.\s*(\w+)\s*\(", current.code):
                seen.extend(f for f in by_name.get(called, []) if f not in seen)
        return "\n".join(f.code for f in seen)


class NotAContract(ValueError):
    """The folder does not hold exactly one Soroban contract crate."""


def find_crate(path: Path) -> Path:
    """The crate folder with a Soroban contract at or below `path`."""
    path = path.resolve()
    if not path.is_dir():
        raise NotAContract(f"{path} is not a folder")
    manifests = [path / "Cargo.toml"] if (path / "Cargo.toml").exists() else []
    manifests += sorted(
        m
        for m in path.rglob("Cargo.toml")
        if m != path / "Cargo.toml" and not {"target", "node_modules"} & set(m.parts)
    )
    crates = [m.parent for m in manifests if _has_contract(m.parent)]
    if not crates:
        raise NotAContract(f"no #[contractimpl] found under {path}")
    if crates[0] != path and len(crates) > 1:
        listed = ", ".join(str(c.relative_to(path)) for c in crates)
        raise NotAContract(f"several contracts found, name one of: {listed}")
    return crates[0]


def _has_contract(folder: Path) -> bool:
    return any(
        "contractimpl" in f.read_text(encoding="utf-8", errors="replace")
        for f in (folder / "src").rglob("*.rs")
    )


def workspace_root(crate: Path) -> Path:
    """The folder whose manifest sets the build profile for `crate`."""
    for folder in (crate, *crate.parents):
        manifest = folder / "Cargo.toml"
        if not manifest.exists():
            continue
        workspace = _toml(manifest).get("workspace")
        if workspace is None:
            continue
        inside = crate.relative_to(folder).as_posix()
        excluded = any(
            inside == e or inside.startswith(f"{e}/") for e in workspace.get("exclude", [])
        )
        return crate if excluded else folder
    return crate


def _toml(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def load_crate(path: Path) -> Crate:
    root = find_crate(path)
    manifest = _toml(root / "Cargo.toml")
    release = _toml(workspace_root(root) / "Cargo.toml").get("profile", {}).get("release", {})
    crate = Crate(
        root=root,
        name=manifest["package"]["name"],
        functions=[],
        types={},
        modules=[],
        files={},
        # Cargo leaves overflow checks off in release builds unless told otherwise.
        overflow_checks=bool(release.get("overflow-checks", False)),
    )
    test_modules: set[str] = set()
    for file in sorted((root / "src").rglob("*.rs"), key=lambda f: (f.name != "lib.rs", f)):
        relative = file.relative_to(root / "src")
        parts = [p for p in relative.with_suffix("").parts if p not in ("lib", "mod")]
        if any(p in test_modules or p in ("test", "tests", "testutils") for p in parts):
            continue
        text = file.read_text(encoding="utf-8")
        shown = f"src/{relative.as_posix()}"
        crate.files[shown] = text
        module = "::".join(["crate", *parts])
        crate.modules.append(module)
        tree = _PARSER.parse(text.encode())
        _read_items(tree.root_node, crate, shown, module, test_modules)
    if not crate.entry_points:
        raise NotAContract(f"no public contract functions found in {root}")
    for function in crate.functions:
        code = crate.reachable_code(function)
        function.writes = ".storage()" in re.sub(r"\s", "", code) and bool(_WRITES.search(code))
        function.moves_tokens = bool(_MOVES_TOKENS.search(code))
        function.auth = bool(_AUTH.search(code))
    return crate


def _text(node: Node | None) -> str:
    return node.text.decode() if node and node.text else ""


def _code(node: Node) -> str:
    """Source text of `node` with comments blanked out."""
    raw = node.text or b""
    out = bytearray(raw)
    for child in _walk(node):
        if child.type in ("line_comment", "block_comment"):
            start, end = child.start_byte - node.start_byte, child.end_byte - node.start_byte
            out[start:end] = bytes(c if c == 10 else 32 for c in raw[start:end])
    return out.decode()


def _walk(node: Node) -> Iterator[Node]:
    yield node
    for child in node.children:
        yield from _walk(child)


def _with_attributes(parent: Node) -> Iterator[tuple[Node, str, str]]:
    """Items in a block, each with the attributes and docs written above it."""
    attributes, docs = [], []
    for child in parent.named_children:
        if child.type == "attribute_item":
            attributes.append(_text(child))
        elif child.type in ("line_comment", "block_comment"):
            if _text(child).startswith("///"):
                docs.append(_text(child).lstrip("/").strip())
        else:
            yield child, " ".join(attributes), " ".join(docs)
            attributes, docs = [], []


def _read_items(parent: Node, crate: Crate, file: str, module: str, test_modules: set[str]) -> None:
    for item, attributes, doc in _with_attributes(parent):
        if re.search(r"cfg\s*\((.*\W)?(test|feature\s*=\s*\"testutils\")\W", attributes):
            if item.type == "mod_item":
                test_modules.add(_text(item.child_by_field_name("name")))
            continue
        body = item.child_by_field_name("body")
        if item.type == "mod_item" and body:
            name = _text(item.child_by_field_name("name"))
            crate.modules.append(f"{module}::{name}")
            _read_items(body, crate, file, f"{module}::{name}", test_modules)
        elif item.type == "function_item":
            crate.functions.append(_function(item, attributes, doc, file, module))
        elif item.type == "impl_item" and body:
            exported = "contractimpl" in attributes
            contract = _text(item.child_by_field_name("type"))
            is_trait = item.child_by_field_name("trait") is not None
            for member, member_attributes, member_doc in _with_attributes(body):
                if member.type != "function_item":
                    continue
                f = _function(member, member_attributes, member_doc, file, module)
                public = any(c.type == "visibility_modifier" for c in member.children)
                if exported and (public or is_trait):
                    f.contract = contract
                crate.functions.append(f)
        elif item.type in ("struct_item", "enum_item") and "contracttype" in attributes and body:
            name = _text(item.child_by_field_name("name"))
            crate.types[name] = _typedef(name, item.type, body)


def _function(node: Node, attributes: str, doc: str, file: str, module: str) -> Function:
    params = []
    parameters = node.child_by_field_name("parameters")
    for p in parameters.named_children if parameters else []:
        if p.type != "parameter":
            continue
        kind = " ".join(_text(p.child_by_field_name("type")).split())
        if re.fullmatch(r"&?\s*(soroban_sdk::)?Env", kind):
            continue
        params.append(Param(_text(p.child_by_field_name("pattern")).removeprefix("mut "), kind))
    return Function(
        name=_text(node.child_by_field_name("name")),
        params=params,
        returns=" ".join(_text(node.child_by_field_name("return_type")).split()),
        doc=doc,
        file=file,
        line=node.start_point[0] + 1,
        code=f"{attributes}\n{_code(node)}",
        module=module,
    )


def _typedef(name: str, kind: str, body: Node) -> TypeDef:
    if kind == "enum_item":
        units = [
            _text(v.child_by_field_name("name"))
            for v in body.named_children
            if v.type == "enum_variant" and v.child_by_field_name("body") is None
        ]
        return TypeDef(name, None, units)
    fields = [
        Param(_text(f.child_by_field_name("name")), _text(f.child_by_field_name("type")))
        for f in body.named_children
        if f.type == "field_declaration"
    ]
    return TypeDef(name, fields)
