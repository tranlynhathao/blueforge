"""Control specification loading and validation.

A control file is YAML with a top-level ``controls`` list. Each control names
a check *type* from the fixed registry in ``blueforge.checks`` and supplies
parameters that are validated against that check's declared schema. Control
files cannot carry commands, scripts or paths outside the repository: the
only executable behaviour is the code of the registered checks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

CONTROL_ID = re.compile(r"^[A-Z]{2,6}-\d{3}$")
FAMILIES = {
    "network_exposure",
    "container_privileges",
    "service_configuration",
    "tls",
    "iam",
    "secrets",
    "logging",
    "waf",
    "detection",
    "vulnerability",
    "drift",
    "host_hardening",
}
SEVERITIES = {"critical", "high", "medium", "low", "info"}
ENVIRONMENTS = {"local", "linux-lab", "aws"}
_ALLOWED_KEYS = {
    "id",
    "title",
    "family",
    "severity",
    "environments",
    "rationale",
    "references",
    "check",
    "exception",
}


class SpecError(Exception):
    pass


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    family: str
    severity: str
    environments: tuple[str, ...]
    rationale: str
    check_type: str
    params: dict[str, Any]
    references: tuple[str, ...] = ()
    exception: str | None = None
    source: str = ""


@dataclass
class ParamSpec:
    """Declared parameter schema of a check type."""

    required: dict[str, type | tuple[type, ...]] = field(default_factory=dict)
    optional: dict[str, type | tuple[type, ...]] = field(default_factory=dict)

    def validate(self, where: str, params: Any) -> None:
        if not isinstance(params, dict):
            raise SpecError(f"{where}: params must be a mapping")
        unknown = set(params) - set(self.required) - set(self.optional)
        if unknown:
            raise SpecError(f"{where}: unknown parameter(s) {sorted(unknown)}")
        for key, typ in self.required.items():
            if key not in params:
                raise SpecError(f"{where}: missing required parameter {key!r}")
            _check_type(where, key, params[key], typ)
        for key, typ in self.optional.items():
            if key in params:
                _check_type(where, key, params[key], typ)


def _check_type(where: str, key: str, value: Any, typ: type | tuple[type, ...]) -> None:
    # bool is a subclass of int; reject it where an int is declared.
    if isinstance(value, bool) and typ is int:
        raise SpecError(f"{where}: parameter {key!r} must be int, got bool")
    if not isinstance(value, typ):
        names = typ.__name__ if isinstance(typ, type) else "/".join(t.__name__ for t in typ)
        raise SpecError(f"{where}: parameter {key!r} must be {names}, got {type(value).__name__}")


def load_controls(paths: list[Path], registry: dict[str, Any]) -> list[Control]:
    controls: list[Control] = []
    seen: set[str] = set()
    for path in sorted(paths):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as e:
            raise SpecError(f"{path}: invalid YAML: {e}") from e
        if not isinstance(doc, dict) or not isinstance(doc.get("controls"), list):
            raise SpecError(f"{path}: expected a mapping with a 'controls' list")
        for i, raw in enumerate(doc["controls"]):
            c = _parse_control(f"{path.name}[{i}]", raw, registry)
            if c.id in seen:
                raise SpecError(f"{path.name}: duplicate control id {c.id}")
            seen.add(c.id)
            controls.append(Control(**{**c.__dict__, "source": str(path)}))
    if not controls:
        raise SpecError("no controls found")
    return controls


def _parse_control(where: str, raw: Any, registry: dict[str, Any]) -> Control:
    if not isinstance(raw, dict):
        raise SpecError(f"{where}: control must be a mapping")
    unknown = set(raw) - _ALLOWED_KEYS
    if unknown:
        raise SpecError(f"{where}: unknown key(s) {sorted(unknown)}")
    cid = raw.get("id")
    if not isinstance(cid, str) or not CONTROL_ID.match(cid):
        raise SpecError(f"{where}: id must match {CONTROL_ID.pattern}")
    where = f"{where} {cid}"
    for key in ("title", "rationale"):
        if not isinstance(raw.get(key), str) or not raw[key].strip():
            raise SpecError(f"{where}: {key} is required")
    if raw.get("family") not in FAMILIES:
        raise SpecError(f"{where}: family must be one of {sorted(FAMILIES)}")
    if raw.get("severity") not in SEVERITIES:
        raise SpecError(f"{where}: severity must be one of {sorted(SEVERITIES)}")
    envs = raw.get("environments")
    if not isinstance(envs, list) or not envs or not set(envs) <= ENVIRONMENTS:
        raise SpecError(f"{where}: environments must be a non-empty subset of {sorted(ENVIRONMENTS)}")
    refs = raw.get("references", [])
    if not isinstance(refs, list) or not all(isinstance(r, str) for r in refs):
        raise SpecError(f"{where}: references must be a list of strings")
    exc = raw.get("exception")
    if exc is not None and (not isinstance(exc, str) or not re.match(r"^EXC-\d{3}$", exc)):
        raise SpecError(f"{where}: exception must reference an EXC-nnn entry")
    check = raw.get("check")
    if not isinstance(check, dict) or set(check) - {"type", "params"}:
        raise SpecError(f"{where}: check must be a mapping with 'type' and 'params'")
    ctype = check.get("type")
    if ctype not in registry:
        raise SpecError(f"{where}: unknown check type {ctype!r}")
    params = check.get("params", {}) or {}
    registry[ctype].params.validate(f"{where} ({ctype})", params)
    registry[ctype].validate_values(f"{where} ({ctype})", params)
    return Control(
        id=cid,
        title=raw["title"].strip(),
        family=raw["family"],
        severity=raw["severity"],
        environments=tuple(envs),
        rationale=raw["rationale"].strip(),
        check_type=ctype,
        params=params,
        references=tuple(refs),
        exception=exc,
    )
