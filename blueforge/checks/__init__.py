"""Registry of check implementations.

A check type is the only place where behaviour lives. Control files select a
type and pass parameters; the type validates them and decides which fixed
commands or API calls to make. Adding a check type is a code change that goes
through review, which is the point.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any, ClassVar

from ..spec import ParamSpec, SpecError

if TYPE_CHECKING:
    from ..context import RunContext
    from ..evidence import EvidenceStore
    from ..model import CheckOutcome
    from ..spec import Control

REGISTRY: dict[str, Check] = {}

HOSTNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$")
SERVICE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
REPO_PATH = re.compile(r"^(?!/)(?!.*\.\.)[A-Za-z0-9._/-]{1,200}$")


class Check:
    type: ClassVar[str]
    params: ClassVar[ParamSpec]
    env_kinds: ClassVar[frozenset[str]] = frozenset({"local", "aws"})

    def validate_values(self, where: str, params: dict[str, Any]) -> None:
        """Value-level validation beyond types (ranges, patterns)."""

    def run(self, ctx: RunContext, control: Control, store: EvidenceStore) -> CheckOutcome:
        raise NotImplementedError


def register(cls: type[Check]) -> type[Check]:
    if cls.type in REGISTRY:
        raise RuntimeError(f"duplicate check type {cls.type}")
    REGISTRY[cls.type] = cls()
    return cls


def require_port(where: str, value: Any) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise SpecError(f"{where}: invalid port {value!r}")


def require_match(where: str, pattern: re.Pattern[str], value: Any, what: str) -> None:
    if not isinstance(value, str) or not pattern.match(value):
        raise SpecError(f"{where}: invalid {what} {value!r}")


# Import modules for their @register side effects.
from . import (  # noqa: E402,F401
    aws,
    container,
    database,
    detection,
    host,
    http,
    logs,
    network,
    supply_chain,
    tls,
    waf,
)
