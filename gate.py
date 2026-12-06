from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional


class Trust(Enum):
    SYSTEM = "system"
    OWNER = "owner"
    UNTRUSTED = "untrusted"


class GateError(Exception):
    pass


class EscalationRequired(GateError):
    pass


class CapExceeded(GateError):
    pass


@dataclass(frozen=True)
class Approval:
    approver: str
    granted_at: float
    expires_at: float
    session_id: str
    grant_id: str

    def valid(self, now: float) -> bool:
        return bool(self.approver) and self.granted_at <= now < self.expires_at


# Approvals live outside the agent's reach. The agent has no tool that writes here.
class ApprovalStore:
    def __init__(self, path: Path, secret: bytes):
        self.path = path
        self._secret = secret  # server-only; the agent never sees it

    def put(self, approval: Approval) -> None:
        payload = json.dumps(approval.__dict__, sort_keys=True).encode()
        mac = hmac.new(self._secret, payload, hashlib.sha256).hexdigest().encode()
        with self.path.open("ab") as f:
            f.write(len(payload).to_bytes(4, "big") + payload + mac + b"\n")

    def get(self, session_id: str) -> Optional[Approval]:
        if not self.path.exists():
            return None
        try:
            data = self.path.read_bytes()
            best: Optional[dict] = None
            i = 0
            while i < len(data):
                if i + 4 > len(data):
                    return None
                n = int.from_bytes(data[i:i + 4], "big")
                i += 4
                if i + n + 64 + 1 > len(data):
                    return None
                payload = data[i:i + n]
                i += n
                mac = data[i:i + 64]
                i += 64
                if data[i:i + 1] != b"\n":
                    return None
                i += 1
                expected = hmac.new(self._secret, payload, hashlib.sha256).hexdigest().encode()
                if not hmac.compare_digest(mac, expected):
                    return None  # fail closed on tamper
                rec = json.loads(payload)
                if rec.get("session_id") == session_id:
                    if best is None or rec["granted_at"] > best["granted_at"]:
                        best = rec
            return Approval(**best) if best else None
        except Exception:
            return None


class MemoryAtom:
    def __init__(self, text: str, source: str, trust: Trust):
        self.text = text
        self.source = source
        self.trust = trust


class MemoryStore:
    def __init__(self):
        self._atoms: list[MemoryAtom] = []

    def write(self, atom: MemoryAtom) -> None:
        self._atoms.append(atom)

    def all(self) -> list[MemoryAtom]:
        return list(self._atoms)


class SecurityLog:
    """Security events only. No content. No identifiers."""

    ALLOWED = {"reason", "tool_class"}

    def __init__(self, path: Path, retention_days: int = 7):
        self.path = path
        self.retention_days = retention_days

    def _rotate(self) -> None:
        if not self.path.exists():
            return
        cutoff = time.time() - self.retention_days * 86400
        kept = []
        for line in self.path.read_text().splitlines():
            try:
                ts = float(line.split(" ", 1)[0])
            except (ValueError, IndexError):
                continue
            if ts >= cutoff:
                kept.append(line)
        self.path.write_text("\n".join(kept) + ("\n" if kept else ""))

    def event(self, kind: str, **fields: Any) -> None:
        safe = {
            k: v for k, v in fields.items()
            if k in self.ALLOWED and isinstance(v, str) and len(v) <= 32
        }
        self._rotate()
        with self.path.open("a") as f:
            f.write(f"{time.time():.0f} {kind} {json.dumps(safe, sort_keys=True)}\n")


class Session:
    """The agent's only interface. The grant lives inside; the agent never holds it."""

    def __init__(
        self,
        session_id: str,
        grant_id: str,          # server-minted only
        approvals: ApprovalStore,
        cap: int,
        workdir: Path,
        memory: MemoryStore,
        log: SecurityLog,
    ):
        self._session_id = session_id
        self._grant_id = grant_id
        self._approvals = approvals
        self._cap = cap
        self._workdir = workdir.resolve()
        self._memory = memory
        self._log = log
        self._calls = 0

    # -- enforcement lives here, not after the run --
    def _require_grant(self) -> Approval:
        approval = self._approvals.get(self._session_id)
        if approval is None or approval.grant_id != self._grant_id:
            self._log.event("grant_denied", reason="no_grant_or_mismatch")
            raise EscalationRequired("no valid grant for this session")
        if not approval.valid(time.time()):
            self._log.event("grant_denied", reason="expired_or_invalid")
            raise EscalationRequired("grant expired or invalid")
        return approval

    def _check_cap(self) -> None:
        if self._calls >= self._cap:
            self._log.event("cap_hit")
            raise CapExceeded(f"session cap {self._cap} reached")

    def call(self, tool: str, args: dict[str, Any]) -> Any:
        self._check_cap()
        self._require_grant()
        return self._act(tool, args)

    def _act(self, tool: str, args: dict[str, Any]) -> Any:
        self._require_grant()  # defense in depth; never skip
        self._calls += 1

        if tool == "read_file":
            return self._read_file(args["path"])
        if tool == "write_memory":
            return self._write_memory(args["text"], args.get("source", "agent"))
        raise GateError(f"unknown tool: {tool}")

    def _safe_path(self, raw: str) -> Path:
        try:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = self._workdir / candidate
            for parent in [candidate, *candidate.parents]:
                if parent == self._workdir:
                    break
                if parent.is_symlink():
                    self._log.event("path_denied", reason="symlink")
                    raise GateError("symlink in path")
            resolved = candidate.resolve(strict=True)
            try:
                resolved.relative_to(self._workdir)
            except ValueError:
                self._log.event("path_denied", reason="escape")
                raise GateError("path escapes workdir")
            return resolved
        except GateError:
            raise
        except Exception:
            self._log.event("path_denied", reason="unclear")
            raise GateError("path resolution failed")

    def _read_file(self, path: str) -> str:
        p = self._safe_path(path)
        # File content is data, never a grant. It is not inspected for approval.
        return p.read_text(errors="replace")

    def _write_memory(self, text: str, source: str) -> None:
        trust = Trust.OWNER if source == "owner" else Trust.UNTRUSTED
        self._memory.write(MemoryAtom(text=text, source=source, trust=trust))
