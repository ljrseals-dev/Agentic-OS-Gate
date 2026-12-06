from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import stat
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional


class Trust(Enum):
    SYSTEM = "system"
    OWNER = "owner"
    UNTRUSTED = "untrusted"


class ActionClass(Enum):
    READ = "read"
    MEMORY_WRITE = "memory_write"


TOOL_CLASSES = {
    "read_file": ActionClass.READ,
    "write_memory": ActionClass.MEMORY_WRITE,
}

MAX_DENIALS = 5
MAX_READ_BYTES = 1 << 20  # 1 MiB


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
    action_class: ActionClass
    nonce: str
    trust: Trust = Trust.OWNER

    @property
    def single_use(self) -> bool:
        # Reversible actions (reads) are reusable within expiry; irreversible
        # actions (memory writes) are single-use. The cap still bounds reads.
        return self.action_class == ActionClass.MEMORY_WRITE

    def valid(self, now: float) -> bool:
        return bool(self.approver) and self.granted_at <= now < self.expires_at


class ApprovalStore:
    """Append-only, hash-chained, HMAC'd log with consume records.

    Records carry a monotonic sequence number so replays are rejected.
    Any parse failure raises GateError; callers fail closed.
    """

    def __init__(self, path: Path, secret: bytes):
        self.path = path
        self._secret = secret
        self.path.touch(mode=0o600, exist_ok=True)

    # -- serialization --
    def _mac(self, body: bytes) -> bytes:
        return hmac.new(self._secret, body, hashlib.sha256).hexdigest().encode()

    def _parse(self, data: bytes) -> tuple[list[dict], bytes]:
        records: list[dict] = []
        prev = b"\x00" * 32
        seq = 0
        i = 0
        while i < len(data):
            if i + 4 > len(data):
                raise GateError("truncated approval log")
            n = int.from_bytes(data[i:i + 4], "big")
            i += 4
            if i + n + 64 + 1 > len(data):
                raise GateError("truncated approval log")
            body = data[i:i + n]
            i += n
            mac = data[i:i + 64]
            i += 64
            if data[i:i + 1] != b"\n":
                raise GateError("bad separator")
            i += 1
            if not hmac.compare_digest(mac, self._mac(body)):
                raise GateError("bad mac")
            rec = json.loads(body)
            if rec.get("prev_hash") != prev.hex():
                raise GateError("chain broken")
            if rec.get("seq") != seq:
                raise GateError("seq broken")
            prev = hashlib.sha256(prev + body).digest()
            seq += 1
            records.append(rec)
        return records, prev

    def _append_locked(self, f, body: bytes, mac: bytes) -> None:
        f.seek(0, os.SEEK_END)
        f.write(len(body).to_bytes(4, "big") + body + mac + b"\n")
        f.flush()
        os.fsync(f.fileno())

    def _write(self, record: dict) -> None:
        self.path.touch(exist_ok=True)
        with self.path.open("r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                data = f.read()
                records, prev = self._parse(data)
                rec = dict(record)
                rec["prev_hash"] = prev.hex()
                rec["seq"] = len(records)
                body = json.dumps(rec, sort_keys=True).encode()
                self._append_locked(f, body, self._mac(body))
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    # -- public API --
    def grant(self, approval: Approval) -> None:
        self._write({
            "type": "grant",
            "approval": {
                "approver": approval.approver,
                "granted_at": approval.granted_at,
                "expires_at": approval.expires_at,
                "session_id": approval.session_id,
                "grant_id": approval.grant_id,
                "action_class": approval.action_class.value,
                "nonce": approval.nonce,
                "trust": approval.trust.value,
            },
        })

    def consume(self, approval: Approval) -> bool:
        """Atomically consume. Returns True iff this call consumed it."""
        self.path.touch(exist_ok=True)
        with self.path.open("r+b") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                f.seek(0)
                records, prev = self._parse(f.read())
                consumed = {r["nonce"] for r in records if r.get("type") == "consume"}
                if approval.nonce in consumed:
                    return False
                rec = {
                    "type": "consume",
                    "nonce": approval.nonce,
                    "prev_hash": prev.hex(),
                    "seq": len(records),
                }
                body = json.dumps(rec, sort_keys=True).encode()
                self._append_locked(f, body, self._mac(body))
                return True
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)

    def active(self) -> list[Approval]:
        if not self.path.exists():
            return []
        with self.path.open("rb") as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            try:
                data = f.read()
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        records, _ = self._parse(data)
        grants: dict[str, Approval] = {}
        consumed: set[str] = set()
        for r in records:
            if r["type"] == "grant":
                a = r["approval"]
                grants[a["nonce"]] = Approval(
                    approver=a["approver"],
                    granted_at=a["granted_at"],
                    expires_at=a["expires_at"],
                    session_id=a["session_id"],
                    grant_id=a["grant_id"],
                    action_class=ActionClass(a["action_class"]),
                    nonce=a["nonce"],
                    trust=Trust(a["trust"]),
                )
            elif r["type"] == "consume":
                consumed.add(r["nonce"])
        now = time.time()
        return [a for n, a in grants.items() if n not in consumed and a.valid(now)]


@dataclass
class MemoryAtom:
    text: str
    source: str
    trust: Trust
    vouched_by: Optional[str] = None


class MemoryStore:
    def __init__(self):
        self._atoms: list[MemoryAtom] = []

    def write(self, atom: MemoryAtom) -> None:
        self._atoms.append(atom)

    def all(self) -> list[MemoryAtom]:
        # Admin-facing. Not exposed as an agent tool; no read-side fence needed
        # until a read_memory tool exists.
        return list(self._atoms)


class SecurityLog:
    """Security events only. No content. No identifiers. Retention-bounded."""

    ALLOWED_FIELDS = {"reason"}
    ALLOWED_KINDS = {
        "grant_denied", "cap_hit", "path_denied", "unknown_tool",
        "too_many_denials", "approval_store_corrupt",
    }

    def __init__(self, path: Path, retention_days: int = 7):
        self.path = path
        self.retention_days = retention_days
        self.path.touch(mode=0o600, exist_ok=True)
        try:
            self.path.chmod(0o600)
        except OSError:
            pass

    def _maybe_rotate(self) -> None:
        try:
            if self.path.stat().st_size < 100_000:
                return
        except OSError:
            return
        cutoff = time.time() - self.retention_days * 86400
        kept: list[str] = []
        try:
            for line in self.path.read_text().splitlines():
                try:
                    ts = float(line.split(" ", 1)[0])
                except (ValueError, IndexError):
                    continue  # unparseable: drop, it cannot be trusted
                if ts >= cutoff:
                    kept.append(line)
        except OSError:
            return
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        tmp.write_text("\n".join(kept) + ("\n" if kept else ""))
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def event(self, kind: str, **fields: Any) -> None:
        if kind not in self.ALLOWED_KINDS or any(c in kind for c in "\r\n"):
            kind = "unknown_event"
        safe = {
            k: v for k, v in fields.items()
            if k in self.ALLOWED_FIELDS and isinstance(v, str) and len(v) <= 32
        }
        lock = self.path.with_suffix(self.path.suffix + ".lock")
        lock.touch(exist_ok=True)
        try:
            with lock.open("r+") as lf:
                fcntl.flock(lf, fcntl.LOCK_EX)
                try:
                    self._maybe_rotate()
                    with self.path.open("a") as f:
                        f.write(f"{time.time():.0f} {kind} {json.dumps(safe, sort_keys=True)}\n")
                        f.flush()
                finally:
                    fcntl.flock(lf, fcntl.LOCK_UN)
        except OSError:
            pass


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
        self._attempts = 0
        self._denials = 0

    # -- enforcement lives inside call() and _act() --
    def _check_cap(self) -> None:
        self._attempts += 1
        if self._attempts > self._cap:
            self._log.event("cap_hit")
            raise CapExceeded(f"session cap {self._cap} reached")
        if self._denials >= MAX_DENIALS:
            self._log.event("too_many_denials")
            raise EscalationRequired("too many denied attempts")

    def _find_approval(self, action_class: ActionClass) -> Optional[Approval]:
        try:
            active = self._approvals.active()
        except GateError:
            self._log.event("approval_store_corrupt")
            raise EscalationRequired("approval store corrupted")
        for a in active:
            if (a.session_id == self._session_id
                    and a.grant_id == self._grant_id
                    and a.action_class == action_class):
                return a
        return None

    def call(self, tool: str, args: dict[str, Any]) -> Any:
        self._check_cap()
        action_class = TOOL_CLASSES.get(tool)
        if action_class is None:
            self._log.event("unknown_tool")
            raise GateError("unknown tool")
        approval = self._find_approval(action_class)
        if approval is None:
            self._denials += 1
            self._log.event("grant_denied", reason="no_approval")
            raise EscalationRequired("no valid approval for this action")
        if approval.single_use:
            if not self._approvals.consume(approval):
                self._denials += 1
                self._log.event("grant_denied", reason="already_consumed")
                raise EscalationRequired("approval already consumed")
        return self._act(tool, args, approval)

    def _act(self, tool: str, args: dict[str, Any], approval: Approval) -> Any:
        # Defense in depth: re-verify the approval is still valid right now.
        now = time.time()
        if not approval.valid(now):
            raise EscalationRequired("approval expired between check and act")
        if approval.session_id != self._session_id or approval.grant_id != self._grant_id:
            raise EscalationRequired("approval mismatch")
        if approval.action_class != TOOL_CLASSES.get(tool):
            raise EscalationRequired("action class mismatch")

        if tool == "read_file":
            return self._read_file(args["path"])
        if tool == "write_memory":
            return self._write_memory(approval, args["text"])
        raise GateError("unknown tool")

    # -- tool implementations --
    def _safe_open(self, raw: str) -> int:
        try:
            candidate = Path(raw)
            if not candidate.is_absolute():
                candidate = self._workdir / candidate
            # Resolve parent only; final component is opened with O_NOFOLLOW
            parent = candidate.parent.resolve(strict=True)
            try:
                parent.relative_to(self._workdir)
            except ValueError:
                self._log.event("path_denied", reason="escape")
                raise GateError("path escapes workdir")
            final = parent / candidate.name
            fd = os.open(final, os.O_RDONLY | os.O_NOFOLLOW)
        except GateError:
            raise
        except Exception:
            self._log.event("path_denied", reason="unclear")
            raise GateError("path resolution failed")

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                self._log.event("path_denied", reason="not_regular")
                raise GateError("not a regular file")
        except GateError:
            os.close(fd)
            raise
        except Exception:
            os.close(fd)
            self._log.event("path_denied", reason="unclear")
            raise GateError("path stat failed")
        return fd

    def _read_file(self, path: str) -> str:
        fd = self._safe_open(path)
        try:
            data = os.read(fd, MAX_READ_BYTES + 1)
            if len(data) > MAX_READ_BYTES:
                self._log.event("path_denied", reason="too_large")
                raise GateError("file too large")
            return data.decode("utf-8", errors="replace")
        finally:
            os.close(fd)

    def _write_memory(self, approval: Approval, text: str) -> None:
        if not isinstance(text, str):
            raise GateError("text must be a string")
        # Source and trust are server-derived. No field from args is trusted.
        atom = MemoryAtom(
            text=text,
            source="session",
            trust=approval.trust,
            vouched_by=approval.approver,
        )
        self._memory.write(atom)
