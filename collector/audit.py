"""
Tamper-evident alert log. Same hash-chain construction as the vault project,
applied to detection alerts instead of vault operations.

Every alert line includes the SHA-256 hash of the previous line, so any
edit or deletion is detectable. This matters because alerts are the primary
forensic record of what happened during an incident.
"""
import json
import hashlib
from pathlib import Path

GENESIS = "0" * 64


def _hash(prev: str, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256()
    h.update(prev.encode("ascii"))
    h.update(canonical.encode("utf-8"))
    return h.hexdigest()


def append(log_path: Path, alert: dict) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    prev_hash = GENESIS
    if log_path.exists():
        with log_path.open("rb") as f:
            last = None
            for line in f:
                last = line
            if last:
                prev_hash = json.loads(last)["hash"]
    entry = {"prev": prev_hash, "alert": alert}
    entry["hash"] = _hash(prev_hash, alert)
    with log_path.open("a") as f:
        f.write(json.dumps(entry) + "\n")


def verify(log_path: Path) -> tuple[bool, str]:
    if not log_path.exists():
        return True, "log is empty"
    prev_hash = GENESIS
    line_num = 0
    with log_path.open() as f:
        for line_num, line in enumerate(f, start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"line {line_num}: malformed JSON"
            if entry.get("prev") != prev_hash:
                return False, f"line {line_num}: prev hash mismatch (chain broken)"
            expected = _hash(prev_hash, entry["alert"])
            if entry.get("hash") != expected:
                return False, f"line {line_num}: hash mismatch (entry tampered)"
            prev_hash = entry["hash"]
    return True, f"chain intact ({line_num} entries)"
