"""Source identity and durable storage for offline investigation cases."""

import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
from tempfile import NamedTemporaryFile


def fingerprint(path):
    """Read a regular file once, rejecting a concurrent replacement or edit."""
    path = Path(path)
    if not path.is_file():
        raise FileNotFoundError(f"Capture unavailable: {path}")
    before = path.stat()
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    after = path.stat()
    if (not os.path.samestat(before, after)
            or before.st_size != after.st_size
            or before.st_mtime_ns != after.st_mtime_ns):
        raise OSError("The capture changed while computing its SHA-256.")
    return {
        "size_bytes": after.st_size,
        "modified_time_ns": after.st_mtime_ns,
        "hash_algorithm": "SHA-256",
        "sha256": digest.hexdigest(),
    }


def verify_capture(baseline, path):
    """Keep the observation separate from the original analysis identity."""
    result = {"status": "missing", "label": "source PCAP not found",
              "current_sha256": None}
    if not path:
        return result
    try:
        if not Path(path).is_file():
            return result
        expected = str(baseline.get("sha256") or "").strip().lower()
        if not expected:
            stat = Path(path).stat()
            changed = (baseline.get("size_bytes") not in (None, stat.st_size)
                       or baseline.get("modified_time_ns") not in (None, stat.st_mtime_ns))
            result.update(
                status="legacy_changed" if changed else "unverified",
                label=("source metadata changed, no saved SHA-256" if changed
                       else "unverified, no saved SHA-256"),
            )
            return result
        current = fingerprint(path)["sha256"]
    except (OSError, ValueError) as error:
        result.update(status="error", label=f"verification error: {error}")
        return result
    match = expected == current
    result.update(status="verified" if match else "mismatch",
                  label="SHA-256 verified" if match else "SHA-256 mismatch",
                  current_sha256=current)
    return result


def saved_source_path(value):
    """Only automatically access absolute, local capture paths from saved cases."""
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    path = Path(value)
    win_path = PureWindowsPath(value)
    if (not path.is_absolute() or ".." in path.parts
            or value.startswith(("//", "\\\\")) or win_path.is_reserved()
            or ":" in value[len(win_path.drive):]
            or path.suffix.lower() not in {".pcap", ".pcapng", ".cap"}):
        return None
    return path


def write_case(path, case):
    """Replace the previous file only after a complete, flushed JSON write."""
    path = Path(path)
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=".pcapcase-", suffix=".tmp", delete=False
        ) as stream:
            temporary = Path(stream.name)
            json.dump(case, stream, indent=2, default=str)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass
