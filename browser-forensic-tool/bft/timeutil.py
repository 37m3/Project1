"""Timestamp conversion helpers. All output is UTC ISO-8601."""

from __future__ import annotations

import datetime as _dt

UTC = _dt.timezone.utc
_WEBKIT_EPOCH = _dt.datetime(1601, 1, 1, tzinfo=UTC)
_UNIX_EPOCH = _dt.datetime(1970, 1, 1, tzinfo=UTC)


def utc_now_iso() -> str:
    return _dt.datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def webkit_to_iso(value) -> str:
    """Chromium/WebKit time: microseconds since 1601-01-01 UTC."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return ""
    if v <= 0:
        return ""
    try:
        return (_WEBKIT_EPOCH + _dt.timedelta(microseconds=v)).isoformat(timespec="seconds").replace("+00:00", "Z")
    except OverflowError:
        return ""


def filetime_to_iso(value) -> str:
    """Windows FILETIME: 100-ns intervals since 1601-01-01 UTC."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return ""
    if v <= 0:
        return ""
    return webkit_to_iso(v // 10)


def unix_to_iso(value) -> str:
    try:
        v = float(value)
    except (TypeError, ValueError):
        return ""
    if v <= 0:
        return ""
    try:
        return (_UNIX_EPOCH + _dt.timedelta(seconds=v)).isoformat(timespec="seconds").replace("+00:00", "Z")
    except OverflowError:
        return ""


def iso_to_webkit(iso: str) -> int:
    d = _dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    if d.tzinfo is None:
        d = d.replace(tzinfo=UTC)
    return int((d - _WEBKIT_EPOCH) / _dt.timedelta(microseconds=1))
