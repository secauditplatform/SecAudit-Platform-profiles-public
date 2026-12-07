"""Shared helpers for Network Platform audit scripts."""

from __future__ import annotations

import re
from typing import Any, Iterable

VERDICT_RE = re.compile(r"\b(PASS|FAIL|SKIP|ERROR)\b", re.IGNORECASE)


def emit_pass(detail: str = "") -> str:
    detail = str(detail or "").strip()
    return f"PASS: {detail}" if detail else "PASS"


def emit_fail(detail: str = "") -> str:
    detail = str(detail or "").strip()
    return f"FAIL: {detail}" if detail else "FAIL"


def emit_skip(detail: str = "") -> str:
    detail = str(detail or "").strip()
    return f"SKIP: {detail}" if detail else "SKIP"


def emit_error(detail: str = "") -> str:
    detail = str(detail or "").strip()
    return f"ERROR: {detail}" if detail else "ERROR"


def has_verdict(text: str) -> bool:
    return bool(VERDICT_RE.search(str(text or "")))


def normalize_verdict(
    value: Any,
    *,
    label: str = "",
    numeric: bool = False,
    present_ok: bool = False,
) -> str:
    """Convert script-native values into interpreter-friendly output."""
    if value is None:
        return emit_fail(label or "no result")

    if isinstance(value, bool):
        if value:
            return emit_pass(label or "check satisfied")
        return emit_fail(label or "check not satisfied")

    text = str(value).strip()
    if has_verdict(text):
        return text

    if numeric:
        return text if text else emit_fail(label or "value missing")

    lowered = text.lower()
    if lowered in {"true", "yes", "1"}:
        return emit_pass(label or text)
    if lowered in {"false", "no", "0", ""}:
        return emit_fail(label or "not configured")

    if present_ok and text:
        return emit_pass(text[:240])

    if text:
        # Legacy scripts often emit raw CLI/config snippets when configured.
        return emit_pass(text[:240])
    return emit_fail(label or "not configured")


def collect_rule_variables(local_vars: dict[str, Any], *, numeric: set[str] | None = None) -> dict[str, str]:
    numeric = numeric or set()
    out: dict[str, str] = {}
    for key, value in local_vars.items():
        if not re.fullmatch(r"RULE\d+", key):
            continue
        out[key] = normalize_verdict(value, label=key, numeric=key in numeric)
    return out


class ConfigText:
    """Line-based configuration helper for fetch-once-parse-many checks."""

    def __init__(self, lines: Iterable[str]) -> None:
        self.lines = [line.rstrip("\r\n") for line in lines]

    @property
    def text(self) -> str:
        return "\n".join(self.lines)

    def incl(self, pattern: str) -> str:
        matched = [line for line in self.lines if pattern.lower() in line.lower()]
        return "\n".join(matched)

    def lines_i(self, pattern: str) -> list[str]:
        regex = re.compile(pattern, re.IGNORECASE)
        return [line for line in self.lines if regex.search(line)]

    def section(self, header: str) -> str:
        header_re = re.compile(rf"^\s*{re.escape(header)}\s*$", re.IGNORECASE)
        start = None
        for idx, line in enumerate(self.lines):
            if header_re.match(line):
                start = idx
                break
        if start is None:
            return ""
        collected: list[str] = []
        for line in self.lines[start + 1 :]:
            if line and not line.startswith(" ") and not line.startswith("\t") and not line.startswith("!"):
                if collected:
                    break
            collected.append(line)
            if line.strip() == "!":
                break
        return "\n".join(collected)

    def section_lines(self, header: str) -> list[str]:
        return [line for line in self.section(header).splitlines() if line.strip()]


class CiscoRunningConfig(ConfigText):
    """Cisco IOS running-config parser."""

    def interface_config(self, interface: str) -> str:
        return self.section(f"interface {interface}")


class MikrotikExportConfig(ConfigText):
    """RouterOS /export section helper."""

    def block(self, header: str) -> list[str]:
        lines: list[str] = []
        capture = False
        for line in self.lines:
            if line.startswith("/") and header in line:
                capture = True
                lines = [line]
                continue
            if capture:
                if line.startswith("/") and header not in line:
                    break
                lines.append(line)
        return lines


class CiscoIOSCollector:
    """Fetch running-config once; proxy operational show commands via Netmiko."""

    _CONFIG_CMD_RE = [
        (re.compile(r"^(?:show|sh)\s+run(?:ning-config)?\s*\|\s*incl(?:ude)?\s+(.+)$", re.I), "incl"),
        (re.compile(r"^sh\s+run\s*\|\s*i\s+(.+)$", re.I), "lines_i"),
        (re.compile(r"^show\s+run\s*\|\s*i\s+(.+)$", re.I), "lines_i"),
        (re.compile(r"^sh\s+run\s*\|\s*sec\s+(.+)$", re.I), "section"),
        (re.compile(r"^sh\s+run\s*\|\s*s\s+(.+)$", re.I), "section"),
        (re.compile(r"^sh\s+run\s+int(?:erface)?\s+(.+)$", re.I), "interface"),
    ]

    def __init__(self, config_lines: Iterable[str]) -> None:
        self.cfg = CiscoRunningConfig(config_lines)
        self._conn: Any = None
        self._cache: dict[str, str] = {}

    def _connection(self):
        if self._conn is None:
            from remote_access import connect_handler, credential_bundle

            creds = credential_bundle()
            if not creds.get("host"):
                raise RuntimeError("offline_mode")
            self._conn = connect_handler("cisco_ios")
        return self._conn

    def run(self, command: str) -> str:
        command = command.strip()
        if command in self._cache:
            return self._cache[command]
        for pattern, mode in self._CONFIG_CMD_RE:
            match = pattern.match(command)
            if not match:
                continue
            arg = match.group(1).strip()
            if mode == "incl":
                result = self.cfg.incl(arg)
            elif mode == "lines_i":
                result = "\n".join(self.cfg.lines_i(arg))
            elif mode == "section":
                result = self.cfg.section(arg)
            else:
                result = self.cfg.interface_config(arg)
            self._cache[command] = result
            return result
        try:
            result = self._connection().send_command(command)
        except RuntimeError:
            result = ""
        self._cache[command] = str(result)
        return self._cache[command]

    def send_command(self, command: str) -> str:
        return self.run(command)
