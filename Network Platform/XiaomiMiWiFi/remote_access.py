"""Remote config helper for Network Platform check scripts (Netmiko / file fallback).

Credentials follow the Juniper/Cisco ONLINE convention:
  resource_ip, resource_user, resource_pass, resource_port, ssh_private_key_path

Also accepts an uploaded/exported config via:
  sys.argv[1]  — path to config text file
  SECAUDIT_CONFIG_FILE / CONFIG_FILE env
  local res-1.txt (legacy Eltex)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from network_checks import emit_fail, emit_pass, has_verdict, normalize_verdict


def _env(*names: str) -> str | None:
    for name in names:
        value = os.environ.get(name)
        if value is not None and str(value).strip():
            return str(value).strip()
    return None


def credential_bundle() -> dict:
    host = _env("resource_ip", "SECAUDIT_HOST", "HOST")
    username = _env("resource_user", "SECAUDIT_USER", "USER")
    password = _env("resource_pass", "SECAUDIT_PASSWORD", "PASSWORD")
    port_raw = _env("resource_port", "SECAUDIT_PORT", "PORT") or "22"
    key_file = _env("ssh_private_key_path", "SECAUDIT_SSH_KEY")
    try:
        port = int(port_raw)
    except ValueError:
        port = 22
    return {
        "host": host,
        "username": username,
        "password": password,
        "port": port,
        "key_file": key_file,
        "use_keys": bool(key_file),
    }


def _read_config_file(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    return [line if line.endswith("\n") else f"{line}\n" for line in lines]


def fetch_config_lines(
    *,
    device_type: str,
    show_command: str,
    prefer_file: bool = False,
) -> list[str]:
    """Return running-config lines from file (offline) or via Netmiko (remote)."""
    file_candidates: list[Path] = []
    if len(sys.argv) > 1 and sys.argv[1].strip():
        file_candidates.append(Path(sys.argv[1].strip()))
    for env_name in ("SECAUDIT_CONFIG_FILE", "CONFIG_FILE"):
        value = _env(env_name)
        if value:
            file_candidates.append(Path(value))
    file_candidates.append(Path("res-1.txt"))

    if prefer_file or _env("SECAUDIT_PREFER_CONFIG_FILE", "PREFER_CONFIG_FILE") in {
        "1",
        "true",
        "yes",
    } or not _env("resource_ip", "SECAUDIT_HOST", "HOST"):
        for candidate in file_candidates:
            if candidate.is_file():
                return _read_config_file(candidate)

    creds = credential_bundle()
    if not creds["host"] or not creds["username"]:
        for candidate in file_candidates:
            if candidate.is_file():
                return _read_config_file(candidate)
        raise SystemExit(
            '{"errorCode":"CREDENTIAL_ERROR","errorMessage":"Missing resource_ip/resource_user '
            '(or config file path)"}'
        )

    try:
        from netmiko import ConnectHandler
    except ImportError as exc:  # pragma: no cover - runtime dependency on collector/worker
        raise SystemExit(
            '{"errorCode":"DEPENDENCY_ERROR","errorMessage":"netmiko is required for remote checks"}'
        ) from exc

    device = {
        "device_type": device_type,
        "host": creds["host"],
        "username": creds["username"],
        "password": creds["password"] or "",
        "port": creds["port"],
    }
    if creds["use_keys"] and creds["key_file"]:
        device["use_keys"] = True
        device["key_file"] = creds["key_file"]

    try:
        with ConnectHandler(**device) as conn:
            output = conn.send_command(show_command, read_timeout=180)
    except Exception as exc:  # noqa: BLE001 - surface to collector as JSON error
        raise SystemExit(
            f'{{"errorCode":"CONNECTION_ERROR","errorMessage":"{type(exc).__name__}: {exc}"}}'
        ) from exc

    lines = str(output).splitlines()
    return [line if line.endswith("\n") else f"{line}\n" for line in lines]


def connect_handler(device_type: str):
    """Open a Netmiko connection using resource_* credentials."""
    creds = credential_bundle()
    if not creds["host"] or not creds["username"]:
        raise SystemExit(
            '{"errorCode":"CREDENTIAL_ERROR","errorMessage":"Missing resource_ip/resource_user"}'
        )
    try:
        from netmiko import ConnectHandler
    except ImportError as exc:  # pragma: no cover
        raise SystemExit(
            '{"errorCode":"DEPENDENCY_ERROR","errorMessage":"netmiko is required for remote checks"}'
        ) from exc

    device = {
        "device_type": device_type,
        "host": creds["host"],
        "username": creds["username"],
        "password": creds["password"] or "",
        "port": creds["port"],
    }
    if creds["use_keys"] and creds["key_file"]:
        device["use_keys"] = True
        device["key_file"] = creds["key_file"]
    try:
        return ConnectHandler(**device)
    except Exception as exc:  # noqa: BLE001
        raise SystemExit(
            f'{{"errorCode":"CONNECTION_ERROR","errorMessage":"{type(exc).__name__}: {exc}"}}'
        ) from exc


def print_rule_results(
    results: dict[str, object],
    *,
    numeric_rules: set[str] | None = None,
) -> None:
    """Emit interpreter-friendly RULE lines (PASS/FAIL/SKIP when possible)."""
    numeric_rules = numeric_rules or set()
    for name, value in results.items():
        text = normalize_verdict(
            value,
            label=name,
            numeric=name in numeric_rules,
            present_ok=True,
        )
        text = text.replace("\r", " ").replace("\n", " ").strip()
        print(f"{name}={text}")
