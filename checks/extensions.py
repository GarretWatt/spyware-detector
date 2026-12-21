"""Browser extension manifests: Chrome, Edge, Brave (all profiles) and Firefox."""
from __future__ import annotations

import json
import os
import re
import zipfile
from pathlib import Path
from typing import Any

from ..models import Finding

RISKY = {"cookies": 10, "clipboardRead": 10, "webRequest": 5, "<all_urls>": 15}
_ALL_SITES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}


def risky_permissions(manifest: dict[str, Any]) -> list[str]:
    declared: list[Any] = []
    for key in ("permissions", "host_permissions"):
        declared += manifest.get(key) or []
    for script in manifest.get("content_scripts") or []:
        declared += script.get("matches") or []
    names = {"<all_urls>" if p in _ALL_SITES else p for p in declared if isinstance(p, str)}
    return sorted(names & RISKY.keys())


def extension_finding(browser: str, profile: str, ext_id: str, location: Path,
                      manifest: dict[str, Any], name: str) -> Finding:
    finding = Finding("browser_extension", f"{browser}/{profile}: {name}", details={
        "extension_id": ext_id, "name": name, "version": manifest.get("version"),
        "location": str(location), "permissions": risky_permissions(manifest)})
    for permission in finding.details["permissions"]:
        finding.add(f"ext.{permission.strip('<>')}", RISKY[permission], f"Has {permission}")
    return finding


def _load(text: bytes | str) -> dict[str, Any]:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("manifest is not an object")
    return data


def _localised_name(folder: Path, manifest: dict[str, Any]) -> str:
    name = str(manifest.get("name", "unknown"))
    match = re.fullmatch(r"__MSG_(.+)__", name)
    if match:
        try:
            locale = str(manifest.get("default_locale", "en"))
            messages = _load((folder / "_locales" / locale / "messages.json").read_text("utf-8-sig"))
            lookup = {k.lower(): v for k, v in messages.items()}
            return str(lookup[match.group(1).lower()]["message"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
    return name


def scan_chromium(browser: str, user_data: Path) -> list[Finding]:
    findings: list[Finding] = []
    if not user_data.is_dir():
        return findings
    for profile in [user_data / "Default", *sorted(user_data.glob("Profile *"))]:
        root = profile / "Extensions"
        if not root.is_dir():
            continue
        for ext in root.iterdir():
            versions = [v for v in ext.iterdir() if (v / "manifest.json").is_file()] if ext.is_dir() else []
            if not versions:
                continue
            current = max(versions, key=lambda v: v.stat().st_mtime)
            try:
                manifest = _load((current / "manifest.json").read_text("utf-8-sig"))
                finding = extension_finding(browser, profile.name, ext.name, current, manifest,
                                            _localised_name(current, manifest))
            except (OSError, ValueError, TypeError, AttributeError):
                continue
            findings.append(finding)
    return findings


def scan_firefox(profiles: Path) -> list[Finding]:
    findings: list[Finding] = []
    for xpi in profiles.glob("*/extensions/*.xpi"):
        try:
            with zipfile.ZipFile(xpi) as archive:
                if archive.getinfo("manifest.json").file_size > 1_000_000:
                    continue
                manifest = _load(archive.read("manifest.json").decode("utf-8-sig"))
            findings.append(extension_finding("firefox", xpi.parent.parent.name, xpi.stem, xpi,
                                              manifest, str(manifest.get("name", xpi.stem))))
        except (OSError, ValueError, KeyError, TypeError, AttributeError, zipfile.BadZipFile):
            continue
    return findings


def check_browser_extensions() -> list[Finding]:
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    findings: list[Finding] = []
    for browser, relative in (("chrome", r"Google\Chrome\User Data"),
                              ("edge", r"Microsoft\Edge\User Data"),
                              ("brave", r"BraveSoftware\Brave-Browser\User Data")):
        findings += scan_chromium(browser, local / relative)
    findings += scan_firefox(Path(os.environ.get("APPDATA", "")) / r"Mozilla\Firefox\Profiles")
    return findings
