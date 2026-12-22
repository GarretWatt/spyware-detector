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


def scan_chromium_preferences(browser: str, user_data: Path) -> list[Finding]:
    """Find developer-mode unpacked extensions in Preferences/Secure Preferences."""
    findings = []
    if not user_data.is_dir():
        return findings
    for profile in [user_data / "Default", *sorted(user_data.glob("Profile *"))]:
        if not profile.is_dir():
            continue
        for pref_name in ("Preferences", "Secure Preferences"):
            pref = profile / pref_name
            if not pref.is_file():
                continue
            try:
                data = json.loads(pref.read_text("utf-8-sig", errors="replace"))
                extensions_map = data.get("extensions", {}).get("settings", {})
            except (OSError, ValueError, AttributeError, TypeError):
                continue
            for ext_id, ext in (extensions_map or {}).items():
                if not isinstance(ext, dict):
                    continue
                path = ext.get("path") or ext.get("external_crx")
                if not path:
                    continue
                if ext.get("from_webstore") is False or ext.get("was_installed_by_default") is False:
                    finding = Finding("browser_extension",
                                      f"{browser}/{profile.name}: unpacked extension {ext_id}",
                                      path=str(path),
                                      details={"extension_id": ext_id, "location": str(path),
                                               "unpacked": True, "preferences": pref_name})
                    finding.add("ext.unpacked", 55,
                                "Developer-mode/unpacked extension loaded outside the normal store")
                    findings.append(finding)
    return findings


def scan_firefox_extensions_json(profiles: Path) -> list[Finding]:
    findings = []
    for pref in profiles.glob("*/extensions.json"):
        try:
            data = json.loads(pref.read_text("utf-8-sig"))
        except (OSError, ValueError):
            continue
        for addon in data.get("addons", []) if isinstance(data, dict) else []:
            if not isinstance(addon, dict):
                continue
            location = addon.get("location") or addon.get("defaultLocale")
            path = addon.get("path")
            descriptor = str(addon.get("id") or addon.get("name") or "unknown")
            if addon.get("type") == "extension" and (addon.get("active") is True or addon.get("isActive") is True):
                finding = Finding("browser_extension",
                                  f"firefox/{pref.parent.name}: {descriptor}",
                                  path=str(path) if path else None,
                                  details={"extension_id": descriptor, "location": str(location or ""),
                                           "source": "extensions.json"})
                finding.add("ext.firefox_active", 20, "Active Firefox extension")
                findings.append(finding)
    return findings


def check_browser_extensions(admin: bool = False) -> list[Finding]:
    local = Path(os.environ.get("LOCALAPPDATA", ""))
    findings: list[Finding] = []
    for browser, relative in (("chrome", r"Google\Chrome\User Data"),
                              ("edge", r"Microsoft\Edge\User Data"),
                              ("brave", r"BraveSoftware\Brave-Browser\User Data")):
        findings += scan_chromium(browser, local / relative)
        findings += scan_chromium_preferences(browser, local / relative)
    if admin:
        users = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users.is_dir():
            for profile in users.iterdir():
                if not profile.is_dir():
                    continue
                local_profile = profile / "AppData" / "Local"
                for browser, relative in (("chrome", r"Google\Chrome\User Data"),
                                          ("edge", r"Microsoft\Edge\User Data"),
                                          ("brave", r"BraveSoftware\Brave-Browser\User Data")):
                    findings += scan_chromium(browser, local_profile / relative)
                    findings += scan_chromium_preferences(browser, local_profile / relative)
    firefox_roots = [Path(os.environ.get("APPDATA", "")) / r"Mozilla\Firefox\Profiles"]
    if admin:
        users = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users.is_dir():
            firefox_roots += [p / "AppData" / "Roaming" / r"Mozilla\Firefox\Profiles"
                              for p in users.iterdir() if p.is_dir()]
    for root in firefox_roots:
        findings += scan_firefox(root)
        findings += scan_firefox_extensions_json(root)
    return findings
