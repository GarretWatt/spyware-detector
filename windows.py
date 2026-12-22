"""Thin wrappers around Windows facilities: PowerShell, registry, files, signatures."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

try:
    import winreg
except ImportError:  # non-Windows (unit tests)
    winreg = None  # type: ignore[assignment]

SYSTEM_ROOT = os.environ.get("SystemRoot", r"C:\Windows")
MAX_HASH_BYTES = 200 * 1024 * 1024


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
    except (AttributeError, OSError):
        return False


def run(args: list[str], timeout: int = 90, stdin: str | None = None,
        encoding: str = "utf-8") -> str:
    """Run a system tool and raise if it fails, so failures are never read as 'clean'."""
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    result = subprocess.run(args, capture_output=True, timeout=timeout, input=stdin, env=env,
                            encoding=encoding, errors="replace", check=False)
    if result.returncode != 0:
        raise RuntimeError(result.stderr.strip()[:300] or f"exit code {result.returncode}")
    return result.stdout


def powershell_json(script: str, payload: Any = None, timeout: int = 90) -> list[dict[str, Any]]:
    """Run a fixed script; variable data goes through stdin, never into the command text."""
    exe = os.path.join(SYSTEM_ROOT, r"System32\WindowsPowerShell\v1.0\powershell.exe")
    prefix = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    out = run([exe, "-NoProfile", "-NonInteractive", "-Command", prefix + script], timeout,
              None if payload is None else json.dumps(payload)).strip().lstrip("\ufeff")
    if not out:
        return []
    data = json.loads(out)
    return data if isinstance(data, list) else [data]


def file_info(path: str) -> dict[str, Any]:
    """Size, modification time and SHA-256 of a file; empty dict if unavailable."""
    try:
        p = Path(path)
        if not p.is_file():
            return {}
        stat = p.stat()
        info: dict[str, Any] = {
            "size": stat.st_size,
            "mtime": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat(),
        }
        if stat.st_size <= MAX_HASH_BYTES:
            info["sha256"] = get_file_hash(p)
        return info
    except OSError:
        return {}


def get_file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_signatures(paths: list[str]) -> dict[str, dict[str, str]]:
    """Batch Authenticode verification (includes Windows catalog signatures)."""
    script = (
        "$p=[Console]::In.ReadToEnd()|ConvertFrom-Json;"
        "@(foreach($f in $p){try{$s=Get-AuthenticodeSignature -LiteralPath $f;"
        "[pscustomobject]@{path=$f;status=[string]$s.Status;signer=if($s.SignerCertificate){"
        "$s.SignerCertificate.GetNameInfo('SimpleName',$false)}else{''}}}catch{}})"
        "|ConvertTo-Json -Compress"
    )
    results: dict[str, dict[str, str]] = {}
    for start in range(0, len(paths), 50):
        for row in powershell_json(script, paths[start:start + 50], timeout=180):
            results[row["path"]] = {"signature_status": row["status"], "signer": row["signer"]}
    return results


def registry_values(hive: str, subkey: str) -> Iterator[tuple[str, Any]]:
    """Yield values from the 64-bit registry view (Wow6432Node is addressed explicitly)."""
    if hive.startswith("HKEY_USERS\\"):
        root = winreg.HKEY_USERS
        subkey = hive.split("\\", 1)[1] + "\\" + subkey
    else:
        root = getattr(winreg, hive)
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            for index in range(winreg.QueryInfoKey(key)[1]):
                name, value, _ = winreg.EnumValue(key, index)
                yield name, value
    except FileNotFoundError:
        return


def registry_subkeys(hive: str, subkey: str) -> list[str]:
    if hive.startswith("HKEY_USERS\\"):
        root = winreg.HKEY_USERS
        subkey = hive.split("\\", 1)[1] + "\\" + subkey
    else:
        root = getattr(winreg, hive)
    try:
        with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]
    except FileNotFoundError:
        return []
