"""Optional VirusTotal hash lookups. Only SHA-256 hashes leave the machine."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from .models import Finding

API = "https://www.virustotal.com/api/v3/files/"


def enrich(findings: list[Finding], key: str, limit: int = 20, delay: float = 15.5,
           cache: dict[str, dict] | None = None) -> list[str]:
    """Look up the highest-scoring unique hashes; returns warnings. Delay suits the free tier."""
    warnings: list[str] = []
    cache = cache if cache is not None else {}
    by_hash: dict[str, list[Finding]] = {}
    for finding in sorted(findings, key=lambda f: -f.score):
        if finding.file.get("sha256"):
            by_hash.setdefault(finding.file["sha256"], []).append(finding)
    if len(by_hash) > limit:
        warnings.append(f"VirusTotal: only the top {limit} of {len(by_hash)} hashes were checked")
    for index, (sha256, group) in enumerate(list(by_hash.items())[:limit]):
        if sha256 in cache:
            for finding in group:
                finding.file.update(cache[sha256])
            continue
        if index:
            time.sleep(delay)
        request = urllib.request.Request(API + sha256, headers={"x-apikey": key})
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                stats = json.load(response)["data"]["attributes"]["last_analysis_stats"]
            result = {"vt_status": "found", "vt_malicious": stats.get("malicious", 0)}
        except urllib.error.HTTPError as error:
            if error.code == 429:
                retry = error.headers.get("Retry-After")
                warnings.append(
                    f"VirusTotal rate limited; retry after {retry} seconds" if retry
                    else "VirusTotal rate limited; lookup stopped")
                break
            if error.code != 404:
                warnings.append(f"VirusTotal stopped: HTTP {error.code}")
                break
            result = {"vt_status": "unknown_to_virustotal"}
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as error:
            warnings.append(f"VirusTotal stopped: {error}")
            break
        for finding in group:
            finding.file.update(result)
            cache[sha256] = dict(result)
    return warnings
