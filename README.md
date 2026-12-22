# Windows Spyware Detector

A read-only triage scanner for spyware, RATs and infostealers on Windows. It does
not delete or change anything except writing its report. It is **not** a
replacement for antivirus or EDR: it surfaces things for a person to review, and
a clean report does not prove a clean machine.

## Install and run

Windows 10/11, Python 3.9+. In an **Administrator** terminal:

    python -m venv .venv
    .venv\Scripts\activate
    pip install .
    spyware-detector

| Option | Meaning |
|---|---|
| `--output FILE` | JSON report path (default `spyware_scan_report.json`) |
| `--fast` | Skip services, BITS, browser extensions, temp files |
| `--allowlist FILE` | Allowlist (default `./allowlist.json` if present) |
| `--vt-key KEY` | VirusTotal hash lookups; `--vt-key -` prompts, keeping the key out of shell history |
| `--vt-max N` | Maximum unique SHA-256 hashes submitted (default 20) |
| `--redact` | Mask likely secrets in command lines in JSON, Markdown, or HTML reports |
| `--format json\|md\|html` | Report format (default JSON) |
| `--diff BASELINE.json` | Report only findings that are new or changed from a prior JSON report |

Exit codes: `0` no high-risk findings, `1` high-risk findings, `2` could not run
or a check was incomplete.

## What it checks

Processes and connections (LOLBin/PowerShell abuse, masquerading, Office child
processes), Run/RunOnce/Policies keys, Winlogon, Startup folders, scheduled
tasks, services, WMI subscriptions, IFEO, AppInit DLLs, Defender exclusions,
BITS jobs, PowerShell profiles, hosts file, temp executables and browser
extensions, unpacked developer-mode Chromium extensions, Firefox extensions.json,
COM InprocServer32 overrides, Windows event indicators, DNS cache and proxy settings.

## Scoring

Indicator weights are added and capped at 100: **high** 60+, **medium** 35-59,
**low** 20-34. Below 20 is not reported. An unsigned or tampered file raises the
score. A valid signature only discounts *location* evidence, never *behaviour*,
because attackers abuse signed Windows tools. Weights are heuristics, not
probabilities.

## Allowlist

    {
      "paths": ["%LOCALAPPDATA%\\Vendor\\*"],
      "signers": ["Exact Certificate Name"],
      "sha256": ["..."],
      "extension_ids": ["..."],
      "defender_exclusions": ["D:\\Builds"],
      "bits_domains": ["example.com"],
      "rules": [{"rule_id": "persist.ifeo", "contains": "procexp"}]
    }

`paths`, `signers` and `sha256` never hide behavioural findings. Use `rules` for
those (every reason on a finding must be excepted). Rule IDs are in the report.
Only run with an allowlist you trust: check which one the console says it loaded.

## Privacy

Reports contain your hostname, file paths and command lines, which can include
passwords or tokens. Review before sharing. Nothing is sent anywhere unless
`--vt-key` is given, and then only SHA-256 hashes (20 at most per run by
default; configurable with `--vt-max`). `--redact` masks likely secrets in the
report but does not alter the host or source process data.

Example Markdown/HTML:

    spyware-detector --format md --output triage.md
    spyware-detector --format html --output triage.html

Example baseline diff:

    spyware-detector --format json --output baseline.json
    spyware-detector --format json --diff baseline.json --output changes.json

## Limitations

- Scheduled tasks use `Get-ScheduledTask`/PowerShell XML instead of localized columns.
- Administrator scans cover profiles under `C:\Users`; unloaded `NTUSER.DAT` hives are not modified and are skipped.
- Offline registry hives, kernel rootkits, injected code and fileless payloads are not detected.
- Kernel rootkits, injected code and fileless payloads in memory are not detected.

## Development

    pip install .
    python -m unittest -v
