"""Autostart and persistence mechanisms."""
from __future__ import annotations

import csv
import io
import ntpath
import os
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlparse

import psutil

from .. import rules
from ..allowlist import Allowlist
from ..models import LOCATION, Finding
from ..windows import SYSTEM_ROOT, powershell_json, registry_subkeys, registry_values, run

_CV = r"Software\Microsoft\Windows\CurrentVersion"
_WOW = r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion"
_NT = r"Software\Microsoft\Windows NT\CurrentVersion"
_WOW_NT = r"Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion"
HIVES = ("HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER")


def command_finding(category: str, title: str, command: str) -> Finding:
    """Build a finding for any 'this command will run later' persistence entry."""
    program = rules.extract_executable(command)
    target = rules.extract_payload(command) or program
    if target and not ntpath.isabs(target):
        for folder in (os.path.join(SYSTEM_ROOT, "System32"), SYSTEM_ROOT):
            if os.path.isfile(os.path.join(folder, target)):
                target = os.path.join(folder, target)
                break
    full = target if target and ntpath.isabs(target) else None
    finding = Finding(category, title, path=full, command=command)
    finding.indicators += rules.command_indicators(command)
    finding.indicators += rules.location_indicators(target)
    if target:
        finding.indicators += rules.name_indicators(target)
    return finding


def check_registry_autoruns(admin: bool = False) -> list[Finding]:
    keys = [rf"{base}\{leaf}" for base in (_CV, _WOW)
            for leaf in ("Run", "RunOnce", r"Policies\Explorer\Run")]
    findings = []
    hives = list(HIVES)
    if admin:
        hives += [f"HKEY_USERS\\{sid}" for sid in registry_subkeys("HKEY_USERS", "")]
    for hive in hives:
        for key in keys:
            for name, value in registry_values(hive, key):
                finding = command_finding("registry_autorun", f"{hive}\\{key}\\{name}", str(value))
                if "policies\\explorer\\run" in key.lower():
                    finding.add("persist.policy_run", 20, "Uses the rarely legitimate Policies Run key")
                findings.append(finding)
    return findings


def check_winlogon() -> list[Finding]:
    findings = []
    userinit = ntpath.join(SYSTEM_ROOT, "system32", "userinit.exe").lower()
    expected = {"shell": {"explorer.exe"}, "userinit": {userinit, "userinit.exe"}}
    for hive in HIVES:
        for key in (rf"{_NT}\Winlogon", rf"{_WOW_NT}\Winlogon"):
            for name, value in registry_values(hive, key):
                allowed = expected.get(name.lower())
                if not allowed:
                    continue
                entries = [e.strip().strip('"') for e in str(value).split(",") if e.strip()]
                for entry in entries:
                    if rules.expand_env(entry).lower() in allowed:
                        continue
                    finding = command_finding("winlogon", f"{hive}\\{key}\\{name}", entry)
                    finding.add("persist.winlogon", 60, f"Non-default Winlogon {name} entry")
                    findings.append(finding)
    return findings


def check_startup_folders(admin: bool = False) -> list[Finding]:
    suffix = r"Microsoft\Windows\Start Menu\Programs\Startup"
    items: list[str] = []
    roots = []
    for variable in ("APPDATA", "PROGRAMDATA"):
        if os.environ.get(variable):
            roots.append(Path(os.environ.get(variable, "")) / suffix)
    if admin:
        users = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users.is_dir():
            for profile in users.iterdir():
                if profile.is_dir() and profile.name.lower() not in ("default", "public"):
                    roots.append(profile / "AppData" / "Roaming" / suffix)
    for folder in roots:
        if folder.is_dir():
            items += [str(p) for p in folder.iterdir() if p.name.lower() != "desktop.ini"]
    links = [p for p in items if p.lower().endswith(".lnk")]
    targets: dict[str, str] = {}
    if links:
        script = ("$p=[Console]::In.ReadToEnd()|ConvertFrom-Json;$w=New-Object -ComObject WScript.Shell;"
                  "@(foreach($f in $p){$s=$w.CreateShortcut($f);[pscustomobject]@{link=$f;"
                  "cmd=('\"'+$s.TargetPath+'\" '+$s.Arguments)}})|ConvertTo-Json -Compress")
        targets = {r["link"]: r["cmd"] for r in powershell_json(script, links)}
    findings = []
    for item in items:
        finding = command_finding("startup_folder", item, targets.get(item, f'"{item}"'))
        finding.add("persist.startup", 10, "Runs at logon from the Startup folder", LOCATION)
        if Path(item).suffix.lower() in rules.EXECUTABLE_EXTENSIONS:
            finding.add("persist.startup_raw", 20, "Program or script placed directly in Startup", LOCATION)
        findings.append(finding)
    return findings


def parse_schtasks(text: str) -> list[dict[str, str]]:
    """Parse `schtasks /fo CSV /v`, which repeats the header once per task folder."""
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames and "Task To Run" not in reader.fieldnames:
        raise RuntimeError("unrecognised schtasks columns (non-English Windows is not supported)")
    return [row for row in reader if row.get("TaskName") != "TaskName"]


def parse_schtasks_xml(text: str) -> list[dict[str, str]]:
    """Parse scheduled-task XML/PowerShell XML-independent of display locale."""
    rows: list[dict[str, str]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            root = ET.fromstring(line)
        except ET.ParseError:
            continue
        def local_name(tag: str) -> str:
            return tag.rsplit("}", 1)[-1]
        name = None
        for element in root.iter():
            if local_name(element.tag) == "URI":
                name = element.text
                break
        for action in (e for e in root.iter() if local_name(e.tag) in ("Exec", "ComHandler")):
            tag = local_name(action.tag)
            if tag not in ("Exec", "ComHandler"):
                continue
            program = ""
            arguments = ""
            for element in action.iter():
                child = local_name(element.tag)
                if child == "Command" or child == "ClassId":
                    program = element.text or program
                elif child == "Arguments":
                    arguments = element.text or ""
            command = f"{program} {arguments}".strip()
            if command:
                rows.append({"TaskName": name or "", "Task To Run": command})
    return rows


def check_scheduled_tasks() -> list[Finding]:
    script = (
        "@(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { "
        "$task=$_; @($_.Actions | ForEach-Object { "
        "[pscustomobject]@{name=$task.TaskName;task=$task.TaskPath;execute=$_.Execute;"
        "arguments=$_.Arguments;classId=$_.ClassId}}) }) | ConvertTo-Json -Compress"
    )
    findings, seen = [], set()
    try:
        rows = powershell_json(script)
    except Exception:
        # One final locale-independent fallback: export one XML task object at a time.
        script = (
            "@(Get-ScheduledTask -ErrorAction Stop | ForEach-Object { "
            "$task=$_; @($task.Actions | ForEach-Object { "
            "[pscustomobject]@{name=$task.TaskName;path=$task.TaskPath;"
            "execute=$_.Execute;arguments=$_.Arguments;classId=$_.ClassId}}))"
            " | ConvertTo-Json -Compress"
        )
        rows = powershell_json(script)
    for row in rows:
        name = str(row.get("task") or row.get("path") or row.get("name")
                   or row.get("TaskName") or "")
        action = str(row.get("execute") or row.get("classId")
                     or row.get("Task To Run") or "").strip()
        arguments = str(row.get("arguments") or "").strip()
        if arguments:
            action = f"{action} {arguments}".strip()
        if not action or action == "COM handler" or (name, action) in seen:
            continue
        seen.add((name, action))  # one row per trigger otherwise
        findings.append(command_finding("scheduled_task", name, action))
    return findings


def check_services() -> list[Finding]:
    findings = []
    for service in psutil.win_service_iter():
        try:
            name, binpath = service.name(), service.binpath()
        except (psutil.Error, OSError):
            continue
        if binpath:
            findings.append(command_finding("service", name, binpath))
    return findings


_WMI_SCRIPT = r"""
$ns='root\subscription'
$c=@(foreach($k in 'CommandLineEventConsumer','ActiveScriptEventConsumer'){
 Get-CimInstance -Namespace $ns -ClassName $k | ForEach-Object {[pscustomobject]@{kind='consumer';
 type=$k;name=$_.Name;command=$_.CommandLineTemplate;exe=$_.ExecutablePath;
 script=$_.ScriptText;scriptfile=$_.ScriptFileName}}})
$f=@(Get-CimInstance -Namespace $ns -ClassName __EventFilter | ForEach-Object {
 [pscustomobject]@{kind='filter';name=$_.Name;query=$_.Query}})
$b=@(Get-CimInstance -Namespace $ns -ClassName __FilterToConsumerBinding | ForEach-Object {
 [pscustomobject]@{kind='binding';filter=$_.Filter.Name;consumer=$_.Consumer.Name;
 type=$_.Consumer.CimSystemProperties.ClassName}})
@($c+$f+$b) | ConvertTo-Json -Compress
"""
# Defaults are harmless only while bound to their normal, non-executing consumers.
_DEFAULT_FILTERS = {"scm event log filter", "bvtfilter"}


def analyse_wmi(rows: list[dict]) -> list[Finding]:
    """Correlate consumers with bindings and filters."""
    filters = {r["name"]: r.get("query") for r in rows if r["kind"] == "filter"}
    bindings = [r for r in rows if r["kind"] == "binding"]
    findings = []
    for consumer in (r for r in rows if r["kind"] == "consumer"):
        command = (consumer.get("command") or consumer.get("exe")
                   or consumer.get("script") or consumer.get("scriptfile") or "")
        bound = [b["filter"] for b in bindings
                 if b.get("consumer") == consumer["name"] and b.get("type") in (None, consumer["type"])]
        finding = command_finding("wmi_subscription", consumer["name"], command)
        if bound:
            finding.add("persist.wmi_bound", 60, f"Active WMI {consumer['type']}")
        else:
            finding.add("persist.wmi_unbound", 25, f"Unbound WMI {consumer['type']}")
        finding.details["filters"] = [{"name": n, "query": filters.get(n)} for n in bound]
        findings.append(finding)
    known = {r["name"] for r in rows if r["kind"] == "consumer"}
    for binding in bindings:  # executing binding whose consumer we could not read
        if (binding.get("type") in ("CommandLineEventConsumer", "ActiveScriptEventConsumer")
                and binding.get("consumer") not in known
                and str(binding.get("filter")).lower() not in _DEFAULT_FILTERS):
            finding = Finding("wmi_subscription", str(binding.get("consumer")))
            finding.add("persist.wmi_orphan", 45, "Executing WMI binding with unreadable consumer")
            findings.append(finding)
    return findings


def check_wmi_subscriptions() -> list[Finding]:
    return analyse_wmi(powershell_json(_WMI_SCRIPT))


def check_ifeo() -> list[Finding]:
    findings = []
    accessibility = {"sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe"}
    for base in (rf"{_NT}", rf"{_WOW_NT}"):
        root = rf"{base}\Image File Execution Options"
        for target in registry_subkeys("HKEY_LOCAL_MACHINE", root):
            for name, value in registry_values("HKEY_LOCAL_MACHINE", rf"{root}\{target}"):
                if name.lower() != "debugger":
                    continue
                finding = command_finding("ifeo", f"IFEO {target}", str(value))
                finding.add("persist.ifeo", 45, f"Debugger hijack on {target}")
                if target.lower() in accessibility:
                    finding.add("persist.accessibility", 40, "Logon-screen accessibility hijack")
                findings.append(finding)
    return findings


def check_appinit_dlls() -> list[Finding]:
    findings = []
    for key in (rf"{_NT}\Windows", rf"{_WOW_NT}\Windows"):
        values = {n.lower(): v for n, v in registry_values("HKEY_LOCAL_MACHINE", key)}
        dlls = str(values.get("appinit_dlls", "")).strip()
        if not dlls:
            continue
        enabled = values.get("loadappinit_dlls") == 1
        # The list is space/comma separated, but full paths may contain spaces.
        for dll in re.findall(r".+?\.dll(?=[\s,;]|$)|[^\s,;]+", dlls, re.I):
            finding = command_finding("appinit_dlls", key, f'"{dll.strip(" ,;")}"')
            finding.add("persist.appinit", 55 if enabled else 20,
                        "AppInit DLL is " + ("loaded into GUI processes" if enabled else "set but disabled"))
            findings.append(finding)
    return findings


def check_com_hijacking() -> list[Finding]:
    """Check HKCU CLSID InprocServer32 overrides; HKLM defaults are not treated as hijacks."""
    findings = []
    root = r"Software\Classes\CLSID"
    for clsid in registry_subkeys("HKEY_CURRENT_USER", root):
        key = rf"{root}\{clsid}\InprocServer32"
        values = {name.lower(): value for name, value in registry_values("HKEY_CURRENT_USER", key)}
        if not values:
            continue
        server = str(values.get("", "") or next(iter(values.values()), ""))
        if not server:
            continue
        finding = command_finding("com_hijack", f"HKCU CLSID {clsid}", server)
        finding.add("persist.com_hijack", 55,
                    "HKCU InprocServer32 override can redirect COM activation")
        finding.details["clsid"] = clsid
        findings.append(finding)
    return findings


def classify_exclusion(kind: str, value: str) -> Finding:
    finding = Finding("defender_exclusion", f"{kind}: {value}", details={"value": value})
    lowered = value.lower().rstrip("\\*")
    broad = bool(
        re.fullmatch(r"[a-z]:|[a-z]:\\(users|windows|programdata)", lowered)
        or re.search(r"\\(temp|appdata|downloads|public)(\\(roaming|local))?$", lowered)
        or (kind == "extension" and lowered.lstrip("*.") in {"exe", "dll", "ps1", "bat", "vbs", "js", "scr"})
        or (kind == "process" and ntpath.basename(lowered) in rules.SCRIPT_HOSTS))
    finding.add("defender.broad" if broad else "defender.exclusion", 70 if broad else 25,
                "Very broad Defender exclusion" if broad else "Defender exclusion (confirm you added it)")
    for hit in rules.location_indicators(value + "\\"):
        finding.add(hit.rule_id, hit.weight, hit.reason)
    return finding


def check_defender_exclusions() -> list[Finding]:
    script = ("$m=Get-MpPreference;[pscustomobject]@{path=@($m.ExclusionPath);"
              "process=@($m.ExclusionProcess);extension=@($m.ExclusionExtension)}|ConvertTo-Json -Compress")
    findings = []
    for row in powershell_json(script):
        for kind, values in row.items():
            for value in values or []:
                if not value:
                    continue
                if str(value).startswith("N/A:"):
                    raise RuntimeError("Defender exclusions are hidden without administrator rights")
                findings.append(classify_exclusion(kind, str(value)))
    return findings


def check_bits_jobs(allowlist: Allowlist, admin: bool) -> list[Finding]:
    scope = "-AllUsers" if admin else ""
    script = (f"@(Get-BitsTransfer {scope} | ForEach-Object {{[pscustomobject]@{{name=$_.DisplayName;"
              "owner=$_.OwnerAccount;notify=($_.NotifyCmdLine -join ' ');"
              "files=@($_.FileList|ForEach-Object{@{url=$_.RemoteName;dest=$_.LocalName}})}})"
              "|ConvertTo-Json -Depth 4 -Compress")
    findings = []
    for job in powershell_json(script):
        notify = (job.get("notify") or "").strip()
        finding = (command_finding("bits_job", job.get("name") or "BITS job", notify) if notify
                   else Finding("bits_job", job.get("name") or "BITS job"))
        if notify:
            finding.add("persist.bits_notify", 60, "BITS job runs a command when it completes")
        for item in job.get("files") or []:
            url, dest = item.get("url") or "", item.get("dest") or ""
            host = urlparse(url).hostname or ""
            if not host or allowlist.bits_domain_allowed(host):
                continue
            if re.fullmatch(r"[\d.]+|[0-9a-f:]+", host):
                finding.add("bits.raw_ip", 40, "Downloads from a bare IP address")
            if ntpath.splitext(dest)[1].lower() in rules.EXECUTABLE_EXTENSIONS:
                finding.add("bits.executable", 30, "Downloads an executable from an unlisted domain")
                finding.path = finding.path or dest
            finding.details.setdefault("urls", []).append(url)
        finding.details["owner"] = job.get("owner")
        findings.append(finding)
    return findings


def check_powershell_profiles(admin: bool = False) -> list[Finding]:
    home = Path(os.environ.get("USERPROFILE", str(Path.home())))
    documents = [home / "Documents", Path(os.environ.get("OneDrive", str(home / "OneDrive"))) / "Documents"]
    folders = [d / sub for d in documents for sub in ("WindowsPowerShell", "PowerShell")]
    folders += [Path(SYSTEM_ROOT) / s / r"WindowsPowerShell\v1.0" for s in ("System32", "SysWOW64")]
    folders.append(Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "PowerShell" / "7")
    if admin:
        users = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users.is_dir():
            for profile in users.iterdir():
                if profile.is_dir():
                    for base in (profile / "Documents", profile / "OneDrive" / "Documents"):
                        folders += [base / "WindowsPowerShell", base / "PowerShell"]
    findings = []
    for folder in folders:
        for name in ("profile.ps1", "Microsoft.PowerShell_profile.ps1",
                     "Microsoft.PowerShellISE_profile.ps1", "Microsoft.VSCode_profile.ps1"):
            path = folder / name
            if not path.is_file():
                continue
            raw = path.read_bytes()[:1_000_000]
            text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace")
            finding = Finding("powershell_profile", str(path), path=str(path))
            finding.indicators += rules.command_indicators(text, powershell_content=True)
            findings.append(finding)
    return findings
