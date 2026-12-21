"""Pure detection logic (no Windows APIs), so it can be unit-tested anywhere."""
from __future__ import annotations

import base64
import binascii
import ipaddress
import ntpath
import os
import re

from .models import LOCATION, Indicator

SCRIPT_HOSTS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
}
EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".com", ".pif",
}
# Matched against the whole file stem only, never as a substring.
KNOWN_MALWARE_STEMS = {
    "njrat", "darkcomet", "quasarrat", "remcos", "nanocore", "orcus",
    "asyncrat", "netwire", "keylogger", "infostealer", "formgrabber", "ratclient",
}
SYSTEM_LOOKALIKES = {
    "svch0st.exe", "svchosts.exe", "scvhost.exe", "svhost.exe", "lsas.exe",
    "lsasss.exe", "csrs.exe", "cssrs.exe", "explorar.exe", "iexplorer.exe",
}
_WRITABLE = [
    ("\\$recycle.bin\\", 40), ("\\users\\public\\", 30), ("\\appdata\\local\\temp\\", 30),
    ("\\windows\\temp\\", 30), ("\\perflogs\\", 25), ("\\downloads\\", 20),
    ("\\appdata\\roaming\\", 10), ("\\programdata\\", 10),
]


def expand_env(text: str) -> str:
    """Expand %VAR% references (case-insensitive), leaving unknown ones intact."""
    env = {k.lower(): v for k, v in os.environ.items()}
    return re.sub(r"%([^%]+)%", lambda m: env.get(m.group(1).lower(), m.group(0)), text)


def extract_executable(command: str) -> str | None:
    """Return the program path from a command line, including unquoted paths with spaces."""
    cmd = expand_env(command.strip())
    cmd = re.sub(r"^\\\?\?\\", "", cmd)
    root = os.environ.get("SystemRoot", r"C:\Windows")
    cmd = re.sub(r"^\\?systemroot\\", lambda _: root + "\\", cmd, flags=re.I)
    if not cmd:
        return None
    if cmd.startswith('"'):
        return cmd[1:].split('"', 1)[0] or None
    match = re.match(r"(.+?\.(?:exe|dll|scr|bat|cmd|ps1|vbs|js|hta|com|pif))(?=[\s,]|$)", cmd, re.I)
    return match.group(1) if match else cmd.split()[0]


def extract_payload(command: str) -> str | None:
    """For interpreter commands, return the script or DLL being run, if it is a full path."""
    program = extract_executable(command)
    if not program or ntpath.basename(program).lower() not in SCRIPT_HOSTS:
        return None
    text = expand_env(command)
    rest = text[text.lower().find(program.lower()) + len(program):]
    ext = r"(?:dll|ps1|vbs|js|hta|bat|cmd|exe|dat|tmp)"
    quoted = re.search(rf'"([a-z]:\\[^"]+\.{ext})"', rest, re.I)
    bare = re.search(rf'([a-z]:\\[^\s",]+\.{ext})', rest, re.I)
    match = quoted or bare
    return match.group(1) if match else None


def location_indicators(path: str | None) -> list[Indicator]:
    lowered = (path or "").lower().replace("/", "\\")
    for fragment, weight in _WRITABLE:
        if fragment in lowered:
            return [Indicator("path.user_writable", weight,
                              f"Located in user-writable folder {fragment}", LOCATION)]
    return []


def name_indicators(path_or_name: str) -> list[Indicator]:
    base = ntpath.basename(path_or_name).lower()
    found: list[Indicator] = []
    if ntpath.splitext(base)[0] in KNOWN_MALWARE_STEMS:
        found.append(Indicator("name.known_malware", 50, f"File name matches malware family: {base}"))
    if base in SYSTEM_LOOKALIKES:
        found.append(Indicator("name.lookalike", 50, f"Name imitates a Windows process: {base}"))
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png|txt|zip)\s*\.(exe|scr|com|pif|bat|js|vbs|hta)$", base):
        found.append(Indicator("name.double_extension", 40, "Deceptive double extension"))
    return found


_ENC_PREFIXES = sorted({"encodedcommand"[:n] for n in range(1, 15)} | {"ec"}, key=len, reverse=True)
_ENCODED = re.compile(
    rf"(?<!\S)[-/](?:{'|'.join(_ENC_PREFIXES)})\s+[\"']?([A-Za-z0-9+/=]{{16,}})", re.I)


def decode_powershell(command: str) -> str | None:
    """Decode a -EncodedCommand argument (base64 UTF-16LE)."""
    match = _ENCODED.search(command)
    if not match:
        return None
    try:
        data = match.group(1)
        return base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


# (rule id, weight, pattern, description)
_PS_RULES = [
    ("ps.bypass", 20, r"[-/](?:ep|ex|exec|executionpolicy)\s+bypass", "Execution policy bypass"),
    ("ps.noprofile", 5, r"[-/]nop(?:rofile)?\b", "Profile loading disabled"),
    ("ps.hidden", 25, r"[-/]w(?:in|indowstyle)?\s+(?:h(?:idden)?|1)\b", "Hidden window"),
    ("ps.base64", 25, r"frombase64string", "Decodes base64 at run time"),
    ("ps.iex", 25, r"\biex\b|invoke-expression", "Executes dynamically built code"),
    ("ps.download", 30,
     r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b",
     "Downloads remote content"),
]
_LOLBIN_RULES = [
    ("lolbin.certutil", 55, r"\bcertutil(?:\.exe)?\b.*[-/](?:urlcache|decode|decodehex)\b",
     "certutil used to download or decode files"),
    ("lolbin.bitsadmin", 45, r"\bbitsadmin(?:\.exe)?\b.*/(?:transfer|addfile|setnotifycmdline)\b",
     "bitsadmin used to transfer or launch files"),
    ("lolbin.mshta", 60, r"\bmshta(?:\.exe)?\b.*(?:https?:|javascript:|vbscript:)",
     "mshta running remote or inline script"),
    ("lolbin.rundll32", 55, r"\brundll32(?:\.exe)?\b.*(?:javascript:|\\appdata\\local\\temp\\|\\users\\public\\)",
     "rundll32 running script or a DLL from a writable folder"),
    ("lolbin.regsvr32", 60, r"\bregsvr32(?:\.exe)?\b.*(?:/i:https?:|scrobj\.dll)",
     "regsvr32 scriptlet execution"),
]


def command_indicators(command: str | None, powershell_content: bool = False) -> list[Indicator]:
    """Analyse a command line (or PowerShell script text) for LOLBin abuse."""
    if not command:
        return []
    text = command
    found: list[Indicator] = []
    is_ps = powershell_content or bool(re.search(r"\b(?:powershell|pwsh)(?:\.exe)?\b", text, re.I))
    if is_ps:
        if _ENCODED.search(text):
            found.append(Indicator("ps.encoded", 40, "Encoded PowerShell command"))
            text += "\n" + (decode_powershell(command) or "")
        found += [Indicator(r, w, d) for r, w, p, d in _PS_RULES if re.search(p, text, re.I)]
    found += [Indicator(r, w, d) for r, w, p, d in _LOLBIN_RULES if re.search(p, text, re.I)]
    return found


def masquerade_indicators(
    name: str, exe: str | None, parent: str | None, system_root: str = r"C:\Windows"
) -> list[Indicator]:
    """Check path and parent of commonly imitated processes. Unknown values are skipped."""
    name = name.lower()
    root = system_root.lower().rstrip("\\")
    system32, wow64 = root + "\\system32", root + "\\syswow64"
    expected = {
        "svchost.exe": ({system32, wow64}, {"services.exe"}, 40),
        "lsass.exe": ({system32}, {"wininit.exe"}, 40),
        "csrss.exe": ({system32}, {"smss.exe"}, 40),
        # explorer has several legitimate launchers, so an odd parent is weak evidence.
        "explorer.exe": ({root, wow64},
                         {"userinit.exe", "explorer.exe", "svchost.exe", "winlogon.exe", "sihost.exe"}, 10),
    }
    if name not in expected:
        return []
    directories, parents, parent_weight = expected[name]
    found: list[Indicator] = []
    if exe and ntpath.dirname(exe).lower() not in directories:
        found.append(Indicator("masq.path", 70, f"{name} running from unexpected path"))
    if parent and parent.lower() not in parents:
        found.append(Indicator("masq.parent", parent_weight, f"{name} has unexpected parent {parent}"))
    return found


def network_indicators(process: str, exe: str | None, ip: str, port: int) -> list[Indicator]:
    """Score an established connection using process context. Private addresses are ignored."""
    try:
        address = ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return []
    address = getattr(address, "ipv4_mapped", None) or address
    if not address.is_global:
        return []
    name = process.lower()
    writable = sum(i.weight for i in location_indicators(exe)) >= 10
    found: list[Indicator] = []
    if name in SCRIPT_HOSTS:
        found.append(Indicator("net.script_host", 40, f"{name} has a connection to the internet"))
    if port in {1337, 4444, 5555, 6667, 9001, 9050}:
        found.append(Indicator("net.c2_port", 25, f"Internet connection on port {port}, often used by RATs"))
    if port == 445 and name != "system":
        found.append(Indicator("net.smb", 30, "SMB connection to a public address"))
    if port in {21, 25, 53, 587} and writable:
        found.append(Indicator("net.exfil_port", 25, f"Program in writable folder using port {port}"))
    if writable:
        found.append(Indicator("net.writable_process", 15, "Program in writable folder is online"))
    return found
