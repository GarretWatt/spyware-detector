"""Running processes and their network connections."""
from __future__ import annotations

import os

import psutil

from .. import rules
from ..models import Finding
from ..windows import SYSTEM_ROOT

_OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe", "acrobat.exe"}
_CHILDREN = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}


def check_processes() -> list[Finding]:
    """Analyse processes; connections are merged into the owning process's finding."""
    connections: dict[int, list[tuple[str, int]]] = {}
    for conn in psutil.net_connections(kind="inet"):
        if conn.pid and conn.raddr and conn.status == psutil.CONN_ESTABLISHED:
            connections.setdefault(conn.pid, []).append((conn.raddr.ip, conn.raddr.port))

    findings: list[Finding] = []
    for proc in psutil.process_iter(["pid", "name", "exe", "cmdline", "ppid", "create_time"]):
        info = proc.info
        if info["pid"] == os.getpid() or info["ppid"] == os.getpid():
            continue  # ignore the scanner and its helpers
        name = (info["name"] or "").lower()
        exe = info["exe"]
        command = " ".join(info["cmdline"] or [])

        parent = None
        try:
            candidate = psutil.Process(info["ppid"])
            # A "parent" younger than its child means the PID was reused.
            if candidate.create_time() <= (info["create_time"] or 0):
                parent = candidate.name().lower()
        except (psutil.Error, ValueError):
            pass

        finding = Finding("process", f"{info['name']} (PID {info['pid']})", path=exe,
                          command=command or None,
                          details={"pid": info["pid"], "parent": parent})
        finding.indicators += rules.name_indicators(exe or name)
        finding.indicators += rules.location_indicators(exe)
        finding.indicators += rules.command_indicators(command)
        finding.indicators += rules.masquerade_indicators(name, exe, parent, SYSTEM_ROOT)
        if parent in _OFFICE and name in _CHILDREN:
            finding.add("tree.office_child", 50, f"{parent} spawned {name}")

        remotes = []
        for ip, port in connections.get(info["pid"], []):
            hits = rules.network_indicators(name, exe, ip, port)
            for hit in hits:
                finding.add(hit.rule_id, hit.weight, hit.reason, hit.kind)
            if hits:
                remotes.append(f"{ip}:{port}")
        if remotes:
            finding.details["remote"] = remotes[:10]

        if finding.indicators:
            findings.append(finding)
    return findings
