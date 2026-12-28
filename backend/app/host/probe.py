"""Read-only probes of the local machine (psutil, winreg, PowerShell/CIM, arp).

Every function here only *reads* host state. Nothing in this module changes the machine.
"""
from __future__ import annotations

import ctypes
import ipaddress
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
from functools import lru_cache
from pathlib import Path
from typing import Any

import psutil

IS_WINDOWS = sys.platform == "win32"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

WELL_KNOWN = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos", 135: "MS-RPC endpoint mapper", 139: "NetBIOS session",
    389: "LDAP", 443: "HTTPS", 445: "SMB", 1433: "MS SQL", 3306: "MySQL", 3389: "RDP (Remote Desktop)", 5357: "WSDAPI",
    5432: "PostgreSQL", 5985: "WinRM (HTTP)", 5986: "WinRM (HTTPS)", 6379: "Redis", 8080: "HTTP alt", 47001: "WinRM listener",
}
# Ports commonly used by implants / reverse shells / C2 frameworks.
SUSPICIOUS_PORTS = {1337, 4444, 4445, 5555, 6666, 6667, 7777, 8888, 9001, 31337, 50050}
# Remote-administration surfaces that are risky when bound to every interface.
EXPOSURE_PORTS = {3389: ("RDP", 8.1, "T1021.001"), 445: ("SMB", 7.5, "T1021.002"), 5985: ("WinRM over HTTP", 6.5, "T1021.006"),
                  5986: ("WinRM over HTTPS", 5.0, "T1021.006"), 135: ("MS-RPC", 5.3, "T1021.003"), 139: ("NetBIOS", 5.3, "T1021.002"),
                  22: ("SSH", 5.0, "T1021.004"), 23: ("Telnet", 9.0, "T1021"), 21: ("FTP", 7.0, "T1021")}

PROTECTED_PROCESS_NAMES = {
    "system", "idle", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
    "svchost.exe", "fontdrvhost.exe", "dwm.exe", "explorer.exe", "memcompression", "msmpeng.exe", "nissrv.exe", "securityhealthservice.exe",
    "spoolsv.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe", "conhost.exe", "runtimebroker.exe", "searchindexer.exe",
}


def _ps(command: str, timeout: float = 20.0) -> Any:
    """Run a read-only PowerShell query and parse JSON output. Returns None on failure."""
    if not IS_WINDOWS:
        return None
    try:
        out = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                              f"$ProgressPreference='SilentlyContinue'; {command} | ConvertTo-Json -Depth 4 -Compress"],
                             capture_output=True, text=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        txt = out.stdout.strip()
        if not txt:
            return None
        return json.loads(txt)
    except Exception:
        return None


def _as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


@lru_cache(maxsize=1)
def is_admin() -> bool:
    if IS_WINDOWS:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0  # type: ignore[attr-defined]


def user_writable_roots() -> list[Path]:
    home = Path.home()
    roots = [home / "Downloads"]
    for var in ("TMPDIR", "TEMP", "TMP"):
        if value := os.environ.get(var):
            roots.append(Path(value))
    if IS_WINDOWS:
        roots.extend([home / "AppData" / "Local" / "Temp", Path(r"C:\Users\Public"), Path(r"C:\Windows\Temp")])
    else:
        roots.append(Path("/tmp"))
    return roots


def below_root(path: str, root: Path) -> bool:
    candidate = Path(path.strip('"'))
    if not candidate.is_absolute() or not root.is_absolute():
        return False
    try:
        directory = root.resolve()
        return directory != directory.parent and directory in candidate.resolve().parents
    except (OSError, RuntimeError, ValueError):
        return False


def in_user_writable(path: str | None) -> bool:
    if not path:
        return False
    return any(below_root(path, root) for root in user_writable_roots())


def cmdline_paths(cmd: list[str]) -> list[str]:
    return [c.strip('"') for c in cmd if (":\\" in c or c.startswith("\\\\")) and len(c) < 400]


# ----------------------------------------------------------------------------- identity
@lru_cache(maxsize=1)
def host_identity() -> dict[str, Any]:
    hostname = socket.gethostname()
    ips, macs = [], []
    for nic, addrs in psutil.net_if_addrs().items():
        for a in addrs:
            if a.family == socket.AF_INET and not a.address.startswith("127.") and not a.address.startswith("169.254."):
                ips.append({"nic": nic, "ip": a.address, "netmask": a.netmask})
            if a.family == psutil.AF_LINK and a.address and a.address not in ("00-00-00-00-00-00",):
                macs.append({"nic": nic, "mac": a.address})
    os_caption = None
    cs = _ps("Get-CimInstance Win32_OperatingSystem | Select Caption,Version,BuildNumber,LastBootUpTime,InstallDate")
    model = _ps("Get-CimInstance Win32_ComputerSystem | Select Manufacturer,Model,Domain,PartOfDomain,TotalPhysicalMemory")
    if cs:
        os_caption = f"{cs.get('Caption', '').strip()} (build {cs.get('BuildNumber')})"
    primary = ips[0]["ip"] if ips else "127.0.0.1"
    return {
        "hostname": hostname, "fqdn": socket.getfqdn(), "primary_ip": primary, "ips": ips, "macs": macs,
        "os": os_caption or f"{platform.system()} {platform.release()} ({platform.version()})",
        "manufacturer": (model or {}).get("Manufacturer"), "model": (model or {}).get("Model"),
        "domain": (model or {}).get("Domain"), "part_of_domain": (model or {}).get("PartOfDomain"),
        "cpus": psutil.cpu_count(), "memory_gb": round(psutil.virtual_memory().total / 2**30, 1),
        "boot_time": psutil.boot_time(), "user": os.environ.get("USERNAME") or os.environ.get("USER"), "admin": is_admin(),
        "python": sys.version.split()[0],
    }


# ----------------------------------------------------------------------------- processes & sockets
def process_table() -> dict[int, dict[str, Any]]:
    out: dict[int, dict[str, Any]] = {}
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username", "create_time"]):
        info = p.info
        out[info["pid"]] = {
            "pid": info["pid"], "ppid": info.get("ppid"), "name": info.get("name") or "?", "exe": info.get("exe"),
            "cmdline": info.get("cmdline") or [], "user": info.get("username"), "created": info.get("create_time"),
        }
    return out


def sockets(*, strict: bool = False) -> list[dict[str, Any]]:
    out = []
    try:
        conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied:
        if strict:
            raise
        conns = []
    for c in conns:
        out.append({
            "fd": c.fd, "family": "ipv6" if c.family == socket.AF_INET6 else "ipv4", "type": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            "laddr": c.laddr.ip if c.laddr else None, "lport": c.laddr.port if c.laddr else None,
            "raddr": c.raddr.ip if c.raddr else None, "rport": c.raddr.port if c.raddr else None,
            "status": c.status, "pid": c.pid,
        })
    return out


def listeners(socks: list[dict[str, Any]] | None = None, procs: dict[int, dict] | None = None) -> list[dict[str, Any]]:
    socks = socks if socks is not None else sockets()
    procs = procs if procs is not None else process_table()
    seen: dict[tuple, dict[str, Any]] = {}
    for s in socks:
        if s["type"] != "tcp" or s["status"] != psutil.CONN_LISTEN:
            continue
        key = (s["lport"], s["pid"])
        bind = s["laddr"] or ""
        public = bind in ("0.0.0.0", "::") or not (bind.startswith("127.") or bind == "::1")
        rec = seen.setdefault(key, {"port": s["lport"], "pid": s["pid"], "binds": [], "public": False})
        if bind not in rec["binds"]:
            rec["binds"].append(bind)
        rec["public"] = rec["public"] or public
    out = []
    for rec in seen.values():
        p = procs.get(rec["pid"] or -1, {})
        rec["process"] = p.get("name") or ("System" if rec["pid"] == 4 else "?")
        rec["exe"] = p.get("exe")
        rec["service"] = WELL_KNOWN.get(rec["port"])
        out.append(rec)
    return sorted(out, key=lambda r: r["port"])


def classify_ip(ip: str | None) -> str:
    if not ip:
        return "none"
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if a.is_loopback:
        return "loopback"
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
        if a in ipaddress.ip_network(net):
            return "documentation"  # TEST-NET: never legitimately routed
    if a.is_private or a.is_link_local:
        return "lan"
    if a.is_multicast or a.is_reserved or a.is_unspecified:
        return "special"
    return "internet"


# ----------------------------------------------------------------------------- network neighbourhood
def default_gateways() -> list[str]:
    gws: list[str] = []
    if IS_WINDOWS:
        r = _ps("Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select NextHop,InterfaceAlias,RouteMetric")
        for row in _as_list(r):
            nh = row.get("NextHop")
            if nh and nh != "0.0.0.0" and nh not in gws:
                gws.append(nh)
    return gws


def arp_neighbors() -> list[dict[str, Any]]:
    try:
        out = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=10, creationflags=CREATE_NO_WINDOW).stdout
    except Exception:
        return []
    res = []
    iface = None
    for line in out.splitlines():
        m = re.match(r"\s*Interface:\s+([\d.]+)", line)
        if m:
            iface = m.group(1)
            continue
        m = re.match(r"\s*([\d.]+)\s+([0-9a-fA-F-]{17})\s+(\w+)", line)
        if m:
            ip, mac, kind = m.groups()
            if kind.lower() != "dynamic" or ip.endswith(".255") or ip.startswith(("224.", "239.")):
                continue
            res.append({"ip": ip, "mac": mac.lower(), "interface": iface})
    return res


def reverse_dns(ip: str, timeout: float = 0.6) -> str | None:
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None
    finally:
        socket.setdefaulttimeout(old)


# ----------------------------------------------------------------------------- autoruns (persistence surface)
RUN_KEYS = [
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
]


def autoruns() -> list[dict[str, Any]]:
    if not IS_WINDOWS:
        return []
    import winreg
    hives = {"HKCU": winreg.HKEY_CURRENT_USER, "HKLM": winreg.HKEY_LOCAL_MACHINE}
    out = []
    for hive, path in RUN_KEYS:
        try:
            with winreg.OpenKey(hives[hive], path) as k:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    out.append({"hive": hive, "key": path, "name": name, "command": str(value),
                                "location": f"{hive}\\{path}\\{name}", "user_writable_target": _writable_target(str(value))})
                    i += 1
        except OSError:
            continue
    return out


def _writable_target(cmd: str) -> bool:
    parts = [a or b for a, b in re.findall(r'"([^"]+)"|(\S+)', cmd)]
    return any(in_user_writable(p) for p in parts if ":\\" in p)


def _first_path(cmd: str) -> str | None:
    m = re.findall(r'"([^"]+)"|(\S+)', cmd)
    parts = [a or b for a, b in m]
    for p in parts:
        if ":\\" in p:
            return p
    return parts[0] if parts else None


# ----------------------------------------------------------------------------- security posture
def defender_status() -> dict[str, Any] | None:
    r = _ps("Get-MpComputerStatus | Select AMServiceEnabled,AntivirusEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,"
            "IoavProtectionEnabled,AntivirusSignatureAge,AntivirusSignatureVersion,QuickScanAge,FullScanAge,IsTamperProtected")
    return r if isinstance(r, dict) else None


def firewall_profiles() -> list[dict[str, Any]]:
    r = _ps("Get-NetFirewallProfile | Select Name,Enabled,DefaultInboundAction,DefaultOutboundAction")
    out = []
    for p in _as_list(r):
        out.append({"name": p.get("Name"), "enabled": bool(p.get("Enabled")), "inbound": str(p.get("DefaultInboundAction")),
                    "outbound": str(p.get("DefaultOutboundAction"))})
    return out


def hotfixes() -> list[dict[str, Any]]:
    r = _ps("Get-HotFix | Select HotFixID,Description,@{n='InstalledIso';e={if($_.InstalledOn){$_.InstalledOn.ToString('yyyy-MM-dd')}else{$null}}},InstalledOn,InstalledBy", timeout=40)
    out = []
    from datetime import datetime, timezone
    for h in _as_list(r):
        ts = None
        iso = h.get("InstalledIso")
        if isinstance(iso, str) and len(iso) >= 10:
            try:
                ts = datetime.strptime(iso[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
            except ValueError:
                ts = None
        inst = h.get("InstalledOn")
        if ts is None and isinstance(inst, dict):
            raw_v = inst.get("value") or inst.get("DateTime") or ""
            m = re.search(r"/Date\((\d+)\)/", str(raw_v))
            if m:
                ts = int(m.group(1)) / 1000
        elif ts is None and isinstance(inst, str):
            m = re.search(r"/Date\((\d+)\)/", inst)
            if m:
                ts = int(m.group(1)) / 1000
        out.append({"id": h.get("HotFixID"), "description": h.get("Description"), "installed_on": ts, "installed_by": h.get("InstalledBy")})
    return sorted(out, key=lambda h: h["installed_on"] or 0, reverse=True)


def local_accounts() -> list[dict[str, Any]]:
    r = _ps("Get-LocalUser | Select Name,Enabled,PasswordRequired,PasswordExpires,LastLogon")
    return [{"name": u.get("Name"), "enabled": bool(u.get("Enabled")), "password_required": bool(u.get("PasswordRequired"))}
            for u in _as_list(r)]


def smb1_enabled() -> bool | None:
    r = _ps("(Get-SmbServerConfiguration -ErrorAction SilentlyContinue).EnableSMB1Protocol")
    return r if isinstance(r, bool) else None


def recent_system_events(max_events: int = 120) -> list[dict[str, Any]]:
    """Recent warnings/errors from the System and Application logs (readable without elevation)."""
    r = _ps(f"Get-WinEvent -FilterHashtable @{{LogName='System','Application'; Level=1,2,3}} -MaxEvents {max_events} "
            "-ErrorAction SilentlyContinue | Select TimeCreated,Id,LevelDisplayName,ProviderName,LogName,"
            "@{n='Msg';e={($_.Message -split \"`n\")[0]}}", timeout=40)
    out = []
    for e in _as_list(r):
        tc = e.get("TimeCreated")
        ts = None
        if isinstance(tc, str):
            m = re.search(r"/Date\((\d+)\)/", tc)
            ts = int(m.group(1)) / 1000 if m else None
        out.append({"ts": ts, "id": e.get("Id"), "level": e.get("LevelDisplayName"), "provider": e.get("ProviderName"),
                    "log": e.get("LogName"), "message": (e.get("Msg") or "")[:300]})
    return out


# ----------------------------------------------------------------------------- utility
def process_tree(pid: int) -> list[int]:
    try:
        p = psutil.Process(pid)
        return [pid] + [c.pid for c in p.children(recursive=True)]
    except psutil.Error:
        return []


def platform_pids() -> set[int]:
    """The platform's own process and its ancestors: never targets for containment."""
    pids = {os.getpid()}
    try:
        for a in psutil.Process(os.getpid()).parents():
            pids.add(a.pid)
    except psutil.Error:
        pass
    return pids


def now() -> float:
    return time.time()
