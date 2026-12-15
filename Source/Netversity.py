# Netversity_new.py — redesigned standalone Windows network workspace
# Based on the supplied Netversity.py; Python 3.10+ and Tkinter required.
# Optional graphs: pip install matplotlib networkx pillow
# Nmap must be installed separately for security scans.
# Netversity_V7.py
# Network Manager (Windows) - Full Suite
# Features: 
# - Unified Wired/Wireless Management
# - Nmap Vulnerability Scanning + Comparison Engine
# - HTTP File Server
# - Intelligent Topology (Performance Optimized: ThreadPool + Background Status)
# - Network Performance Logging
# - Network Monitor: Latency, Jitter, Packet Loss, Throughput, Live Activity Graph
#   (R5.2: crash fixes — safe throughput via PowerShell in parallel thread,
#    isolated matplotlib Figure to eliminate renderer race with TopoWindow,
#    redesigned minimalist dashboard layout)
# - Ping Tool: continuous ping -t style window (Networks tab)
 
import ctypes
from ctypes import wintypes
import subprocess
import tempfile
import os
import sys
import re
import time
import threading
from typing import List, Dict, Optional, Tuple
import json
import queue
import ipaddress
import socket
import csv
from datetime import datetime
from shutil import which
from functools import partial
from xml.sax.saxutils import escape as xml_escape
import http.server
import socketserver
import winreg
import statistics
# NEW: Optimized Thread Management
from concurrent.futures import ThreadPoolExecutor
 
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog, filedialog, scrolledtext
 
# Try to import PIL for better image scaling
try:
    from PIL import Image, ImageTk
    HAS_PIL = True
except ImportError:
    HAS_PIL = False
 
# Optional third-party libs for Network Discovery
try:
    import netifaces
except Exception:
    netifaces = None
 
try:
    import networkx as nx
    import matplotlib.pyplot as plt
    import matplotlib.figure as mpl_figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
except Exception:
    nx = None
    plt = None
    mpl_figure = None
    FigureCanvasTkAgg = None
 
# ---------------------------
# Topology Constants & Heuristics
# ---------------------------
 
MAC_VENDORS = {
    "BC:D0:74": "Apple",
    "DC:A9:04": "Apple",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "00:1A:11": "Google",
    "24:77:03": "Intel",
    "18:FE:34": "Espressif (IoT)",
    "60:01:94": "Espressif (IoT)",
    "00:E0:4C": "Realtek",
    "D4:3D:7E": "Micro-Star (MSI)",
    "00:D8:61": "Dell",
}
 
def get_vendor(mac_addr):
    if not mac_addr: return "Unknown"
    prefix = mac_addr.upper()[:8]
    return MAC_VENDORS.get(prefix, "Generic")

def resource_path(relative_path: str) -> str:
    """
    Resolve a bundled resource path (icons, etc.) so it works both when
    running as a plain .py script and when frozen into a PyInstaller exe.

    Dev mode: resolves relative to this script's own folder.
    Frozen (--onefile) mode: PyInstaller unpacks bundled 'datas' into a
    temp folder at runtime and exposes that path via sys._MEIPASS. Using
    a bare relative path (checked against the CWD) only worked by
    coincidence in dev and silently failed once packaged, since the
    exe's CWD is wherever the user launched it from, not the bundle.
    """
    base_path = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, relative_path)

# Suppresses the console window that would otherwise flash briefly for
# every shell/PowerShell/nmap subprocess call once the app is packaged
# without a console (--windowed). In a normal `python.exe` session this
# has no visible effect since the parent already owns a console.
_NO_WINDOW_FLAGS = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
 
def get_os_from_ttl(ttl):
    if not ttl: return "Unknown"
    if ttl <= 64: return "Linux/Mac/IoT"
    if ttl <= 128: return "Windows"
    if ttl <= 255: return "Network Gear"
    return "Unknown"
 
# ---------------------------
# Utilities / helpers
# ---------------------------
 
 
 
def run_cmd(cmd: str) -> Tuple[int, str, str]:
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                        creationflags=_NO_WINDOW_FLAGS)
    return p.returncode, p.stdout, p.stderr
 
def is_admin() -> bool:
    try: return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception: return False
 
def signal_to_bars(pct: int) -> str:
    if pct <= 0: return "▁ (0%)"
    if pct <= 20: return f"▁ ({pct}%)"
    if pct <= 40: return f"▂ ({pct}%)"
    if pct <= 60: return f"▃ ({pct}%)"
    if pct <= 80: return f"▅ ({pct}%)"
    return f"▇ ({pct}%)"
 
def is_open_auth(auth_str: str) -> bool:
    if not auth_str: return False
    s = str(auth_str).strip().lower()
    return s == "open" or s.startswith("open")
 
def measure_latency(target_ip):
    try:
        cmd = ['ping', '-n', '1', '-w', '1000', str(target_ip)]
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        proc = subprocess.run(cmd, capture_output=True, text=True, startupinfo=startupinfo)
        if proc.returncode == 0:
            m = re.search(r'time[=<](\d+)ms', proc.stdout, re.IGNORECASE)
            if m: return int(m.group(1))
            elif "time<1ms" in proc.stdout.lower(): return 1
    except: pass
    return None
 
# ---------------------------
# Wired / Interface Parsing
# ---------------------------
 
def get_wired_interfaces() -> List[Dict]:
    code, out, err = run_cmd('netsh interface show interface')
    if code != 0: return []
    interfaces = []
    for line in out.splitlines():
        if "Interface Name" in line or "---" in line: continue
        parts = line.split(maxsplit=3)
        if len(parts) == 4:
            admin_state, state, type_, name = parts
            if "Wi-Fi" in name or "Wireless" in name or "Loopback" in name: continue
            interfaces.append({
                "type": "wired", "name": name, "ssid": name,
                "admin_state": admin_state, "state": state,
                "signal": 100 if state == "Connected" else 0, "auth": "Ethernet"
            })
    return interfaces
 
 
 
# ---------------------------
# netsh parsing utilities (WiFi)
# ---------------------------
 
def parse_scan_output(out: str) -> List[Dict]:
    networks = {}
    current_ssid = None
    for line in out.splitlines():
        s = line.strip()
        m = re.match(r"SSID\s+\d+\s*:\s*(.*)$", s, re.IGNORECASE)
        if m:
            current_ssid = m.group(1).strip()
            if current_ssid and current_ssid not in networks:
                networks[current_ssid] = {"ssid": current_ssid, "signal": 0, "auth": "Unknown", "type": "wifi"}
            continue
        if s.lower().startswith("authentication"):
            parts = s.split(":", 1)
            if len(parts) == 2 and current_ssid: networks[current_ssid]["auth"] = parts[1].strip()
            continue
        if s.lower().startswith("signal"):
            m2 = re.search(r"(\d+)\s*%", s)
            if m2 and current_ssid:
                val = int(m2.group(1))
                if val > networks[current_ssid]["signal"]: networks[current_ssid]["signal"] = val
            continue
    nets = list(networks.values())
    nets.sort(key=lambda x: x["signal"], reverse=True)
    return nets
 
def list_saved_profiles() -> List[str]:
    code, out, err = run_cmd('netsh wlan show profiles')
    if code != 0: return []
    profiles = []
    for line in out.splitlines():
        s = line.strip()
        if "All User Profile" in s or s.startswith("User Profile"):
            parts = s.split(":", 1)
            if len(parts) == 2: profiles.append(parts[1].strip())
    return profiles
 
def parse_status(out: str) -> Dict[str, str]:
    data = {}
    fields = ["State", "SSID", "BSSID", "Authentication", "Receive rate (Mbps)",
              "Transmit rate (Mbps)", "Signal", "Profile", "Physical address"]
    for line in out.splitlines():
        s = line.strip()
        for f in fields:
            if s.lower().startswith(f.lower()):
                parts = s.split(":", 1)
                if len(parts) == 2: data[f] = parts[1].strip()
    return data
 
def wifi_interface_alias() -> Optional[str]:
    code, out, err = run_cmd('netsh wlan show interfaces')
    if code != 0: return None
    m = re.search(r'^\s*Name\s*:\s*(.+)$', out, flags=re.MULTILINE)
    return m.group(1).strip() if m else None
 
 
def current_status() -> Dict[str, str]:
    code, out, _ = run_cmd('netsh wlan show interfaces')
    if code != 0: return {}
    return parse_status(out)
 
# ---------------------------
# Native wlanapi
# ---------------------------
try:
    wlanapi = ctypes.WinDLL('wlanapi')
    WLAN_CLIENT_VERSION_LONGHORN = 2
    ERROR_SUCCESS = 0
    class GUID(ctypes.Structure): _fields_ = [('Data1', wintypes.DWORD), ('Data2', wintypes.WORD), ('Data3', wintypes.WORD), ('Data4', ctypes.c_ubyte * 8)]
    class WLAN_INTERFACE_INFO(ctypes.Structure): _fields_ = [('InterfaceGuid', GUID), ('strInterfaceDescription', wintypes.WCHAR * 256), ('isState', wintypes.DWORD)]
    class WLAN_INTERFACE_INFO_LIST(ctypes.Structure): _fields_ = [('dwNumberOfItems', wintypes.DWORD), ('dwIndex', wintypes.DWORD), ('InterfaceInfo', WLAN_INTERFACE_INFO * 1)]
    class DOT11_SSID(ctypes.Structure): _fields_ = [('uSSIDLength', wintypes.ULONG), ('ucSSID', ctypes.c_ubyte * 32)]
    class WLAN_AVAILABLE_NETWORK(ctypes.Structure):
        _fields_ = [('strProfileName', wintypes.WCHAR * 256), ('dot11Ssid', DOT11_SSID), ('dot11BssType', wintypes.DWORD),
                    ('uNumberOfBssids', wintypes.ULONG), ('bNetworkConnectable', wintypes.BOOL), ('wlanNotConnectableReason', wintypes.DWORD),
                    ('uNumberOfPhyTypes', wintypes.ULONG), ('dot11PhyTypes', wintypes.DWORD * 8), ('bMorePhyTypes', wintypes.BOOL),
                    ('wlanSignalQuality', wintypes.DWORD), ('bSecurityEnabled', wintypes.BOOL), ('dot11DefaultAuthAlgorithm', wintypes.DWORD),
                    ('dot11DefaultCipherAlgorithm', wintypes.DWORD), ('dwFlags', wintypes.DWORD), ('dwReserved', wintypes.DWORD)]
    class WLAN_AVAILABLE_NETWORK_LIST(ctypes.Structure): _fields_ = [('dwNumberOfItems', wintypes.DWORD), ('dwIndex', wintypes.DWORD), ('Network', WLAN_AVAILABLE_NETWORK * 1)]
 
    WlanOpenHandle = wlanapi.WlanOpenHandle
    WlanOpenHandle.argtypes = [wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(ctypes.c_void_p)]
    WlanOpenHandle.restype = wintypes.DWORD
    WlanCloseHandle = wlanapi.WlanCloseHandle
    WlanCloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    WlanCloseHandle.restype = wintypes.DWORD
    WlanEnumInterfaces = wlanapi.WlanEnumInterfaces
    WlanEnumInterfaces.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    WlanEnumInterfaces.restype = wintypes.DWORD
    WlanFreeMemory = wlanapi.WlanFreeMemory
    WlanFreeMemory.argtypes = [ctypes.c_void_p]
    WlanFreeMemory.restype = None
    WlanScan = wlanapi.WlanScan
    WlanScan.argtypes = [ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    WlanScan.restype = wintypes.DWORD
    WlanGetAvailableNetworkList = wlanapi.WlanGetAvailableNetworkList
    WlanGetAvailableNetworkList.argtypes = [ctypes.c_void_p, ctypes.POINTER(GUID), wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    WlanGetAvailableNetworkList.restype = wintypes.DWORD
except: wlanapi = None
 
def aggressive_scan_native(timeout_sec: float = 5.0) -> List[Dict]:
    if wlanapi is None: raise RuntimeError("Native WLAN API not available")
    negotiated, client_handle = wintypes.DWORD(0), ctypes.c_void_p()
    ret = WlanOpenHandle(WLAN_CLIENT_VERSION_LONGHORN, None, ctypes.byref(negotiated), ctypes.byref(client_handle))
    if ret != ERROR_SUCCESS: raise RuntimeError(f"WlanOpenHandle failed: {ret}")
    iface_list_ptr = ctypes.c_void_p()
    try:
        ret = WlanEnumInterfaces(client_handle, None, ctypes.byref(iface_list_ptr))
        if ret != ERROR_SUCCESS: raise RuntimeError(f"WlanEnumInterfaces failed: {ret}")
        iface_list = ctypes.cast(iface_list_ptr, ctypes.POINTER(WLAN_INTERFACE_INFO_LIST)).contents
        if iface_list.dwNumberOfItems == 0: return []
        first_iface = ctypes.cast(ctypes.addressof(iface_list.InterfaceInfo), ctypes.POINTER(WLAN_INTERFACE_INFO)).contents
        WlanScan(client_handle, ctypes.byref(first_iface.InterfaceGuid), None, None, None)
        time.sleep(timeout_sec)
        avail_ptr = ctypes.c_void_p()
        ret = WlanGetAvailableNetworkList(client_handle, ctypes.byref(first_iface.InterfaceGuid), 0, None, ctypes.byref(avail_ptr))
        if ret != ERROR_SUCCESS: raise RuntimeError(f"WlanGetAvailableNetworkList failed: {ret}")
        try:
            avail = ctypes.cast(avail_ptr, ctypes.POINTER(WLAN_AVAILABLE_NETWORK_LIST)).contents
            base = ctypes.addressof(avail.Network)
            stride = ctypes.sizeof(WLAN_AVAILABLE_NETWORK)
            best = {}
            for i in range(avail.dwNumberOfItems):
                item = ctypes.cast(base + i * stride, ctypes.POINTER(WLAN_AVAILABLE_NETWORK)).contents
                ssid = bytes(item.dot11Ssid.ucSSID[:item.dot11Ssid.uSSIDLength]).decode('utf-8', errors='ignore').strip()
                if not ssid: continue
                signal = int(item.wlanSignalQuality)
                auth = "Secure" if bool(item.bSecurityEnabled) else "Open"
                if ssid not in best or signal > best[ssid]["signal"]:
                    best[ssid] = {"ssid": ssid, "signal": signal, "auth": auth, "type": "wifi"}
            netsh_auth = auth_map_from_netsh()
            for ssid, data in best.items():
                if ssid in netsh_auth: data["auth"] = netsh_auth[ssid]
            nets = list(best.values())
            nets.sort(key=lambda x: x["signal"], reverse=True)
            return nets
        finally: WlanFreeMemory(avail_ptr)
    finally:
        WlanFreeMemory(iface_list_ptr)
        WlanCloseHandle(client_handle, None)
 
def scan_burst(max_tries: int = 4, pause_sec: float = 2.5) -> List[Dict]:
    combined, last_err = {}, None
    for i in range(max_tries):
        try:
            code, out, _ = run_cmd('netsh wlan show networks mode=bssid')
            if code == 0:
                for n in parse_scan_output(out):
                    if n["ssid"] not in combined or n["signal"] > combined[n["ssid"]]["signal"]: combined[n["ssid"]] = n
            else: last_err = "Netsh error"
        except Exception as e: last_err = str(e)
        if len(combined) >= 2 and i > 0: break
        time.sleep(pause_sec)
    nets = list(combined.values())
    nets.sort(key=lambda x: x["signal"], reverse=True)
    return nets
 
def auth_map_from_netsh() -> dict:
    code, out, _ = run_cmd('netsh wlan show networks mode=bssid')
    if code != 0: return {}
    return {n["ssid"]: n.get("auth", "Unknown") for n in parse_scan_output(out) if n.get("ssid")}
 
def auto_reconnect_strongest_known() -> Optional[str]:
    try: nets = aggressive_scan_native(5.0)
    except: nets = scan_burst(4, 2.5)
    profiles = set(list_saved_profiles())
    known = [n for n in nets if n["ssid"] in profiles]
    if not known: return None
    target = max(known, key=lambda x: x["signal"])
    return target["ssid"] if connect_with_existing_profile(target["ssid"]) else None
 
# ---------------------------
# IMPROVED Network Discovery engine (Topology)
# ---------------------------
 
def _get_default_iface_gateway():
    try:
        out = subprocess.check_output(['ipconfig', '/all'], text=True, errors='ignore',
                                       creationflags=_NO_WINDOW_FLAGS)
        adapters = re.split(r'\r?\n\r?\n', out)
        for a in adapters:
            if 'Default Gateway' in a and ('IPv4 Address' in a or 'IPv4' in a):
                m_gw = re.search(r'Default Gateway[^\r\n:]*:\s*([0-9.]+)', a)
                m_ip = re.search(r'IPv4 Address[^\r\n:]*:\s*([0-9.]+)', a)
                m_mask = re.search(r'Subnet Mask[^\r\n:]*:\s*([0-9.]+)', a)
                if m_ip and m_mask and m_gw:
                    ip, mask, gw = m_ip.group(1).strip(), m_mask.group(1).strip(), m_gw.group(1).strip()
                    net = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    name_line = a.splitlines()[0].strip()
                    return str(net), ip, gw, name_line
    except Exception: pass
    return None, None, None, None
 
def _ping_details(ip):
    """Returns (is_alive, ttl)."""
    cmd = ['ping', '-n', '1', '-w', '200', str(ip)]
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        proc = subprocess.run(cmd, capture_output=True, text=True, startupinfo=startupinfo)
        if proc.returncode == 0:
            m = re.search(r'TTL=(\d+)', proc.stdout, re.IGNORECASE)
            ttl = int(m.group(1)) if m else None
            return True, ttl
        return False, None
    except Exception: return False, None
 
def _arp_table():
    try:
        startupinfo = subprocess.STARTUPINFO()
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        out = subprocess.check_output(['arp', '-a'], text=True, errors='ignore', startupinfo=startupinfo)
    except: return {}
    res = {}
    for line in out.splitlines():
        m = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:-]{11,})', line)
        if m:
            ip = m.group(1)
            mac = m.group(2).replace('-', ':').upper()
            res[ip] = mac
    return res
 
def _reverse_dns(ip):
    try: return socket.gethostbyaddr(ip)[0]
    except: return None
 
# Discovery v7.2: bounded IPv4 probes; ARP is local-link evidence, not proof of services.
def _discovery_mac(value):
    value = str(value).replace('-', ':').upper()
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}', value):
        return None
    octets = bytes.fromhex(value.replace(':', ''))
    return value if any(octets) and not octets[0] & 1 else None

def _discovery_arp_cache(source_ip, network):
    """Filter arp output by numeric interface header, without localized labels."""
    if not source_ip:
        return {}
    try:
        proc = subprocess.run(['arp', '-a'], capture_output=True, text=True,
                              errors='replace', timeout=3, creationflags=_NO_WINDOW_FLAGS)
    except (OSError, subprocess.TimeoutExpired):
        return {}
    selected = False
    entries = {}
    for line in proc.stdout.splitlines():
        header = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+---\s+0x[0-9a-f]+', line, re.I)
        if header:
            selected = header.group(1) == source_ip
            continue
        entry = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:-]{17})\s+', line, re.I)
        if selected and entry:
            try:
                ip = ipaddress.IPv4Address(entry.group(1))
                mac = _discovery_mac(entry.group(2))
                if ip in network and ip not in (network.network_address, network.broadcast_address) and mac:
                    entries[str(ip)] = mac
            except ValueError:
                pass
    return entries

class _DiscoveryAddress(ctypes.Union):
    _fields_ = [('bytes', ctypes.c_ubyte * 28), ('align', ctypes.c_uint32)]

class _DiscoveryNeighbor(ctypes.Structure):
    _fields_ = [('address', _DiscoveryAddress), ('index', ctypes.c_uint32),
                ('luid', ctypes.c_uint64), ('mac', ctypes.c_ubyte * 32),
                ('length', ctypes.c_uint32), ('state', ctypes.c_uint32),
                ('flags', ctypes.c_ubyte), ('reachable', ctypes.c_uint32)]

def _discovery_interface_index(source_ip):
    if not source_ip:
        return None
    try:
        api = ctypes.windll.iphlpapi.GetIpAddrTable
        api.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG), wintypes.BOOL]
        api.restype = wintypes.DWORD
        size = wintypes.ULONG(0)
        api(None, ctypes.byref(size), False)
        if not size.value or size.value > 1048576:
            return None
        buf = ctypes.create_string_buffer(size.value)
        if api(buf, ctypes.byref(size), False):
            return None
        raw = buf.raw
        count = int.from_bytes(raw[:4], 'little')
        for offset in range(4, min(len(raw), 4+count*24), 24):
            if raw[offset:offset+4] == socket.inet_aton(source_ip):
                return int.from_bytes(raw[offset+4:offset+8], 'little')
    except (OSError, AttributeError, ValueError):
        pass
    return None

def _discovery_send_arp(ip, source_ip, interface_index):
    # ResolveIpNetEntry2 actively refreshes this one neighbor entry; no global cache flush.
    if not interface_index:
        return None
    try:
        row = _DiscoveryNeighbor()
        row.address.bytes[0] = socket.AF_INET
        row.address.bytes[4:8] = socket.inet_aton(ip)
        row.index = interface_index
        source = _DiscoveryAddress()
        source.bytes[0] = socket.AF_INET
        source.bytes[4:8] = socket.inet_aton(source_ip)
        api = ctypes.windll.iphlpapi.ResolveIpNetEntry2
        api.argtypes = [ctypes.POINTER(_DiscoveryNeighbor), ctypes.POINTER(_DiscoveryAddress)]
        api.restype = wintypes.DWORD
        if api(ctypes.byref(row), ctypes.byref(source)) == 0 and row.length == 6 and not row.flags & 2:
            return _discovery_mac(':'.join('%02X' % b for b in row.mac[:6]))
    except (OSError, AttributeError, ValueError):
        pass
    return None

def _discovery_ping(ip, stop, milliseconds=650):
    if stop.is_set():
        return False, None
    try:
        proc = subprocess.Popen(['ping', '-4', '-n', '1', '-w', str(milliseconds), ip],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, creationflags=_NO_WINDOW_FLAGS)
        try:
            deadline = time.monotonic() + milliseconds / 1000 + 1.5
            while not stop.is_set() and time.monotonic() < deadline:
                try:
                    stdout, _ = proc.communicate(timeout=0.1)
                    # Windows can return zero for an unreachable reply; require echo TTL.
                    ttl = re.search(rb'TTL[=:\s]+(\d+)', stdout, re.I)
                    return bool(proc.returncode == 0 and ttl), int(ttl.group(1)) if ttl else None
                except subprocess.TimeoutExpired:
                    pass
            return False, None
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    except OSError:
        return False, None

def _discovery_tcp(ip, source_ip, stop):
    import errno
    for port in (443, 80, 445, 22):
        if stop.is_set():
            break
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.4)
                if source_ip:
                    sock.bind((source_ip, 0))
                code = sock.connect_ex((ip, port))
                if code == 0:
                    return 'TCP %d open' % port
                if code in (errno.ECONNREFUSED, 10061):
                    return 'TCP %d refused' % port
        except OSError:
            continue
    return None

def _discovery_name(ip, stop):
    if stop.is_set():
        return None
    try:
        address = str(ipaddress.IPv4Address(ip))
        script = ("[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false); "
                  "try { $r=[System.Net.Dns]::GetHostEntry('" + address + "'); "
                  "$r.HostName | ConvertTo-Json -Compress } catch { exit 1 }")
        executable = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                                  'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        proc = subprocess.Popen([executable, '-NoProfile', '-NonInteractive', '-EncodedCommand',
                                 base64.b64encode(script.encode('utf-16-le')).decode('ascii')],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=_NO_WINDOW_FLAGS)
        try:
            deadline = time.monotonic() + 3
            while not stop.is_set() and time.monotonic() < deadline:
                try:
                    stdout, _ = proc.communicate(timeout=.1)
                    if proc.returncode: return None
                    name = json.loads(stdout.decode('utf-8-sig'))
                    return name.rstrip('.') if isinstance(name, str) and name and name.rstrip('.') != address else None
                except subprocess.TimeoutExpired:
                    pass
            return None
        finally:
            if proc.poll() is None:
                proc.kill(); proc.communicate()
    except (OSError, ValueError):
        return None

class TopoEngine(threading.Thread):
    def __init__(self, cidr, gateway, baseline=None, interval=30, out_q=None,
                 source_ip=None, source_mask=None, source_mac=None):
        super().__init__(daemon=True)
        self.cidr, self.gateway = cidr, gateway
        self.baseline = baseline or {}
        self.interval = max(10, int(interval))
        self.out_q = out_q if out_q is not None else queue.Queue()
        self._stop_evt = threading.Event()
        self._kick = threading.Event()
        self.source_ip, self.source_mask, self.source_mac = source_ip, source_mask, source_mac
        self._seen = {}
        self._names = {}
        self._last_publish = 0
        self._interface_index = None

    def update_baseline(self, new_baseline): self.baseline = dict(new_baseline)
    def stop(self):
        self._stop_evt.set()
        self._kick.set()
    def refresh_now(self): self._kick.set()

    def _probe(self, ip, cached, local):
        if self._stop_evt.is_set():
            return None
        evidence, mac, ttl = [], cached.get(ip), None
        verified = False
        if ip == self.source_ip:
            evidence.append('This PC')
            verified = True
            mac = _discovery_mac(self.source_mac) or mac
        else:
            if local:
                resolved = _discovery_send_arp(ip, self.source_ip, self._interface_index)
                if resolved:
                    mac = resolved
                    evidence.append('ARP reply')
                    verified = True
            if not self._stop_evt.is_set():
                alive, ttl = _discovery_ping(ip, self._stop_evt)
                if alive:
                    evidence.append('ICMP')
                    verified = True
                elif not verified:
                    tcp = _discovery_tcp(ip, self.source_ip, self._stop_evt)
                    if tcp:
                        evidence.append(tcp)
                        verified = True
                    if not verified and not self._stop_evt.is_set():
                        # A second resolution and longer echo window accommodate packet loss.
                        if local and not evidence:
                            resolved = _discovery_send_arp(ip, self.source_ip, self._interface_index)
                            if resolved:
                                mac = resolved
                                evidence.append('ARP reply (retry)')
                                verified = True
                        alive, ttl = _discovery_ping(ip, self._stop_evt, 1000)
                        if alive:
                            evidence.append('ICMP retry')
                            verified = True
        if not evidence and mac:
            evidence.append('ARP cache only')
        if not evidence:
            return None
        return dict(ip=ip, mac=mac or 'Unknown', ttl=ttl, evidence=evidence,
                    verified=verified, last_seen=datetime.now().isoformat(timespec='seconds') if verified else None)

    def _nodes(self, observations, final=False):
        baseline = dict(self.baseline)
        nodes = []
        for ip in sorted(set(observations) | set(self._seen) | set(baseline), key=ipaddress.IPv4Address):
            record = observations.get(ip)
            previous = self._seen.get(ip, {})
            if record:
                mac = record['mac']
                presence = 'Responding' if record['verified'] else 'Unconfirmed ARP'
                if record['verified']:
                    status = ('Newly observed' if ip not in baseline else
                              'Address changed' if baseline[ip] != mac and mac != 'Unknown' else 'Known') if baseline else 'Unreviewed'
                else:
                    status = 'Unconfirmed'
                evidence = ', '.join(record['evidence'])
                seen = record.get('last_seen') or previous.get('last_seen') or 'Unknown'
                ttl = record.get('ttl')
            else:
                mac = previous.get('mac') or baseline.get(ip, 'Unknown')
                presence = 'Not responding' if final else 'Pending'
                status, evidence = 'Missing', 'Previously observed; not proof of offline'
                seen, ttl = previous.get('last_seen') or 'Unknown', None
            nodes.append(dict(ip=ip,mac=mac,vendor=get_vendor(mac),os=get_os_from_ttl(ttl) if ttl else 'Unknown',
                              status=status,name=self._names.get(ip),presence=presence,evidence=evidence,last_seen=seen))
        return nodes

    def _publish(self, observations, completed, total, final=False, notice=''):
        now = time.monotonic()
        if not final and now-self._last_publish < 1:
            return
        self._last_publish = now
        payload = dict(nodes=self._nodes(observations,final),gateway=self.gateway,
                       discovery_progress='%d/%d addresses checked%s' % (completed,total,' · Sweep complete' if final else ''),
                       discovery_notice=notice)
        # Latest snapshot wins; a final result must never be dropped behind partial results.
        try:
            self.out_q.put_nowait(payload)
        except queue.Full:
            try: self.out_q.get_nowait()
            except queue.Empty: pass
            try: self.out_q.put_nowait(payload)
            except queue.Full: pass

    def run(self):
        from concurrent.futures import wait, FIRST_COMPLETED
        try:
            net = ipaddress.IPv4Network(self.cidr,strict=False)
            if net.num_addresses > 4096:
                return
            local_net = ipaddress.IPv4Network('%s/%s' % (self.source_ip,self.source_mask),strict=False) if self.source_ip and self.source_mask else None
            local = local_net is not None and net.subnet_of(local_net)
            ips = [str(x) for x in net.hosts()]
        except ValueError:
            return
        self._interface_index = _discovery_interface_index(self.source_ip) if local else None
        local = local and self._interface_index is not None
        notice = 'ARP + ICMP + TCP; cached entries are unconfirmed.' if local else 'ICMP + TCP; ARP unavailable outside the selected adapter subnet.'
        # Fixed upper bound regardless of subnet size. No thousands of queued futures.
        with ThreadPoolExecutor(max_workers=32,thread_name_prefix='NetversityDiscovery') as pool:
            while not self._stop_evt.is_set():
                self._kick.clear()
                observations = {}
                cached = _discovery_arp_cache(self.source_ip,net) if local else {}
                remaining = iter(ips)
                pending = {}
                completed = 0
                def refill():
                    while len(pending)<32 and not self._stop_evt.is_set():
                        ip = next(remaining,None)
                        if ip is None: break
                        pending[pool.submit(self._probe,ip,cached,local)] = ip
                refill()
                while pending and not self._stop_evt.is_set():
                    done,_ = wait(pending,timeout=0.15,return_when=FIRST_COMPLETED)
                    for future in done:
                        pending.pop(future)
                        completed += 1
                        try: record = future.result()
                        except Exception: record = None
                        if record:
                            observations[record['ip']] = record
                            if record['verified']:
                                self._seen[record['ip']] = dict(record)
                    self._publish(observations,completed,len(ips),notice=notice)
                    refill()
                if self._stop_evt.is_set():
                    for future in pending: future.cancel()
                    break
                self._publish(observations,completed,len(ips),True,notice)
                # Names are optional enrichment, after responsive hosts are already visible.
                name_ips = iter(ip for ip,r in observations.items() if r['verified'] and ip not in self._names)
                names = {}
                while not self._stop_evt.is_set():
                    while len(names)<4:
                        ip=next(name_ips,None)
                        if ip is None: break
                        names[pool.submit(_discovery_name,ip,self._stop_evt)] = ip
                    if not names: break
                    done,_=wait(names,timeout=0.15,return_when=FIRST_COMPLETED)
                    for future in done:
                        ip=names.pop(future)
                        try: self._names[ip]=future.result()
                        except Exception: self._names[ip]=None
                for future in names: future.cancel()
                if self._stop_evt.is_set(): break
                self._publish(observations,completed,len(ips),True,notice)
                self._kick.wait(self.interval)


# ---------------------------
# Nmap Vulnerability Assessment
# ---------------------------
 
def find_nmap_binary() -> Optional[str]:
    path_in_env = which('nmap')
    if path_in_env: return path_in_env
    common_paths = [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe", os.path.expandvars(r"%LOCALAPPDATA%\Programs\Nmap\nmap.exe")]
    for p in common_paths:
        if os.path.exists(p): return p
    try:
        registry_paths = [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Nmap"), (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Nmap")]
        for hkey, subkey in registry_paths:
            try:
                with winreg.OpenKey(hkey, subkey) as key:
                    install_dir, _ = winreg.QueryValueEx(key, "InstallDir")
                    nmap_exe = os.path.join(install_dir, "nmap.exe")
                    if os.path.exists(nmap_exe): return nmap_exe
            except: continue
    except: pass
    return None
 
def nmap_installed() -> bool: return find_nmap_binary() is not None
 
NMAP_PRESETS = {"Fast Scan (-T4)": "-T4 --max-retries 1 --min-rate 1000 -F", "Service Version (-sV)": "-sV", "OS Detection (-O)": "-O", "Aggressive (-A)": "-A", "Full TCP (-p-)": "-p-", "Custom": ""}
HIGH_RISK_PORTS = {21,23,137,138,139,445,3389}
MEDIUM_RISK_PORTS = {80,1433,3306,1521,5900}
LOW_RISK_PORTS = {53,443,123}

# ---------------------------
# Port Risk Assessment (Security Verdict)
# ---------------------------
# Uses HIGH/MEDIUM/LOW_RISK_PORTS above (previously defined but never
# consumed) to turn raw Nmap output into a readable, prioritized risk
# report: which open ports matter, why, and an overall verdict per host.

PORT_RISK_INFO: Dict[int, Tuple[str, str]] = {
    21:   ("HIGH",   "FTP - unencrypted credentials & file transfer."),
    23:   ("HIGH",   "Telnet - unencrypted remote administration."),
    137:  ("HIGH",   "NetBIOS Name Service - legacy Windows discovery, info leakage."),
    138:  ("HIGH",   "NetBIOS Datagram Service - legacy Windows discovery."),
    139:  ("HIGH",   "NetBIOS Session Service - SMB over NetBIOS, common attack surface."),
    445:  ("HIGH",   "SMB - historically exploited (EternalBlue/WannaCry, NotPetya)."),
    3389: ("HIGH",   "RDP - frequent brute-force/ransomware entry point (also BlueKeep)."),
    80:   ("MEDIUM", "HTTP - unencrypted web traffic; verify it doesn't handle sensitive data."),
    1433: ("MEDIUM", "MSSQL - database listener exposed; restrict to trusted hosts."),
    3306: ("MEDIUM", "MySQL - database listener exposed; restrict to trusted hosts."),
    1521: ("MEDIUM", "Oracle DB - database listener exposed; restrict to trusted hosts."),
    5900: ("MEDIUM", "VNC - remote desktop, often weakly authenticated."),
    53:   ("LOW",    "DNS - normal if this host is a resolver; watch for open recursion."),
    443:  ("LOW",    "HTTPS - encrypted web traffic, generally lower risk."),
    123:  ("LOW",    "NTP - time sync; can be abused for DDoS amplification if misconfigured."),
}
_RISK_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

def classify_port_risk(port: int) -> Tuple[str, str]:
    """Returns (risk_level, description) for a given open port number."""
    if port in PORT_RISK_INFO:
        return PORT_RISK_INFO[port]
    if port in HIGH_RISK_PORTS:
        return ("HIGH", "Commonly targeted service.")
    if port in MEDIUM_RISK_PORTS:
        return ("MEDIUM", "Service warrants review/restriction.")
    if port in LOW_RISK_PORTS:
        return ("LOW", "Generally lower-risk service.")
    return ("INFO", "Open service - confirm it's intended to be reachable.")

def extract_hosts_and_ports(nmap_text: str) -> Dict[str, List[Tuple[int, str, str]]]:
    """Parses raw Nmap text into {ip: [(port, proto, service), ...]} for open ports only."""
    hosts: Dict[str, List[Tuple[int, str, str]]] = {}
    current_ip = None
    for line in nmap_text.splitlines():
        m_ip = re.search(r"Nmap scan report for .*?(\d{1,3}(?:\.\d{1,3}){3})", line)
        if m_ip:
            current_ip = m_ip.group(1)
            hosts.setdefault(current_ip, [])
            continue
        m_port = re.match(r"\s*(\d+)/(tcp|udp)\s+open\s+(\S+)", line)
        if m_port and current_ip:
            hosts[current_ip].append((int(m_port.group(1)), m_port.group(2), m_port.group(3)))
    return hosts

def summarize_port_risk(hosts: Dict[str, List[Tuple[int, str, str]]]) -> str:
    """Builds a human-readable, per-host security verdict from parsed port data."""
    if not hosts or not any(hosts.values()):
        return ("No open ports were reported for the scanned target(s). (This can also mean "
                "the scan type used - e.g. -sn / host-discovery only - doesn't enumerate ports.)")

    lines: List[str] = []
    totals = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for ip, ports in hosts.items():
        if not ports:
            continue
        lines.append(f"\nHost: {ip}")
        scored = []
        for port, proto, service in ports:
            level, desc = classify_port_risk(port)
            totals[level] += 1
            scored.append((level, port, proto, service, desc))
        scored.sort(key=lambda x: _RISK_ORDER.get(x[0], 9))
        for level, port, proto, service, desc in scored:
            lines.append(f"  [{level:<6}] {port:<5}/{proto:<3} {service:<14} - {desc}")

    if totals["HIGH"] > 0: verdict = "HIGH"
    elif totals["MEDIUM"] > 0: verdict = "MEDIUM"
    elif totals["LOW"] > 0: verdict = "LOW"
    else: verdict = "INFORMATIONAL ONLY"

    header = (f"Service review priority: {verdict}\n"
              f"  High-risk: {totals['HIGH']}   Medium-risk: {totals['MEDIUM']}   "
              f"Low-risk: {totals['LOW']}   Informational: {totals['INFO']}")
    return header + "\n" + "\n".join(lines)

def format_security_verdict(hosts: Dict[str, List[Tuple[int, str, str]]]) -> str:
    """Wraps summarize_port_risk() with the standard report banner."""
    body = summarize_port_risk(hosts)
    rule = "=" * 60
    return f"\n{rule}\n=== SERVICE EXPOSURE REVIEW (NOT VERIFIED VULNERABILITIES) ===\n{rule}\n{body}\n{rule}\n"

def build_security_verdict_report(raw_output: str) -> str:
    """Entry point called after a completed scan: parses raw Nmap output and
    returns a formatted security risk assessment block."""
    hosts = extract_hosts_and_ports(raw_output)
    return format_security_verdict(hosts)

 
class HelpWindow(tk.Toplevel):
    def __init__(self, parent, title="Nmap Flags Reference", text=""):
        super().__init__(parent)
        self.title(title)
        self.geometry("760x520")
        frm = ttk.Frame(self, padding=8)
        frm.pack(fill='both', expand=True)
        lbl = ttk.Label(frm, text=title, font=("Segoe UI", 11, "bold"))
        lbl.pack(anchor='w')
        txt = scrolledtext.ScrolledText(frm, wrap='word', bg='#1e2632', fg='#e8eef7', font=('Consolas', 10))
        txt.pack(fill='both', expand=True, pady=(6,0))
        txt.insert('1.0', text)
        txt.config(state='disabled')
        ttk.Button(frm, text="Close", command=self.destroy).pack(pady=(8,4))
 
NMAP_FLAGS_HELP = """SCAN TECHNIQUES:
  -sS : TCP SYN Scan (Stealthy, requires Admin)
  -sT : Connect Scan (Default without Admin)
  -sU : UDP Scan (Slow, for DNS/DHCP/etc)
  -sn : Ping Scan (Host Discovery only, no ports)
  -PR : ARP Ping (Faster for local network)

TIMING & PERFORMANCE:
  -T0 to -T5 : Speed template (0=Paranoid, 4=Aggressive, 5=Insane)
  -F : Fast mode (Scans fewer ports)
  -p- : Scan all 65535 ports (Very slow)
  --top-ports <n> : Scan <n> most common ports

SERVICE & OS DETECTION:
  -sV : Probe open ports to determine service/version
  -O  : Enable OS detection (Requires Admin)
  -A  : Aggressive scan (OS detection, version detection, script scanning, traceroute)

NSE SCRIPTS (Nmap Scripting Engine):
  --script <name>          : Run one specific script (e.g. --script http-title)
  --script <category>      : Run every script in a category (see below)
  --script <s1>,<s2>       : Run multiple scripts/categories, comma-separated
  --script-args <key=val>  : Pass arguments to scripts that support them
  --script-updatedb        : Refresh Nmap's local script database
  --script-help <name>     : Show what a script checks and how to use it

  Most scripts need the port to already be identified, so pair --script
  with -sV (or -p to target a specific port) rather than running it alone.

COMMON SCRIPT CATEGORIES:
  vuln       : Actively checks for known vulnerabilities (can be slow)
  safe       : Scripts considered unlikely to crash/disrupt the target
  intrusive  : May disrupt or crash the target service - use with care
  default    : The baseline scripts run automatically by -sC / -A
  discovery  : Gathers extra info (hostnames, extra services, share names)
  auth       : Tests for authentication bypass or default credentials
  brute      : Brute-force credential guessing (noisy - only with permission)

A FEW USEFUL SCRIPTS TO KNOW:
  http-title            : Grabs the title/heading of a web page
  http-enum             : Enumerates common web directories & files
  ssl-enum-ciphers       : Lists supported TLS/SSL ciphers, flags weak ones
  smb-vuln-ms17-010      : Checks SMB for EternalBlue (MS17-010)
  ftp-anon               : Checks whether anonymous FTP login is allowed
  dns-zone-transfer      : Attempts a DNS zone transfer against a nameserver

EXAMPLES:
  1. Quick Scan:      nmap -T4 -F 192.168.1.1
  2. Full OS Detect:  nmap -A -T4 192.168.1.1
  3. Specific Ports:  nmap -p 80,443 192.168.1.1

SCRIPT EXAMPLES (type these into "Extra Flags" with Scan Type = Custom):
  4. Safe Vuln Check:     -sV --script vuln,safe
  5. Full Vuln Sweep:     -sV --script vuln
  6. Default NSE + Ver.:  -sC -sV
  7. Script with Args:    --script http-enum --script-args http-enum.basepath=/app
  8. Targeted CVE Check:  -p445 --script smb-vuln-ms17-010

NOTE: Scripts tagged 'intrusive' (and some 'vuln' scripts) can disrupt or
      crash the target service. Only run them against systems you own or
      have explicit permission to test."""
 
# ---------------------------
# HTTP Server Thread
# ---------------------------
 
class CustomLoggingHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        msg = "%s - - [%s] %s\n" % (self.client_address[0], self.log_date_time_string(), format % args)
        if hasattr(self.server, 'log_callback'): self.server.log_callback(msg)
 
 
# ---------------------------
# Adapter settings dialog
# ---------------------------
 
 
# ---------------------------
# Network Monitor Engine
# ---------------------------
 
MONITOR_HISTORY_LEN = 60   # rolling window length (samples)
MONITOR_LOSS_WINDOW = 20   # packet-loss rolling window
MONITOR_JITTER_WIN  = 10   # jitter (stdev) rolling window
 
# ---------------------------------------------------------------------------
# Safe throughput helper — PowerShell Get-NetAdapterStatistics.
# Runs in a pooled thread so it never blocks the 1-second tick.
# ---------------------------------------------------------------------------
 
 
class MonitorEngine(threading.Thread):
    """
    High-performance network monitor daemon (R5.2 — crash-safe).
 
    Architecture:
    ─────────────────────────────────────────────────────────────────────
    • Ping and throughput run IN PARALLEL in a 2-thread pool so each
      1-second tick stays on schedule regardless of subprocess latency.
    • Throughput uses PowerShell (safe, no ctypes struct manipulation).
    • Gateway and alias are cached and refreshed every 10 ticks.
    • Precision timing via time.perf_counter() deadline loop with
      overrun-skip protection.
    • All data pushed to a queue; GUI drains it on the main thread.
    ─────────────────────────────────────────────────────────────────────
    """
 
    def __init__(self, interval: float = 1.0, out_q=None):
        super().__init__(daemon=True, name="MonitorEngine")
        self.interval    = max(1.0, float(interval))
        self.out_q       = out_q or queue.Queue(maxsize=3)
        self._stop_evt   = threading.Event()
 
        self._lat_hist  : List[int]               = []
        self._ping_hist : List[bool]              = []
        self._dl_hist   : List[Tuple[float, int]] = []
        self._ul_hist   : List[Tuple[float, int]] = []
 
        # 2-worker pool: one for ping, one for throughput
        self._pool = ThreadPoolExecutor(max_workers=2,
                                        thread_name_prefix="MonWorker")
 
        self._gw_cache   : Optional[str] = None
        self._alias_cache: Optional[str] = None
        self._cache_ttl  : int = 0
 
    def stop(self):
        self._stop_evt.set()
        # Pool is closed by run() after in-flight work finishes.
 
    # ---- workers ----
 
    def _ping_worker(self, target: str) -> Optional[int]:
        """ICMP ping, 800 ms Windows timeout + 1.2 s Python timeout."""
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            proc = subprocess.run(
                ['ping', '-n', '1', '-w', '800', str(target)],
                capture_output=True, text=True,
                startupinfo=si, timeout=1.2
            )
            if proc.returncode == 0:
                if re.search(r'time<1ms', proc.stdout, re.IGNORECASE):
                    return 1
                m = re.search(r'time[=<](\d+)ms', proc.stdout, re.IGNORECASE)
                if m: return int(m.group(1))
        except Exception:
            pass
        return None
 
    @staticmethod
    def _bytes_to_mbps(hist: List[Tuple[float, int]],
                       now: float, new_bytes: int) -> float:
        hist.append((now, new_bytes))
        if len(hist) > 4: hist.pop(0)
        if len(hist) < 2: return None
        dt = hist[-1][0] - hist[-2][0]
        db = hist[-1][1] - hist[-2][1]
        if dt <= 0 or db < 0: return 0.0
        return round((db * 8) / (dt * 1_000_000), 4)
 
    # ---- main loop ----
 
    def run(self):
        deadline = time.perf_counter()
 
        while not self._stop_evt.is_set():
            tick_wall = time.time()
 
            # 1. Refresh cache every 10 ticks
            self._cache_ttl -= 1
            if self._cache_ttl <= 0:
                try:
                    alias = get_active_interface_alias()
                    gw = get_adapter_info(alias).get('Gateway')
                    if (alias, gw) != (self._alias_cache, self._gw_cache):
                        self._lat_hist.clear(); self._ping_hist.clear()
                        self._dl_hist.clear(); self._ul_hist.clear()
                except Exception:
                    gw, alias = None, None
                self._gw_cache    = gw
                self._alias_cache = alias
                self._cache_ttl   = 10
 
            gw    = self._gw_cache
            alias = self._alias_cache
 
            # 2. Dispatch ping + throughput IN PARALLEL
            fut_ping = self._pool.submit(self._ping_worker, gw) \
                       if gw else None
            fut_tp   = self._pool.submit(_get_adapter_bytes_ps, alias) \
                       if alias else None
 
            # 3. Collect results (ping waits up to 1.1 s, tp up to 3 s but
            #    in practice finishes long before ping on a warm PS session)
            rtt    : Optional[int] = None
            recv_b : Optional[int] = None
            sent_b : Optional[int] = None
 
            if fut_ping is not None:
                try: rtt = fut_ping.result(timeout=1.3)
                except Exception: rtt = None
 
            if fut_tp is not None:
                try: recv_b, sent_b = fut_tp.result(timeout=3.5)
                except Exception: recv_b = sent_b = None
 
            # 4. Update rolling histories
            self._ping_hist.append(rtt is not None)
            if len(self._ping_hist) > MONITOR_LOSS_WINDOW:
                self._ping_hist.pop(0)
            if rtt is not None:
                self._lat_hist.append(rtt)
                if len(self._lat_hist) > MONITOR_HISTORY_LEN:
                    self._lat_hist.pop(0)
 
            # 5. Derived metrics
            loss_pct = 0.0
            if self._ping_hist:
                loss_pct = round(
                    100.0 * self._ping_hist.count(False) / len(self._ping_hist), 1)
 
            jitter = None
            window = self._lat_hist[-MONITOR_JITTER_WIN:]
            if len(window) >= 2:
                jitter = round(statistics.stdev(window), 2)
 
            # 6. Throughput
            now = time.time()
            dl_mbps = ul_mbps = None
            if recv_b is not None:
                dl_mbps = self._bytes_to_mbps(self._dl_hist, now, recv_b)
            if sent_b is not None:
                ul_mbps = self._bytes_to_mbps(self._ul_hist, now, sent_b)
 
            # 7. Push payload
            payload = {
                'latency'  : rtt,
                'jitter'   : jitter,
                'loss_pct' : loss_pct if gw else None,
                'dl_mbps'  : dl_mbps,
                'ul_mbps'  : ul_mbps,
                'gateway'  : gw    or '-',
                'alias'    : alias or '-',
                'timestamp': tick_wall,
                'lat_hist' : list(self._lat_hist),
            }
            try:
                if self.out_q.full():
                    try: self.out_q.get_nowait()
                    except queue.Empty: pass
                self.out_q.put_nowait(payload)
            except queue.Full:
                pass
 
            # 8. Precision sleep to next deadline
            deadline += self.interval
            now_pc = time.perf_counter()
            sleep_for = deadline - now_pc
            if sleep_for <= 0:
                deadline = now_pc + self.interval
                sleep_for = self.interval
            self._stop_evt.wait(timeout=sleep_for)
        self._pool.shutdown(wait=False, cancel_futures=True)
 
 
# ---------------------------
# Ping Tool Window
# ---------------------------
 
class PingWindow(tk.Toplevel):
    """
    Continuous ping window — behaves like `ping -t <target>` in CMD.
 
    - User enters an IP address or hostname.
    - Pings run one per second in a background daemon thread.
    - Live output streams into a ScrolledText widget.
    - Running statistics (sent, recv, loss%, min/avg/max RTT) shown in a
      status bar at the bottom, updated after every reply.
    - Stop / Clear buttons.  Window close auto-stops the ping loop.
    """
 
    def __init__(self, parent):
        super().__init__(parent)
        self.title("Ping Tool")
        self.geometry("660x500")
        self.minsize(500, 350)
        self.configure(bg="#1e1e1e")
        self.protocol("WM_DELETE_WINDOW", self._on_close)
 
        self._stop_evt  = threading.Event()
        self._thread    : Optional[threading.Thread] = None
        self._seq       = 0          # packets sent
        self._recv      = 0          # packets received
        self._rtt_list  : List[int] = []
        self._out_q     : queue.Queue = queue.Queue()
 
        self._build_ui()
        self._poll_output()
 
    # ------------------------------------------------------------------ #
    # UI                                                                   #
    # ------------------------------------------------------------------ #
    def _build_ui(self):
        # ── Top bar ──────────────────────────────────────────────────────
        top = tk.Frame(self, bg="#1e1e1e", pady=8, padx=10)
        top.pack(fill="x")
 
        tk.Label(top, text="Target (IP or hostname):",
                 bg="#1e1e1e", fg="#cccccc",
                 font=("Segoe UI", 9)).pack(side="left")
 
        self._target_var = tk.StringVar()
        ent = tk.Entry(top, textvariable=self._target_var,
                       width=28, bg="#2d2d2d", fg="#ffffff",
                       insertbackground="white",
                       relief="flat", font=("Consolas", 10))
        ent.pack(side="left", padx=(6, 10))
        ent.bind("<Return>", lambda e: self._start_ping())
 
        self._btn_start = tk.Button(top, text="Start",
                                    bg="#4caf50", fg="#ffffff",
                                    activebackground="#388E3C",
                                    relief="flat", padx=10,
                                    font=("Segoe UI", 9, "bold"),
                                    command=self._start_ping)
        self._btn_start.pack(side="left", padx=(0, 4))
 
        self._btn_stop = tk.Button(top, text="Stop",
                                   bg="#FF5722", fg="#ffffff",
                                   activebackground="#BF360C",
                                   relief="flat", padx=10,
                                   font=("Segoe UI", 9, "bold"),
                                   state="disabled",
                                   command=self._stop_ping)
        self._btn_stop.pack(side="left", padx=(0, 4))
 
        tk.Button(top, text="Clear",
                  bg="#555555", fg="#ffffff",
                  activebackground="#333333",
                  relief="flat", padx=10,
                  font=("Segoe UI", 9),
                  command=self._clear_output).pack(side="left")
 
        # ── Output area ──────────────────────────────────────────────────
        out_frame = tk.Frame(self, bg="#1e1e1e", padx=10)
        out_frame.pack(fill="both", expand=True)
 
        self._txt = scrolledtext.ScrolledText(
            out_frame,
            bg="#0d0d0d", fg="#d4d4d4",
            font=("Consolas", 9),
            wrap="none",
            state="disabled"
        )
        self._txt.pack(fill="both", expand=True)
 
        # Colour tags
        self._txt.tag_config("ok",      foreground="#4caf50")
        self._txt.tag_config("timeout", foreground="#FF5722")
        self._txt.tag_config("info",    foreground="#888888")
        self._txt.tag_config("header",  foreground="#2196F3")
 
        # ── Stats bar ────────────────────────────────────────────────────
        self._stats_var = tk.StringVar(value="Sent: 0 | Recv: 0 | Loss: -% | RTT min/avg/max: -/-/- ms")
        stats_bar = tk.Label(self, textvariable=self._stats_var,
                             bg="#2d2d2d", fg="#cccccc",
                             font=("Consolas", 9), anchor="w",
                             padx=10, pady=4)
        stats_bar.pack(fill="x", side="bottom")
 
    # ------------------------------------------------------------------ #
    # Ping control                                                         #
    # ------------------------------------------------------------------ #
    def _start_ping(self):
        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target", "Please enter an IP address or hostname.", parent=self)
            return
        if self._thread and self._thread.is_alive():
            self._stop_ping()   # stop current before restarting
 
        # reset counters
        self._stop_evt.clear()
        self._seq      = 0
        self._recv     = 0
        self._rtt_list = []
 
        self._btn_start.config(state="disabled")
        self._btn_stop.config(state="normal")
 
        self._append(f"Pinging {target} continuously — press Stop to end.\n", "header")
 
        self._thread = threading.Thread(
            target=self._ping_loop,
            args=(target,),
            daemon=True,
            name="PingLoop"
        )
        self._thread.start()
 
    def _stop_ping(self):
        self._stop_evt.set()
        self._btn_start.config(state="normal")
        self._btn_stop.config(state="disabled")
        # Summary will be printed when the loop exits naturally
 
    def _on_close(self):
        self._stop_evt.set()
        self.destroy()
 
    # ------------------------------------------------------------------ #
    # Background ping loop                                                 #
    # ------------------------------------------------------------------ #
    def _ping_loop(self, target: str):
        while not self._stop_evt.is_set():
            tick = time.perf_counter()
            self._seq += 1
            seq = self._seq
 
            rtt, reply_str, tag = self._do_ping(target, seq)
 
            if rtt is not None:
                self._recv += 1
                self._rtt_list.append(rtt)
 
            self._out_q.put(("line", reply_str, tag))
            self._out_q.put(("stats", None, None))
 
            # Precise 1-second interval
            elapsed = time.perf_counter() - tick
            wait = max(0.0, 1.0 - elapsed)
            self._stop_evt.wait(timeout=wait)
 
        # ── Summary ──────────────────────────────────────────────────────
        sent = self._seq
        recv = self._recv
        lost = sent - recv
        loss_pct = round(100.0 * lost / sent, 1) if sent else 0.0
        summary_lines = [
            f"\n─── Ping Statistics ───────────────────────────────",
            f"  Packets:  Sent = {sent}  Received = {recv}  Lost = {lost}  ({loss_pct}% loss)",
        ]
        if self._rtt_list:
            summary_lines.append(
                f"  RTT (ms): Min = {min(self._rtt_list)}  "
                f"Avg = {round(sum(self._rtt_list)/len(self._rtt_list), 1)}  "
                f"Max = {max(self._rtt_list)}"
            )
        summary_lines.append("─────────────────────────────────────────────────\n")
        self._out_q.put(("line", "\n".join(summary_lines), "info"))
        self._out_q.put(("done", None, None))
 
    def _do_ping(self, target: str, seq: int):
        """
        Runs one ICMP ping. Returns (rtt_ms_or_None, display_string, tag).
        Uses a 900 ms Windows timeout so we still return within 1 s.
        """
        try:
            si = subprocess.STARTUPINFO()
            si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            proc = subprocess.run(
                ['ping', '-n', '1', '-w', '900', str(target)],
                capture_output=True, text=True,
                startupinfo=si, timeout=1.1
            )
            ts = datetime.now().strftime("%H:%M:%S")
 
            if proc.returncode == 0:
                # Parse RTT
                m = re.search(r'time[=<](\d+)ms', proc.stdout, re.IGNORECASE)
                if re.search(r'time<1ms', proc.stdout, re.IGNORECASE):
                    rtt = 1
                elif m:
                    rtt = int(m.group(1))
                else:
                    rtt = None
 
                # Parse reply-from IP
                m_from = re.search(r'Reply from ([\d\.]+)', proc.stdout, re.IGNORECASE)
                from_ip = m_from.group(1) if m_from else target
 
                # Parse TTL
                m_ttl = re.search(r'TTL=(\d+)', proc.stdout, re.IGNORECASE)
                ttl_str = f"  TTL={m_ttl.group(1)}" if m_ttl else ""
 
                if rtt is not None:
                    line = f"[{ts}]  Reply from {from_ip}:  bytes=32  time={rtt}ms{ttl_str}"
                    return rtt, line, "ok"
                else:
                    line = f"[{ts}]  Reply from {from_ip}  (RTT parse failed)"
                    return None, line, "info"
            else:
                line = f"[{ts}]  Request timed out."
                return None, line, "timeout"
 
        except subprocess.TimeoutExpired:
            ts = datetime.now().strftime("%H:%M:%S")
            return None, f"[{ts}]  Request timed out (process timeout).", "timeout"
        except Exception as exc:
            ts = datetime.now().strftime("%H:%M:%S")
            return None, f"[{ts}]  Error: {exc}", "timeout"
 
    # ------------------------------------------------------------------ #
    # Output queue consumer (runs on main thread via after())             #
    # ------------------------------------------------------------------ #
    def _poll_output(self):
        try:
            while True:
                kind, text, tag = self._out_q.get_nowait()
                if kind == "line":
                    self._append(text + "\n", tag)
                elif kind == "stats":
                    self._update_stats()
                elif kind == "done":
                    self._btn_start.config(state="normal")
                    self._btn_stop.config(state="disabled")
        except queue.Empty:
            pass
        self.after(80, self._poll_output)
 
    def _append(self, text: str, tag: str = ""):
        self._txt.config(state="normal")
        if tag:
            self._txt.insert(tk.END, text, tag)
        else:
            self._txt.insert(tk.END, text)
        self._txt.see(tk.END)
        self._txt.config(state="disabled")
 
    def _clear_output(self):
        self._txt.config(state="normal")
        self._txt.delete("1.0", tk.END)
        self._txt.config(state="disabled")
 
    def _update_stats(self):
        sent = self._seq
        recv = self._recv
        lost = sent - recv
        loss_pct = round(100.0 * lost / sent, 1) if sent else 0.0
        if self._rtt_list:
            rtt_min = min(self._rtt_list)
            rtt_avg = round(sum(self._rtt_list) / len(self._rtt_list), 1)
            rtt_max = max(self._rtt_list)
            rtt_str = f"{rtt_min}/{rtt_avg}/{rtt_max} ms"
        else:
            rtt_str = "-/-/- ms"
        self._stats_var.set(
            f"Sent: {sent} | Recv: {recv} | Loss: {loss_pct}% | RTT min/avg/max: {rtt_str}"
        )
 
 
# ---------------------------
# Main GUI
# ---------------------------
 


# ---------------------------------------------------------------------------
# Netversity workspace UI and coordinated task lifecycle
# ---------------------------------------------------------------------------
import math
import shlex
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path

APP_VERSION = '7.5'
DATA_DIR = Path(os.environ.get('LOCALAPPDATA', str(Path.home()))) / 'Netversity'
BG, PANEL, FIELD = '#151a22', '#1e2632', '#263140'
TEXT, MUTED, LINE = '#e8eef7', '#aab8cb', '#364557'
ACCENT, GOOD, WARN, BAD = '#94bfff', '#92d9b0', '#efc77b', '#ffa3a3'


def process_args(args, timeout=25):
    result = subprocess.run(args, capture_output=True, text=True, errors='replace',
                            creationflags=_NO_WINDOW_FLAGS, timeout=timeout)
    return result.returncode, result.stdout, result.stderr


def get_active_interface_alias():
    script = ("$r=Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
              "Where-Object {$_.State -ne 'Dead'} | Sort-Object @{Expression={$_.RouteMetric + "
              "(Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4).InterfaceMetric}} | "
              "Select-Object -First 1; if($r){$r.InterfaceAlias}")
    try:
        code, out, _ = process_args(['powershell', '-NoProfile', '-Command', script])
        return out.strip() if code == 0 and out.strip() else None
    except (OSError, subprocess.SubprocessError):
        return None


def _get_adapter_bytes_ps(alias):
    if not alias: return None, None
    quoted = str(alias).replace("'", "''")
    script = f"$s=Get-NetAdapterStatistics -Name '{quoted}' -ErrorAction Stop; [pscustomobject]@{{received=$s.ReceivedBytes;sent=$s.SentBytes}} | ConvertTo-Json -Compress"
    try:
        code, out, _ = process_args(['powershell', '-NoProfile', '-Command', script], timeout=3)
        if code == 0:
            data = json.loads(out); return int(data['received']), int(data['sent'])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError): pass
    return None, None


def get_adapter_info(alias):
    info = dict.fromkeys(('IPv4', 'PrefixLength', 'Mask', 'Gateway', 'DNS1', 'DNS2', 'MAC', 'DHCP'))
    if not alias:
        return info
    quoted = str(alias).replace("'", "''")
    script = (f"$a='{quoted}'; $c=Get-NetIPConfiguration -InterfaceAlias $a -ErrorAction Stop; "
              "$ip=$c.IPv4Address | Select-Object -First 1; "
              "$d=(Get-DnsClientServerAddress -InterfaceAlias $a -AddressFamily IPv4).ServerAddresses; "
              "[pscustomobject]@{IPv4=$ip.IPAddress; PrefixLength=$ip.PrefixLength; "
              "Gateway=($c.IPv4DefaultGateway | Select-Object -First 1).NextHop; "
              "DNS=@($d); MAC=(Get-NetAdapter -Name $a).MacAddress; "
              "DHCP=([string]$ip.PrefixOrigin -eq 'Dhcp')} | ConvertTo-Json -Compress")
    try:
        code, out, _ = process_args(['powershell', '-NoProfile', '-Command', script])
        if code == 0 and out.strip():
            data = json.loads(out)
            info.update({k: data.get(k) for k in info if k in data})
            if data.get('PrefixLength') is not None:
                info['Mask'] = str(ipaddress.IPv4Network(f"0.0.0.0/{data['PrefixLength']}").netmask)
            dns = data.get('DNS') or []
            if isinstance(dns, str): dns = [dns]
            info['DNS1'] = dns[0] if dns else None
            info['DNS2'] = dns[1] if len(dns) > 1 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return info


def set_interface_state(interface_name, enable):
    return process_args(['netsh', 'interface', 'set', 'interface',
                         f'name={interface_name}', 'admin=enable' if enable else 'admin=disable'])[0] == 0


def connect_with_existing_profile(ssid):
    return process_args(['netsh', 'wlan', 'connect', f'name={ssid}', f'ssid={ssid}'])[0] == 0


def disconnect():
    return process_args(['netsh', 'wlan', 'disconnect'])[0] == 0


def set_static_config(adapter_name, ip, mask, gateway, dns1, dns2=''):
    try:
        ipaddress.IPv4Address(ip)
        ipaddress.IPv4Network(f'{ip}/{mask}', strict=False)
        for value in (gateway, dns1, dns2):
            if value: ipaddress.IPv4Address(value)
    except ValueError as exc:
        return False, f'Invalid IPv4 configuration: {exc}'
    commands = [['netsh', 'interface', 'ipv4', 'set', 'address', f'name={adapter_name}',
                 'source=static', f'address={ip}', f'mask={mask}', f'gateway={gateway or "none"}']]
    if dns1:
        commands.append(['netsh', 'interface', 'ipv4', 'set', 'dnsservers', f'name={adapter_name}',
                         'source=static', f'address={dns1}', 'validate=no'])
    else:
        commands.append(['netsh', 'interface', 'ipv4', 'set', 'dnsservers', f'name={adapter_name}', 'source=dhcp'])
    if dns2:
        commands.append(['netsh', 'interface', 'ipv4', 'add', 'dnsservers', f'name={adapter_name}',
                         f'address={dns2}', 'index=2', 'validate=no'])
    for command in commands:
        code, out, err = process_args(command)
        if code: return False, 'Configuration was not fully applied.\n' + (err or out)
    return True, 'Configuration applied.'


def set_dhcp_config(adapter_name):
    errors = []
    for field in ('address', 'dnsservers'):
        code, out, err = process_args(['netsh', 'interface', 'ipv4', 'set', field,
                                      f'name={adapter_name}', 'source=dhcp'])
        if code: errors.append(err or out)
    return not errors, '\n'.join(errors) if errors else 'Automatic addressing applied.'


class AdapterSettingsDialog(tk.Toplevel):
    def __init__(self, master, target_adapter=None):
        super().__init__(master)
        self.alias = target_adapter or 'Wi-Fi'
        self.title(f'Adapter settings — {self.alias}')
        self.configure(bg=BG)
        self.transient(master)
        self.geometry('510x440')
        self.minsize(460, 420)
        self.mode = tk.StringVar(value='dhcp')
        self.values = {k: tk.StringVar() for k in ('IPv4', 'Mask', 'Gateway', 'DNS1', 'DNS2')}
        self.result = tk.StringVar(value='Loading adapter settings…')
        frame = ttk.Frame(self, padding=22)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text=self.alias, style='Heading.TLabel').grid(row=0, column=0, columnspan=2, sticky='w', pady=(0, 16))
        for col, (text, value) in enumerate((('Automatic (DHCP)', 'dhcp'), ('Manual', 'static'))):
            ttk.Radiobutton(frame, text=text, variable=self.mode, value=value, command=self._mode_changed).grid(row=1, column=col, sticky='w', pady=8)
        self.entries = []
        for row, (key, label) in enumerate(zip(self.values, ('IPv4 address', 'Subnet mask', 'Gateway', 'Primary DNS', 'Secondary DNS')), 2):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky='w', pady=7)
            entry = ttk.Entry(frame, textvariable=self.values[key])
            entry.grid(row=row, column=1, sticky='ew', padx=(15, 0))
            self.entries.append(entry)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, textvariable=self.result, wraplength=430, style='Muted.TLabel').grid(row=7, column=0, columnspan=2, sticky='w', pady=15)
        self.apply_btn = ttk.Button(frame, text='Apply configuration', command=self._apply, style='Accent.TButton', state='disabled')
        self.apply_btn.grid(row=8, column=0, sticky='w')
        ttk.Button(frame, text='Close', command=self.destroy).grid(row=8, column=1, sticky='e')
        self._mode_changed()
        master._job(lambda: get_adapter_info(self.alias), self._loaded)

    def _loaded(self, info):
        if not self.winfo_exists(): return
        for key, var in self.values.items(): var.set(info.get(key) or '')
        self.mode.set('dhcp' if info.get('DHCP') else 'static')
        self.result.set(('MAC: ' + (info.get('MAC') or 'Unavailable') + '\n') + ('Choose addressing mode. Changes affect this adapter.' if info.get('IPv4') else 'No IPv4 address reported. You can configure this adapter.'))
        self.apply_btn.config(state='normal')
        self._mode_changed()

    def _mode_changed(self):
        for entry in self.entries: entry.config(state='normal' if self.mode.get() == 'static' else 'disabled')

    def _apply(self):
        if not is_admin():
            self.result.set('Administrator rights are required. Restart Netversity as administrator to apply changes.')
            return
        mode, values = self.mode.get(), [v.get().strip() for v in self.values.values()]
        if mode == 'static':
            try:
                ipaddress.IPv4Address(values[0]); ipaddress.IPv4Network(f'{values[0]}/{values[1]}', strict=False)
                for item in values[2:]:
                    if item: ipaddress.IPv4Address(item)
                if values[4] and not values[3]: raise ValueError('Enter primary DNS before secondary DNS.')
            except ValueError as exc:
                self.result.set(str(exc)); return
        self.apply_btn.config(state='disabled')
        self.result.set('Applying configuration…')
        def done(result):
            if not self.winfo_exists(): return
            self.apply_btn.config(state='normal')
            self.result.set(result[1])
            if result[0]: self.master._job(lambda: get_adapter_info(self.alias), self._loaded)
        def apply():
            try: return set_dhcp_config(self.alias) if mode == 'dhcp' else set_static_config(self.alias, *values)
            except Exception as exc: return False, str(exc)
        self.master._job(apply, done)


class SharingServer(threading.Thread):
    def __init__(self, port, directory, callback, log):
        super().__init__(daemon=True)
        self.port, self.directory, self.callback, self.log = port, directory, callback, log
        self.httpd = None
        self.cancel = threading.Event()

    def run(self):
        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = os.name != 'nt'

            def server_bind(self):
                if hasattr(socket, 'SO_EXCLUSIVEADDRUSE'):
                    self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                super().server_bind()
        try:
            handler = partial(CustomLoggingHandler, directory=self.directory)
            with Server(('', self.port), handler) as server:
                self.httpd = server
                server.log_callback = self.log
                server.timeout = .25
                if not self.cancel.is_set(): self.callback('Running', '')
                while not self.cancel.is_set(): server.handle_request()
            self.callback('Stopped', '')
        except Exception as exc:
            self.callback('Failed', str(exc))
        finally:
            self.httpd = None

    def stop(self):
        self.cancel.set()


def parse_nmap_xml(text):
    """Preserve exact port state and structured Nmap evidence."""
    root = ET.fromstring(text)
    rows, hosts = [], []
    for host in root.findall('host'):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None: addr = host.find('address')
        ip = addr.get('addr', 'Unknown') if addr is not None else 'Unknown'
        status = host.find('status')
        hosts.append((ip, status.get('state', 'unknown') if status is not None else 'unknown'))
        for port in host.findall('ports/port'):
            state, svc = port.find('state'), port.find('service')
            status_text = state.get('state', 'unknown') if state is not None else 'unknown'
            number = int(port.get('portid', 0))
            service = svc.get('name', '') if svc is not None else ''
            version = ' '.join(svc.get(k, '') for k in ('product', 'version', 'extrainfo')).strip() if svc is not None else ''
            evidence = '\n'.join(script.get('id', '') + ': ' + script.get('output', '') for script in port.findall('script'))
            priority = classify_port_risk(number)[0] if status_text == 'open' else 'Unconfirmed'
            rows.append((ip, f"{number}/{port.get('protocol', '')}", status_text, service, priority, version, evidence))
    return rows, hosts


class ScanSession(threading.Thread):
    def __init__(self, targets, plans, callback):
        super().__init__(daemon=True)
        self.targets, self.plans, self.callback = targets, plans, callback
        self.cancel = threading.Event()
        self.proc = None
        self.lock = threading.Lock()

    def stop(self):
        self.cancel.set()
        with self.lock:
            if self.proc and self.proc.poll() is None:
                try: self.proc.terminate()
                except OSError: pass

    def run(self):
        records, hosts, failures = [], [], []
        try:
            exe = find_nmap_binary()
            if not exe: raise RuntimeError('Nmap is not installed. Install Nmap, then restart the scan.')
            for label, args in self.plans:
                if self.cancel.is_set(): break
                with tempfile.TemporaryDirectory(prefix='netversity-') as temp:
                    xmlpath = os.path.join(temp, 'result.xml')
                    cmd = [exe, *args, '-oX', xmlpath, *self.targets]
                    self.callback('line', f'\n[{label}] {subprocess.list2cmdline(cmd)}\n')
                    with self.lock:
                        if self.cancel.is_set(): break
                        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, errors='replace', creationflags=_NO_WINDOW_FLAGS)
                    for line in self.proc.stdout:
                        self.callback('line', line)
                    code = self.proc.wait()
                    if code and not self.cancel.is_set(): failures.append(f'{label}: exit code {code}')
                    try:
                        with open(xmlpath, encoding='utf-8') as f: parsed, discovered = parse_nmap_xml(f.read())
                        records.extend(parsed); hosts.extend((label, ip, state) for ip, state in discovered)
                    except (OSError, ET.ParseError) as exc:
                        if not self.cancel.is_set(): failures.append(f'{label}: no complete XML results ({exc})')
        except Exception as exc:
            failures.append(str(exc))
        finally:
            state = 'Cancelled' if self.cancel.is_set() else 'Failed' if failures else 'Completed'
            self.callback('done', (state, records, hosts, failures))


class PingPane(ttk.Frame):
    # Reuse the original Windows ping parser and worker without a second window.
    _do_ping = PingWindow._do_ping
    _ping_loop = PingWindow._ping_loop
    _append = PingWindow._append
    _update_stats = PingWindow._update_stats
    _clear_output = PingWindow._clear_output

    def __init__(self, parent):
        super().__init__(parent, padding=14)
        self._stop_evt, self._out_q = threading.Event(), queue.Queue()
        self._thread = None
        self._seq = self._recv = 0
        self._rtt_list = []
        self._target_var = tk.StringVar(value='')
        self._stats_var = tk.StringVar(value='No ping session started')
        row = ttk.Frame(self); row.pack(fill='x', pady=(0, 12))
        ttk.Label(row, text='Target').pack(side='left')
        self.target_entry = ttk.Entry(row, textvariable=self._target_var, width=30)
        self.target_entry.pack(side='left', padx=10)
        self.target_entry.bind('<Return>', lambda e: self._start_ping())
        self._btn_start = ttk.Button(row, text='Start ping', command=self._start_ping, style='Accent.TButton')
        self._btn_start.pack(side='left')
        self._btn_stop = ttk.Button(row, text='Stop', command=self._stop_ping, state='disabled')
        self._btn_stop.pack(side='left', padx=8)
        ttk.Button(row, text='Clear', command=self._clear_output).pack(side='left')
        self._txt = scrolledtext.ScrolledText(self, bg=PANEL, fg=TEXT, insertbackground=TEXT,
                                           font=('Consolas', 10), wrap='word', state='disabled', relief='flat')
        self._txt.pack(fill='both', expand=True)
        for tag, color in (('ok', GOOD), ('timeout', WARN), ('info', MUTED), ('header', ACCENT)):
            self._txt.tag_config(tag, foreground=color)
        ttk.Label(self, textvariable=self._stats_var).pack(fill='x', pady=(12, 0))
        self.after(100, self._poll_output)

    def _start_ping(self):
        target = self._target_var.get().strip()
        if not target or target.startswith('-') or any(c.isspace() for c in target):
            self._stats_var.set('Enter one IP address or hostname.'); return
        if self._thread and self._thread.is_alive(): return
        self._stop_evt = threading.Event()
        self._seq = self._recv = 0; self._rtt_list = []
        self._btn_start.config(state='disabled'); self._btn_stop.config(state='normal')
        self.target_entry.config(state='disabled')
        self._thread = threading.Thread(target=self._ping_loop, args=(target,), daemon=True)
        self._thread.start()

    def _stop_ping(self):
        self._stop_evt.set(); self._btn_stop.config(state='disabled')
        self._stats_var.set('Stopping ping…')

    def _poll_output(self):
        for _ in range(200):
            try: kind, text, tag = self._out_q.get_nowait()
            except queue.Empty: break
            if kind == 'line': self._append(text + '\n', tag)
            elif kind == 'stats': self._update_stats()
            elif kind == 'done':
                self._btn_start.config(state='normal'); self._btn_stop.config(state='disabled')
                self.target_entry.config(state='normal')
        if int(self._txt.index('end-1c').split('.')[0]) > 3000:
            self._txt.config(state='normal'); self._txt.delete('1.0', '1000.0'); self._txt.config(state='disabled')
        self.after(100, self._poll_output)


# ---------------------------------------------------------------------------
# Windows Firewall: fixed PowerShell transport, validation and dedicated page
# ---------------------------------------------------------------------------
import base64
import uuid


class FirewallError(RuntimeError):
    pass


def firewall_addresses(value):
    """Only explicit peers/subnets, never hostnames or executable PS fragments."""
    if not value.strip() or value.strip().lower() == 'any':
        return ['Any']
    result = []
    for token in value.split(','):
        token = token.strip()
        if not token or '%' in token:
            raise ValueError('Enter comma-separated IPv4/IPv6 addresses or CIDR subnets.')
        try:
            parsed = ipaddress.ip_network(token, strict=False) if '/' in token else ipaddress.ip_address(token)
        except ValueError:
            raise ValueError(f'Invalid IP address or subnet: {token}') from None
        normalized = str(parsed)
        if normalized not in result:
            result.append(normalized)
    return result


def firewall_ports(value):
    if not value.strip() or value.strip().lower() == 'any':
        return ['Any']
    result = []
    for token in value.split(','):
        token = token.strip()
        if not re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?', token):
            raise ValueError('Ports must be numbers or ranges, for example 443,8000-8010.')
        bounds = [int(v) for v in token.split('-')]
        if not all(1 <= v <= 65535 for v in bounds) or bounds[0] > bounds[-1]:
            raise ValueError('Ports must be between 1 and 65535, in ascending ranges.')
        normalized = '-'.join(str(v) for v in bounds)
        if normalized not in result:
            result.append(normalized)
    return result


def validate_firewall_rule(values):
    name = values.get('name', '').strip()
    if not name or len(name) > 180 or any(ord(c) < 32 for c in name):
        raise ValueError('Enter a rule name of 1–180 characters, without control characters.')
    for key, choices in (('action', ('Allow', 'Block')), ('direction', ('Inbound', 'Outbound', 'Both')),
                         ('protocol', ('Any', 'TCP', 'UDP'))):
        if values.get(key) not in choices:
            raise ValueError(f'Choose a valid {key}.')
    profiles = values.get('profiles', [])
    if not profiles or not set(profiles) <= {'Domain', 'Private', 'Public'}:
        raise ValueError('Select at least one firewall profile.')
    addresses = firewall_addresses(values.get('addresses', ''))
    local = firewall_ports(values.get('local_ports', ''))
    remote = firewall_ports(values.get('remote_ports', ''))
    if values['protocol'] == 'Any' and (local != ['Any'] or remote != ['Any']):
        raise ValueError('Select TCP or UDP when specifying ports.')
    program = values.get('program', '').strip()
    if program:
        program = os.path.normpath(os.path.expandvars(program))
        if not os.path.isabs(program) or not os.path.isfile(program) or not program.lower().endswith('.exe'):
            raise ValueError('Choose the full path of an existing desktop application (.exe).')
    if not program and addresses == ['Any'] and local == ['Any'] and remote == ['Any']:
        raise ValueError('Specify an application, remote IP/subnet, or port to limit this rule.')
    return dict(name=name, action=values['action'], direction=values['direction'], protocol=values['protocol'],
                profiles=list(dict.fromkeys(profiles)), addresses=addresses, program=program or 'Any',
                local_ports=local, remote_ports=remote, token=uuid.uuid4().hex)


# Input is JSON read from stdin. No user-controlled value is evaluated as code.
FIREWALL_PS = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$script:filterCache = @{}
function Read-Filters($r, $store) {
    $result = @{}
    foreach ($kind in @('Application','Port','Address','Service','Interface','InterfaceType')) {
        $cmd = 'Get-NetFirewall' + $kind + 'Filter'
        $key = $store + ':' + $kind
        $cache = $script:filterCache[$key]
        if ($null -ne $cache -and $cache.ContainsKey([string]$r.InstanceID)) {
            $result[$kind] = $cache[[string]$r.InstanceID]
        } else {
            # Fall back to the association when a provider exposes different IDs.
            $result[$kind] = $r | & $cmd
        }
    }
    return $result
}
function Exact-Local($name) {
    $found = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $name })
    if ($found.Count -ne 1) { throw 'The local rule no longer exists or its identity is ambiguous. Refresh the list.' }
    $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore | Where-Object { $_.Name -ceq $name })
    if (@($active | Where-Object { [string]$_.PolicyStoreSourceType -ne 'Local' }).Count -gt 0) {
        throw 'This rule is controlled by another policy source and cannot be changed here.'
    }
    $script:lastExactActive = $active
    return $found[0]
}
function Rule-Fingerprint($r) {
    $filters = Read-Filters $r 'PersistentStore'
    $a=$filters.Application; $p=$filters.Port; $d=$filters.Address
    $s=$filters.Service; $i=$filters.Interface; $t=$filters.InterfaceType
    $f = @([string]$r.Name,[string]$r.DisplayName,[string]$r.Enabled,[string]$r.Direction,
        [string]$r.Action,[string]$r.Profile,[string]$r.Description,[string]$r.EdgeTraversalPolicy,
        [string]$a.Program,[string]$a.Package,[string]$p.Protocol,(@($p.LocalPort)-join ','),
        (@($p.RemotePort)-join ','),(@($d.LocalAddress)-join ','),(@($d.RemoteAddress)-join ','),
        [string]$s.Service,(@($i.InterfaceAlias)-join ','),[string]$t.InterfaceType) | ConvertTo-Json -Compress
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($f))) }
    finally { $sha.Dispose() }
}

function Canonical-Address($value) {
    $value=([string]$value).Trim()
    if (-not $value) { throw 'Missing saved address scope.' }
    if ($value -ieq 'Any' -or $value -eq '*') { return 'any' }
    $range=$value -split '-',2
    if ($range.Count -eq 2) {
        $first=[System.Net.IPAddress]::Parse($range[0].Trim())
        $last=[System.Net.IPAddress]::Parse($range[1].Trim())
        if ($first.AddressFamily -ne $last.AddressFamily) { throw 'Invalid saved address range.' }
        $lo=[BitConverter]::ToString($first.GetAddressBytes()).Replace('-','')
        $hi=[BitConverter]::ToString($last.GetAddressBytes()).Replace('-','')
        if ([string]::CompareOrdinal($lo,$hi) -gt 0) { throw 'Invalid saved address range order.' }
        return ('{0}:{1}-{2}' -f $first.GetAddressBytes().Length,$lo,$hi)
    }
    $parts=$value -split '/',2
    $ip=[System.Net.IPAddress]::Parse($parts[0])
    [byte[]]$start=$ip.GetAddressBytes()
    [byte[]]$end=$start.Clone()
    $bits=$start.Length*8
    $prefix=$bits
    if ($parts.Count -eq 2) {
        if ($parts[1] -match '^\d+$') { $prefix=[int]$parts[1] }
        else {
            $mask=[System.Net.IPAddress]::Parse($parts[1]).GetAddressBytes()
            if ($mask.Length -ne $start.Length) { throw 'Invalid saved subnet mask.' }
            $prefix=0; $zeroSeen=$false
            foreach ($b in $mask) {
                for($bit=7;$bit -ge 0;$bit--) {
                    if ($b -band (1 -shl $bit)) {
                        if ($zeroSeen) { throw 'Non-contiguous saved subnet mask.' }
                        $prefix++
                    } else { $zeroSeen=$true }
                }
            }
        }
    }
    if ($prefix -lt 0 -or $prefix -gt $bits) { throw 'Invalid saved address prefix.' }
    for($i=0;$i -lt $start.Length;$i++) {
        $count=[Math]::Min(8,[Math]::Max(0,$prefix-8*$i))
        $maskByte=if($count -eq 0){0}else{(255 -shl (8-$count)) -band 255}
        $start[$i]=$start[$i] -band $maskByte
        $end[$i]=$start[$i] -bor (255 -bxor $maskByte)
    }
    $lo=[BitConverter]::ToString($start).Replace('-','')
    $hi=[BitConverter]::ToString($end).Replace('-','')
    return ('{0}:{1}-{2}' -f $start.Length,$lo,$hi)
}
function Canonical-Addresses($values) {
    $items=@(foreach($value in @($values)) {
        foreach($item in ([string]$value -split ',')) { Canonical-Address $item }
    })
    if (-not $items.Count) { throw 'Missing saved address scope.' }
    return @($items | Sort-Object -Unique)
}
function Profile-Bits($values) {
    $bits=0; $found=$false
    foreach($value in @($values)) {
        foreach($part in ([string]$value -split ',')) {
            $part=$part.Trim(); $found=$true
            switch ($part.ToLowerInvariant()) {
                'any' { $bits=$bits -bor 7 }
                'domain' { $bits=$bits -bor 1 }
                'private' { $bits=$bits -bor 2 }
                'public' { $bits=$bits -bor 4 }
                default {
                    if ($part -notmatch '^[0-7]$') { throw 'Unknown saved firewall profile scope.' }
                    $n=[int]$part
                    $bits=$bits -bor $(if($n -eq 0){7}else{$n})
                }
            }
        }
    }
    if (-not $found -or $bits -eq 0) { throw 'Missing saved firewall profile scope.' }
    return $bits
}

function Snapshot {
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
        $state = $null
        if ([string]$_.Enabled -eq 'True') { $state = $true }
        if ([string]$_.Enabled -eq 'False') { $state = $false }
        [pscustomobject]@{name=[string]$_.Name; enabled=$state;
            local_rules=[string]$_.AllowLocalFirewallRules; inbound=[string]$_.DefaultInboundAction;
            outbound=[string]$_.DefaultOutboundAction}
    })
    $local = @{}
    @(Get-NetFirewallRule -PolicyStore PersistentStore) | ForEach-Object { $local[$_.Name] = $_ }
    $active = @(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore)
    # Bulk queries avoid thousands of repeated CIM association requests.
    foreach ($store in @('ActiveStore','PersistentStore')) {
        foreach ($kind in @('Application','Port','Address','Service','Interface','InterfaceType')) {
            $map = @{}; $cmd = 'Get-NetFirewall' + $kind + 'Filter'
            foreach ($filter in @(& $cmd -PolicyStore $store)) {
                if ($filter.InstanceID) { $map[[string]$filter.InstanceID] = $filter }
            }
            $script:filterCache[($store + ':' + $kind)] = $map
        }
    }
    $seen = @{}
    $all = @($active)
    foreach ($r in $active) { $seen[$r.Name] = $true }
    foreach ($r in $local.Values) { if (-not $seen.ContainsKey($r.Name)) { $all += $r } }
    $rows = @(foreach ($r in $all) {
        $store = if ($seen.ContainsKey($r.Name)) { 'ActiveStore' } else { 'PersistentStore' }
        $filters = Read-Filters $r $store
        $a=$filters.Application; $p=$filters.Port; $d=$filters.Address; $s=$filters.Service
        $editable = $local.ContainsKey($r.Name) -and (([string]$r.PolicyStoreSourceType -eq 'Local') -or (-not $seen.ContainsKey($r.Name)))
        $fingerprint = ''; if ($editable) { $fingerprint = Rule-Fingerprint $local[$r.Name] }
        [pscustomobject]@{id=[string]$r.Name; name=[string]$r.DisplayName; enabled=([string]$r.Enabled -eq 'True');
            direction=[string]$r.Direction; action=[string]$r.Action; profiles=[string]$r.Profile;
            program=[string]$a.Program; package=[string]$a.Package; service=[string]$s.Service;
            protocol=[string]$p.Protocol; local_ports=@($p.LocalPort); remote_ports=@($p.RemotePort);
            local_addresses=@($d.LocalAddress); remote_addresses=@($d.RemoteAddress);
            source=[string]$r.PolicyStoreSource; source_type=[string]$r.PolicyStoreSourceType;
            enforcement=[string]$r.EnforcementStatus; status=[string]$r.Status;
            description=[string]$r.Description; editable=[bool]$editable; fingerprint=$fingerprint;
            active_store=$seen.ContainsKey($r.Name)}
    })
    return @{profiles=$profiles; rules=$rows}
}
try {
    $request = [Console]::In.ReadToEnd() | ConvertFrom-Json
    Import-Module NetSecurity -ErrorAction Stop
    $result = $null
    switch ([string]$request.operation) {
        'snapshot' { $result = Snapshot }
        'profile' {
            if ([string]$request.profile -notin @('Domain','Private','Public')) { throw 'Invalid profile.' }
            $current = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $request.profile
            if (([string]$current.Enabled -eq 'True') -ne [bool]$request.expected) { throw 'Profile changed since it was displayed. Refresh and try again.' }
            $enabledValue = if ($request.enabled) { 'True' } else { 'False' }
            Set-NetFirewallProfile -PolicyStore PersistentStore -Name $request.profile -Enabled $enabledValue
            $check = Get-NetFirewallProfile -PolicyStore ActiveStore -Name $request.profile
            if (([string]$check.Enabled -eq 'True') -ne [bool]$request.enabled) {
                throw 'The local setting was saved, but effective policy does not match. A managed policy may override it. Refresh to see the effective state.'
            }
            $result = @{message='Firewall profile updated and verified.';
                change=@{name=[string]$check.Name; enabled=([string]$check.Enabled -eq 'True')}}
        }
        { $_ -in @('toggle','delete') } {
            $rule = Exact-Local ([string]$request.id)
            if ((Rule-Fingerprint $rule) -cne [string]$request.fingerprint) { throw 'Rule changed since it was displayed. Refresh before changing it.' }
            if ($request.operation -eq 'toggle') {
                $enabledValue = if ($request.enabled) { 'True' } else { 'False' }
                $rule | Set-NetFirewallRule -Enabled $enabledValue
                $check = Exact-Local ([string]$request.id)
                if (([string]$check.Enabled -eq 'True') -ne [bool]$request.enabled) { throw 'Rule state could not be verified.' }
                $effective = @($script:lastExactActive)
                if ($effective.Count -ne 1 -or ([string]$effective[0].Enabled -eq 'True') -ne [bool]$request.enabled) {
                    throw 'Local rule was updated, but its effective state could not be verified. Refresh before retrying.'
                }
                $result = @{message='Rule state updated and verified.';
                    change=@{id=[string]$check.Name; enabled=([string]$effective[0].Enabled -eq 'True');
                        fingerprint=(Rule-Fingerprint $check); enforcement=[string]$effective[0].EnforcementStatus;
                        status=[string]$effective[0].Status}}
            } else {
                $rule | Remove-NetFirewallRule
                $remaining = @(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq [string]$request.id })
                if ($remaining.Count -ne 0) { throw 'Rule deletion could not be verified.' }
                $result = @{message='Local rule deleted and verified.'}
            }
        }
        'create' {
            $v = $request.rule
            $directions = @([string]$v.direction)
            if ($v.direction -eq 'Both') { $directions = @('Inbound','Outbound') }
            $created = @()
            try {
                foreach ($direction in $directions) {
                    $id = 'Netversity-' + [string]$v.token + '-' + $direction
                    $params = @{Name=$id; DisplayName=([string]$v.name + ' [' + $direction + ']');
                        Group='Netversity'; Description='Created by Netversity Firewall'; PolicyStore='PersistentStore';
                        Direction=$direction; Action=[string]$v.action; Enabled='True';
                        Profile=([string[]]$v.profiles); Program=[string]$v.program;
                        RemoteAddress=([string[]]$v.addresses); Protocol=[string]$v.protocol}
                    if ($v.protocol -ne 'Any') {
                        $params.LocalPort = [string[]]$v.local_ports; $params.RemotePort = [string[]]$v.remote_ports
                    }
                    New-NetFirewallRule @params | Out-Null
                    $created += $id
                    $check = Exact-Local $id
                    if ([string]$check.Action -ne [string]$v.action -or [string]$check.Enabled -ne 'True' -or
                        [string]$check.Direction -ne $direction) { throw 'Created rule could not be verified.' }
                    $filters = Read-Filters $check 'PersistentStore'
                    $expectedAddresses=@(Canonical-Addresses $v.addresses)
                    $savedAddresses=@(Canonical-Addresses $filters.Address.RemoteAddress)
                    if (@(Compare-Object -ReferenceObject $expectedAddresses -DifferenceObject $savedAddresses).Count) {
                        throw 'The saved remote IP/subnet scope does not match the requested rule.'
                    }
                    if ((Profile-Bits $check.Profile) -ne (Profile-Bits $v.profiles)) {
                        throw 'The saved firewall profile scope does not match the requested rule.'
                    }
                    $savedProgram = [Environment]::ExpandEnvironmentVariables([string]$filters.Application.Program)
                    if ($savedProgram -ine [string]$v.program) {
                        throw 'The saved application scope does not match the requested rule.'
                    }
                    $protocol = [string]$filters.Port.Protocol
                    $expectedProtocol = switch ([string]$v.protocol) { 'TCP' { '6' } 'UDP' { '17' } 'Any' { '256' } }
                    if ($protocol -ine [string]$v.protocol -and $protocol -ne $expectedProtocol) {
                        throw 'The saved protocol does not match the requested rule.'
                    }
                    if ($v.protocol -ne 'Any') {
                        foreach ($field in @('LocalPort','RemotePort')) {
                            $wanted = if ($field -eq 'LocalPort') { @($v.local_ports) } else { @($v.remote_ports) }
                            if (@(Compare-Object -ReferenceObject $wanted -DifferenceObject @($filters.Port.$field)).Count) {
                                throw 'The saved port scope does not match the requested rule.'
                            }
                        }
                    }
                }
            } catch {
                $reason = $_.Exception.Message; $residual = @()
                foreach ($id in $created) {
                    try {
                        Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $id } | Remove-NetFirewallRule
                        if (@(Get-NetFirewallRule -PolicyStore PersistentStore | Where-Object { $_.Name -ceq $id }).Count) {
                            $residual += $id
                        }
                    }
                    catch { $residual += $id }
                }
                if ($residual.Count) { throw ($reason + ' Cleanup failed for: ' + ($residual -join ', ')) }
                throw ($reason + ' Any rules created by this operation were removed.')
            }
            $result = @{message=('Created and verified ' + $created.Count + ' local rule(s). Review effective policy after refresh.'); ids=$created}
        }
        default { throw 'Unknown firewall operation.' }
    }
    @{ok=$true; data=$result} | ConvertTo-Json -Depth 8 -Compress
} catch {
    @{ok=$false; error=$_.Exception.Message} | ConvertTo-Json -Depth 4 -Compress
    exit 1
}
'''


FIREWALL_READ_PS = r'''
$ErrorActionPreference='Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Optional-Property($rule, $name, $fallback='Any') {
    try { $value=[string]$rule.$name; if ($value) { return $value } } catch {}
    return $fallback
}
try {
    $fw = New-Object -ComObject HNetCfg.FwPolicy2
    $profiles = @(foreach ($entry in @(@('Domain',1),@('Private',2),@('Public',4))) {
        [pscustomobject]@{name=$entry[0]; enabled=[bool]$fw.FirewallEnabled($entry[1]); local_rules='Unknown'}
    })
    $index=0
    $rows = @(foreach ($r in $fw.Rules) {
        $index++
        $scope = @(if ($r.Profiles -band 1) { 'Domain' }; if ($r.Profiles -band 2) { 'Private' }; if ($r.Profiles -band 4) { 'Public' })
        [pscustomobject]@{id=('readonly-'+$index); name=[string]$r.Name; enabled=[bool]$r.Enabled;
            direction=$(if ($r.Direction -eq 1) { 'Inbound' } else { 'Outbound' });
            action=$(if ($r.Action -eq 1) { 'Allow' } else { 'Block' }); profiles=($scope -join ', ');
            program=(Optional-Property $r 'ApplicationName'); package=(Optional-Property $r 'LocalAppPackageId' '');
            service=(Optional-Property $r 'ServiceName'); protocol=[string]$r.Protocol;
            local_ports=@((Optional-Property $r 'LocalPorts') -split ',');
            remote_ports=@((Optional-Property $r 'RemotePorts') -split ',');
            local_addresses=@((Optional-Property $r 'LocalAddresses') -split ',');
            remote_addresses=@((Optional-Property $r 'RemoteAddresses') -split ',');
            source='Windows Firewall API'; source_type='Compatibility'; enforcement='Unknown';
            status='Read-only compatibility view'; description=(Optional-Property $r 'Description' '');
            editable=$false; fingerprint=''; active_store=$false}
    })
    @{ok=$true; data=@{profiles=$profiles; rules=$rows; read_only=$true;
        notice='Read-only Windows Firewall view. Profile switches show local settings; organisation policy may differ. Restart as administrator to load editable rules.'}} | ConvertTo-Json -Depth 8 -Compress
} catch { @{ok=$false; error=$_.Exception.Message} | ConvertTo-Json -Compress; exit 1 }
'''


class FirewallService:
    # Windows rejects command lines over 32,767 characters, and FIREWALL_PS is about 32,000 once
    # encoded. The script therefore travels in an environment variable (limit 32,767 characters
    # of raw text) and only this short bootstrap is passed via -EncodedCommand. The JSON request
    # still arrives on stdin, so no user value is ever evaluated as code.
    SCRIPT_ENV = 'NETVERSITY_PS_SCRIPT'
    BOOTSTRAP = ("$s=[Environment]::GetEnvironmentVariable('NETVERSITY_PS_SCRIPT'); "
                 "[Environment]::SetEnvironmentVariable('NETVERSITY_PS_SCRIPT',$null); "
                 ". ([scriptblock]::Create($s))")

    def __init__(self, runner=None, admin_check=None):
        self.runner = runner or subprocess.run
        self.admin_check = admin_check or is_admin

    def request(self, operation, **payload):
        if operation not in ('snapshot', 'profile', 'toggle', 'delete', 'create'):
            raise FirewallError('Unknown firewall operation.')
        if operation != 'snapshot' and not self.admin_check():
            raise FirewallError('Restart Netversity as administrator to change firewall settings.')
        try:
            return self._request_script(FIREWALL_PS, operation, payload)
        except FirewallError as primary:
            if operation != 'snapshot':
                raise
            try:
                data = self._request_script(FIREWALL_READ_PS, operation, payload)
                data['notice'] = data.get('notice', 'Read-only compatibility view.') + ' Primary query: ' + str(primary)[:250]
                return data
            except FirewallError as fallback:
                raise FirewallError(f'Firewall query failed: {primary}. Compatibility query: {fallback}. '
                                    'Use Restart as administrator if access was denied.') from primary

    def _request_script(self, script, operation, payload):
        executable = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'),
                                  'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
        if len(script) > 32000:
            raise FirewallError('Internal firewall script is too large to launch.')
        encoded = base64.b64encode(self.BOOTSTRAP.encode('utf-16-le')).decode('ascii')
        env = dict(os.environ); env[self.SCRIPT_ENV] = script
        try:
            result = self.runner([executable, '-NoProfile', '-NonInteractive', '-EncodedCommand', encoded],
                                 input=json.dumps(dict(operation=operation, **payload)), capture_output=True,
                                 text=True, encoding='utf-8', errors='replace', timeout=180, env=env,
                                 creationflags=_NO_WINDOW_FLAGS)
        except subprocess.TimeoutExpired:
            raise FirewallError('Windows did not respond in time. A change may have completed; refresh before retrying.') from None
        except OSError as exc:
            raise FirewallError(f'Cannot contact Windows Firewall: {exc}') from exc
        try:
            response = json.loads(result.stdout.lstrip('\ufeff').strip())
        except (ValueError, AttributeError):
            raise FirewallError('Windows returned an unreadable response. ' + (result.stderr or '')[:500]) from None
        if not isinstance(response, dict) or result.returncode or response.get('ok') is not True:
            message = response.get('error', 'Windows rejected the operation.') if isinstance(response, dict) else 'Invalid response.'
            raise FirewallError(message)
        data = response.get('data')
        if not isinstance(data, dict):
            raise FirewallError('Windows returned an incomplete response.')
        if operation == 'snapshot':
            if not isinstance(data.get('profiles'), list) or not isinstance(data.get('rules'), list):
                raise FirewallError('Windows returned incomplete firewall data.')
            profiles = data['profiles']
            if len(profiles) != 3 or any(not isinstance(p, dict) for p in profiles) or {p.get('name') for p in profiles} != {'Domain', 'Private', 'Public'}:
                raise FirewallError('Windows did not return all three firewall profiles.')
            if any(p.get('enabled') is not None and type(p['enabled']) is not bool for p in profiles):
                raise FirewallError('Windows returned an unknown profile state.')
            for rule in data['rules']:
                if not isinstance(rule, dict) or not all(isinstance(rule.get(k), str) for k in ('id', 'name', 'direction', 'action')) or type(rule.get('enabled')) is not bool:
                    raise FirewallError('Windows returned an incomplete rule record.')
                if type(rule.get('editable')) is not bool or (rule['editable'] and not rule.get('fingerprint')):
                    raise FirewallError('Windows returned incomplete rule ownership information.')
        return data


class FirewallSwitch(tk.Canvas):
    """Focusable switch: state changes only after a verified service refresh."""
    def __init__(self, master, command, **kwargs):
        super().__init__(master, width=48, height=28, bg=PANEL, highlightthickness=1,
                         highlightbackground=PANEL, highlightcolor=ACCENT, takefocus=True, **kwargs)
        self.command, self.enabled, self.value = command, False, None
        self.bind('<Button-1>', self._activate)
        self.bind('<space>', self._activate)
        self.bind('<Return>', self._activate)
        self.set(None, False)

    def _activate(self, event=None):
        if self.enabled:
            self.focus_set(); self.command()
        return 'break'

    def set(self, value, enabled=True):
        self.value, self.enabled = value, enabled
        self.configure(cursor='hand2' if enabled else 'arrow')
        self.delete('all')
        color = '#20cbb7' if value is True else '#3b4350'
        self.create_line(13, 14, 35, 14, fill=color, width=22, capstyle=tk.ROUND)
        if value is None:
            self.create_text(24, 14, text='?', fill=TEXT)
        else:
            x = 35 if value else 13
            self.create_oval(x-8, 6, x+8, 22, fill=BG if enabled else MUTED, outline='')


class FirewallPage(ttk.Frame):
    PAGE_SIZE = 30

    def __init__(self, master, app, service=None):
        super().__init__(master)
        self.app, self.service = app, service or FirewallService()
        self.busy, self.loaded, self.valid = False, False, False
        self.read_only = False
        self._closing = False
        self._write_inflight = False
        self.audit_revision = 0
        self._pending = {}
        self._uncertain = set()
        self._switch_queue = []
        self._switch_workers = 0
        self._row_controls = {}
        self.rules, self.profiles, self.page_number = [], {}, 0
        self.search, self.direction, self.action = tk.StringVar(), tk.StringVar(value='All directions'), tk.StringVar(value='All actions')
        self.status = tk.StringVar(value='Open this page to read Windows Firewall settings.')
        self._search_timer = None
        heading = ttk.Frame(self); heading.pack(fill='x', pady=(0, 18))
        ttk.Label(heading, text='Firewall', style='Title.TLabel').pack(side='left')
        self.add_button = ttk.Button(heading, text='+  Add rule', style='Accent.TButton', command=self.add_rule)
        self.add_button.pack(side='right')
        self.refresh_button = ttk.Button(heading, text='Refresh', command=self.refresh); self.refresh_button.pack(side='right', padx=8)
        if not self.service.admin_check():
            ttk.Button(heading, text='Restart as administrator', command=self.restart_as_admin).pack(side='right', padx=4)
        ttk.Label(self, text='Control which applications and remote IP addresses can send or receive traffic.', style='Muted.TLabel').pack(anchor='w', pady=(0, 16))
        cards = ttk.Frame(self); cards.pack(fill='x', pady=(0, 18))
        self.profile_widgets = {}
        for col, (name, caption) in enumerate((('Domain', 'Organisation networks'), ('Private', 'Trusted home networks'), ('Public', 'Public and untrusted networks'))):
            cards.columnconfigure(col, weight=1, uniform='profile')
            card = ttk.Frame(cards, style='Panel.TFrame', padding=14); card.grid(row=0, column=col, sticky='nsew', padx=(0 if col == 0 else 7, 0))
            label = tk.Label(card, text=f'{name}  ·  Unknown', bg=PANEL, fg=TEXT, anchor='w', font=('Segoe UI', 11, 'bold'))
            label.pack(fill='x')
            tk.Label(card, text=caption, bg=PANEL, fg=MUTED, anchor='w').pack(fill='x', pady=6)
            toggle = FirewallSwitch(card, command=lambda n=name: self.toggle_profile(n)); toggle.pack(anchor='e')
            self.profile_widgets[name] = (label, toggle)
        filters = ttk.Frame(self); filters.pack(fill='x', pady=(0, 12))
        ttk.Entry(filters, textvariable=self.search).pack(side='left', fill='x', expand=True)
        ttk.Combobox(filters, textvariable=self.direction, values=('All directions', 'Inbound', 'Outbound'), state='readonly', width=16).pack(side='left', padx=8)
        ttk.Combobox(filters, textvariable=self.action, values=('All actions', 'Allow', 'Block'), state='readonly', width=12).pack(side='left')
        ttk.Label(self, text='Search names, applications, IP addresses or ports.  L = local port; R = remote port.', style='Muted.TLabel').pack(anchor='w', pady=(0, 8))
        self.table = ttk.Frame(self); self.table.pack(fill='both', expand=True)
        self.canvas = tk.Canvas(self.table, bg=PANEL, highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.table, orient='vertical', command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scrollbar.set)
        horizontal = ttk.Scrollbar(self.table, orient='horizontal', command=self.canvas.xview)
        self.canvas.configure(xscrollcommand=horizontal.set)
        self.table.rowconfigure(0, weight=1); self.table.columnconfigure(0, weight=1)
        self.canvas.grid(row=0, column=0, sticky='nsew'); scrollbar.grid(row=0, column=1, sticky='ns')
        horizontal.grid(row=1, column=0, sticky='ew')
        self.rows_frame = tk.Frame(self.canvas, bg=PANEL)
        self.rows_window = self.canvas.create_window(0, 0, window=self.rows_frame, anchor='nw')
        self.rows_frame.bind('<Configure>', lambda e: self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.bind('<Configure>', lambda e: self.canvas.itemconfigure(self.rows_window, width=max(820, e.width)))
        self.canvas.bind('<MouseWheel>', self._wheel)
        footer = ttk.Frame(self); footer.pack(fill='x', pady=8)
        self.count = ttk.Label(footer, style='Muted.TLabel'); self.count.pack(side='left')
        ttk.Button(footer, text='Copy status', command=self.copy_status).pack(side='left', padx=10)
        self.next_button = ttk.Button(footer, text='Next', command=lambda: self.change_page(1)); self.next_button.pack(side='right')
        self.previous_button = ttk.Button(footer, text='Previous', command=lambda: self.change_page(-1)); self.previous_button.pack(side='right', padx=6)
        ttk.Label(self, textvariable=self.status, wraplength=850, style='Muted.TLabel').pack(fill='x')
        ttk.Label(self, text='Allow does not override a conflicting Block rule. Turning a rule off does not reverse its action.', wraplength=850, style='Muted.TLabel').pack(fill='x', pady=(6, 0))
        if not self.service.admin_check():
            ttk.Label(self, text='Read-only access. Restart Netversity as administrator to make changes.', foreground=WARN).pack(fill='x', pady=6)
        for variable in (self.search, self.direction, self.action):
            variable.trace_add('write', self._filter_changed)
        self._update_controls()
        self.render()

    def _wheel(self, event):
        self.canvas.yview_scroll(int(-event.delta / 120), 'units')
        return 'break'

    def on_show(self):
        if not self._closing and not self.busy and not self._pending:
            self.refresh()

    def _audit_changed(self):
        self.audit_revision += 1
        audit = getattr(self.app, 'audit_page', None)
        if audit is not None: audit.firewall_changed()

    def has_pending_work(self):
        # True only while a change (not a read-only refresh) may still be running in Windows.
        return bool(self._write_inflight or self._pending or self._switch_queue)

    def close(self):
        # Application shutdown: accept no new operations and drop queued, not-yet-started switches.
        self._closing = True
        self._switch_queue.clear()

    def _filter_changed(self, *args):
        if self._search_timer:
            self.after_cancel(self._search_timer)
        self._search_timer = self.after(150, self._apply_filter)

    def _apply_filter(self):
        self._search_timer = None
        self.page_number = 0; self.render()

    def _update_controls(self):
        writable = self._writable()
        self.add_button.configure(state='normal' if writable else 'disabled')
        self.refresh_button.configure(state='disabled' if self.busy or self._pending else 'normal')
        for name, (label, toggle) in self.profile_widgets.items():
            profile = self.profiles.get(name)
            key = ('profile', name)
            value = profile.get('enabled') if profile and self.valid and key not in self._uncertain else None
            label.configure(text=f'{name}  ·  ' + ('On' if value is True else 'Off' if value is False else 'Unknown'),
                            fg=GOOD if value is True else WARN if value is False else MUTED)
            toggle.set(value, self._profile_writable(name) and value is not None)
            if key in self._pending:
                toggle.create_text(24, 14, text='…', fill=TEXT)
        self._update_row_controls()

    def _update_row_controls(self):
        for rule, toggle, delete in self._row_controls.values():
            key = ('toggle', rule['id'])
            toggle.set(rule['enabled'] if self.valid and key not in self._uncertain else None, self._writable(rule))
            if key in self._pending:
                toggle.create_text(24, 14, text='…', fill=TEXT)
            delete.configure(state='normal' if self._writable(rule) and not self._pending else 'disabled')

    def _run(self, operation, payload=None, after_success=None):
        if self._closing or self.busy or self._pending:
            return
        self._write_inflight = operation != 'snapshot'
        if self._write_inflight: self._audit_changed()
        self.status.set('Reading Windows Firewall…' if operation == 'snapshot' else 'Applying change and rereading Windows Firewall…')
        self.busy = True; self._update_controls(); self.render()
        def work():
            outcome = dict(data=None, error=None, message='', applied=False)
            try:
                result = self.service.request(operation, **(payload or {}))
                if operation == 'snapshot':
                    outcome['data'] = result
                else:
                    outcome['applied'] = True
                    outcome['message'] = result.get('message', 'Change completed.')
                    outcome['data'] = self.service.request('snapshot')
            except Exception as exc:
                outcome['error'] = str(exc)
            return outcome
        def done(outcome):
            self._write_inflight = False
            if operation != 'snapshot': self._audit_changed()
            if not self.winfo_exists():
                return
            self.busy = False; self.loaded = True
            if outcome['data'] is not None:
                data = outcome['data']; self.rules = data['rules']
                self.profiles = {p['name']: p for p in data['profiles']}
                self.read_only = data.get('read_only', False)
                self.valid = True
                self._uncertain.clear()
                policy_note = ' Some profiles disallow local rules.' if any(p.get('local_rules') == 'False' for p in self.profiles.values()) else ''
                self.status.set((outcome['message'] or data.get('notice') or 'Windows Firewall loaded.') + f' Updated {time.strftime("%H:%M:%S")}.' + policy_note)
            else:
                self.valid = False
                prefix = 'Change completed, but refresh failed. ' if outcome['applied'] else ''
                self.status.set(prefix + (outcome['error'] or 'Unable to load firewall settings.') + ' Refresh before making another change.')
            self._update_controls(); self.render()
            if outcome['applied'] and after_success:
                after_success()
            if outcome['error'] and operation != 'snapshot':
                messagebox.showerror('Firewall operation', self.status.get(), parent=self)
        self.app._job(work, done)

    def refresh(self):
        self._run('snapshot')

    def restart_as_admin(self):
        if self.busy or self._pending:
            return
        if not messagebox.askyesno('Restart Netversity', 'Restart Netversity with administrator access?\n\nWindows will ask for approval. Current scans and unsaved activity will close after the restart is accepted.', parent=self):
            return
        arguments = sys.argv[1:] if getattr(sys, 'frozen', False) else [os.path.abspath(__file__), *sys.argv[1:]]
        try:
            launch = ctypes.windll.shell32.ShellExecuteW
            launch.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR,
                               wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_int]
            launch.restype = ctypes.c_void_p
            result = launch(None, 'runas', sys.executable, subprocess.list2cmdline(arguments), os.getcwd(), 1)
            if not result or result <= 32:
                raise OSError('Administrator restart was cancelled or rejected. The current window remains open.')
        except OSError as exc:
            messagebox.showerror('Administrator restart', str(exc), parent=self)
            return
        self.app._on_app_close()

    def copy_status(self):
        summary = (f'Netversity Firewall\nAdministrator: {self.service.admin_check()}\n'
                   f'Read-only fallback: {self.read_only}\nVerified rules loaded: {len(self.rules) if self.valid else 0}\n'
                   f'Python: {sys.version.split()[0]}\nStatus: {self.status.get()}')
        self.clipboard_clear(); self.clipboard_append(summary)

    def _writable(self, rule=None):
        base = self.valid and not self.busy and not self.read_only and self.service.admin_check()
        if rule is None:
            return base and not self._pending
        key = ('toggle', rule['id'])
        return base and rule.get('editable', False) and key not in self._pending and key not in self._uncertain

    def _profile_writable(self, name):
        key = ('profile', name)
        return (self.valid and not self.busy and not self.read_only and self.service.admin_check()
                and key not in self._pending and key not in self._uncertain)

    def _queue_switch(self, operation, payload):
        key = (operation, payload.get('id') if operation == 'toggle' else payload['profile'])
        if self._closing or key in self._pending or key in self._uncertain or self.busy:
            return
        self._pending[key] = True
        self._audit_changed()
        self._switch_queue.append((operation, dict(payload), key))
        self._update_controls()
        self.status.set(f'Applying {len(self._pending)} change(s). Other switches remain available.')
        self._pump_switches()

    def _pump_switches(self):
        # Keep PowerShell process count bounded while accepting independent clicks.
        while self._switch_queue and self._switch_workers < 2:
            self._start_switch(*self._switch_queue.pop(0))

    def _start_switch(self, operation, payload, key):
        self._switch_workers += 1
        def work():
            try:
                result = self.service.request(operation, **payload)
                change = result.get('change')
                identifier = 'id' if operation == 'toggle' else 'name'
                if (not isinstance(change, dict) or change.get(identifier) != key[1]
                        or type(change.get('enabled')) is not bool
                        or change['enabled'] != payload['enabled']
                        or (operation == 'toggle' and not change.get('fingerprint'))):
                    raise FirewallError('Windows did not verify this change. Refresh before retrying it.')
                return result, None
            except Exception as exc:
                return None, str(exc)
        def done(outcome):
            result, error = outcome
            self._switch_workers -= 1
            self._pending.pop(key, None)
            self._audit_changed()
            if error:
                # Only the uncertain item is locked; unrelated rows keep working.
                self._uncertain.add(key)
                self.status.set(f'{key[1]}: {error}')
            else:
                change = result['change']
                if operation == 'profile':
                    self.profiles[key[1]].update(change)
                else:
                    for rule in self.rules:
                        if rule['id'] == key[1]:
                            rule.update(change)
                            break
                self.status.set(result.get('message', 'State verified.') +
                                (f' {len(self._pending)} change(s) pending.' if self._pending else '') +
                                (f' {len(self._uncertain)} item(s) need Refresh.' if self._uncertain else ''))
            self._update_controls()
            self._pump_switches()
        self.app._job(work, done)

    def toggle_profile(self, name):
        if not self._profile_writable(name) or name not in self.profiles or type(self.profiles[name].get('enabled')) is not bool:
            return
        before = self.profiles[name]['enabled']; target = not before
        text = f'Turn {name} firewall {"on" if target else "off"}?'
        if not target:
            text += '\n\nWindows Firewall will stop filtering traffic for this profile. Its rules remain stored.'
        if messagebox.askyesno('Change firewall profile', text, parent=self):
            self._queue_switch('profile', dict(profile=name, expected=before, enabled=target))

    def toggle_rule(self, rule):
        if self._writable(rule):
            self._queue_switch('toggle', dict(id=rule['id'], fingerprint=rule['fingerprint'], enabled=not rule['enabled']))

    def delete_rule(self, rule):
        if self._writable(rule) and messagebox.askyesno('Delete firewall rule',
                f'Delete this local rule?\n\n{rule["name"]}\n{rule["direction"]} · {rule["action"]}\nID: {rule["id"]}\n\nDeletion cannot be undone from this page.', parent=self):
            self._run('delete', dict(id=rule['id'], fingerprint=rule['fingerprint']))

    @staticmethod
    def _joined(values):
        return ', '.join(str(v) for v in values) if isinstance(values, list) else str(values or 'Any')

    def filtered_rules(self):
        needle = self.search.get().strip().casefold()
        result = []
        for r in self.rules:
            if self.direction.get() != 'All directions' and r['direction'] != self.direction.get(): continue
            if self.action.get() != 'All actions' and r['action'] != self.action.get(): continue
            if needle and needle not in ' '.join(str(r.get(k, '')) for k in ('name', 'program', 'local_ports', 'remote_ports', 'remote_addresses', 'local_addresses', 'id', 'protocol')).casefold(): continue
            result.append(r)
        return sorted(result, key=lambda r: (r['name'].casefold(), r['id']))

    def change_page(self, delta):
        self.page_number = max(0, self.page_number + delta); self.render()

    def render(self):
        self._row_controls.clear()
        for widget in self.rows_frame.winfo_children(): widget.destroy()
        headers = ('NAME / DETAILS', 'DIRECTION', 'ACTION', 'PROGRAM', 'REMOTE IP', 'PORT', 'ENABLED', '')
        widths = (190, 85, 60, 100, 120, 115, 60, 55)
        for col, (title, width) in enumerate(zip(headers, widths)):
            self.rows_frame.columnconfigure(col, weight=1 if col in (0, 3, 4, 5) else 0, minsize=width)
            tk.Label(self.rows_frame, text=title, anchor='w', bg=FIELD, fg=MUTED, padx=6, pady=10,
                     font=('Segoe UI', 9)).grid(row=0, column=col, sticky='nsew')
        filtered = self.filtered_rules()
        pages = max(1, (len(filtered) + self.PAGE_SIZE - 1) // self.PAGE_SIZE)
        self.page_number = min(self.page_number, pages - 1)
        subset = filtered[self.page_number*self.PAGE_SIZE:(self.page_number+1)*self.PAGE_SIZE]
        for row, rule in enumerate(subset, 1):
            program = rule.get('program') or 'Any'
            program = os.path.basename(program) if program != 'Any' else 'Any'
            protocol = {'6': 'TCP', '17': 'UDP', '256': 'Any'}.get(rule.get('protocol'), rule.get('protocol', 'Any'))
            ports = f'L: {self._joined(rule.get("local_ports"))}\nR: {self._joined(rule.get("remote_ports"))} / {protocol}'
            name = rule['name'] + ('\nRead-only' if not rule.get('editable') else '')
            values = (name, rule['direction'], rule['action'], program, self._joined(rule.get('remote_addresses')), ports)
            for col, value in enumerate(values):
                if col == 0:
                    widget = tk.Button(self.rows_frame, text=value, anchor='w', bg=PANEL, fg=TEXT, relief='flat',
                                       activebackground=FIELD, activeforeground=TEXT, wraplength=185, justify='left',
                                       command=lambda r=rule: self.details(r), padx=6, pady=12)
                else:
                    widget = tk.Label(self.rows_frame, text=value, anchor='w', bg=PANEL,
                                      fg=(GOOD if rule['action'] == 'Allow' else BAD) if col == 2 else TEXT,
                                      wraplength=widths[col]-8, justify='left', padx=6, pady=12)
                widget.grid(row=row*2-1, column=col, sticky='nsew'); widget.bind('<MouseWheel>', self._wheel)
            toggle = FirewallSwitch(self.rows_frame, command=lambda r=rule: self.toggle_rule(r))
            toggle.set(rule['enabled'] if self.valid else None, self._writable(rule)); toggle.grid(row=row*2-1, column=6, padx=5)
            delete = ttk.Button(self.rows_frame, text='Delete', width=6, command=lambda r=rule: self.delete_rule(r), state='normal' if self._writable(rule) else 'disabled')
            delete.grid(row=row*2-1, column=7, padx=4)
            self._row_controls[rule['id']] = (rule, toggle, delete)
            tk.Frame(self.rows_frame, height=1, bg=LINE).grid(row=row*2, column=0, columnspan=8, sticky='ew')
        if not subset:
            empty_text = ('Reading Windows Firewall rules…' if self.busy else
                          'No matching rules.' if self.valid else self.status.get())
            tk.Label(self.rows_frame, text=empty_text, wraplength=650, justify='left',
                     bg=PANEL, fg=MUTED, pady=24).grid(row=1, column=0, columnspan=8)
        self.count.configure(text=f'{len(filtered)} of {len(self.rules)} rules · Page {self.page_number+1}/{pages}' + (' · stale' if self.loaded and not self.valid else ''))
        self.previous_button.configure(state='normal' if self.page_number else 'disabled')
        self.next_button.configure(state='normal' if self.page_number+1 < pages else 'disabled')
        self.canvas.yview_moveto(0)
        self._update_row_controls()

    def details(self, rule):
        dialog = tk.Toplevel(self); dialog.title('Firewall rule details'); dialog.geometry('680x550'); dialog.transient(self.app)
        text = scrolledtext.ScrolledText(dialog, wrap='word', bg=PANEL, fg=TEXT, padx=15, pady=15)
        text.pack(fill='both', expand=True)
        for key, value in rule.items():
            if key != 'fingerprint': text.insert('end', f'{key.replace("_", " ").title()}: {self._joined(value) if isinstance(value, list) else value}\n\n')
        text.insert('end', 'Enabled is a rule setting, not proof that traffic is allowed. Profile, policy and other rules also apply.')
        text.configure(state='disabled')

    def add_rule(self):
        if self._writable(): FirewallRuleDialog(self)


class FirewallRuleDialog(tk.Toplevel):
    def __init__(self, page):
        super().__init__(page)
        self.page = page; self.title('Add firewall rule'); self.configure(bg=BG)
        self.geometry('680x680'); self.minsize(620, 630); self.transient(page.app)
        self.values = {key: tk.StringVar(value=default) for key, default in (
            ('name', ''), ('action', 'Block'), ('direction', 'Outbound'), ('program', ''), ('addresses', ''),
            ('protocol', 'Any'), ('local_ports', ''), ('remote_ports', ''))}
        self.profile_vars = {name: tk.BooleanVar(value=name == 'Private') for name in ('Domain', 'Private', 'Public')}
        frame = ttk.Frame(self, padding=20); frame.pack(fill='both', expand=True); frame.columnconfigure(1, weight=1)
        fields = (('Rule name', 'name', None), ('Action', 'action', ('Allow', 'Block')),
                  ('Direction', 'direction', ('Inbound', 'Outbound', 'Both')), ('Application (.exe)', 'program', None),
                  ('Remote IPs / subnets', 'addresses', None), ('Protocol', 'protocol', ('Any', 'TCP', 'UDP')),
                  ('Local ports', 'local_ports', None), ('Remote ports', 'remote_ports', None))
        for row, (caption, key, choices) in enumerate(fields):
            ttk.Label(frame, text=caption).grid(row=row, column=0, sticky='w', pady=7, padx=(0, 15))
            widget = ttk.Combobox(frame, textvariable=self.values[key], values=choices, state='readonly') if choices else ttk.Entry(frame, textvariable=self.values[key])
            widget.grid(row=row, column=1, sticky='ew', pady=7)
            if key == 'program': ttk.Button(frame, text='Browse', command=self.browse).grid(row=row, column=2, padx=(8, 0))
        profiles = ttk.Frame(frame); profiles.grid(row=8, column=0, columnspan=3, sticky='w', pady=12)
        ttk.Label(profiles, text='Apply on:').pack(side='left', padx=(0, 14))
        for name, var in self.profile_vars.items(): ttk.Checkbutton(profiles, text=name, variable=var).pack(side='left', padx=6)
        help_text = ('IP examples: 192.0.2.10, 198.51.100.0/24, 2001:db8::1\n'
                     'Ports: 443 or 8000-8010, separated by commas. Blank means Any.\n'
                     'Local means this PC; remote means the other device.\n\n'
                     'An application and IP together restrict the same rule to both. Both directions creates two rules. '
                     'Allow cannot override a conflicting Block rule. Existing rules are kept.')
        ttk.Label(frame, text=help_text, style='Muted.TLabel', wraplength=580).grid(row=9, column=0, columnspan=3, sticky='w', pady=12)
        self.error = tk.StringVar()
        ttk.Label(frame, textvariable=self.error, foreground=BAD, wraplength=570).grid(row=10, column=0, columnspan=3, sticky='w')
        actions = ttk.Frame(frame); actions.grid(row=11, column=0, columnspan=3, sticky='e', pady=15)
        self.save_button = ttk.Button(actions, text='Create rule', style='Accent.TButton', command=self.submit); self.save_button.pack(side='right')
        ttk.Button(actions, text='Cancel', command=self.destroy).pack(side='right', padx=8)
        self.bind('<Escape>', lambda e: self.destroy())
        self.grab_set()

    def browse(self):
        path = filedialog.askopenfilename(parent=self, title='Choose application', filetypes=[('Windows applications', '*.exe')])
        if path: self.values['program'].set(path)

    def submit(self):
        if not self.page._writable():
            self.error.set('Wait for the firewall operation or refresh the page first.'); return
        values = {key: var.get() for key, var in self.values.items()}
        values['profiles'] = [name for name, var in self.profile_vars.items() if var.get()]
        try: rule = validate_firewall_rule(values)
        except ValueError as exc: self.error.set(str(exc)); return
        scope = (f'{rule["action"]} · {rule["direction"]}\nApplication: {rule["program"]}\n'
                 f'Remote IPs: {", ".join(rule["addresses"])}\nProfiles: {", ".join(rule["profiles"])}\n'
                 f'Protocol: {rule["protocol"]}\nLocal ports: {", ".join(rule["local_ports"])}\nRemote ports: {", ".join(rule["remote_ports"])}')
        if not messagebox.askyesno('Create firewall rule', scope + '\n\nApply this rule to Windows Firewall?', parent=self): return
        # Close after dispatch; errors stay on the page and cannot trigger duplicate retries.
        self.page._run('create', dict(rule=rule)); self.destroy()


# Security Audit v7: collectors are read-only. Actions open existing management interfaces.
AUDIT_SCRIPTS = {
'defender': r"""
$s = Get-MpComputerStatus -ErrorAction Stop
[ordered]@{mode=[string]$s.AMRunningMode; realtime=$s.RealTimeProtectionEnabled;
age=if($s.AntivirusSignatureLastUpdated){([DateTime]::UtcNow-$s.AntivirusSignatureLastUpdated.ToUniversalTime()).TotalDays}else{$null};
updated=if($s.AntivirusSignatureLastUpdated){$s.AntivirusSignatureLastUpdated.ToUniversalTime().ToString('o')}else{$null}}
""",
'firewall': r"""
@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop | ForEach-Object {
[ordered]@{name=[string]$_.Name; enabled=[string]$_.Enabled}})
""",
'uac': r"""
Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop |
Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop
""",
'accounts': r"""
$guest=$null; $members=$null; $guestError=$null; $membersError=$null
try {$guest=@(Get-LocalUser -ErrorAction Stop | Where-Object {$_.SID.Value -match '-501$'} | Select-Object Name,Enabled)}
catch {$guestError=$_.Exception.Message}
try {$members=@(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name,ObjectClass,PrincipalSource)}
catch {$membersError=$_.Exception.Message}
@{guest=$guest; members=$members; guest_error=$guestError; members_error=$membersError}
""",
'smb': r"""
$f = @(Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol* -ErrorAction Stop | Select-Object FeatureName,@{n='State';e={[string]$_.State}})
$s = Get-SmbServerConfiguration -ErrorAction Stop
@{features=$f; server=$s.EnableSMB1Protocol}
""",
'rdp': r"""
$r=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction Stop
$n=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction Stop
$os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
@{deny=$r.fDenyTSConnections; nla=$n.UserAuthentication; edition=$os.Caption; service=[string](Get-Service TermService -ErrorAction Stop).Status}
""",
'updates': r"""
$session=New-Object -ComObject Microsoft.Update.Session
$search=$session.CreateUpdateSearcher()
$search.CanAutomaticallyUpgradeService=$false
$search.Online=$true
$result=$search.Search("IsInstalled=0 and Type='Software'")
if([int]$result.ResultCode -ne 2){throw "Update detection did not complete successfully (result $($result.ResultCode))."}
$security=@($result.Updates | Where-Object {
 @($_.Categories | Where-Object {$_.CategoryID -eq '0fa1201d-4330-4fa8-8ae9-b877473b6441'}).Count -gt 0
} | ForEach-Object {@{title=$_.Title; hidden=$_.IsHidden; kb=@($_.KBArticleIDs)}})
@{missing=$security; source='Configured Windows Update / WSUS source'; online=$true}
""",
'autoupdate': r"""
$a=New-Object -ComObject Microsoft.Update.AutoUpdate
$s=$a.Settings
$p=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings' -ErrorAction SilentlyContinue
@{level=[int]$s.NotificationLevel; readonly=$s.ReadOnly; required=$s.Required;
pause=$p.PauseUpdatesExpiryTime; pauseQuality=$p.PausedQualityExpiryTime; pauseFeature=$p.PausedFeatureExpiryTime;
policy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue | Select-Object NoAutoUpdate,AUOptions}
""",
'services': r"""
@(Get-CimInstance Win32_Service -Filter "Name='BFE' OR Name='MpsSvc' OR Name='WinDefend' OR Name='wuauserv'" -ErrorAction Stop |
Select-Object Name,State,StartMode)
""",
'startup': r"""
$items=@(Get-CimInstance Win32_StartupCommand -ErrorAction Stop)
$shell=New-Object -ComObject WScript.Shell
$hosts=@('powershell','pwsh','cmd','rundll32','regsvr32','wscript','cscript','mshta','msiexec','python','pythonw','py','node','java','javaw','dotnet','wsl','bash','conhost','wt')
@($items | ForEach-Object {
$c=[Environment]::ExpandEnvironmentVariables([string]$_.Command).Trim()
$path=$null; $argsText=''; $reason=$null; $candidates=@()
if($c -match '^"([^"]+)"(.*)$') {
 $path=$matches[1]; $argsText=$matches[2].Trim()
} elseif(Test-Path -LiteralPath $c -PathType Leaf -ErrorAction SilentlyContinue) {
 $path=$c
} else {
 # Test each executable-prefix boundary; multiple real matches are ambiguous.
 foreach($m in [regex]::Matches($c,'(?i)\.(exe|com|lnk)(?=\s|$)')) {
  $candidate=$c.Substring(0,$m.Index+$m.Length)
  if([IO.Path]::IsPathRooted($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf -ErrorAction SilentlyContinue)){
   $candidates+=,@{path=$candidate;rest=$c.Substring($m.Index+$m.Length).Trim()}
  }
 }
 if($candidates.Count -eq 1){$path=$candidates[0].path; $argsText=$candidates[0].rest}
 elseif($candidates.Count -gt 1){$reason='Ambiguous unquoted executable path.'}
 else {$reason='Executable path could not be resolved without running the command.'}
}
$status='Unresolved'; $coverage=$false
if($path -and [IO.Path]::IsPathRooted($path) -and (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)){
 if([IO.Path]::GetExtension($path) -ieq '.lnk'){
  try {$shortcut=$shell.CreateShortcut($path); $path=$shortcut.TargetPath; $argsText=$shortcut.Arguments}
  catch {$path=$null; $reason='Shortcut target could not be read.'}
 }
 if($path -and [IO.Path]::IsPathRooted($path) -and (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction SilentlyContinue)){
  try {$status=[string](Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status; $coverage=$status -in @('Valid','NotSigned','HashMismatch','NotTrusted','Incompatible')}
  catch {$status='Unavailable'; $reason=$_.Exception.Message}
  if($hosts -contains [IO.Path]::GetFileNameWithoutExtension($path).ToLowerInvariant()){
   $coverage=$false; $reason='Launcher signature only; script, DLL, arguments or delegated payload have not been verified.'
  }
 }
}
if(-not $coverage -and -not $reason){$reason='Signature or executable target could not be fully verified.'}
@{name=$_.Name; command=$c; location=$_.Location; user=$_.User; path=$path; signature=$status; coverage_complete=$coverage; review_reason=$reason}
})
"""
}
AUDIT_CHECKS = {
 'defender': [('realtime','Protection','Defender real-time protection',3,'defender'),
              ('definitions','Protection','Defender definition age',1,'defender')],
 'firewall': [('fw_'+n.lower(),'Firewall',n+' firewall',3,'firewall') for n in ('Domain','Private','Public')],
 'uac': [('uac','Windows settings','User Account Control',3,'uac')],
 'accounts': [('guest','Accounts','Guest account',1,'accounts'),('admins','Accounts','Administrator membership',0,'accounts')],
 'smb': [('smb','Network','SMBv1 components',3,'features')],
 'rdp': [('rdp','Network','Remote Desktop',1,'rdp')],
 'updates': [('updates','Updates','Missing security updates',3,'updates')],
 'autoupdate': [('autoupdate','Updates','Automatic updates',1,'updates')],
 'services': [('services','Services','Security service configuration',0,'services')],
 'startup': [('startup','Startup','Startup program signatures',1,'startup')]
}

def audit_pause_state(data, now=None):
    """Return (active pause, invalid fields); naive timestamps are not silently guessed."""
    from datetime import timezone
    now = now or datetime.now(timezone.utc)
    active, invalid = False, []
    for key in ('pause', 'pauseQuality', 'pauseFeature'):
        value = data.get(key)
        if value in (None, ''): continue
        try:
            date = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
            if date.tzinfo is None: raise ValueError('Timezone missing')
            active = active or date.astimezone(timezone.utc) > now
        except (ValueError, TypeError, OverflowError):
            invalid.append(key)
    return active, invalid


def audit_evaluate(provider, data=None, error=None):
    """Convert observed evidence to findings; no Windows calls or UI side effects."""
    from datetime import timezone
    stamp = datetime.now(timezone.utc).isoformat()
    results = []
    for ident, category, title, weight, action in AUDIT_CHECKS[provider]:
        status, message = 'unknown', error or 'Windows did not return sufficient evidence.'
        coverage_complete = True
        if not error:
            try:
                if provider == 'defender':
                    mode = str(data.get('mode') or '')
                    passive = mode.lower() in ('passive mode', 'edr block mode')
                    if passive:
                        status, message = 'not-applicable', 'Defender is in '+mode+'. Check the primary antivirus in Windows Security.'
                    elif ident == 'realtime' and type(data.get('realtime')) is bool:
                        status = 'good' if data['realtime'] else ('critical' if mode.lower() == 'normal' else 'unknown')
                        message = 'Real-time protection is '+('on.' if data['realtime'] else 'off. Verify the primary antivirus provider in Windows Security.')
                    elif ident == 'definitions' and isinstance(data.get('age'), (int,float)) and data['age'] >= 0:
                        status = 'warning' if data['age'] > 7 else 'good'
                        message = 'Definitions are %.1f days old. Netversity warns after seven days.' % data['age']
                elif provider == 'firewall':
                    matches = [x for x in data if x.get('name','').lower() == ident[3:]]
                    if len(matches) == 1 and str(matches[0].get('enabled')).lower() in ('true','false'):
                        enabled = str(matches[0]['enabled']).lower() == 'true'
                        status, message = ('good','Effective profile is enabled.') if enabled else ('critical','Effective profile is disabled. Review it in Firewall.')
                elif provider == 'uac':
                    value = data.get('EnableLUA')
                    prompt, desktop = data.get('ConsentPromptBehaviorAdmin'), data.get('PromptOnSecureDesktop')
                    valid_details = type(prompt) is int and prompt in range(6) and type(desktop) is int and desktop in (0,1)
                    if type(value) is int and value == 0:
                        status, message = 'critical', 'Configured UAC is disabled.'
                    elif type(value) is int and value == 1:
                        weak = (type(prompt) is int and prompt == 0) or (type(desktop) is int and desktop == 0)
                        coverage_complete = valid_details
                        status = 'warning' if weak else ('good' if valid_details else 'unknown')
                        message = 'Configured UAC is enabled.'
                        if weak: message += ' Elevation prompts or secure desktop are weakened.'
                        if not valid_details: message += ' Prompt or secure-desktop settings could not be fully verified.'
                    message += ' Registry configuration may require a restart to take effect.'
                elif provider == 'accounts':
                    if ident == 'guest':
                        guests = data.get('guest') or []
                        if data.get('guest_error'): message = 'Guest query failed: ' + str(data['guest_error'])
                        if len(guests) == 1 and type(guests[0].get('Enabled')) is bool:
                            enabled = guests[0]['Enabled']
                            status = 'warning' if enabled else 'good'
                            message = 'Built-in Guest (%s) is %s. Enabled does not imply passwordless access.' % (guests[0]['Name'], 'enabled' if enabled else 'disabled')
                    elif data.get('members_error'):
                        message = 'Administrator query failed: ' + str(data['members_error'])
                    elif isinstance(data.get('members'),list):
                        status = 'info'
                        message = '%d direct administrator member(s). Review whether each needs access; groups may contain additional people.' % len(data['members'])
                elif provider == 'smb':
                    # Parent/automatic-removal features do not establish protocol availability.
                    # Require both actual components before reporting a fully disabled state.
                    features = data.get('features', [])
                    components = {}
                    ambiguous = False
                    relevant_states = []
                    for feature in features:
                        name = str(feature.get('FeatureName', '')).casefold()
                        state = str(feature.get('State', '')).casefold()
                        if name in ('smb1protocol', 'smb1protocol-client', 'smb1protocol-server'):
                            relevant_states.append(state)
                        if name in ('smb1protocol-client', 'smb1protocol-server'):
                            if name in components:
                                ambiguous = True
                            components[name] = state
                    server = data.get('server')
                    disabled = {'disabled', 'disabledwithpayloadremoved', 'removed'}
                    if any('pending' in state for state in relevant_states):
                        status, message = 'unknown', 'An SMBv1 feature change is pending. Restart and recheck.'
                    elif ambiguous:
                        status, message = 'unknown', 'Windows returned duplicate SMBv1 component records. Recheck before drawing a conclusion.'
                    elif server is True or 'enabled' in components.values():
                        status, message = 'critical', 'An SMBv1 client/server component or server configuration is enabled. Review whether any legacy dependency requires it.'
                    elif (len(components) == 2 and all(state in disabled for state in components.values())
                          and server is False):
                        status, message = 'good', 'SMBv1 client and server components are disabled or removed, and the server setting is off. Parent and automatic-removal features are not counted as active SMBv1.'
                    else:
                        status, message = 'unknown', 'SMBv1 client/server component states or server configuration could not be fully verified.'
                elif provider == 'rdp':
                    if data.get('deny') in (0,1):
                        status = 'warning' if data['deny'] == 0 else 'good'
                        message = 'Remote Desktop connections are '+('permitted' if data['deny'] == 0 else 'disabled')+'. This does not establish internet reachability.'
                        if data['deny'] == 0 and data.get('nla') == 0: message += ' Network Level Authentication is disabled.'
                elif provider == 'updates' and isinstance(data.get('missing'),list):
                    count = len(data['missing'])
                    status = 'critical' if count else 'good'
                    message = '%d applicable security update(s) missing, including hidden updates. Detection used the configured update source.' % count
                elif provider == 'autoupdate':
                    policy = data.get('policy') or {}
                    paused, invalid_dates = audit_pause_state(data)
                    coverage_complete = not invalid_dates
                    if policy.get('NoAutoUpdate') == 1 or data.get('level') == 1 or paused:
                        status, message = 'warning', 'Automatic updating is disabled or paused. Review Windows Update settings.'
                    elif invalid_dates:
                        status, message = 'unknown', 'Update pause expiry could not be verified.'
                    else:
                        status, message = 'info', 'Reported update notification level: %s. Modern Windows and organization policy can override legacy configuration; review Windows Update.' % data.get('level')
                    if invalid_dates: message += ' Invalid or timezone-less pause fields: ' + ', '.join(invalid_dates) + '.'
                elif provider == 'services' and isinstance(data,list) and data:
                    disabled = [x['Name'] for x in data if x.get('StartMode') == 'Disabled']
                    status, message = 'info', 'Service states are supporting evidence; stopped/trigger-start does not itself mean protection is off.'
                    if disabled: message += ' Disabled: '+', '.join(disabled)+'. Review alongside protection findings.'
                elif provider == 'startup' and isinstance(data,list):
                    flagged = [x for x in data if x.get('signature') in ('NotSigned','HashMismatch','NotTrusted','Incompatible')]
                    unresolved = sum(x.get('coverage_complete') is not True for x in data)
                    coverage_complete = not unresolved
                    status = 'warning' if flagged else ('unknown' if unresolved else 'good')
                    message = '%d startup entry(s); %d signature(s) need review; %d entry(s) incompletely verified (including launcher payloads). Scope: accessible Win32_StartupCommand entries, not all persistence mechanisms. Signatures do not prove safety.' % (len(data),len(flagged),unresolved)
            except (TypeError, ValueError, KeyError, AttributeError):
                status, message = 'unknown', 'Windows returned incomplete or unexpected evidence.'
        results.append(dict(id=ident, provider=provider, category=category, title=title, weight=weight,
                            status=status, message=message, evidence=data, error=error, source=provider,
                            coverage_complete=coverage_complete and status != 'unknown',
                            collected_at=stamp, action=action))
    return results

def audit_score(results, complete):
    eligible = [x for x in results if x['weight'] and x['status'] not in ('not-applicable','info')]
    if not complete or not eligible or any(x['status'] not in ('good','warning','critical') or x.get('coverage_complete', True) is not True for x in eligible):
        return None
    return round(100 * sum(x['weight'] for x in eligible if x['status']=='good') / sum(x['weight'] for x in eligible))

class SecurityAuditService:
    def collect(self, provider, cancel):
        script = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=New-Object System.Text.UTF8Encoding($false)
try {
$data = & {
""" + AUDIT_SCRIPTS[provider] + r"""
}
@{ok=$true;data=$data} | ConvertTo-Json -Depth 12 -Compress
} catch {
@{ok=$false;error=$_.Exception.Message} | ConvertTo-Json -Compress
}
"""
        root = os.environ.get('SystemRoot', r'C:\Windows')
        native = 'Sysnative' if os.path.exists(os.path.join(root,'Sysnative')) else 'System32'
        executable = os.path.join(root,native,'WindowsPowerShell','v1.0','powershell.exe')
        if cancel.is_set(): raise RuntimeError('Cancelled.')
        proc = subprocess.Popen([executable,'-NoProfile','-NonInteractive','-EncodedCommand',
                                 base64.b64encode(script.encode('utf-16-le')).decode('ascii')],
                                stdout=subprocess.PIPE,stderr=subprocess.PIPE,creationflags=_NO_WINDOW_FLAGS)
        deadline = time.monotonic() + (180 if provider == 'updates' else 60)
        try:
            while True:
                if cancel.is_set(): raise RuntimeError('Cancelled.')
                if time.monotonic() > deadline: raise RuntimeError('Windows query timed out. Retry this check; no setting was changed.')
                try:
                    stdout, stderr = proc.communicate(timeout=0.15)
                    break
                except subprocess.TimeoutExpired: pass
            response = json.loads(stdout.decode('utf-8-sig'))
            if proc.returncode or response.get('ok') is not True:
                raise RuntimeError(response.get('error') or stderr.decode('utf-8',errors='replace')[:500])
            data = response.get('data')
            if provider in ('firewall','services','startup'):
                data = [] if data is None else (data if isinstance(data,list) else [data])
            return data
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()

class SecurityAuditPage(ttk.Frame):
    def __init__(self, master, app):
        super().__init__(master)
        self.app = app
        self.service = SecurityAuditService()
        self.cancel_event = threading.Event()
        self.run_id = 0
        self.running = False
        self.results = {}
        self.completed_providers = set()
        self.expected = set()
        self._recheck_firewall_on_return = False
        self._firewall_timer = None
        self._closed = False
        self._firewall_revision_at_start = None
        header = ttk.Frame(self); header.pack(fill='x')
        ttk.Label(header,text='Security Audit',style='Title.TLabel').pack(side='left')
        self.run_button = ttk.Button(header,text='Run audit',command=self.start); self.run_button.pack(side='right')
        if not is_admin():
            ttk.Button(header,text='Restart as administrator',command=self.app.firewall_page.restart_as_admin).pack(side='right',padx=8)
        ttk.Label(self,text='Read-only checks of this PC. Findings describe observed configuration, not a guarantee of security.',
                  style='Muted.TLabel',wraplength=850).pack(anchor='w',pady=(8,4))
        ttk.Label(self,text='Update detection may contact Windows Update / WSUS. No updates are downloaded or installed.',
                  style='Muted.TLabel',wraplength=850).pack(anchor='w')
        toolbar = ttk.Frame(self); toolbar.pack(fill='x',pady=12)
        self.status = tk.StringVar(value='No audit run yet. Select Run audit to inspect this device.')
        ttk.Label(toolbar,textvariable=self.status,wraplength=750).pack(side='left',fill='x',expand=True)
        self.cancel_button=ttk.Button(toolbar,text='Cancel',command=self.cancel,state='disabled'); self.cancel_button.pack(side='right')
        self.export_button=ttk.Button(toolbar,text='Export JSON',command=self.export,state='disabled'); self.export_button.pack(side='right',padx=8)
        self.progress=ttk.Progressbar(self,maximum=100); self.progress.pack(fill='x')
        summary=ttk.Frame(self,style='Panel.TFrame',padding=12); summary.pack(fill='x',pady=12)
        self.ring=tk.Canvas(summary,width=110,height=110,bg=PANEL,highlightthickness=0); self.ring.pack(side='left')
        self.summary=tk.StringVar(value='Results will appear here.')
        ttk.Label(summary,textvariable=self.summary,style='Muted.TLabel',wraplength=720).pack(side='left',padx=20)
        container=ttk.Frame(self); container.pack(fill='both',expand=True)
        self.canvas=tk.Canvas(container,bg=BG,highlightthickness=0)
        scroll=ttk.Scrollbar(container,orient='vertical',command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side='right',fill='y'); self.canvas.pack(side='left',fill='both',expand=True)
        self.cards=ttk.Frame(self.canvas)
        self.window=self.canvas.create_window((0,0),window=self.cards,anchor='nw')
        self.cards.bind('<Configure>',lambda e:self.canvas.configure(scrollregion=self.canvas.bbox('all')))
        self.canvas.bind('<Configure>',lambda e:self.canvas.itemconfigure(self.window,width=e.width))
        self._render()

    def start(self, providers=None):
        if self.running or self._closed: return
        targets=list(providers or AUDIT_CHECKS)
        firewall = getattr(self.app, 'firewall_page', None)
        pending = firewall.has_pending_work() if firewall and hasattr(firewall, 'has_pending_work') else False
        if targets == ['firewall'] and pending:
            self.firewall_changed()
            return
        if 'firewall' in targets:
            self._recheck_firewall_on_return = False
            self._firewall_revision_at_start = getattr(firewall, 'audit_revision', 0)
        firewall_busy_at_start = pending
        self.run_id += 1
        token=self.run_id
        self.cancel_event=threading.Event()
        event=self.cancel_event
        self.expected=set(targets)
        self.completed_providers=set()
        if providers is None: self.results={}
        else:
            self.results={k:v for k,v in self.results.items() if v['provider'] not in targets}
        self.running=True
        self.run_button.configure(state='disabled')
        self.cancel_button.configure(state='normal')
        self.export_button.configure(state='disabled')
        self.progress['value']=0
        self.status.set('Running security audit…')
        self._render()
        def work():
            from concurrent.futures import as_completed
            try:
                with ThreadPoolExecutor(max_workers=2) as pool:
                    def collect(name):
                        try:
                            if name == 'firewall' and firewall_busy_at_start:
                                return audit_evaluate(name, error='Firewall changes are pending; automatic recheck will follow.')
                            return audit_evaluate(name,self.service.collect(name,event))
                        except Exception as exc: return audit_evaluate(name,error=str(exc))
                    futures={pool.submit(collect,p):p for p in targets}
                    for future in as_completed(futures):
                        if event.is_set():
                            for f in futures: f.cancel()
                            break
                        self.app._post(self._receive,token,futures[future],future.result())
            finally:
                self.app._post(self._finish,token,event.is_set())
        self.app._job(work)

    def _receive(self, token, provider, findings):
        if token != self.run_id or self.cancel_event.is_set(): return
        if provider == 'firewall':
            firewall = getattr(self.app, 'firewall_page', None)
            changed = (getattr(firewall, 'audit_revision', 0) != self._firewall_revision_at_start)
            pending = firewall.has_pending_work() if firewall and hasattr(firewall, 'has_pending_work') else False
            if changed or pending or self._recheck_firewall_on_return:
                findings = audit_evaluate('firewall', error='Firewall changed during this check; waiting to recheck.')
                self._recheck_firewall_on_return = True
        for finding in findings: self.results[finding['id']]=finding
        self.completed_providers.add(provider)
        total=sum(len(AUDIT_CHECKS[p]) for p in self.expected)
        done=sum(len(AUDIT_CHECKS[p]) for p in self.completed_providers)
        self.progress['value']=100*done/total
        self.status.set('Running security audit… %d/%d checks completed' % (done,total))
        self._render()

    def _finish(self, token, cancelled):
        if token != self.run_id: return
        self.running=False
        self.run_button.configure(state='normal')
        self.cancel_button.configure(state='disabled')
        self.export_button.configure(state='normal' if self.results else 'disabled')
        self.status.set('Audit cancelled — partial results retained.' if cancelled else
                        'Audit completed. Results are timestamped snapshots; use Recheck after changing a setting.')
        self._render()
        if cancelled:
            self._recheck_firewall_on_return = False
        else:
            self._schedule_firewall_recheck()

    def cancel(self):
        self.cancel_event.set()
        self.cancel_button.configure(state='disabled')
        self.status.set('Cancelling audit…')

    def close(self):
        self._closed = True
        if self._firewall_timer:
            self.after_cancel(self._firewall_timer); self._firewall_timer = None
        self.cancel_event.set()
        self.run_id += 1

    def _render(self):
        rows=list(self.results.values())
        complete=len(rows)==sum(map(len,AUDIT_CHECKS.values())) and not self.running and not self.cancel_event.is_set()
        score=audit_score(rows,complete)
        self.ring.delete('all')
        self.ring.create_oval(8,8,102,102,outline=LINE,width=9)
        if score is not None and score:
            self.ring.create_arc(8,8,102,102,start=90,extent=-359.9*score/100,style='arc',outline=GOOD if score>=85 else WARN,width=9)
        self.ring.create_text(55,48,text=str(score) if score is not None else '—',fill=TEXT,font=('Segoe UI',25,'bold'))
        self.ring.create_text(55,77,text='out of 100' if score is not None else 'unscored',fill=MUTED,font=('Segoe UI',9))
        counts={s:sum(x['status']==s for x in rows) for s in ('critical','warning','good','unknown','info','not-applicable')}
        counts['incomplete coverage'] = sum(x.get('coverage_complete') is False for x in rows)
        self.summary.set('%d/%d checks reported\n%s\nScore: weighted passed checks; unavailable while scored checks are unknown or incomplete.' %
                         (len(rows),sum(map(len,AUDIT_CHECKS.values())), '   •   '.join('%d %s'%(n,s) for s,n in counts.items() if n)))
        for widget in self.cards.winfo_children(): widget.destroy()
        if not rows:
            ttk.Label(self.cards,text='No results yet.' if not self.running else 'Reading Windows settings…',padding=25).pack()
        categories=[]
        for x in rows:
            if x['category'] not in categories: categories.append(x['category'])
        for category in categories:
            ttk.Label(self.cards,text=category.upper(),style='Heading.TLabel').pack(anchor='w',pady=(15,8))
            for item in [x for x in rows if x['category']==category]:
                card=ttk.Frame(self.cards,style='Panel.TFrame',padding=14); card.pack(fill='x',pady=5)
                top=ttk.Frame(card); top.pack(fill='x')
                color={'good':GOOD,'critical':BAD,'warning':WARN}.get(item['status'],MUTED)
                ttk.Label(top,text=item['status'].upper(),foreground=color).pack(side='left',padx=(0,12))
                ttk.Label(top,text=item['title'],font=('Segoe UI',11,'bold')).pack(side='left')
                ttk.Button(top,text='Recheck',command=lambda p=item['provider']:self.start([p]),state='disabled' if self.running else 'normal').pack(side='right')
                ttk.Button(top,text='Details',command=lambda x=item:self.details(x)).pack(side='right',padx=6)
                ttk.Button(top,text='Review / settings',command=lambda a=item['action']:self.action(a)).pack(side='right')
                label=ttk.Label(card,text=item['message'],wraplength=760,justify='left'); label.pack(anchor='w',pady=(10,2))
                card.bind('<Configure>',lambda e,l=label:l.configure(wraplength=max(250,e.width-30)))
                ttk.Label(card,text='Observed '+item['collected_at'],style='Muted.TLabel').pack(anchor='w')
        def wheel(event):
            self.canvas.yview_scroll(int(-event.delta/120),'units')
            return 'break'
        def bind_tree(widget):
            widget.bind('<MouseWheel>',wheel)
            for child in widget.winfo_children(): bind_tree(child)
        bind_tree(self.cards)
        self.canvas.bind('<MouseWheel>',wheel)

    def details(self, item):
        win=tk.Toplevel(self); win.title(item['title']+' — evidence'); win.geometry('750x500')
        text=scrolledtext.ScrolledText(win,wrap='word'); text.pack(fill='both',expand=True)
        text.insert('1.0',json.dumps(item,indent=2,ensure_ascii=False)); text.configure(state='disabled')

    def firewall_changed(self):
        self._recheck_firewall_on_return = True
        for result in self.results.values():
            if result['provider'] == 'firewall':
                result['status'] = 'unknown'
                result['coverage_complete'] = False
                result['message'] = 'Firewall changes are pending or recently completed. Waiting to recheck.'
        self._render()
        self._schedule_firewall_recheck()

    def _schedule_firewall_recheck(self):
        if self._closed or not self._recheck_firewall_on_return or self._firewall_timer:
            return
        if getattr(self.app, '_current_page', 'Security Audit') != 'Security Audit':
            return
        self._firewall_timer = self.after(250, self._try_firewall_recheck)

    def _try_firewall_recheck(self):
        self._firewall_timer = None
        if self._closed or not self._recheck_firewall_on_return:
            return
        if getattr(self.app, '_current_page', 'Security Audit') != 'Security Audit':
            return
        firewall = getattr(self.app, 'firewall_page', None)
        pending = firewall.has_pending_work() if firewall and hasattr(firewall, 'has_pending_work') else False
        if self.running or pending:
            self._schedule_firewall_recheck()
            return
        self.start(['firewall'])

    def on_show(self):
        self._schedule_firewall_recheck()

    def action(self, action):
        try:
            if action=='firewall':
                # Keep the observed finding; it is refreshed with real data when the user returns.
                self._recheck_firewall_on_return = True
                self.status.set('Opened Firewall settings. The firewall check re-runs when you return to Security Audit.')
                self.app._show_page('Firewall')
                return
            uris={'defender':'windowsdefender://threat','updates':'ms-settings:windowsupdate',
                  'rdp':'ms-settings:remotedesktop','startup':'ms-settings:startupapps','accounts':'ms-settings:otherusers'}
            if action in uris: os.startfile(uris[action]); return
            commands={'uac':['UserAccountControlSettings.exe'],'features':['OptionalFeatures.exe'],'services':['mmc.exe','services.msc']}
            subprocess.Popen([os.path.join(os.environ.get('SystemRoot',r'C:\Windows'),'System32',commands[action][0])]+commands[action][1:])
        except Exception as exc: messagebox.showerror('Cannot open settings',str(exc),parent=self)

    def export(self):
        path=filedialog.asksaveasfilename(parent=self,defaultextension='.json',initialfile='Netversity-security-audit.json',filetypes=[('JSON report','*.json')])
        if not path: return
        rows=list(self.results.values())
        try:
            with open(path,'w',encoding='utf-8') as handle:
                json.dump(dict(schema=2,app_version=APP_VERSION,results=rows,
                    scoring='Weighted passed checks / assessed scored checks; any unknown or incompletely verified scored check suppresses score.',
                    score=audit_score(rows,len(rows)==sum(map(len,AUDIT_CHECKS.values())) and not self.cancel_event.is_set())),handle,indent=2,ensure_ascii=False)
        except OSError as exc: messagebox.showerror('Export failed',str(exc),parent=self)


class WiFiGUI(tk.Tk):
    def __init__(self):
        tk.Tk.__init__(self)
        self._main_thread = threading.get_ident()
        self.ui_queue = queue.Queue()
        self._shutting_down = threading.Event()
        self._after_ids = []
        self.workers = []
        self.title(f'Netversity · Network workspace {APP_VERSION}')
        self.geometry('1180x820'); self.minsize(950, 650); self.configure(bg=BG)
        self.protocol('WM_DELETE_WINDOW', self._on_app_close)
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        self.auto_scan = tk.BooleanVar(value=False)
        self.scan_interval_ms = 15000
        self._auto_after = None
        self._network_busy = False
        self.selected_net = None
        self.networks = {}; self.saved_profiles = set(); self.wlan_snapshot = {}; self.adapter_snapshot = {}
        self.current_alias = None
        self.logging_active = False
        self.log_ui_queue, self.status_queue, self.monitor_queue = queue.Queue(), queue.Queue(), queue.Queue(maxsize=5)
        self._monitor_engine = None
        self._graph_times, self._graph_dl, self._graph_ul, self._graph_lat = [], [], [], []
        self.http_thread = None; self.server_dir = ''
        self._comp_stop_evt = threading.Event()
        self._scan_session = None; self._last_raw_output = ''; self._scan_rows = []
        self.v_verbosity_level = 1
        self.comp_syn, self.comp_udp, self.comp_arp = (tk.BooleanVar(value=False) for _ in range(3))
        self.device_engine = None; self.device_queue = queue.Queue(maxsize=2); self.device_nodes = []
        self.baseline = {}; self.baseline_file = None; self._alerted_ips = set()
        self._style()
        self._build_shell()
        self._build_network_ui(self.network_tab)
        self._build_vuln_ui(self.vuln_tab)
        self._build_topology_ui(self.topology_tab)
        self._build_http_ui(self.http_tab)
        self._build_monitor_ui(self.monitor_tab)
        self.firewall_page = FirewallPage(self.firewall_tab, self)
        self.firewall_page.pack(fill='both', expand=True)
        self.audit_page = SecurityAuditPage(self.audit_tab, self)
        self.audit_page.pack(fill='both', expand=True)
        self._show_page('Networks')
        self._monitor_queues()
        self._job(self._background_status_updater)
        self._scan_async()

    def after(self, ms, func=None, *args):
        if func is not None and hasattr(self, '_main_thread') and threading.get_ident() != self._main_thread:
            if not self._shutting_down.is_set(): self.ui_queue.put(lambda: tk.Tk.after(self, ms, func, *args))
            return None
        return tk.Tk.after(self, ms, func, *args)

    def _post(self, callback, *args, **kwargs):
        if not self._shutting_down.is_set(): self.ui_queue.put(lambda: callback(*args, **kwargs))

    def _job(self, work, done=None):
        def run():
            try:
                result = work()
                if done: self._post(done, result)
            except Exception as exc:
                self._post(self._set_status, f'Operation failed: {exc}')
        thread = threading.Thread(target=run, daemon=True)
        self.workers = [t for t in self.workers if t.is_alive()]
        self.workers.append(thread); thread.start()
        return thread

    def _style(self):
        self.option_add('*Font', ('Segoe UI', 10))
        style = ttk.Style(self); style.theme_use('clam')
        style.configure('.', background=BG, foreground=TEXT, bordercolor=LINE, troughcolor=BG,
                        fieldbackground=FIELD, lightcolor=LINE, darkcolor=LINE, focuscolor=ACCENT)
        style.configure('TFrame', background=BG)
        style.configure('Panel.TFrame', background=PANEL)
        style.configure('TLabel', background=BG, foreground=TEXT)
        style.configure('Muted.TLabel', foreground=MUTED)
        style.configure('Title.TLabel', font=('Segoe UI', 22, 'bold'))
        style.configure('Heading.TLabel', font=('Segoe UI', 12, 'bold'))
        style.configure('TButton', background=FIELD, foreground=TEXT, padding=(12, 8), borderwidth=1)
        style.map('TButton', background=[('active', '#34475f'), ('disabled', '#222b37')], foreground=[('disabled', '#778698')])
        style.configure('Accent.TButton', background='#365f93', foreground='#ffffff')
        style.map('Accent.TButton', background=[('active', '#487cb5'), ('disabled', '#27354a')])
        style.configure('Nav.TButton', anchor='w', padding=(16, 12), background=BG, borderwidth=0)
        style.configure('Selected.Nav.TButton', background='#263c58', foreground=ACCENT)
        style.configure('TEntry', padding=7, insertcolor=TEXT)
        style.configure('TCombobox', padding=6, arrowsize=15)
        style.map('TCombobox', fieldbackground=[('readonly', FIELD)], foreground=[('readonly', TEXT)])
        style.configure('TNotebook', background=BG, borderwidth=0)
        style.configure('TNotebook.Tab', padding=(16, 9), background=PANEL)
        style.map('TNotebook.Tab', background=[('selected', FIELD)], foreground=[('selected', ACCENT)])
        style.configure('Treeview', background=PANEL, fieldbackground=PANEL, foreground=TEXT, rowheight=43, borderwidth=0)
        style.configure('Treeview.Heading', background=FIELD, foreground=MUTED, padding=(8, 10), font=('Segoe UI', 10, 'bold'))
        style.map('Treeview', background=[('selected', '#2b4565')], foreground=[('selected', '#ffffff')])
        style.configure('TLabelframe', padding=12, bordercolor=LINE)
        style.configure('TLabelframe.Label', foreground=MUTED)

    def _build_shell(self):
        top = ttk.Frame(self, padding=(22, 12)); top.pack(fill='x')
        ttk.Label(top, text='NETVERSITY', font=('Segoe UI', 12, 'bold')).pack(side='left')
        ttk.Label(top, text='Network workspace', style='Muted.TLabel').pack(side='left', padx=16)
        ttk.Label(top, text='Administrator' if is_admin() else 'Standard access', style='Muted.TLabel').pack(side='right')
        ttk.Separator(self).pack(fill='x')
        body = ttk.Frame(self); body.pack(fill='both', expand=True)
        nav = ttk.Frame(body, width=175, padding=(8, 18)); nav.pack(side='left', fill='y'); nav.pack_propagate(False)
        self.pages, self.nav_buttons = {}, {}
        content = ttk.Frame(body); content.pack(side='left', fill='both', expand=True)
        self.context = tk.StringVar(value='Detecting active connection…')
        ttk.Label(content, textvariable=self.context, padding=(22, 12), foreground=GOOD,
                  wraplength=800).pack(fill='x')
        ttk.Separator(content).pack(fill='x')
        holder = ttk.Frame(content); holder.pack(fill='both', expand=True)
        holder.rowconfigure(0, weight=1); holder.columnconfigure(0, weight=1)
        mapping = [('Networks', 'network_tab'), ('Devices', 'topology_tab'), ('Security scans', 'vuln_tab'), ('Firewall', 'firewall_tab'), ('Security Audit', 'audit_tab'), ('Diagnostics', 'monitor_tab'), ('File sharing', 'http_tab')]
        for name, attr in mapping:
            page = ttk.Frame(holder, padding=(22, 16)); page.grid(row=0, column=0, sticky='nsew')
            setattr(self, attr, page); self.pages[name] = page
            button = ttk.Button(nav, text=name, style='Nav.TButton', command=lambda n=name: self._show_page(n))
            button.pack(fill='x', pady=3); self.nav_buttons[name] = button
        ttk.Button(nav, text='Open logs folder', command=lambda: os.startfile(str(DATA_DIR))).pack(side='bottom', fill='x', pady=8)
        ttk.Label(nav, text=f'Version {APP_VERSION}', style='Muted.TLabel').pack(side='bottom', pady=10)
        self.statusbar = ttk.Label(self, text='Ready', padding=(20, 9), foreground=MUTED)
        self.statusbar.pack(side='bottom', fill='x')

    def _show_page(self, name):
        self._current_page = name
        self.pages[name].tkraise()
        if name == 'Firewall':
            self.firewall_page.on_show()
        elif name == 'Security Audit':
            self.audit_page.on_show()
        for key, button in self.nav_buttons.items(): button.config(style='Selected.Nav.TButton' if key == name else 'Nav.TButton')

    def _set_status(self, text):
        self.statusbar.config(text=text)

    def _open_nmap_help(self):
        HelpWindow(self, title='Nmap flags reference', text=NMAP_FLAGS_HELP)

    def _select_http_folder(self):
        folder = filedialog.askdirectory(parent=self, title='Choose the folder to share')
        if folder:
            self.server_dir = folder; self.http_path_var.set(folder)

    def _save_nmap_output(self):
        if not self._last_raw_output.strip(): return
        path = filedialog.asksaveasfilename(parent=self, defaultextension='.txt',
            initialfile=f'netversity_scan_{time.strftime("%Y%m%d_%H%M%S")}.txt', filetypes=[('Text file', '*.txt')])
        if path:
            try:
                Path(path).write_text(self._last_raw_output, encoding='utf-8')
                self._set_status('Scan output exported.')
            except OSError as exc: self._set_status(str(exc))

    def _heading(self, parent, title, description):
        frame = ttk.Frame(parent); frame.pack(fill='x', pady=(0, 18))
        ttk.Label(frame, text=title, style='Title.TLabel').pack(anchor='w')
        ttk.Label(frame, text=description, style='Muted.TLabel', wraplength=760).pack(anchor='w', pady=(3, 0))
        return frame

    def _tree(self, parent, columns, widths):
        frame = ttk.Frame(parent); frame.pack(fill='both', expand=True)
        tree = ttk.Treeview(frame, columns=columns, show='headings', selectmode='browse')
        for name, width in zip(columns, widths):
            tree.heading(name, text=name, command=lambda c=name: self._sort_tree(tree, c))
            tree.column(name, width=width, minwidth=65, stretch=True)
        sy = ttk.Scrollbar(frame, command=tree.yview)
        sx = ttk.Scrollbar(frame, orient='horizontal', command=tree.xview)
        tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        tree.grid(row=0, column=0, sticky='nsew'); sy.grid(row=0, column=1, sticky='ns'); sx.grid(row=1, column=0, sticky='ew')
        frame.rowconfigure(0, weight=1); frame.columnconfigure(0, weight=1)
        return tree

    def _sort_tree(self, tree, column):
        values = [(tree.set(i, column), i) for i in tree.get_children()]
        def key(item):
            try: return (0, float(item[0].rstrip('%')))
            except ValueError: return (1, item[0].lower())
        for index, (_, item) in enumerate(sorted(values, key=key)): tree.move(item, '', index)

    def _build_network_ui(self, parent):
        self._heading(parent, 'Networks', 'Your adapters and nearby Wi-Fi networks')
        controls = ttk.Frame(parent); controls.pack(fill='x', pady=(0, 14))
        self.btn_scan = ttk.Button(controls, text='Refresh', command=self._scan_async); self.btn_scan.pack(side='left')
        ttk.Checkbutton(controls, text='Refresh every 15 seconds', variable=self.auto_scan, command=self._toggle_auto_scan).pack(side='left', padx=16)
        self.btn_auto = ttk.Button(controls, text='Connect strongest saved', command=self._auto_reconnect_async); self.btn_auto.pack(side='right')
        split = ttk.Panedwindow(parent, orient='horizontal'); split.pack(fill='both', expand=True)
        left, right = ttk.Frame(split), ttk.Frame(split, padding=(18, 0, 0))
        split.add(left, weight=3); split.add(right, weight=2)
        self.net_tree = self._tree(left, ('Network', 'Type', 'Signal', 'Status'), (180, 70, 70, 115))
        self.net_tree.bind('<<TreeviewSelect>>', self._select_network)
        self.detail_title = ttk.Label(right, text='Select a network', style='Heading.TLabel', wraplength=280); self.detail_title.pack(anchor='w', pady=(3, 12))
        self.detail_text = tk.StringVar(value='Connection details and actions will appear here.')
        ttk.Label(right, textvariable=self.detail_text, justify='left', wraplength=270).pack(anchor='w', fill='x', pady=(0, 16))
        self.btn_connect = ttk.Button(right, text='Connect', command=self._connect_async, style='Accent.TButton', state='disabled'); self.btn_connect.pack(fill='x', pady=4)
        self.btn_disconnect = ttk.Button(right, text='Disconnect', command=self._disconnect_async, state='disabled'); self.btn_disconnect.pack(fill='x', pady=4)
        ttk.Button(right, text='Adapter settings', command=self._open_adapter_settings).pack(fill='x', pady=4)
        ttk.Button(right, text='Copy details', command=lambda: self._copy(self.detail_title.cget('text') + '\n' + self.detail_text.get())).pack(fill='x', pady=4)
        self.network_summary = ttk.Label(parent, text='Scanning…', style='Muted.TLabel'); self.network_summary.pack(fill='x', pady=(12, 0))

    def _network_key(self, net): return net.get('type', 'wifi') + ':' + net['ssid']

    def _populate_cards(self, nets):
        selected = self._network_key(self.selected_net) if self.selected_net else None
        self.networks = {self._network_key(n): n for n in nets}
        pos = self.net_tree.yview()[0]
        self.net_tree.delete(*self.net_tree.get_children())
        for key, n in self.networks.items():
            wired = n.get('type') == 'wired'
            connected = n.get('state') == 'Connected' if wired else n['ssid'] == self.wlan_snapshot.get('SSID')
            state = 'Connected' if connected else 'Disabled' if wired and n.get('admin_state') == 'Disabled' else 'Disconnected' if wired else 'Saved' if n['ssid'] in self.saved_profiles else 'Available'
            self.net_tree.insert('', 'end', iid=key, values=(n['ssid'], 'Ethernet' if wired else 'Wi-Fi', '—' if wired else f"{n.get('signal', 0)}%", state))
        if selected in self.networks:
            self.net_tree.selection_set(selected); self.selected_net = self.networks[selected]
        else:
            self.selected_net = None
            if nets:
                key = next((k for k, n in self.networks.items() if n['ssid'] == self.wlan_snapshot.get('SSID')), next(iter(self.networks)))
                self.net_tree.selection_set(key); self.selected_net = self.networks[key]
        self.net_tree.yview_moveto(pos)
        self._update_details()
        self.network_summary.config(text=f'{len(nets)} adapters / networks · Updated {time.strftime("%H:%M:%S")}' if nets else 'No networks found. Check that an adapter is enabled, then refresh.')

    def _select_network(self, event=None):
        selection = self.net_tree.selection()
        self.selected_net = self.networks.get(selection[0]) if selection else None
        self._update_details()

    def _update_details(self):
        n = self.selected_net
        if not n:
            self.detail_title.config(text='Select a network'); self.detail_text.set('No network selected.')
            self.btn_connect.config(state='disabled'); self.btn_disconnect.config(state='disabled'); return
        wired = n.get('type') == 'wired'
        connected = n.get('state') == 'Connected' if wired else n['ssid'] == self.wlan_snapshot.get('SSID')
        self.detail_title.config(text=n['ssid'])
        parts = [('Type', 'Ethernet adapter' if wired else 'Wi-Fi network'), ('Status', n.get('state', 'Unknown') if wired else 'Connected' if connected else 'Available')]
        if not wired: parts.extend([('Signal', f"{n.get('signal', 0)}%"), ('Security', n.get('auth', 'Unknown')), ('Profile', 'Saved' if n['ssid'] in self.saved_profiles else 'Not saved')])
        if (wired and n['ssid'] == self.current_alias) or (not wired and connected and self.current_alias == self.adapter_snapshot.get('wifi_alias')):
            info = self.adapter_snapshot
            parts.extend([('IPv4', info.get('IPv4') or 'Unavailable'), ('Gateway', info.get('Gateway') or 'Unavailable'), ('DNS', info.get('DNS1') or 'Unavailable'), ('Addressing', 'DHCP' if info.get('DHCP') else 'Manual')])
        self.detail_text.set('\n\n'.join(f'{key}  ·  {value}' for key, value in parts))
        self.btn_connect.config(text='Enable adapter' if wired else 'Connect', state='disabled' if self._network_busy or (wired and n.get('admin_state') == 'Enabled') or (not wired and connected) else 'normal')
        self.btn_disconnect.config(text='Disable adapter' if wired else 'Disconnect', state='normal' if not self._network_busy and (wired and n.get('admin_state') != 'Disabled' or not wired and connected) else 'disabled')

    def _copy(self, text):
        self.clipboard_clear(); self.clipboard_append(text); self._set_status('Copied to clipboard.')

    def _set_busy(self, busy):
        self._network_busy = busy
        for button in (self.btn_scan, self.btn_auto): button.config(state='disabled' if busy else 'normal')
        self._update_details()

    def _scan_async(self):
        if self._network_busy or self._shutting_down.is_set(): return
        self._set_busy(True); self._set_status('Refreshing networks…')
        def work():
            try:
                wired = get_wired_interfaces()
                try: wifi = aggressive_scan_native(3.0)
                except Exception: wifi = scan_burst(2, 1.0)
                return wired + wifi, set(list_saved_profiles()), current_status(), None
            except Exception as exc: return [], set(), {}, str(exc)
        def done(result):
            nets, self.saved_profiles, self.wlan_snapshot, error = result
            self._populate_cards(nets); self._set_busy(False)
            self._set_status('Scan failed: ' + error if error else 'Network list updated.')
        self._job(work, done)

    def _toggle_auto_scan(self):
        if self._auto_after:
            self.after_cancel(self._auto_after); self._auto_after = None
        if self.auto_scan.get(): self._auto_after = self.after(self.scan_interval_ms, self._auto_scan_tick)

    def _auto_scan_tick(self):
        self._auto_after = None
        if self.auto_scan.get() and not self._shutting_down.is_set():
            self._scan_async(); self._auto_after = self.after(self.scan_interval_ms, self._auto_scan_tick)

    def _connect_async(self):
        if not self.selected_net or self._network_busy: return
        n = dict(self.selected_net); wired = n.get('type') == 'wired'; password = None
        if wired and not is_admin():
            messagebox.showinfo('Administrator required', 'Restart Netversity as administrator to enable this adapter.', parent=self); return
        if not wired and n['ssid'] not in self.saved_profiles:
            if is_open_auth(n.get('auth', '')):
                if not messagebox.askyesno('Open Wi-Fi', f"Connect to {n['ssid']} without wireless encryption?", parent=self): return
            else:
                password = simpledialog.askstring('Connect to Wi-Fi', f"Password for {n['ssid']}:", show='*', parent=self)
                if password is None: return
        self._set_busy(True); self._set_status('Enabling adapter…' if wired else f"Connecting to {n['ssid']}…")
        def work():
            try:
                if wired: return set_interface_state(n['ssid'], True), 'Adapter enabled.'
                ok = self._connect_wifi(n, password)
                if not ok: return False, 'Connection request failed. Check the profile or password.'
                for _ in range(15):
                    if self._shutting_down.wait(1): return False, 'Cancelled.'
                    status = current_status()
                    if status.get('SSID') == n['ssid'] and status.get('State', '').lower() == 'connected':
                        return True, f"Connected to {n['ssid']}."
                return False, 'Connection was requested, but association was not confirmed. Refresh or check Windows Wi-Fi settings.'
            except Exception as exc: return False, str(exc)
        self._job(work, self._connection_done)

    def _connect_wifi(self, n, password):
        ssid = n['ssid']
        if ssid in self.saved_profiles: return connect_with_existing_profile(ssid)
        auth = n.get('auth', '').lower()
        if not is_open_auth(auth) and ('enterprise' in auth or '802.1x' in auth or 'wpa3' in auth):
            raise ValueError('Create this enterprise/WPA3 profile in Windows Wi-Fi settings first, then connect using the saved profile.')
        security = '<authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption>' if is_open_auth(auth) else '<authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>' + xml_escape(password or '') + '</keyMaterial></sharedKey>'
        xml = '<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>' + xml_escape(ssid) + '</name><SSIDConfig><SSID><name>' + xml_escape(ssid) + '</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security>' + security + '</security></MSM></WLANProfile>'
        with tempfile.TemporaryDirectory(prefix='netversity-wifi-') as temp:
            path = Path(temp) / 'profile.xml'; path.write_text(xml, encoding='utf-8')
            code, out, err = process_args(['netsh', 'wlan', 'add', 'profile', f'filename={path}', 'user=current'])
            if code: raise ValueError(err or out or 'Windows rejected this Wi-Fi profile.')
        return connect_with_existing_profile(ssid)

    def _connection_done(self, result):
        self._set_busy(False); self._set_status(result[1] if result[0] else 'Connection operation failed: ' + result[1])
        self.after(2500, self._scan_async)

    def _disconnect_async(self):
        if not self.selected_net or self._network_busy: return
        n = dict(self.selected_net); wired = n.get('type') == 'wired'
        if wired and not is_admin():
            messagebox.showinfo('Administrator required', 'Restart Netversity as administrator to disable this adapter.', parent=self); return
        self._set_busy(True)
        def work():
            try:
                ok = set_interface_state(n['ssid'], False) if wired else disconnect()
                return ok, ('Adapter disabled.' if wired else 'Disconnect request accepted.') if ok else 'Windows rejected the request.'
            except Exception as exc: return False, str(exc)
        self._job(work, self._connection_done)

    def _auto_reconnect_async(self):
        choices = [n for n in self.networks.values() if n.get('type') == 'wifi' and n['ssid'] in self.saved_profiles]
        if not choices: self._set_status('No saved Wi-Fi network is currently available. Refresh and try again.'); return
        self.net_tree.selection_set(self._network_key(max(choices, key=lambda n: n.get('signal', 0))))
        self._select_network(); self._connect_async()

    def _open_adapter_settings(self):
        n = self.selected_net
        alias = n['ssid'] if n and n.get('type') == 'wired' else self.adapter_snapshot.get('wifi_alias') if n else self.current_alias
        if not alias: self._set_status('No matching adapter is available yet. Wait for connection details or refresh.'); return
        AdapterSettingsDialog(self, alias)

    def _background_status_updater(self):
        while not self._shutting_down.is_set():
            try:
                alias = get_active_interface_alias(); info = get_adapter_info(alias); wlan = current_status()
                info['wifi_alias'] = wifi_interface_alias()
                self.status_queue.put((alias, info, wlan))
            except Exception: pass
            self._shutting_down.wait(4)

    def _monitor_queues(self):
        if self._shutting_down.is_set(): return
        for _ in range(300):
            try: callback = self.ui_queue.get_nowait()
            except queue.Empty: break
            try: callback()
            except tk.TclError: pass  # Closed dialogs may have queued completion callbacks.
            except Exception as exc: self._set_status(f'UI update failed: {exc}')
        while not self.status_queue.empty():
            alias, info, wlan = self.status_queue.get_nowait()
            self.current_alias, self.adapter_snapshot, self.wlan_snapshot = alias, info, wlan
            if not getattr(self, '_targets_initialized', False) and info.get('IPv4') and info.get('Mask'):
                subnet = str(ipaddress.IPv4Network(f"{info['IPv4']}/{info['Mask']}", strict=False))
                if not self.device_target.get(): self.device_target.insert(0, subnet)
                if not self.v_target.get(): self.v_target.insert(0, subnet)
                if not self.ping_pane._target_var.get(): self.ping_pane._target_var.set(info.get('Gateway') or '')
                self._targets_initialized = True
            name = wlan.get('SSID') if alias == info.get('wifi_alias') else alias
            self.context.set(f"{name or 'No active connection'}   ·   {info.get('IPv4') or 'No IPv4 address'}   ·   {alias or 'No default route'}   ·   Updated {time.strftime('%H:%M:%S')}")
            self._update_details()
        while not self.monitor_queue.empty(): self._apply_monitor_payload(self.monitor_queue.get_nowait())
        while not self.device_queue.empty(): self._apply_devices(self.device_queue.get_nowait())
        self.after(100, self._monitor_queues)

    def _build_vuln_ui(self, parent):
        self._heading(parent, 'Security scans', 'Inspect services, compare scan methods, and review the evidence')
        config = ttk.Frame(parent); config.pack(fill='x')
        config.columnconfigure(0, weight=2); config.columnconfigure(1, weight=1)
        ttk.Label(config, text='Targets · IP, hostname or subnet').grid(row=0, column=0, sticky='w')
        ttk.Label(config, text='Scan preset').grid(row=0, column=1, sticky='w', padx=(12, 0))
        self.v_target = ttk.Entry(config); self.v_target.grid(row=1, column=0, sticky='ew', pady=6)
        self.v_preset = tk.StringVar(value='Fast Scan (-T4)')
        preset = ttk.Combobox(config, textvariable=self.v_preset, values=list(NMAP_PRESETS), state='readonly')
        preset.grid(row=1, column=1, sticky='ew', padx=(12, 0)); preset.bind('<<ComboboxSelected>>', lambda e: self._on_preset_change())
        advanced = ttk.Frame(parent); advanced.pack(fill='x', pady=6)
        ttk.Label(advanced, text='Extra flags').pack(side='left')
        self.v_extra = ttk.Entry(advanced); self.v_extra.pack(side='left', fill='x', expand=True, padx=10)
        ttk.Button(advanced, text='Flags reference', command=self._open_nmap_help).pack(side='right')
        compare = ttk.Frame(parent); compare.pack(fill='x', pady=6)
        self.scan_mode = tk.StringVar(value='Single scan')
        ttk.Combobox(compare, textvariable=self.scan_mode, values=['Single scan', 'Compare methods'], state='readonly', width=18).pack(side='left')
        for title, var in [('SYN', self.comp_syn), ('UDP', self.comp_udp), ('ARP discovery', self.comp_arp)]:
            ttk.Checkbutton(compare, text=title, variable=var).pack(side='left', padx=10)
        buttons = ttk.Frame(parent); buttons.pack(fill='x', pady=(8, 12))
        self.v_start_btn = ttk.Button(buttons, text='Start scan', command=self._start_nmap_scan, style='Accent.TButton'); self.v_start_btn.pack(side='left')
        self.v_stop_btn = ttk.Button(buttons, text='Stop', command=self._stop_nmap_scan, state='disabled'); self.v_stop_btn.pack(side='left', padx=8)
        self.v_save_btn = ttk.Button(buttons, text='Export TXT', command=self._save_nmap_output, state='disabled'); self.v_save_btn.pack(side='left')
        ttk.Button(buttons, text='Export CSV', command=self._export_scan_csv).pack(side='left', padx=8)
        self.scan_state = ttk.Label(buttons, text='Ready' if nmap_installed() else 'Nmap not installed', style='Muted.TLabel'); self.scan_state.pack(side='right')
        self.scan_notebook = ttk.Notebook(parent); self.scan_notebook.pack(fill='both', expand=True)
        result, raw, runs = (ttk.Frame(self.scan_notebook, padding=8) for _ in range(3))
        for frame, name in ((result, 'Results'), (raw, 'Raw output'), (runs, 'Comparison / run details')): self.scan_notebook.add(frame, text=name)
        self.result_tree = self._tree(result, ('Host', 'Port', 'State', 'Service', 'Review'), (130, 85, 110, 130, 90))
        self.result_tree.bind('<<TreeviewSelect>>', self._scan_detail)
        self.scan_detail = tk.StringVar(value='Service review priorities are heuristics, not verified vulnerabilities.')
        ttk.Label(result, textvariable=self.scan_detail, wraplength=730, style='Muted.TLabel').pack(fill='x', pady=8)
        self.v_output = scrolledtext.ScrolledText(raw, bg=PANEL, fg=TEXT, font=('Consolas', 10), wrap='word', state='disabled', relief='flat'); self.v_output.pack(fill='both', expand=True)
        self.run_output = scrolledtext.ScrolledText(runs, bg=PANEL, fg=TEXT, font=('Consolas', 10), wrap='word', state='disabled', relief='flat'); self.run_output.pack(fill='both', expand=True)

    def _on_preset_change(self):
        if self.v_preset.get() == 'Custom': self.v_extra.focus_set()

    def _append_vout(self, text):
        self._last_raw_output += text
        self.v_output.config(state='normal'); self.v_output.insert('end', text); self.v_output.see('end')
        if int(self.v_output.index('end-1c').split('.')[0]) > 6000: self.v_output.delete('1.0', '1000.0')
        self.v_output.config(state='disabled')

    def _start_nmap_scan(self):
        if self._scan_session and self._scan_session.is_alive(): return
        try:
            targets = shlex.split(self.v_target.get().strip())
            if not targets or any(t.startswith('-') for t in targets): raise ValueError('Enter valid target addresses or hostnames, without command flags.')
            extra = shlex.split(self.v_extra.get().strip())
            if any(a.startswith(('-oX', '-oA', '--resume')) for a in extra): raise ValueError('XML output and resume options are managed by Netversity. Use the export buttons.')
            if self.scan_mode.get() == 'Compare methods':
                plans = [(label, flags) for label, flags, enabled in [('SYN', ['-sS', '-T4'], self.comp_syn.get()), ('UDP', ['-sU', '-T4'], self.comp_udp.get()), ('ARP', ['-sn', '-PR'], self.comp_arp.get())] if enabled]
                if not plans: raise ValueError('Select at least one comparison method.')
                if not is_admin(): raise ValueError('Comparison methods require administrator rights.')
            else: plans = [('Single scan', shlex.split(NMAP_PRESETS.get(self.v_preset.get(), '')) + extra)]
        except ValueError as exc:
            self._set_status(str(exc)); return
        if not nmap_installed(): self._set_status('Install Nmap to use Security scans. Other tools remain available.'); return
        self._last_raw_output = ''; self._scan_rows = []
        self.result_tree.delete(*self.result_tree.get_children())
        for text in (self.v_output, self.run_output): text.config(state='normal'); text.delete('1.0', 'end'); text.config(state='disabled')
        self.v_start_btn.config(state='disabled'); self.v_stop_btn.config(state='normal'); self.v_save_btn.config(state='disabled')
        self.scan_state.config(text='Running…')
        session = ScanSession(targets, plans, lambda kind, data: self._post(self._scan_event, session, kind, data))
        self._scan_session = session; session.start()

    def _scan_event(self, session, kind, data):
        if session is not self._scan_session: return
        if kind == 'line': self._append_vout(data); return
        state, rows, hosts, failures = data
        self._scan_rows = rows
        for index, row in enumerate(rows): self.result_tree.insert('', 'end', iid=str(index), values=row[:5])
        summary = f'{state}\n{len(set(ip for _, ip, status in hosts if status == "up"))} hosts up; {len(rows)} port observations.\n\n'
        summary += '\n'.join(f'{label}: {ip} — {status}' for label, ip, status in hosts)
        summary += '\n\n' + '\n'.join(failures)
        self.run_output.config(state='normal'); self.run_output.insert('end', summary); self.run_output.config(state='disabled')
        self._append_vout('\n' + summary + '\n')
        self.scan_state.config(text=state); self.v_start_btn.config(state='normal'); self.v_stop_btn.config(state='disabled'); self.v_save_btn.config(state='normal')
        self._set_status(f'Scan {state.lower()}. Partial results are retained where available.')

    def _scan_detail(self, event=None):
        ids = self.result_tree.selection()
        if ids:
            row = self._scan_rows[int(ids[0])]
            text = row[5] or 'No version reported.'
            if row[6]: text += '\n' + row[6]
            self.scan_detail.set(text[:700] + '\nReview priority describes exposure, not a confirmed vulnerability.')

    def _stop_nmap_scan(self):
        if self._scan_session:
            self.scan_state.config(text='Stopping…'); self.v_stop_btn.config(state='disabled'); self._scan_session.stop()

    def _export_scan_csv(self):
        if not self._scan_rows: self._set_status('There are no structured results to export.'); return
        path = filedialog.asksaveasfilename(parent=self, defaultextension='.csv', initialfile='netversity_scan.csv', filetypes=[('CSV', '*.csv')])
        if path:
            try:
                with open(path, 'w', newline='', encoding='utf-8-sig') as f:
                    writer = csv.writer(f); writer.writerow(['Host', 'Port', 'State', 'Service', 'Review priority', 'Version', 'Evidence']); writer.writerows(self._scan_rows)
                self._set_status('Scan results exported.')
            except OSError as exc: self._set_status(str(exc))

    def _build_topology_ui(self, parent):
        self._heading(parent, 'Devices', 'Discover hosts and review changes against a saved network baseline')
        row = ttk.Frame(parent); row.pack(fill='x', pady=(0, 12))
        self.device_target = ttk.Entry(row, width=22); self.device_target.pack(side='left')
        self.device_start = ttk.Button(row, text='Start discovery', command=self._start_devices, style='Accent.TButton'); self.device_start.pack(side='left', padx=8)
        ttk.Button(row, text='Stop', command=self._stop_devices).pack(side='left')
        ttk.Button(row, text='Save baseline', command=self._save_device_baseline).pack(side='left', padx=8)
        ttk.Button(row, text='Alert log', command=self._device_alert_log).pack(side='left')
        self.device_state = ttk.Label(parent, text='Choose a local subnet, then start discovery. Maximum 4,096 addresses.', style='Muted.TLabel'); self.device_state.pack(fill='x', pady=(0, 12))
        notebook = ttk.Notebook(parent); notebook.pack(fill='both', expand=True)
        table, graph = ttk.Frame(notebook, padding=8), ttk.Frame(notebook, padding=8)
        notebook.add(table, text='Device list'); notebook.add(graph, text='Network map')
        self.device_tree = self._tree(table, ('Address', 'Name', 'MAC', 'Vendor estimate', 'OS estimate', 'Review', 'Presence', 'Evidence', 'Last seen'), (115, 145, 150, 120, 115, 125, 130, 220, 165))
        actions = ttk.Frame(table); actions.pack(fill='x', pady=(12, 0))
        ttk.Button(actions, text='Ping selected', command=self._ping_device).pack(side='left')
        ttk.Button(actions, text='Scan selected', command=self._scan_device).pack(side='left', padx=8)
        ttk.Button(actions, text='Copy selected', command=self._copy_device).pack(side='left')
        ttk.Label(graph, text='Inferred gateway relationships · Not a physical wiring map', style='Muted.TLabel').pack(anchor='w', pady=(0, 8))
        self.device_fig = self.device_canvas = None
        if mpl_figure and FigureCanvasTkAgg and nx:
            self.device_fig = mpl_figure.Figure(facecolor=PANEL)
            self.device_ax = self.device_fig.add_subplot(111); self.device_ax.set_facecolor(PANEL); self.device_ax.axis('off')
            self.device_canvas = FigureCanvasTkAgg(self.device_fig, graph); self.device_canvas.get_tk_widget().pack(fill='both', expand=True)
        else: ttk.Label(graph, text='Install matplotlib and networkx to enable the optional map.').pack(pady=20)

    def _start_devices(self):
        if self.device_engine and self.device_engine.is_alive():
            if self.device_engine._stop_evt.is_set(): self._set_status('Discovery is still stopping.'); return
            self.device_engine.refresh_now(); self.device_state.config(text='Refresh requested…'); return
        try:
            network = ipaddress.IPv4Network(self.device_target.get().strip(), strict=False)
            if network.num_addresses > 4096: raise ValueError('Use a subnet containing at most 4,096 addresses.')
        except ValueError as exc: self._set_status(str(exc)); return
        self.baseline_file = DATA_DIR / ('baseline_' + str(network).replace('/', '_') + '.json')
        try: self.baseline = json.loads(self.baseline_file.read_text()) if self.baseline_file.exists() else {}
        except (OSError, ValueError): self.baseline = {}
        self._alerted_ips.clear()
        while not self.device_queue.empty(): self.device_queue.get_nowait()
        gateway = self.adapter_snapshot.get('Gateway')
        self.device_engine = TopoEngine(str(network), gateway, self.baseline, interval=30, out_q=self.device_queue,
                                        source_ip=self.adapter_snapshot.get('IPv4'),
                                        source_mask=self.adapter_snapshot.get('Mask'),
                                        source_mac=self.adapter_snapshot.get('MAC'))
        self.device_engine.start(); self.device_start.config(text='Refresh now'); self.device_target.config(state='disabled')
        self.device_state.config(text=f'Discovering {network}… Updates every 30 seconds after each sweep.')

    def _stop_devices(self):
        if self.device_engine:
            self.device_engine.stop(); self.device_state.config(text='Stopping discovery…'); self.after(200, self._devices_stopped)

    def _devices_stopped(self):
        if self.device_engine and self.device_engine.is_alive(): self.after(200, self._devices_stopped); return
        self.device_engine = None; self.device_start.config(text='Start discovery'); self.device_target.config(state='normal')
        self.device_state.config(text='Discovery stopped. Last results retained.')

    def _apply_devices(self, payload):
        self.device_nodes = payload.get('nodes', [])
        selected = self.device_tree.selection()
        self.device_tree.delete(*self.device_tree.get_children())
        for n in self.device_nodes:
            self.device_tree.insert('', 'end', iid=n['ip'], values=(n['ip'], n.get('name') or 'Unnamed', n.get('mac'), n.get('vendor'), n.get('os') or 'Unknown', n.get('status'), n.get('presence'), n.get('evidence'), n.get('last_seen')))
            if n['status'] in ('Newly observed', 'Address changed') and n['ip'] not in self._alerted_ips:
                with (DATA_DIR / 'security_alerts.log').open('a', encoding='utf-8') as f: f.write(f"{datetime.now().isoformat()} {n['ip']} {n['status']} {n.get('mac')}\n")
        self._alerted_ips = {n['ip'] for n in self.device_nodes if n['status'] in ('Newly observed', 'Address changed')}
        if selected and self.device_tree.exists(selected[0]): self.device_tree.selection_set(selected[0])
        self.device_state.config(text=f"{len(self.device_nodes)} observations · {len(self._alerted_ips)} changes to review · Updated {time.strftime('%H:%M:%S')} · {payload.get('discovery_progress', '')} · {payload.get('discovery_notice', '')}")
        if self.device_canvas:
            graph = nx.Graph(); gateway = payload.get('gateway')
            if gateway: graph.add_node(gateway)
            for n in self.device_nodes:
                graph.add_node(n['ip'])
                if gateway and gateway != n['ip']: graph.add_edge(gateway, n['ip'])
            self.device_ax.clear(); self.device_ax.axis('off')
            if len(graph) <= 100 and len(graph):
                positions = nx.spring_layout(graph, seed=42)
                nx.draw_networkx(graph, positions, ax=self.device_ax, node_color='#365f93', edge_color=LINE,
                                 font_color=TEXT, font_size=9, node_size=650, labels={ip:ip for ip in graph})
            elif len(graph) > 100: self.device_ax.text(.5, .5, 'Use the device list for networks with more than 100 hosts.', ha='center', color=TEXT)
            self.device_fig.tight_layout(); self.device_canvas.draw_idle()

    def _save_device_baseline(self):
        if not self.device_nodes or not self.baseline_file: self._set_status('Run discovery before saving a baseline.'); return
        if not messagebox.askyesno('Replace baseline', 'Use the currently responding devices as the baseline for this subnet?', parent=self): return
        self.baseline = {n['ip']: n.get('mac', 'Unknown') for n in self.device_nodes if n.get('presence') == 'Responding'}
        try:
            self.baseline_file.write_text(json.dumps(self.baseline, indent=2))
            if self.device_engine: self.device_engine.update_baseline(self.baseline); self.device_engine.refresh_now()
            self._set_status('Baseline saved for this subnet.')
        except OSError as exc: self._set_status(str(exc))

    def _device_alert_log(self):
        path = DATA_DIR / 'security_alerts.log'
        HelpWindow(self, title='Device observation log', text=path.read_text(encoding='utf-8') if path.exists() else 'No changes logged yet.')

    def _selected_device(self):
        ids = self.device_tree.selection()
        if not ids: self._set_status('Select a device first.'); return None
        return ids[0]

    def _ping_device(self):
        ip = self._selected_device()
        if ip:
            if self.ping_pane._thread and self.ping_pane._thread.is_alive(): self._set_status('Stop the current ping session before choosing a new target.'); return
            self.ping_pane._target_var.set(ip); self._show_page('Diagnostics'); self.diag_notebook.select(self.ping_pane)

    def _scan_device(self):
        ip = self._selected_device()
        if ip: self.v_target.delete(0, 'end'); self.v_target.insert(0, ip); self._show_page('Security scans')

    def _copy_device(self):
        ip = self._selected_device()
        if ip: self._copy(' | '.join(map(str, self.device_tree.item(ip, 'values'))))

    def _build_http_ui(self, parent):
        self._heading(parent, 'File sharing', 'Share a selected folder over HTTP')
        config = ttk.Frame(parent); config.pack(fill='x')
        ttk.Label(config, text='Shared folder').pack(anchor='w')
        folder = ttk.Frame(config); folder.pack(fill='x', pady=(6, 12))
        self.http_path_var = tk.StringVar(value='Choose a folder to share')
        ttk.Entry(folder, textvariable=self.http_path_var, state='readonly').pack(side='left', fill='x', expand=True)
        self.folder_button = ttk.Button(folder, text='Choose folder', command=self._select_http_folder); self.folder_button.pack(side='left', padx=(10, 0))
        row = ttk.Frame(config); row.pack(fill='x')
        ttk.Label(row, text='Port').pack(side='left')
        self.http_port_var = tk.StringVar(value='8000')
        self.port_entry = ttk.Entry(row, textvariable=self.http_port_var, width=8); self.port_entry.pack(side='left', padx=10)
        self.btn_http_start = ttk.Button(row, text='Start sharing', command=self._start_http_server, style='Accent.TButton'); self.btn_http_start.pack(side='left', padx=8)
        self.btn_http_stop = ttk.Button(row, text='Stop', command=self._stop_http_server, state='disabled'); self.btn_http_stop.pack(side='left')
        self.http_state = ttk.Label(row, text='Stopped', foreground=MUTED); self.http_state.pack(side='right')
        ttk.Label(config, text='Access: all local interfaces · No sign-in · Unencrypted HTTP', style='Muted.TLabel').pack(anchor='w', pady=12)
        self.http_url = tk.StringVar(value='Address appears after the server starts')
        link = ttk.Frame(parent); link.pack(fill='x', pady=(0, 12))
        ttk.Entry(link, textvariable=self.http_url, state='readonly').pack(side='left', fill='x', expand=True)
        ttk.Button(link, text='Copy address', command=lambda: self._copy(self.http_url.get()) if self.http_state.cget('text') == 'Running' else self._set_status('Start sharing to obtain an address.')).pack(side='left', padx=(10, 0))
        self.http_log_area = scrolledtext.ScrolledText(parent, bg=PANEL, fg=TEXT, font=('Consolas', 10), state='disabled', relief='flat', wrap='word')
        self.http_log_area.pack(fill='both', expand=True)

    def _log_http_msg(self, message):
        def append():
            self.http_log_area.config(state='normal'); self.http_log_area.insert('end', message); self.http_log_area.see('end')
            if int(self.http_log_area.index('end-1c').split('.')[0]) > 3000: self.http_log_area.delete('1.0', '1000.0')
            self.http_log_area.config(state='disabled')
        self._post(append)

    def _start_http_server(self):
        if self.http_thread and self.http_thread.is_alive(): return
        try:
            port = int(self.http_port_var.get())
            if not 1 <= port <= 65535: raise ValueError('Port must be between 1 and 65535.')
            if not self.server_dir or not os.path.isdir(self.server_dir): raise ValueError('Choose an existing folder first.')
        except ValueError as exc: self._set_status(str(exc)); return
        self.http_state.config(text='Starting…'); self.btn_http_start.config(state='disabled'); self.folder_button.config(state='disabled'); self.port_entry.config(state='disabled')
        server = SharingServer(port, self.server_dir, lambda state, error: self._post(self._server_event, server, state, error), self._log_http_msg)
        self.http_thread = server; server.start()

    def _server_event(self, server, state, error):
        if server is not self.http_thread: return
        self.http_state.config(text=state, foreground=GOOD if state == 'Running' else BAD if state == 'Failed' else MUTED)
        active = state == 'Running'
        self.btn_http_start.config(state='disabled' if active else 'normal'); self.btn_http_stop.config(state='normal' if active else 'disabled')
        self.folder_button.config(state='disabled' if active else 'normal'); self.port_entry.config(state='disabled' if active else 'normal')
        if active:
            ip = self.adapter_snapshot.get('IPv4') or '127.0.0.1'; self.http_url.set(f'http://{ip}:{server.port}')
        else: self.http_url.set('Server is not running')
        self._log_http_msg(f'{time.strftime("%H:%M:%S")} {state}: {error or server.directory}\n')
        if error: self._set_status('Sharing failed: ' + error)

    def _stop_http_server(self):
        if self.http_thread:
            self.http_thread.stop(); self.http_state.config(text='Stopping…'); self.btn_http_stop.config(state='disabled')

    def _build_monitor_ui(self, parent):
        self._heading(parent, 'Diagnostics', 'Measure gateway reachability, interface traffic and individual targets')
        self.diag_notebook = ttk.Notebook(parent); self.diag_notebook.pack(fill='both', expand=True)
        monitor = ttk.Frame(self.diag_notebook, padding=12)
        self.ping_pane = PingPane(self.diag_notebook)
        logs = ttk.Frame(self.diag_notebook, padding=18)
        self.diag_notebook.add(monitor, text='Live monitor'); self.diag_notebook.add(self.ping_pane, text='Ping'); self.diag_notebook.add(logs, text='Logging')
        ctrl = ttk.Frame(monitor); ctrl.pack(fill='x', pady=(0, 14))
        self.btn_mon_start = ttk.Button(ctrl, text='Start monitor', command=self._start_monitor, style='Accent.TButton'); self.btn_mon_start.pack(side='left')
        self.btn_mon_stop = ttk.Button(ctrl, text='Stop', command=self._stop_monitor, state='disabled'); self.btn_mon_stop.pack(side='left', padx=8)
        ttk.Label(ctrl, text='Interval (s)').pack(side='left', padx=(10, 0))
        self.mon_interval_var = tk.StringVar(value='1')
        self.interval_entry = ttk.Entry(ctrl, textvariable=self.mon_interval_var, width=5); self.interval_entry.pack(side='left', padx=8)
        self.mon_status_lbl = ttk.Label(ctrl, text='Idle', style='Muted.TLabel'); self.mon_status_lbl.pack(side='right')
        metrics = ttk.Frame(monitor); metrics.pack(fill='x', pady=(0, 12))
        for index, (name, attr) in enumerate([('Gateway latency', '_mon_lbl_lat'), ('Variation (last 10 replies)', '_mon_lbl_jit'), ('Loss (last 20 probes)', '_mon_lbl_loss')]):
            tile = ttk.Frame(metrics, padding=12, style='Panel.TFrame'); tile.grid(row=0, column=index, sticky='nsew', padx=(0, 8))
            metrics.columnconfigure(index, weight=1)
            tk.Label(tile, text=name, bg=PANEL, fg=MUTED, anchor='w', font=('Segoe UI', 9)).pack(fill='x')
            label = tk.Label(tile, text='—', bg=PANEL, fg=TEXT, anchor='w', font=('Segoe UI', 20, 'bold')); label.pack(fill='x', pady=(5, 0)); setattr(self, attr, label)
        self.mon_context = tk.StringVar(value='No measurements yet. Throughput is adapter traffic, not an Internet speed test.')
        ttk.Label(monitor, textvariable=self.mon_context, style='Muted.TLabel', wraplength=720).pack(fill='x', pady=(0, 8))
        self._mon_fig = self._mon_canvas = self._mon_axes = None
        if mpl_figure and FigureCanvasTkAgg:
            self._mon_fig = mpl_figure.Figure(facecolor=BG, figsize=(7, 4))
            ax_tp, ax_lat = self._mon_fig.subplots(2, 1)
            for ax, ylabel in ((ax_tp, 'Mbps'), (ax_lat, 'ms')):
                ax.set_facecolor(PANEL); ax.tick_params(colors=MUTED, labelsize=9)
                ax.set_ylabel(ylabel, color=MUTED); ax.grid(color=LINE, alpha=.5)
                for spine in ax.spines.values(): spine.set_color(LINE)
            self._mon_line_dl, = ax_tp.plot([], [], color=ACCENT, label='Received')
            self._mon_line_ul, = ax_tp.plot([], [], color=WARN, label='Sent')
            ax_tp.legend(facecolor=PANEL, labelcolor=TEXT, edgecolor=LINE, loc='upper right', fontsize=9)
            self._mon_line_lat, = ax_lat.plot([], [], color=GOOD)
            ax_lat.set_xlabel('Seconds from first visible sample', color=MUTED)
            self._mon_axes = [ax_tp, ax_lat]
            self._mon_fig.tight_layout(pad=1.3)
            self._mon_canvas = FigureCanvasTkAgg(self._mon_fig, monitor); self._mon_canvas.get_tk_widget().pack(fill='both', expand=True)
        else: ttk.Label(monitor, text='Install matplotlib to enable charts. Numeric measurements remain available.').pack(pady=20)
        ttk.Label(logs, text='Signal and gateway latency', style='Heading.TLabel').pack(anchor='w')
        ttk.Label(logs, text=f'CSV files are saved in:\n{DATA_DIR}\n\nRecords include timestamp, interface, SSID, signal percentage and gateway latency.', wraplength=650, style='Muted.TLabel').pack(anchor='w', pady=16)
        self.btn_log = ttk.Button(logs, text='Start logging', command=self._toggle_logging, style='Accent.TButton'); self.btn_log.pack(anchor='w')
        self.lbl_latency = ttk.Label(logs, text='Not recording'); self.lbl_latency.pack(anchor='w', pady=16)
        ttk.Button(logs, text='Open logs folder', command=lambda: os.startfile(str(DATA_DIR))).pack(anchor='w')

    def _start_monitor(self):
        if self._monitor_engine and self._monitor_engine.is_alive(): return
        try:
            interval = int(self.mon_interval_var.get())
            if not 1 <= interval <= 60: raise ValueError()
        except ValueError: self._set_status('Enter a monitor interval from 1 to 60 seconds.'); return
        for values in (self._graph_times, self._graph_dl, self._graph_ul, self._graph_lat): values.clear()
        self._monitor_identity = None
        while not self.monitor_queue.empty(): self.monitor_queue.get_nowait()
        self._monitor_engine = MonitorEngine(interval, self.monitor_queue); self._monitor_engine.start()
        self.btn_mon_start.config(state='disabled'); self.btn_mon_stop.config(state='normal'); self.interval_entry.config(state='disabled'); self.mon_status_lbl.config(text='Running')

    def _stop_monitor(self):
        if self._monitor_engine:
            self._monitor_engine.stop(); self.btn_mon_stop.config(state='disabled'); self.mon_status_lbl.config(text='Stopping…'); self.after(100, self._monitor_stopped)

    def _monitor_stopped(self):
        if self._monitor_engine and self._monitor_engine.is_alive(): self.after(100, self._monitor_stopped); return
        self._monitor_engine = None; self.btn_mon_start.config(state='normal'); self.interval_entry.config(state='normal'); self.mon_status_lbl.config(text='Stopped')

    def _apply_monitor_payload(self, payload):
        lat, jitter, loss = payload.get('latency'), payload.get('jitter'), payload.get('loss_pct')
        dl, ul = payload.get('dl_mbps'), payload.get('ul_mbps')
        self._mon_lbl_lat.config(text=f'{lat} ms' if lat is not None else 'No reply', fg=TEXT if lat is not None else WARN)
        self._mon_lbl_jit.config(text=f'{jitter:.1f} ms' if jitter is not None else '—')
        self._mon_lbl_loss.config(text=f'{loss:.1f}%' if loss is not None else '—', fg=WARN if loss else TEXT)
        rate = lambda x: 'Unavailable' if x is None else f'{x:.2f} Mbps'
        self.mon_context.set(f"{payload.get('alias', '—')} · Gateway {payload.get('gateway', '—')} · ↓ {rate(dl)}  ↑ {rate(ul)} · {time.strftime('%H:%M:%S')}")
        identity = (payload.get('alias'), payload.get('gateway'))
        if getattr(self, '_monitor_identity', None) != identity:
            for values in (self._graph_times, self._graph_dl, self._graph_ul, self._graph_lat): values.clear()
            self._monitor_identity = identity
        for values, value in ((self._graph_times, payload.get('timestamp', time.time())), (self._graph_dl, dl), (self._graph_ul, ul), (self._graph_lat, lat)):
            values.append(value if value is not None else float('nan'))
            del values[:-MONITOR_HISTORY_LEN]
        if self._mon_canvas:
            times = [t - self._graph_times[0] for t in self._graph_times]
            for line, values in ((self._mon_line_dl, self._graph_dl), (self._mon_line_ul, self._graph_ul), (self._mon_line_lat, self._graph_lat)): line.set_data(times, values)
            for ax in self._mon_axes:
                ax.relim(); ax.autoscale_view(); ax.set_xlim(0, max(10, times[-1])); ax.set_ylim(0, max(5, ax.get_ylim()[1]))
            self._mon_canvas.draw_idle()

    def _open_ping_window(self):
        self._show_page('Diagnostics'); self.diag_notebook.select(self.ping_pane)

    def _toggle_logging(self):
        if self.logging_active:
            self.logging_active = False; self.btn_log.config(text='Stopping…', state='disabled'); return
        self.logging_active = True; self.btn_log.config(text='Stop logging')
        filename = DATA_DIR / f'network_log_{datetime.now():%Y%m%d_%H%M%S}.csv'
        def work():
            try:
                with filename.open('w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f); writer.writerow(['Timestamp', 'Interface', 'SSID', 'Signal (%)', 'Latency (ms)'])
                    while self.logging_active and not self._shutting_down.is_set():
                        alias = get_active_interface_alias(); info = get_adapter_info(alias)
                        wlan = current_status() if alias == wifi_interface_alias() else {}
                        signal = re.search(r'\d+', wlan.get('Signal', ''))
                        latency = measure_latency(info['Gateway']) if info.get('Gateway') else None
                        writer.writerow([datetime.now().isoformat(), alias, wlan.get('SSID', ''), signal.group() if signal else '', latency if latency is not None else 'Unavailable']); f.flush()
                        self._post(self.lbl_latency.config, text=f'Last gateway latency: {latency if latency is not None else "Unavailable"} · {filename.name}')
                        self._shutting_down.wait(2)
            finally:
                self.logging_active = False; self._post(self.btn_log.config, text='Start logging', state='normal')
        self._job(work)

    def _on_app_close(self):
        if self._shutting_down.is_set(): return
        if self.firewall_page.has_pending_work() and messagebox.askyesno(
                'Firewall change in progress',
                'A Windows Firewall change is still being applied.\n\n'
                'Closing now does not cancel it, but Netversity will not be able to verify the result. '
                'Wait for it to finish?', default='yes', parent=self):
            return
        self.firewall_page.close()
        self.audit_page.close()
        self._shutting_down.set(); self.auto_scan.set(False); self.logging_active = False
        self.ping_pane._stop_evt.set()
        for engine in (self._monitor_engine, self.device_engine, self.http_thread, self._scan_session):
            if engine:
                try: engine.stop()
                except Exception: pass
        self._set_status('Closing background tools…')
        self.after(300, self.destroy)


if __name__ == '__main__':
    if sys.platform != 'win32':
        raise SystemExit('Netversity requires Windows.')
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    app = WiFiGUI()
    app.mainloop()
