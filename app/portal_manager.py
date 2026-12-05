#!/usr/bin/env python3
"""
Portal High Bitrate
容器守护进程与 Web 控制台服务
"""

from __future__ import annotations

import collections
import datetime
import errno
import fcntl
import http.server
import ipaddress
import json
import os
import pathlib
import queue
import re
import select
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional, Set, Tuple

from sony_oui import normalize_mac

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def _load_plugin_version() -> str:
    candidates = [
        pathlib.Path(__file__).resolve().parent.parent / "VERSION",
        pathlib.Path("/opt/syspulse-portal/VERSION"),
    ]
    for path in candidates:
        try:
            raw = path.read_text(encoding="utf-8").strip()
            if _SEMVER_RE.match(raw):
                return raw
        except OSError:
            continue
    env_ver = os.environ.get("APP_VERSION", "").strip()
    if _SEMVER_RE.match(env_ver):
        return env_ver
    return "0.0.0"


PLUGIN_VERSION = _load_plugin_version()

DATA_DIR = pathlib.Path(os.environ.get("PORTAL_DATA_DIR", "/data"))
LOG_DIR = DATA_DIR / "logs"
CONFIG_PATH = DATA_DIR / "config.json"
LOG_FILE_PATH = LOG_DIR / "psportal.log"
ENGINE_BIN = os.environ.get("PORTAL_ENGINE_BIN", "/usr/local/bin/portal_engine")
STATIC_DIR = pathlib.Path(__file__).resolve().parent / "static"

SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B
SIOCGIFHWADDR = 0x8927
SO_BINDTODEVICE = 25

VIRTUAL_IFACE_PREFIXES = (
    "lo", "docker", "veth", "virbr", "cni", "flannel", "cali",
    "tun", "tap", "utun", "wg", "tailscale", "zt", "ppp", "ipsec",
    "sit", "ip6tnl", "gre", "erspan", "dummy", "Meta", "singbox",
)
DOCKER_BRIDGE_RE = re.compile(r"^br-[0-9a-f]{12}$")


def is_valid_unicast_ipv4(ip_str: str) -> bool:
    if not ip_str:
        return False
    try:
        ip = ipaddress.IPv4Address(ip_str.strip())
    except ValueError:
        return False
    if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local:
        return False
    first = int(ip) >> 24
    return 0 < first < 224 and first != 127


def is_candidate_lan_iface(name: str) -> bool:
    if not name or DOCKER_BRIDGE_RE.match(name):
        return False
    for p in VIRTUAL_IFACE_PREFIXES:
        if name == p or name.startswith(p):
            return False
    return True


def classify_iface_label(name: str) -> str:
    if name == "br-lan" or name.startswith("br"):
        return "局域网网桥"
    if name.startswith("ovs_"):
        return "虚拟交换网口"
    if name.startswith("bond"):
        return "聚合网口"
    if name.startswith(("wl", "wlan", "ath", "ra")):
        return "无线局域网"
    return "以太网"


def _ioctl_ipv4(sock_fd: int, req: int, ifname: str) -> str:
    ifreq = struct.pack("256s", ifname.encode("utf-8")[:15])
    res = fcntl.ioctl(sock_fd, req, ifreq)
    return socket.inet_ntoa(res[20:24])


def _ioctl_mac(sock_fd: int, ifname: str) -> str:
    ifreq = struct.pack("256s", ifname.encode("utf-8")[:15])
    res = fcntl.ioctl(sock_fd, SIOCGIFHWADDR, ifreq)
    raw = res[18:24]
    return ":".join(f"{b:02x}" for b in raw)


def detect_default_gateway_and_iface() -> Tuple[str, str]:
    route_file = pathlib.Path("/proc/net/route")
    if not route_file.exists():
        return "", ""
    best_metric = 10**9
    best_gw = ""
    best_iface = ""
    try:
        lines = route_file.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]
        for line in lines:
            cols = line.split()
            if len(cols) < 8:
                continue
            iface, dest_hex, gw_hex, flags_hex, _, _, metric_s, mask_hex = cols[:8]
            flags = int(flags_hex, 16)
            if (flags & 0x1) == 0:
                continue
            if int(dest_hex, 16) == 0 and int(mask_hex, 16) == 0:
                metric = int(metric_s)
                if metric < best_metric and is_candidate_lan_iface(iface):
                    best_metric = metric
                    best_iface = iface
                    gw_int = int(gw_hex, 16)
                    best_gw = socket.inet_ntoa(struct.pack("<I", gw_int)) if gw_int else ""
    except Exception:
        pass
    return best_gw, best_iface


def discover_active_interfaces() -> Tuple[List[Dict[str, Any]], str]:
    default_gw, default_iface = detect_default_gateway_and_iface()
    net_dir = pathlib.Path("/sys/class/net")
    names = sorted(p.name for p in net_dir.iterdir()) if net_dir.exists() else []

    results: List[Dict[str, Any]] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for name in names:
            if not is_candidate_lan_iface(name):
                continue
            oper_file = net_dir / name / "operstate"
            if oper_file.exists():
                oper = oper_file.read_text(encoding="utf-8", errors="ignore").strip().lower()
                if oper == "down":
                    continue
            try:
                ip_str = _ioctl_ipv4(sock.fileno(), SIOCGIFADDR, name)
                mask_str = _ioctl_ipv4(sock.fileno(), SIOCGIFNETMASK, name)
            except OSError:
                continue
            if not is_valid_unicast_ipv4(ip_str):
                continue
            mac_str = ""
            try:
                mac_str = normalize_mac(_ioctl_mac(sock.fileno(), name))
            except OSError:
                pass
            net_obj = ipaddress.IPv4Network(f"{ip_str}/{mask_str}", strict=False)
            results.append({
                "name": name,
                "ip": ip_str,
                "netmask": mask_str,
                "cidr": f"{ip_str}/{net_obj.prefixlen}",
                "subnet": str(net_obj),
                "broadcast": str(net_obj.broadcast_address),
                "mac": mac_str,
                "label": classify_iface_label(name),
                "isDefault": name == default_iface,
                "gateway": default_gw if name == default_iface else "",
            })
    finally:
        sock.close()

    results.sort(key=lambda x: (0 if x["isDefault"] else 1, 0 if x["label"] != "无线局域网" else 1, x["name"]))
    chosen_default = default_iface if any(r["name"] == default_iface for r in results) else (results[0]["name"] if results else "eth0")
    return results, chosen_default


def read_proc_arp(target_iface: str = "", exclude_ips: Set[str] = frozenset()) -> Dict[str, Dict[str, str]]:
    arp_path = pathlib.Path("/proc/net/arp")
    entries: Dict[str, Dict[str, str]] = {}
    if not arp_path.exists():
        return entries
    try:
        for line in arp_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
            cols = line.split()
            if len(cols) < 6:
                continue
            ip_s, _, flags_s, mac_s, _, dev_s = cols[:6]
            if not is_valid_unicast_ipv4(ip_s) or ip_s in exclude_ips:
                continue
            try:
                if (int(flags_s, 0) & 0x2) == 0:
                    continue
            except ValueError:
                continue
            norm = normalize_mac(mac_s)
            if not norm or norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
                continue
            if not is_candidate_lan_iface(dev_s):
                continue
            if ip_s in entries and entries[ip_s]["interface"] == target_iface and dev_s != target_iface:
                continue
            entries[ip_s] = {"ip": ip_s, "mac": norm, "interface": dev_s}
    except Exception:
        pass
    return entries


def resolve_gateway_mac(gw_ip: str, iface: str) -> str:
    if not gw_ip:
        return ""
    arp = read_proc_arp(target_iface=iface)
    if gw_ip in arp:
        return arp[gw_ip]["mac"]
    return ""


def bind_socket_to_iface(sock: socket.socket, iface: str) -> None:
    if not iface:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode("utf-8") + b"\x00")
    except OSError:
        pass


def probe_playstation_ddp(
    target_ips: List[str],
    broadcast_ips: List[str],
    iface: str,
    timeout_sec: float = 0.60,
    iface_ip: str = "",
) -> Dict[str, Dict[str, Any]]:
    found: Dict[str, Dict[str, Any]] = {}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if iface_ip:
            try:
                sock.bind((iface_ip, 0))
            except OSError:
                bind_socket_to_iface(sock, iface)
        else:
            bind_socket_to_iface(sock, iface)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setblocking(False)
        payload = b"SRCH * HTTP/1.1\ndevice-discovery-protocol-version:00030010\n"
        targets = list(dict.fromkeys([ip for ip in (target_ips + broadcast_ips) if ip]))

        def send_burst() -> None:
            for ip in targets:
                try:
                    sock.sendto(payload, (ip, 9302))
                except OSError:
                    pass

        send_burst()
        t0 = time.monotonic()
        deadline = t0 + max(0.1, timeout_sec)
        retried = timeout_sec < 0.40

        while True:
            now = time.monotonic()
            if now >= deadline:
                break
            if not retried and (now - t0) >= 0.18:
                retried = True
                send_burst()
            rlist, _, _ = select.select([sock], [], [], min(0.05, max(0.005, deadline - now)))
            if not rlist:
                continue
            try:
                data, addr = sock.recvfrom(2048)
            except OSError:
                continue
            sender_ip = addr[0]
            text = data.decode("utf-8", errors="ignore")
            lines = text.splitlines()
            if not lines:
                continue
            is_standby = "620" in lines[0]
            host_type = ""
            host_name = ""
            sys_ver = ""
            model_val = ""
            ddp_ver = ""
            for ln in lines[1:]:
                if ":" not in ln:
                    continue
                k, v = ln.split(":", 1)
                kl = k.strip().lower()
                vs = v.strip()
                if kl == "host-type":
                    host_type = vs
                elif kl == "host-name":
                    host_name = vs
                elif kl == "system-version":
                    sys_ver = vs
                elif kl == "model":
                    model_val = vs
                elif kl == "device-discovery-protocol-version":
                    ddp_ver = vs
            if host_type:
                found[sender_ip] = {
                    "ip": sender_ip,
                    "hostType": host_type,
                    "hostName": host_name,
                    "systemVersion": sys_ver,
                    "model": model_val,
                    "ddpVersion": ddp_ver,
                    "isStandby": is_standby,
                }
    finally:
        sock.close()
    return found


def probe_udp_batch(ips: List[str], ports: List[int], iface: str) -> None:
    if not ips or not ports:
        return
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        bind_socket_to_iface(sock, iface)
        sock.setblocking(False)
        for idx, ip in enumerate(ips):
            for p in ports:
                try:
                    sock.sendto(b"\x00", (ip, p))
                except OSError:
                    pass
            if (idx + 1) % 32 == 0:
                time.sleep(0.006)
    finally:
        sock.close()


def probe_tcp_open_set(ips: List[str], port: int, iface: str, timeout_sec: float = 0.20) -> Set[str]:
    open_ips: Set[str] = set()
    if not ips:
        return open_ips
    pending: List[Tuple[str, socket.socket]] = []
    for ip in ips:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            bind_socket_to_iface(s, iface)
            s.setblocking(False)
            err = s.connect_ex((ip, port))
            if err == 0:
                open_ips.add(ip)
                s.close()
            elif err in (errno.EINPROGRESS, errno.EALREADY, errno.EWOULDBLOCK):
                pending.append((ip, s))
            else:
                s.close()
        except OSError:
            s.close()
    deadline = time.monotonic() + timeout_sec
    while pending and time.monotonic() < deadline:
        socks = [item[1] for item in pending]
        _, wlist, elist = select.select([], socks, socks, min(0.05, max(0.005, deadline - time.monotonic())))
        ready_set = set(wlist) | set(elist)
        if not ready_set:
            continue
        still_waiting: List[Tuple[str, socket.socket]] = []
        for ip, s in pending:
            if s not in ready_set:
                still_waiting.append((ip, s))
                continue
            try:
                so_err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if so_err == 0:
                    open_ips.add(ip)
            except OSError:
                pass
            s.close()
        pending = still_waiting
    for _, s in pending:
        s.close()
    return open_ips


def normalize_relay_mode(val: Any) -> str:
    s = str(val or "").strip().lower()
    if s in ("compat", "compatibility", "nat"):
        return "compat"
    return "direct"


def strip_bitrate_num(val: Any) -> str:
    s = str(val or "100").strip().upper()
    if s.endswith("MBPS"):
        s = s[:-4].strip()
    elif s.endswith("M"):
        s = s[:-1].strip()
    return s or "100"


def render_log_message(
    key: str,
    params: Dict[str, Any],
    ts: str,
    lang: str = "zh",
    remaining: Optional[int] = None,
    settled: bool = True,
    outcome: str = "",
) -> str:
    if key == "raw":
        raw_txt = str(params.get("raw", ""))
        if raw_txt.startswith("[DEBUG"):
            return raw_txt
        return f"[{ts}] {raw_txt}" if ts else raw_txt

    en = lang == "en"
    rem = max(0, int(remaining)) if remaining is not None else 0
    ticking = (not settled) and (rem > 0)

    if key == "start":
        iface = params.get("iface", "eth0")
        mode = params.get("mode", "direct")
        br = strip_bitrate_num(params.get("bitrate", "100"))
        if en:
            m_lbl = "Compatibility Mode" if mode == "compat" else "Direct Mode"
            return f"[{ts}] [Start] NIC {iface} · {m_lbl} · Target {br} Mbps"
        m_lbl = "兼容模式" if mode == "compat" else "直连模式"
        return f"[{ts}] [启动] 网卡 {iface} · {m_lbl} · 目标码率 {br} Mbps"

    if key == "standby":
        return f"[{ts}] [Standby] Waiting for PS Portal to connect" if en else f"[{ts}] [待命] 等待 PS Portal 连接 PS5"

    if key == "device":
        label = params.get("label", "PS5")
        ip = params.get("ip", "")
        mac = params.get("mac", "")
        if en:
            return f"[{ts}] [Device] {label} detected ({ip} · {mac})"
        return f"[{ts}] [设备] 已识别 {label} ({ip} · {mac})"

    if key == "preflight":
        if ticking:
            return (
                f"[{ts}] [Connect] Checking PS5 status ({rem}s left)"
                if en else f"[{ts}] [连接] 正在确认 PS5 在线状态（剩余 {rem}s）"
            )
        return f"[{ts}] [Connect] Checking PS5 status" if en else f"[{ts}] [连接] 正在确认 PS5 在线状态"

    if key == "preflight_timeout":
        return (
            f"[{ts}] [Notice] PS5 did not respond, back to standby"
            if en else f"[{ts}] [提示] PS5 未响应在线检测，返回待命"
        )

    if key == "handshake":
        if ticking:
            return (
                f"[{ts}] [Handshake] Negotiating bitrate, connect on Portal ({rem}s left)"
                if en else f"[{ts}] [握手] 正在协商码率，请在 Portal 点击连接（剩余 {rem}s）"
            )
        if outcome == "enhanced":
            return (
                f"[{ts}] [Handshake] Connection detected, bitrate negotiated"
                if en else f"[{ts}] [握手] 已检测连接，完成码率协商"
            )
        return (
            f"[{ts}] [Handshake] Negotiating bitrate, connect on Portal"
            if en else f"[{ts}] [握手] 正在协商码率，请在 Portal 点击连接"
        )

    if key == "active":
        br = strip_bitrate_num(params.get("bitrate", "100"))
        mode = params.get("mode", "direct")
        if en:
            desc = "Compatibility relay" if mode == "compat" else "Direct video stream"
            return f"[{ts}] [Active] {br} Mbps active · {desc}"
        desc = "兼容模式转发中" if mode == "compat" else "画面直连传输中"
        return f"[{ts}] [生效] {br} Mbps 已生效 · {desc}"

    if key == "stream_ended":
        return f"[{ts}] [Auto] Stream ended, back to standby" if en else f"[{ts}] [自动] 串流已结束，返回待命"

    if key == "ps5_standby":
        return f"[{ts}] [Auto] PS5 in rest mode, back to standby" if en else f"[{ts}] [自动] PS5 已待机，返回待命"

    if key == "already_streaming":
        if ticking:
            return (
                f"[{ts}] [Notice] Existing stream detected, reconnect to apply ({rem}s left)"
                if en else f"[{ts}] [提示] 检测到已有串流，断开重连后生效（剩余 {rem}s）"
            )
        return (
            f"[{ts}] [Notice] Existing stream detected, reconnect to apply"
            if en else f"[{ts}] [提示] 检测到已有串流，断开重连后生效"
        )

    if key == "timeout":
        total = int(params.get("total", 20) or 20)
        if ticking:
            return (
                f"[{ts}] [Notice] Connection timed out (standby in {rem}s)"
                if en else f"[{ts}] [提示] 连接超时未完成协商（{total}s 后恢复待命，剩余 {rem}s）"
            )
        return f"[{ts}] [Notice] Connection timed out" if en else f"[{ts}] [提示] 连接超时未完成协商"

    if key == "cooldown_done":
        return (
            f"[{ts}] [Standby] Cooldown finished, waiting for PS Portal"
            if en else f"[{ts}] [待命] 冷却结束，等待 PS Portal 连接 PS5"
        )

    if key == "hint_no_data":
        return (
            f"[{ts}] [Notice] No data from Portal; check AP isolation or switch to Compatibility Mode"
            if en else f"[{ts}] [提示] 未收到 Portal 数据，请检查路由器 AP 隔离或切换为兼容模式"
        )

    if key == "hint_ipv6":
        return (
            f"[{ts}] [Notice] IPv6 stream detected; disable IPv6 on router or PS5"
            if en else f"[{ts}] [提示] 检测到 IPv6 串流，请在路由器或 PS5 中关闭 IPv6"
        )

    if key == "hint_firmware":
        return (
            f"[{ts}] [Notice] Firmware protocol changed; using direct stream"
            if en else f"[{ts}] [提示] 检测到固件协议变更，已按原版直连放行"
        )

    if key == "hint_vlan":
        return (
            f"[{ts}] [Notice] VLAN tag detected; keep devices and container on the same untagged LAN"
            if en else f"[{ts}] [提示] 检测到 VLAN 标签，请确保设备与容器处于同一网段"
        )

    if key == "compat_fallback":
        return (
            f"[{ts}] [Notice] Insufficient ports for Compatibility Mode; switched to Direct Mode"
            if en else f"[{ts}] [提示] 兼容模式可用端口不足，已切换为直连模式"
        )

    if key == "ip_changed":
        label = params.get("label", "PS5")
        ip = params.get("ip", "")
        old_ip = params.get("old_ip", "")
        if en:
            return f"[{ts}] [Auto] {label} IP updated to {ip} (was {old_ip})"
        return f"[{ts}] [自动] {label} IP 已更新为 {ip}（原 {old_ip}）"

    if key == "out_of_lan":
        iface = params.get("iface", "eth0")
        return (
            f"[{ts}] [Error] Device IP is not in NIC {iface} subnet"
            if en else f"[{ts}] [错误] 设备 IP 不在网卡 {iface} 网段内"
        )

    if key == "err_need_ips":
        return (
            f"[{ts}] [Notice] Enter valid PS5 and PS Portal IP addresses first"
            if en else f"[{ts}] [提示] 请先填写有效的 PS5 与 PS Portal IP 地址"
        )

    if key == "err_same_ip":
        ip = params.get("ip", "")
        return (
            f"[{ts}] [Error] PS5 IP and PS Portal IP cannot be identical ({ip})"
            if en else f"[{ts}] [错误] PS5 IP 与 PS Portal IP 不能相同 ({ip})"
        )

    if key == "err_mac_conflict":
        return (
            f"[{ts}] [Error] MAC address conflict detected; check configured IPs"
            if en else f"[{ts}] [错误] 检测到设备 MAC 冲突，请检查填写的 IP 地址"
        )

    if key == "err_perm":
        return (
            f"[{ts}] [Error] Missing network permissions; grant Privileged or NET_ADMIN / NET_RAW"
            if en else f"[{ts}] [错误] 缺少网络权限，请为容器开启 Privileged 或 NET_ADMIN / NET_RAW"
        )

    if key == "err_engine_exit":
        code = params.get("code", 1)
        return (
            f"[{ts}] [Error] Service exited unexpectedly (code {code})"
            if en else f"[{ts}] [错误] 后台服务异常退出 (代码 {code})"
        )

    if key == "stop":
        return f"[{ts}] [Stop] Service stopped" if en else f"[{ts}] [停止] 服务已停止"

    msg = str(params.get("msg", key))
    return f"[{ts}] {msg}"


class PortalController:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        LOG_DIR.mkdir(parents=True, exist_ok=True)

        self.config: Dict[str, Any] = {
            "interface": "auto",
            "targetBitrate": "100M",
            "relayMode": "direct",
            "autoWatchEnabled": False,
            "debugModeEnabled": False,
            "ps5IP": "",
            "portalIP": "",
            "ps5MAC": "",
            "portalMAC": "",
            "ps5Model": "",
            "homeGatewayMAC": "",
        }

        self.engine_state: str = "idle"
        self.listen_deadline: Optional[float] = None
        self.cooldown_deadline: Optional[float] = None
        self.enhancing_bitrate: str = ""
        self.last_error: str = ""
        self.ps5_standby: Optional[bool] = None
        self.is_resolving_mac: bool = False
        self.resolve_gen: int = 0
        self.active_interfaces: List[Dict[str, Any]] = []
        self.resolved_interface: str = "eth0"

        self.logs: collections.deque[Dict[str, Any]] = collections.deque(maxlen=1000)
        self.log_seq: int = 0
        self.sse_subscribers: List[queue.Queue] = []

        self.proc: Optional[subprocess.Popen] = None
        self.session_id: int = 0
        self.presence_stop_evt = threading.Event()
        self.shutting_down = False

        self._load_config_and_env()
        self.refresh_interfaces()

    def _load_config_and_env(self) -> None:
        if CONFIG_PATH.exists():
            try:
                saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                if isinstance(saved, dict):
                    for k in self.config:
                        if k in saved and saved[k] is not None:
                            self.config[k] = saved[k]
            except Exception:
                pass

        env_iface = os.environ.get("PORTAL_INTERFACE", "").strip()
        if env_iface:
            self.config["interface"] = env_iface

        env_bitrate = os.environ.get("TARGET_BITRATE", "").strip().upper()
        if env_bitrate in ("65", "65M", "65MBPS"):
            self.config["targetBitrate"] = "65M"
        elif env_bitrate in ("100", "100M", "100MBPS"):
            self.config["targetBitrate"] = "100M"
        elif env_bitrate in ("200", "200M", "200MBPS"):
            self.config["targetBitrate"] = "200M"

        self.config["relayMode"] = normalize_relay_mode(self.config.get("relayMode", "direct"))
        env_mode = os.environ.get("RELAY_MODE", "").strip()
        if env_mode:
            self.config["relayMode"] = normalize_relay_mode(env_mode)

        env_ps5 = os.environ.get("PS5_IP", "").strip()
        if is_valid_unicast_ipv4(env_ps5):
            if env_ps5 != self.config.get("ps5IP"):
                self.config["ps5MAC"] = ""
                self.config["ps5Model"] = ""
            self.config["ps5IP"] = env_ps5

        env_portal = os.environ.get("PORTAL_IP", "").strip()
        if is_valid_unicast_ipv4(env_portal):
            if env_portal != self.config.get("portalIP"):
                self.config["portalMAC"] = ""
            self.config["portalIP"] = env_portal

        env_ps5_mac = normalize_mac(os.environ.get("PS5_MAC", ""))
        if env_ps5_mac:
            self.config["ps5MAC"] = env_ps5_mac

        env_portal_mac = normalize_mac(os.environ.get("PORTAL_MAC", ""))
        if env_portal_mac:
            self.config["portalMAC"] = env_portal_mac

        env_auto = os.environ.get("AUTO_WATCH", "").strip().lower()
        if env_auto:
            self.config["autoWatchEnabled"] = env_auto in ("1", "true", "yes", "on")

        env_debug = os.environ.get("DEBUG_MODE", "").strip().lower()
        if env_debug:
            self.config["debugModeEnabled"] = env_debug in ("1", "true", "yes", "on")

        self.save_config()

    def save_config(self) -> None:
        with self.lock:
            tmp = CONFIG_PATH.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            tmp.replace(CONFIG_PATH)

    def refresh_interfaces(self) -> None:
        ifaces, default_name = discover_active_interfaces()
        with self.lock:
            self.active_interfaces = ifaces
            cfg_iface = self.config.get("interface", "auto")
            if cfg_iface != "auto" and any(i["name"] == cfg_iface for i in ifaces):
                self.resolved_interface = cfg_iface
                return

            ps5 = self.config.get("ps5IP", "").strip()
            portal = self.config.get("portalIP", "").strip()
            if is_valid_unicast_ipv4(ps5) and is_valid_unicast_ipv4(portal):
                p5_addr = ipaddress.IPv4Address(ps5)
                pt_addr = ipaddress.IPv4Address(portal)
                matching = [
                    i for i in ifaces
                    if p5_addr in ipaddress.IPv4Network(i["subnet"], strict=False)
                    and pt_addr in ipaddress.IPv4Network(i["subnet"], strict=False)
                ]
                if matching:
                    self.resolved_interface = matching[0]["name"]
                    return
            self.resolved_interface = default_name

    def _serialize_log_entry(self, item: Dict[str, Any], now_mono: Optional[float] = None) -> Dict[str, Any]:
        now_m = now_mono if now_mono is not None else time.monotonic()
        tinfo = item.get("_timer")
        rem: Optional[int] = None
        settled = True
        outcome = ""
        timer_payload: Optional[Dict[str, Any]] = None

        if tinfo is not None:
            settled = bool(tinfo.get("settled", False))
            outcome = str(tinfo.get("outcome", ""))
            deadline_m = float(tinfo.get("deadline_mono", 0.0))
            if not settled:
                rem = max(0, int(round(deadline_m - now_m)))
                if rem <= 0:
                    settled = True
                    tinfo["settled"] = True
            timer_payload = {
                "remaining": rem if not settled else 0,
                "settled": settled,
                "outcome": outcome,
            }

        key = item["key"]
        params = item["params"]
        ts = item["ts"]
        zh_txt = render_log_message(key, params, ts, "zh", rem, settled, outcome)
        en_txt = render_log_message(key, params, ts, "en", rem, settled, outcome)
        return {
            "seq": item["seq"],
            "ts": ts,
            "key": key,
            "params": params,
            "level": item["level"],
            "timer": timer_payload,
            "text": zh_txt,
            "textEn": en_txt,
        }

    def _settle_active_timers_locked(self, outcome: str = "") -> List[Dict[str, Any]]:
        now_m = time.monotonic()
        updated: List[Dict[str, Any]] = []
        for item in self.logs:
            tinfo = item.get("_timer")
            if tinfo and not tinfo.get("settled", False):
                tinfo["settled"] = True
                if outcome and not tinfo.get("outcome"):
                    tinfo["outcome"] = outcome
                updated.append(self._serialize_log_entry(item, now_m))
        return updated

    def append_event_log(
        self,
        key: str,
        params: Optional[Dict[str, Any]] = None,
        level: str = "info",
        countdown_sec: int = 0,
        settle_previous: bool = False,
        settle_outcome: str = "",
    ) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        now_m = time.monotonic()
        p = dict(params or {})
        settled_updates: List[Dict[str, Any]] = []

        with self.lock:
            if settle_previous:
                settled_updates = self._settle_active_timers_locked(settle_outcome)

            self.log_seq += 1
            tinfo: Optional[Dict[str, Any]] = None
            if countdown_sec > 0:
                p.setdefault("total", int(countdown_sec))
                tinfo = {
                    "deadline_mono": now_m + float(countdown_sec),
                    "settled": False,
                    "outcome": "",
                }

            raw_item: Dict[str, Any] = {
                "seq": self.log_seq,
                "ts": ts,
                "key": key,
                "params": p,
                "level": level,
                "_timer": tinfo,
            }
            self.logs.append(raw_item)
            wire_entry = self._serialize_log_entry(raw_item, now_m)

            try:
                if LOG_FILE_PATH.exists() and LOG_FILE_PATH.stat().st_size > 2 * 1024 * 1024:
                    bak = LOG_FILE_PATH.with_suffix(".log.old")
                    LOG_FILE_PATH.replace(bak)
                with LOG_FILE_PATH.open("a", encoding="utf-8") as fh:
                    fh.write(wire_entry["text"] + "\n")
            except Exception:
                pass

        for upd in settled_updates:
            self._broadcast_sse({"event": "log_update", "data": upd})
        self._broadcast_sse({"event": "log", "data": wire_entry})

    def settle_timers_and_broadcast(self, outcome: str = "") -> None:
        with self.lock:
            updates = self._settle_active_timers_locked(outcome)
        for upd in updates:
            self._broadcast_sse({"event": "log_update", "data": upd})

    def append_log(self, text: str) -> None:
        lvl = "dbg" if text.startswith("[DEBUG") else "info"
        if any(w in text for w in ("[错误]", "[失败]", "[异常]")):
            lvl = "err"
        elif any(w in text for w in ("[警告]", "[提示]")):
            lvl = "warn"
        elif any(w in text for w in ("[生效]", "[成功]", "[启动]", "[设备]")):
            lvl = "ok"
        ts = "" if text.startswith("[DEBUG") else datetime.datetime.now().strftime("%H:%M:%S")
        with self.lock:
            self.log_seq += 1
            raw_item = {
                "seq": self.log_seq,
                "ts": ts,
                "key": "raw",
                "params": {"raw": text},
                "level": lvl,
                "_timer": None,
            }
            self.logs.append(raw_item)
            wire_entry = self._serialize_log_entry(raw_item)
            try:
                if LOG_FILE_PATH.exists() and LOG_FILE_PATH.stat().st_size > 2 * 1024 * 1024:
                    bak = LOG_FILE_PATH.with_suffix(".log.old")
                    LOG_FILE_PATH.replace(bak)
                with LOG_FILE_PATH.open("a", encoding="utf-8") as fh:
                    fh.write(wire_entry["text"] + "\n")
            except Exception:
                pass
        self._broadcast_sse({"event": "log", "data": wire_entry})

    def export_logs_text(self, lang: str = "zh") -> bytes:
        use_en = lang == "en"
        with self.lock:
            now_m = time.monotonic()
            lines = [
                self._serialize_log_entry(item, now_m)["textEn" if use_en else "text"]
                for item in self.logs
            ]
        if lines:
            return ("\n".join(lines) + "\n").encode("utf-8")
        if not use_en and LOG_FILE_PATH.exists():
            return LOG_FILE_PATH.read_bytes()
        return b""

    def clear_logs(self) -> None:
        with self.lock:
            self.logs.clear()
        self._broadcast_sse({"event": "logs_cleared", "data": {}})

    def _broadcast_sse(self, msg: Dict[str, Any]) -> None:
        with self.lock:
            dead = []
            for q in self.sse_subscribers:
                try:
                    q.put_nowait(msg)
                except queue.Full:
                    dead.append(q)
            for q in dead:
                self.sse_subscribers.remove(q)

    def _set_state(self, state: str, **extra: Any) -> None:
        with self.lock:
            self.engine_state = state
            if "listen_seconds" in extra:
                sec = extra["listen_seconds"]
                self.listen_deadline = (time.monotonic() + sec) if sec else None
            elif state != "autoBursting":
                self.listen_deadline = None

            if "cooldown_seconds" in extra:
                csec = extra["cooldown_seconds"]
                self.cooldown_deadline = (time.monotonic() + csec) if csec else None

            if "bitrate_tag" in extra:
                self.enhancing_bitrate = extra["bitrate_tag"]
            if "error" in extra:
                self.last_error = extra["error"]
        self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

    def _badge_and_subtitle(self) -> Tuple[str, str]:
        now = time.monotonic()
        rem_listen = max(0, int(round(self.listen_deadline - now))) if self.listen_deadline else 0
        rem_cool = max(0, int(round(self.cooldown_deadline - now))) if self.cooldown_deadline else 0
        btag = self.config.get("targetBitrate", "100M")
        relay_mode = normalize_relay_mode(self.config.get("relayMode", "direct"))
        mode_label = "兼容模式" if relay_mode == "compat" else "直连模式"
        st = self.engine_state

        if st == "needsConfiguration":
            return "待配置", "请填写并保存 PS5 与 PS Portal 的 IP 地址"
        if st == "starting":
            return "启动中", f"网卡 {self.resolved_interface} · {mode_label} · 目标码率 {btag}"
        if st == "autoWatching":
            if rem_cool > 0:
                return f"冷却中 ({rem_cool}s)", f"{rem_cool} 秒后恢复唤醒检测"
            return "自动待命中", f"网卡 {self.resolved_interface} · {mode_label} · 目标码率 {btag}"
        if st == "autoBursting":
            return f"握手中 ({rem_listen}s)", f"等待连接协商 · {mode_label} · 目标码率 {btag}"
        if st == "enhancingActive":
            active_tag = self.enhancing_bitrate or btag
            flow_desc = "兼容模式转发中" if relay_mode == "compat" else "视频流直连"
            return f"已生效 · {active_tag}", f"当前码率 {active_tag} · {flow_desc}"
        if st == "alreadyStreamingHint":
            return "需重连", "检测到已有串流，断开重连后生效"
        if st == "suspendedOutOfLAN":
            return "网段不匹配", f"目标 IP 不在网卡 {self.resolved_interface} 网段内"
        if st == "stopping":
            return "停止中", "正在停止服务"
        if st == "error":
            return "异常", self.last_error or "请检查容器网络权限 (NET_ADMIN / NET_RAW)"
        return "未启动", f"网卡 {self.resolved_interface} · {mode_label} · 目标码率 {btag}"

    def get_status_snapshot(self) -> Dict[str, Any]:
        with self.lock:
            now = time.monotonic()
            rem_listen = max(0, int(round(self.listen_deadline - now))) if self.listen_deadline else None
            if rem_listen == 0:
                rem_listen = None
            rem_cool = max(0, int(round(self.cooldown_deadline - now))) if self.cooldown_deadline else None
            if rem_cool == 0:
                rem_cool = None
            badge, subtitle = self._badge_and_subtitle()
            running = self.proc is not None and self.proc.poll() is None
            ps5_label = self.config.get("ps5Model") or "PS5"
            return {
                "pluginVersion": PLUGIN_VERSION,
                "engineState": self.engine_state,
                "badgeText": badge,
                "subtitle": subtitle,
                "enhancingBitrate": self.enhancing_bitrate or self.config.get("targetBitrate", "100M"),
                "isRunning": running,
                "isResolving": self.is_resolving_mac,
                "listenRemainingSeconds": rem_listen,
                "cooldownRemainingSeconds": rem_cool,
                "resolvedInterface": self.resolved_interface,
                "activeInterfaces": self.active_interfaces,
                "config": dict(self.config),
                "configuredDevices": {
                    "ps5": {
                        "label": ps5_label,
                        "ip": self.config.get("ps5IP", ""),
                        "mac": self.config.get("ps5MAC", ""),
                        "isStandby": self.ps5_standby,
                    },
                    "portal": {
                        "label": "PS Portal",
                        "ip": self.config.get("portalIP", ""),
                        "mac": self.config.get("portalMAC", ""),
                    },
                },
                "lastError": self.last_error,
            }

    def resolve_configured_devices(self, sync_wait: float = 0.0) -> None:
        with self.lock:
            ps5_ip = self.config.get("ps5IP", "").strip()
            portal_ip = self.config.get("portalIP", "").strip()
            has_any = is_valid_unicast_ipv4(ps5_ip) or is_valid_unicast_ipv4(portal_ip)
            self.resolve_gen += 1
            gen = self.resolve_gen
            if not has_any:
                self.is_resolving_mac = False
                return
            self.is_resolving_mac = True
        self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

        def worker() -> None:
            dev_events: List[Dict[str, str]] = []
            try:
                self.refresh_interfaces()
                with self.lock:
                    if gen != self.resolve_gen:
                        return
                    iface = self.resolved_interface
                    iface_info = next((i for i in self.active_interfaces if i["name"] == iface), None)
                    iface_ip = iface_info["ip"] if iface_info else ""

                targets = [ip for ip in (ps5_ip, portal_ip) if is_valid_unicast_ipv4(ip)]
                if targets:
                    probe_udp_batch(targets, [9302, 5353], iface)
                if is_valid_unicast_ipv4(ps5_ip):
                    probe_tcp_open_set([ps5_ip], 9295, iface, timeout_sec=0.12)
                if is_valid_unicast_ipv4(portal_ip):
                    try:
                        subprocess.run(
                            ["ping", "-c", "1", "-W", "1", portal_ip],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            timeout=0.25,
                        )
                    except Exception:
                        pass

                ddp_map: Dict[str, Dict[str, Any]] = {}
                if is_valid_unicast_ipv4(ps5_ip):
                    ddp_map = probe_playstation_ddp([ps5_ip], [], iface, timeout_sec=0.26, iface_ip=iface_ip)
                else:
                    time.sleep(0.08)

                arp_by_ip = read_proc_arp(target_iface=iface)
                gw_ip, _ = detect_default_gateway_and_iface()
                gw_mac = resolve_gateway_mac(gw_ip, iface)

                with self.lock:
                    if gen != self.resolve_gen:
                        return
                    changed = False
                    if gw_mac and self.config.get("homeGatewayMAC") != gw_mac:
                        self.config["homeGatewayMAC"] = gw_mac
                        changed = True

                    if is_valid_unicast_ipv4(ps5_ip) and self.config.get("ps5IP") == ps5_ip:
                        ddp_info = ddp_map.get(ps5_ip)
                        if ddp_info is not None:
                            self.ps5_standby = bool(ddp_info.get("isStandby"))
                            combined = " ".join(
                                str(ddp_info.get(k, "")) for k in ("hostType", "hostName", "model")
                            ).lower()
                            model_name = "PS5 Pro" if ("pro" in combined or "cfi-7" in combined) else "PS5"
                            if self.config.get("ps5Model") != model_name:
                                self.config["ps5Model"] = model_name
                                changed = True

                        if ps5_ip in arp_by_ip:
                            found_mac = arp_by_ip[ps5_ip]["mac"]
                            if found_mac and self.config.get("ps5MAC") != found_mac:
                                self.config["ps5MAC"] = found_mac
                                changed = True
                                label = self.config.get("ps5Model") or "PS5"
                                dev_events.append({"label": label, "ip": ps5_ip, "mac": found_mac})

                    if is_valid_unicast_ipv4(portal_ip) and self.config.get("portalIP") == portal_ip:
                        if portal_ip in arp_by_ip:
                            found_mac = arp_by_ip[portal_ip]["mac"]
                            if found_mac and self.config.get("portalMAC") != found_mac:
                                self.config["portalMAC"] = found_mac
                                changed = True
                                dev_events.append({"label": "PS Portal", "ip": portal_ip, "mac": found_mac})

                    if changed:
                        self.save_config()
            finally:
                should_broadcast = False
                with self.lock:
                    if gen == self.resolve_gen:
                        self.is_resolving_mac = False
                        should_broadcast = True
                for ev in dev_events:
                    self.append_event_log("device", ev, level="ok")
                if should_broadcast:
                    self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        if sync_wait > 0:
            t.join(timeout=sync_wait)

    def bootstrap_on_startup(self) -> None:
        ps5_ip = self.config.get("ps5IP", "")
        portal_ip = self.config.get("portalIP", "")
        has_ips = is_valid_unicast_ipv4(ps5_ip) and is_valid_unicast_ipv4(portal_ip)
        if is_valid_unicast_ipv4(ps5_ip) or is_valid_unicast_ipv4(portal_ip):
            self.resolve_configured_devices(sync_wait=0.30 if (has_ips and self.config.get("autoWatchEnabled", False)) else 0.0)
        if has_ips:
            if self.config.get("autoWatchEnabled", False):
                self.start_engine(reason="恢复运行")
            else:
                self._set_state("idle")
        else:
            self._set_state("needsConfiguration")

    def start_engine(self, reason: str = "手动启动") -> Tuple[bool, str]:
        with self.lock:
            if self.proc is not None and self.proc.poll() is None:
                if not self.config.get("autoWatchEnabled"):
                    self.config["autoWatchEnabled"] = True
                    self.save_config()
                if self.engine_state in ("idle", "needsConfiguration"):
                    self._set_state("autoWatching")
                return True, "运行中"

            self.refresh_interfaces()
            ps5_ip = self.config.get("ps5IP", "").strip()
            portal_ip = self.config.get("portalIP", "").strip()
            if not is_valid_unicast_ipv4(ps5_ip) or not is_valid_unicast_ipv4(portal_ip):
                self.config["autoWatchEnabled"] = False
                self.save_config()
                self._set_state("needsConfiguration")
                msg = "请先填写有效的 PS5 与 PS Portal IP 地址"
                self.append_event_log("err_need_ips", level="warn")
                return False, msg
            if ps5_ip == portal_ip:
                self.config["autoWatchEnabled"] = False
                self.save_config()
                msg = f"PS5 IP 与 PS Portal IP 不能相同 ({ps5_ip})"
                self._set_state("error", error=msg)
                self.append_event_log("err_same_ip", {"ip": ps5_ip}, level="err")
                return False, msg
            if not os.path.isfile(ENGINE_BIN) or not os.access(ENGINE_BIN, os.X_OK):
                self.config["autoWatchEnabled"] = False
                self.save_config()
                msg = f"未找到引擎文件: {ENGINE_BIN}"
                self._set_state("error", error=msg)
                self.append_log(f"[错误] {msg}")
                return False, msg

            self.config["autoWatchEnabled"] = True
            self.save_config()

            self.presence_stop_evt.set()
            self.session_id += 1
            cur_session = self.session_id
            iface = self.resolved_interface
            bitrate = self.config.get("targetBitrate", "100M")
            relay_mode = normalize_relay_mode(self.config.get("relayMode", "direct"))
            engine_mode = "compat" if relay_mode == "compat" else "direct"

            args = [
                ENGINE_BIN,
                "--interface", iface,
                "--bitrate", bitrate,
                "--mode", engine_mode,
                "--parent-pid", str(os.getpid()),
                "--ps5", ps5_ip,
                "--portal", portal_ip,
                "--watch",
            ]
            ps5_mac = normalize_mac(self.config.get("ps5MAC", ""))
            portal_mac = normalize_mac(self.config.get("portalMAC", ""))
            if ps5_mac:
                args.extend(["--ps5-mac", ps5_mac])
            if portal_mac:
                args.extend(["--portal-mac", portal_mac])
            if self.config.get("debugModeEnabled", False):
                args.append("--debug")

            self._set_state("starting", error="")
            try:
                proc = subprocess.Popen(
                    args,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    bufsize=1,
                )
                self.proc = proc
            except Exception as exc:
                self.config["autoWatchEnabled"] = False
                self.save_config()
                msg = f"无法启动引擎进程: {exc}"
                self._set_state("error", error=msg)
                self.append_log(f"[错误] {msg}")
                return False, msg

        self.append_event_log(
            "start",
            {"iface": iface, "mode": relay_mode, "bitrate": strip_bitrate_num(bitrate)},
            level="ok",
            settle_previous=True,
        )
        threading.Thread(
            target=self._reader_loop,
            args=(proc, cur_session),
            daemon=True,
        ).start()
        return True, "OK"

    def stop_engine(self, reason: str = "手动停止", persist_disabled: bool = False, silent_log: bool = False) -> None:
        with self.lock:
            self.presence_stop_evt.set()
            if persist_disabled:
                self.config["autoWatchEnabled"] = False
                self.save_config()
            proc = self.proc
            if proc is None or proc.poll() is not None:
                self.proc = None
                has_ips = is_valid_unicast_ipv4(self.config.get("ps5IP", "")) and is_valid_unicast_ipv4(self.config.get("portalIP", ""))
                self._set_state("idle" if has_ips else "needsConfiguration")
                self.settle_timers_and_broadcast()
                return
            self.session_id += 1
            self._set_state("stopping")

        try:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=3.2)
        except subprocess.TimeoutExpired:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                proc.kill()
        except Exception:
            pass

        with self.lock:
            if self.proc is proc:
                self.proc = None
            has_ips = is_valid_unicast_ipv4(self.config.get("ps5IP", "")) and is_valid_unicast_ipv4(self.config.get("portalIP", ""))
            self._set_state("idle" if has_ips else "needsConfiguration")

        if silent_log:
            self.settle_timers_and_broadcast()
        else:
            self.append_event_log("stop", level="info", settle_previous=True)

    def restore_direct(self) -> Tuple[bool, str]:
        self.stop_engine(reason="恢复直连", persist_disabled=True, silent_log=False)
        self.refresh_interfaces()
        args = [ENGINE_BIN, "--restore", "--interface", self.resolved_interface]
        ps5 = self.config.get("ps5IP", "").strip()
        portal = self.config.get("portalIP", "").strip()
        if is_valid_unicast_ipv4(ps5):
            args.extend(["--ps5", ps5])
        if is_valid_unicast_ipv4(portal):
            args.extend(["--portal", portal])
        try:
            res = subprocess.run(args, capture_output=True, text=True, timeout=5.0)
            return res.returncode == 0, "已恢复直连"
        except Exception as exc:
            return False, f"恢复异常: {exc}"

    def _reader_loop(self, proc: subprocess.Popen, session_id: int) -> None:
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            line = raw_line.rstrip("\r\n")
            if not line:
                continue
            with self.lock:
                if session_id != self.session_id:
                    break
            if line.startswith("[EVENT] "):
                self._handle_engine_event(line[len("[EVENT] "):], session_id)
            else:
                self.append_log(line)
                self._handle_engine_text_fallback(line, session_id)

        rc = proc.wait()
        cleanup_args: Optional[List[str]] = None
        should_log_exit = False
        with self.lock:
            if session_id != self.session_id:
                return
            self.proc = None
            if rc == 2:
                self._set_state("suspendedOutOfLAN")
                return
            if self.engine_state in ("error", "suspendedOutOfLAN"):
                return
            has_ips = is_valid_unicast_ipv4(self.config.get("ps5IP", "")) and is_valid_unicast_ipv4(self.config.get("portalIP", ""))
            self._set_state("idle" if has_ips else "needsConfiguration")
            if rc != 0:
                should_log_exit = True
                cleanup_args = [ENGINE_BIN, "--restore", "--interface", self.resolved_interface]
                ps5_ip = self.config.get("ps5IP", "").strip()
                portal_ip = self.config.get("portalIP", "").strip()
                if is_valid_unicast_ipv4(ps5_ip):
                    cleanup_args.extend(["--ps5", ps5_ip])
                if is_valid_unicast_ipv4(portal_ip):
                    cleanup_args.extend(["--portal", portal_ip])

        if should_log_exit:
            self.append_event_log("err_engine_exit", {"code": rc}, level="err", settle_previous=True)

        if cleanup_args and os.path.isfile(ENGINE_BIN) and os.access(ENGINE_BIN, os.X_OK):
            try:
                subprocess.run(cleanup_args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4.0)
            except Exception:
                pass

    def _handle_engine_event(self, raw_json: str, session_id: int) -> None:
        try:
            obj = json.loads(raw_json)
        except Exception:
            return
        ev_type = obj.get("type", "")
        with self.lock:
            if session_id != self.session_id:
                return

        if ev_type == "preflight":
            sec = int(obj.get("seconds", 20) or 20)
            self.append_event_log("preflight", {"total": sec}, level="info", countdown_sec=sec, settle_previous=True)

        elif ev_type == "state":
            st_name = obj.get("state", "")
            if st_name == "watching":
                result = obj.get("result")
                if result == "timeout":
                    cool = int(obj.get("cooldown", 20) or 20)
                    hint = str(obj.get("hint", "none") or "none")
                    self._set_state("autoWatching", cooldown_seconds=cool)
                    if hint == "firmware":
                        self.append_event_log("hint_firmware", level="warn", settle_previous=True)
                    else:
                        self.append_event_log(
                            "timeout",
                            {"total": cool},
                            level="warn",
                            countdown_sec=cool,
                            settle_previous=True,
                        )
                        if hint == "no_data":
                            self.append_event_log("hint_no_data", level="warn")
                        elif hint == "ipv6":
                            self.append_event_log("hint_ipv6", level="warn")
                elif result == "already_streaming":
                    cool = int(obj.get("cooldown", 10) or 10)
                    self._set_state("alreadyStreamingHint", cooldown_seconds=cool)
                    self.append_event_log(
                        "already_streaming",
                        {"total": cool},
                        level="warn",
                        countdown_sec=cool,
                        settle_previous=True,
                    )
                elif result == "preflight_timeout":
                    self._set_state("autoWatching", cooldown_seconds=0)
                    self.append_event_log("preflight_timeout", level="warn", settle_previous=True)
                elif result == "stream_ended":
                    self.settle_timers_and_broadcast()
                    self._set_state("autoWatching", cooldown_seconds=0)
                elif result == "enhanced" and self.engine_state == "enhancingActive":
                    return
                else:
                    self._set_state("autoWatching", cooldown_seconds=0)
                    self.append_event_log("standby", level="info", settle_previous=True)

            elif st_name == "bursting":
                self.ps5_standby = False
                sec = int(obj.get("seconds", 120) or 120)
                self._set_state("autoBursting", listen_seconds=sec, cooldown_seconds=0)
                self.append_event_log(
                    "handshake",
                    {"total": sec},
                    level="info",
                    countdown_sec=sec,
                    settle_previous=True,
                )

            elif st_name == "streaming":
                self.ps5_standby = False
                br = strip_bitrate_num(obj.get("bitrate", self.config.get("targetBitrate", "100M")))
                mode = normalize_relay_mode(obj.get("mode", self.config.get("relayMode", "direct")))
                tag = f"{br}M"
                self._set_state("enhancingActive", bitrate_tag=tag, listen_seconds=0, cooldown_seconds=0)
                self.append_event_log(
                    "active",
                    {"bitrate": br, "mode": mode},
                    level="ok",
                    settle_previous=True,
                    settle_outcome="enhanced",
                )

            elif st_name == "out_of_lan":
                iface = self.resolved_interface
                self._set_state("suspendedOutOfLAN")
                self.append_event_log("out_of_lan", {"iface": iface}, level="err", settle_previous=True)

        elif ev_type == "cooldown_ended":
            self.settle_timers_and_broadcast()
            if self.engine_state in ("autoWatching", "alreadyStreamingHint"):
                self._set_state("autoWatching", cooldown_seconds=0)
            self.append_event_log("cooldown_done", level="info")

        elif ev_type == "stream_enhanced":
            self.ps5_standby = False
            br = strip_bitrate_num(obj.get("bitrate", "100"))
            tag = f"{br}M"
            self.settle_timers_and_broadcast(outcome="enhanced")
            self._set_state("enhancingActive", bitrate_tag=tag, listen_seconds=0, cooldown_seconds=0)

        elif ev_type == "stream_ended":
            reason_code = str(obj.get("reason", "udp_idle"))
            threading.Thread(
                target=self._on_stream_ended_event,
                args=(session_id, reason_code),
                daemon=True,
            ).start()

        elif ev_type == "already_streaming":
            self.ps5_standby = False
            if self.engine_state != "enhancingActive":
                self._set_state("alreadyStreamingHint")

        elif ev_type == "notice":
            code = str(obj.get("code", ""))
            if code == "ipv6_detected":
                self.append_event_log("hint_ipv6", level="warn")
            elif code == "compat_fallback_direct":
                self.append_event_log("compat_fallback", level="warn")
            elif code == "vlan_detected":
                self.append_event_log("hint_vlan", level="warn")

        elif ev_type == "peer_mac":
            role = obj.get("role", "")
            mac = normalize_mac(obj.get("mac", ""))
            if mac:
                dev_ev: Optional[Dict[str, str]] = None
                with self.lock:
                    if role == "ps5" and self.config.get("ps5MAC") != mac:
                        self.config["ps5MAC"] = mac
                        label = self.config.get("ps5Model") or "PS5"
                        dev_ev = {"label": label, "ip": self.config.get("ps5IP", ""), "mac": mac}
                    elif role == "portal" and self.config.get("portalMAC") != mac:
                        self.config["portalMAC"] = mac
                        dev_ev = {"label": "PS Portal", "ip": self.config.get("portalIP", ""), "mac": mac}
                if dev_ev is not None:
                    self.save_config()
                    self.append_event_log("device", dev_ev, level="ok")
                    self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

        elif ev_type == "ip_updated":
            role = obj.get("role", "")
            new_ip = obj.get("ip", "").strip()
            old_ip = obj.get("old_ip", "").strip()
            if is_valid_unicast_ipv4(new_ip):
                label = "PS5"
                with self.lock:
                    if role == "ps5":
                        if not old_ip:
                            old_ip = self.config.get("ps5IP", "")
                        self.config["ps5IP"] = new_ip
                        label = self.config.get("ps5Model") or "PS5"
                    elif role == "portal":
                        if not old_ip:
                            old_ip = self.config.get("portalIP", "")
                        self.config["portalIP"] = new_ip
                        label = "PS Portal"
                self.save_config()
                self.append_event_log("ip_changed", {"label": label, "ip": new_ip, "old_ip": old_ip}, level="info")
                self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

        elif ev_type == "mac_mismatch":
            role = obj.get("role", "ps5")
            old_ip = obj.get("ip", "")
            threading.Thread(target=self._relocate_after_mac_mismatch, args=(role, old_ip), daemon=True).start()

        elif ev_type == "error":
            code = obj.get("code", "unknown")
            if code == "mac_conflict":
                self._set_state("error", error="检测到设备 MAC 冲突，请检查 IP 地址")
                self.append_event_log("err_mac_conflict", level="err", settle_previous=True)
            elif code == "perm_denied":
                self._set_state("error", error="请检查容器网络权限 (NET_ADMIN / NET_RAW)")
                self.append_event_log("err_perm", level="err", settle_previous=True)
            else:
                self._set_state("error", error=f"引擎运行异常 ({code})")

    def _handle_engine_text_fallback(self, line: str, session_id: int) -> None:
        if "已生效" in line or "已确认并接受高码率协商" in line or "并保持视频直连" in line:
            tag = self.config.get("targetBitrate", "100M")
            self._set_state("enhancingActive", bitrate_tag=tag)
        elif line.startswith("[错误]"):
            self._set_state("error", error=line)

    def _on_stream_ended_event(self, session_id: int, _reason_code: str) -> None:
        with self.lock:
            if session_id != self.session_id:
                return
            ps5_ip = self.config.get("ps5IP", "").strip()
            iface = self.resolved_interface
            auto_watch = bool(self.config.get("autoWatchEnabled", False))
            running = self.proc is not None and self.proc.poll() is None

        is_standby = False
        got_ddp = False
        if is_valid_unicast_ipv4(ps5_ip):
            try:
                ddp = probe_playstation_ddp([ps5_ip], [], iface, timeout_sec=0.25)
                if ps5_ip in ddp:
                    got_ddp = True
                    is_standby = bool(ddp[ps5_ip].get("isStandby"))
            except Exception:
                pass

        with self.lock:
            if session_id != self.session_id:
                return
            if got_ddp:
                self.ps5_standby = is_standby

        self.append_event_log("ps5_standby" if is_standby else "stream_ended", level="info", settle_previous=True)

        with self.lock:
            if session_id != self.session_id:
                return
            if self.engine_state == "enhancingActive":
                if auto_watch and running:
                    self._set_state("autoWatching", cooldown_seconds=0)
                elif not running:
                    self._set_state("idle")
            elif got_ddp:
                self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

    def _relocate_after_mac_mismatch(self, role: str, old_ip: str) -> None:
        if role != "ps5":
            return
        iface = self.resolved_interface
        bound_mac = normalize_mac(self.config.get("ps5MAC", ""))
        bcasts = ["255.255.255.255"]
        for it in self.active_interfaces:
            if it["name"] == iface and it.get("broadcast"):
                bcasts.append(it["broadcast"])
        ddp = probe_playstation_ddp([], bcasts, iface, timeout_sec=0.55)
        arp = read_proc_arp(target_iface=iface)
        new_ip = ""
        if bound_mac:
            for item in arp.values():
                if item["mac"] == bound_mac:
                    new_ip = item["ip"]
                    break
        if not new_ip and ddp:
            new_ip = next(iter(ddp.keys()))
        if new_ip and new_ip != self.config.get("ps5IP"):
            with self.lock:
                self.config["ps5IP"] = new_ip
                label = self.config.get("ps5Model") or "PS5"
            self.save_config()
            self.append_event_log("ip_changed", {"label": label, "ip": new_ip, "old_ip": old_ip}, level="info")
            if self.config.get("autoWatchEnabled"):
                self.stop_engine(reason="更新 PS5 IP", persist_disabled=False, silent_log=True)
                time.sleep(0.4)
                self.start_engine(reason="PS5 IP 变更")

    def _apply_config_fields(self, payload: Dict[str, Any]) -> Tuple[bool, str, bool, bool]:
        """在锁内校验并写入配置字段，返回 (ok, msg, params_changed, need_mac_resolve)"""
        old_ps5 = self.config.get("ps5IP", "")
        old_portal = self.config.get("portalIP", "")
        old_iface = self.config.get("interface", "auto")
        old_bitrate = self.config.get("targetBitrate", "100M")
        old_relay_mode = normalize_relay_mode(self.config.get("relayMode", "direct"))
        old_ps5_mac = self.config.get("ps5MAC", "")
        old_portal_mac = self.config.get("portalMAC", "")
        old_debug = bool(self.config.get("debugModeEnabled", False))

        if "interface" in payload:
            val = str(payload["interface"]).strip() or "auto"
            self.config["interface"] = val

        if "targetBitrate" in payload:
            b = str(payload["targetBitrate"]).strip().upper()
            if b in ("65M", "100M", "200M"):
                self.config["targetBitrate"] = b

        if "relayMode" in payload:
            self.config["relayMode"] = normalize_relay_mode(payload["relayMode"])

        if "ps5IP" in payload:
            ip = str(payload["ps5IP"]).strip()
            if ip and not is_valid_unicast_ipv4(ip):
                return False, f"无效的 PS5 IP 地址: {ip}", False, False
            if ip != old_ps5:
                self.config["ps5MAC"] = ""
                self.config["ps5Model"] = ""
                self.ps5_standby = None
            self.config["ps5IP"] = ip

        if "portalIP" in payload:
            ip = str(payload["portalIP"]).strip()
            if ip and not is_valid_unicast_ipv4(ip):
                return False, f"无效的 PS Portal IP 地址: {ip}", False, False
            if ip != old_portal:
                self.config["portalMAC"] = ""
            self.config["portalIP"] = ip

        if "ps5MAC" in payload:
            raw_m = str(payload["ps5MAC"]).strip()
            self.config["ps5MAC"] = normalize_mac(raw_m) if raw_m else ""

        if "portalMAC" in payload:
            raw_m = str(payload["portalMAC"]).strip()
            self.config["portalMAC"] = normalize_mac(raw_m) if raw_m else ""

        if "debugModeEnabled" in payload:
            self.config["debugModeEnabled"] = bool(payload["debugModeEnabled"])

        if "autoWatchEnabled" in payload:
            self.config["autoWatchEnabled"] = bool(payload["autoWatchEnabled"])

        self.save_config()
        self.refresh_interfaces()

        params_changed = (
            self.config["ps5IP"] != old_ps5
            or self.config["portalIP"] != old_portal
            or self.config["interface"] != old_iface
            or self.config["targetBitrate"] != old_bitrate
            or self.config["relayMode"] != old_relay_mode
            or self.config["ps5MAC"] != old_ps5_mac
            or self.config["portalMAC"] != old_portal_mac
            or self.config["debugModeEnabled"] != old_debug
        )

        ip_or_iface_touched = ("ps5IP" in payload) or ("portalIP" in payload) or (self.config["interface"] != old_iface)
        missing_mac = (
            (is_valid_unicast_ipv4(self.config["ps5IP"]) and not self.config["ps5MAC"])
            or (is_valid_unicast_ipv4(self.config["portalIP"]) and not self.config["portalMAC"])
        )
        need_mac_resolve = ip_or_iface_touched or missing_mac
        return True, "配置已保存", params_changed, need_mac_resolve

    def update_settings(self, payload: Dict[str, Any]) -> Tuple[bool, str]:
        restart_watch = False
        start_watch = False
        stop_watch = False

        with self.lock:
            old_auto = bool(self.config.get("autoWatchEnabled", False))
            ok, msg, params_changed, need_mac_resolve = self._apply_config_fields(payload)
            if not ok:
                return False, msg

            ps5_ip = self.config.get("ps5IP", "").strip()
            portal_ip = self.config.get("portalIP", "").strip()
            if is_valid_unicast_ipv4(ps5_ip) and ps5_ip == portal_ip:
                return False, f"PS5 IP 与 PS Portal IP 不能相同 ({ps5_ip})"

            has_ips = is_valid_unicast_ipv4(ps5_ip) and is_valid_unicast_ipv4(portal_ip) and ps5_ip != portal_ip
            new_auto = bool(self.config["autoWatchEnabled"])
            running = self.proc is not None and self.proc.poll() is None

            if not has_ips:
                if "autoWatchEnabled" in payload and new_auto:
                    self.config["autoWatchEnabled"] = False
                    self.save_config()
                    self._set_state("needsConfiguration")
                    return False, "请先填写有效的 PS5 与 PS Portal IP 地址"
                if running:
                    stop_watch = True
                else:
                    self.config["autoWatchEnabled"] = False
                    self.save_config()
                    self._set_state("needsConfiguration")
            elif new_auto:
                if not running:
                    start_watch = True
                elif params_changed and self.engine_state != "autoBursting":
                    restart_watch = True
            else:
                if running or old_auto:
                    stop_watch = True

        if need_mac_resolve:
            self.resolve_configured_devices(sync_wait=0.32 if (start_watch or restart_watch) else 0.0)

        if stop_watch:
            self.stop_engine(reason="停止服务", persist_disabled=True, silent_log=False)
        elif start_watch:
            ok_s, msg_s = self.start_engine(reason="启动服务")
            if not ok_s:
                return False, msg_s
        elif restart_watch:
            self.stop_engine(reason="应用新配置", persist_disabled=False, silent_log=True)
            time.sleep(0.35)
            ok_s, msg_s = self.start_engine(reason="配置已更新")
            if not ok_s:
                return False, msg_s
        else:
            with self.lock:
                if self.proc is None or self.proc.poll() is not None:
                    has_valid = is_valid_unicast_ipv4(self.config.get("ps5IP", "")) and is_valid_unicast_ipv4(self.config.get("portalIP", ""))
                    self._set_state("idle" if has_valid else "needsConfiguration")
                else:
                    self._broadcast_sse({"event": "status", "data": self.get_status_snapshot()})

        return True, "配置已保存"

    def start_with_payload(self, payload: Dict[str, Any]) -> Tuple[bool, str]:
        restart_watch = False
        with self.lock:
            ok, msg, params_changed, need_mac_resolve = self._apply_config_fields(payload)
            if not ok:
                return False, msg
            running = self.proc is not None and self.proc.poll() is None
            if running and params_changed and self.engine_state != "autoBursting":
                restart_watch = True

        if need_mac_resolve:
            self.resolve_configured_devices(sync_wait=0.32)

        if restart_watch:
            self.stop_engine(reason="应用新配置", persist_disabled=False, silent_log=True)
            time.sleep(0.35)
        return self.start_engine(reason="手动启动")

    def shutdown(self) -> None:
        self.shutting_down = True
        self.stop_engine(reason="容器停止", persist_disabled=False, silent_log=True)


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(ctrl: PortalController, web_token: str):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def _check_auth(self) -> bool:
            if not web_token:
                return True
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("token", [""])[0] == web_token:
                return True
            auth = self.headers.get("Authorization", "")
            if auth == f"Bearer {web_token}" or self.headers.get("X-Portal-Token", "") == web_token:
                return True
            self._send_json(401, {"ok": False, "error": "需要访问令牌 (WEB_TOKEN)"})
            return False

        def _send_json(self, code: int, data: Dict[str, Any]) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json_body(self) -> Dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or "0")
            if length <= 0 or length > 65536:
                return {}
            raw = self.rfile.read(length)
            try:
                obj = json.loads(raw.decode("utf-8"))
                return obj if isinstance(obj, dict) else {}
            except Exception:
                return {}

        def _serve_file(self, file_path: pathlib.Path, content_type: str, cache_control: str) -> None:
            if not file_path.is_file():
                self._send_json(404, {"ok": False, "error": "Not Found"})
                return
            raw = file_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", cache_control)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path

            if path == "/healthz":
                self._send_json(200, {"ok": True, "version": PLUGIN_VERSION, "state": ctrl.engine_state})
                return

            if path in ("/", "/index.html"):
                self._serve_file(STATIC_DIR / "index.html", "text/html; charset=utf-8", "no-cache")
                return

            if path == "/static/icon.png":
                self._serve_file(STATIC_DIR / "icon.png", "image/png", "public, max-age=86400")
                return

            if path == "/static/icon-dark.png":
                self._serve_file(STATIC_DIR / "icon-dark.png", "image/png", "public, max-age=86400")
                return

            if path == "/static/icon-light.png":
                self._serve_file(STATIC_DIR / "icon-light.png", "image/png", "public, max-age=86400")
                return

            if path in ("/apple-touch-icon.png", "/apple-touch-icon-precomposed.png"):
                self._serve_file(STATIC_DIR / "apple-touch-icon.png", "image/png", "public, max-age=86400")
                return

            if path == "/favicon-dark.png":
                self._serve_file(STATIC_DIR / "favicon-dark.png", "image/png", "public, max-age=86400")
                return

            if path == "/favicon-light.png":
                self._serve_file(STATIC_DIR / "favicon-light.png", "image/png", "public, max-age=86400")
                return

            if path in ("/favicon.png", "/favicon.ico"):
                self._serve_file(STATIC_DIR / "favicon-dark.png", "image/png", "public, max-age=86400")
                return

            if path == "/manifest.webmanifest":
                manifest_data = {
                    "name": "Portal High Bitrate",
                    "short_name": "Portal HB",
                    "start_url": "/",
                    "display": "standalone",
                    "background_color": "#0b1020",
                    "theme_color": "#0b1020",
                    "icons": [
                        {"src": "/apple-touch-icon.png", "sizes": "180x180", "type": "image/png", "purpose": "any"},
                        {"src": "/static/icon-dark.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                    ],
                }
                raw = json.dumps(manifest_data, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
                self.send_header("Cache-Control", "public, max-age=3600")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if not self._check_auth():
                return

            if path == "/api/status":
                ctrl.refresh_interfaces()
                snap = ctrl.get_status_snapshot()
                with ctrl.lock:
                    now_m = time.monotonic()
                    snap["logs"] = [ctrl._serialize_log_entry(it, now_m) for it in list(ctrl.logs)[-300:]]
                self._send_json(200, {"ok": True, **snap})
                return

            if path == "/api/logs/download":
                qs = urllib.parse.parse_qs(parsed.query)
                lang = qs.get("lang", ["zh"])[0]
                content = ctrl.export_logs_text("en" if lang == "en" else "zh")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="psportal.log"')
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return

            if path == "/api/events":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "keep-alive")
                self.end_headers()

                q: queue.Queue = queue.Queue(maxsize=256)
                with ctrl.lock:
                    ctrl.sse_subscribers.append(q)
                try:
                    init_msg = json.dumps(ctrl.get_status_snapshot(), ensure_ascii=False)
                    self.wfile.write(f"event: status\ndata: {init_msg}\n\n".encode("utf-8"))
                    self.wfile.flush()
                    while not ctrl.shutting_down:
                        try:
                            item = q.get(timeout=2.0)
                            ev = item["event"]
                            dt = json.dumps(item["data"], ensure_ascii=False)
                            self.wfile.write(f"event: {ev}\ndata: {dt}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        except queue.Empty:
                            snap = json.dumps(ctrl.get_status_snapshot(), ensure_ascii=False)
                            self.wfile.write(f"event: status\ndata: {snap}\n\n".encode("utf-8"))
                            self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    with ctrl.lock:
                        if q in ctrl.sse_subscribers:
                            ctrl.sse_subscribers.remove(q)
                return

            self._send_json(404, {"ok": False, "error": "Not Found"})

        def do_POST(self) -> None:
            if not self._check_auth():
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            body = self._read_json_body()

            if path == "/api/config":
                ok, msg = ctrl.update_settings(body)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "status": ctrl.get_status_snapshot()})
                return

            if path == "/api/start":
                ok, msg = ctrl.start_with_payload(body)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "status": ctrl.get_status_snapshot()})
                return

            if path == "/api/stop":
                ctrl.stop_engine(reason="手动停止", persist_disabled=True, silent_log=False)
                self._send_json(200, {"ok": True, "status": ctrl.get_status_snapshot()})
                return

            if path == "/api/restore":
                ok, msg = ctrl.restore_direct()
                self._send_json(200 if ok else 500, {"ok": ok, "message": msg, "status": ctrl.get_status_snapshot()})
                return

            if path == "/api/logs/clear":
                ctrl.clear_logs()
                self._send_json(200, {"ok": True})
                return

            self._send_json(404, {"ok": False, "error": "Not Found"})

    return Handler


def main() -> int:
    try:
        sys.stdout.reconfigure(line_buffering=True)
        sys.stderr.reconfigure(line_buffering=True)
    except Exception:
        pass

    ctrl = PortalController()

    stop_done = threading.Event()

    def handle_sig(signum: int, _frame: Any) -> None:
        if not stop_done.is_set():
            stop_done.set()
            ctrl.shutdown()

    signal.signal(signal.SIGINT, handle_sig)
    signal.signal(signal.SIGTERM, handle_sig)

    ctrl.bootstrap_on_startup()

    web_port = int(os.environ.get("WEB_PORT", "2333") or "0")
    web_bind = os.environ.get("WEB_BIND", "0.0.0.0").strip() or "0.0.0.0"
    web_token = os.environ.get("WEB_TOKEN", "").strip()

    if web_port <= 0:
        print(f"[Portal] 无头模式运行中 v{PLUGIN_VERSION}", flush=True)
        while not stop_done.is_set():
            stop_done.wait(1.0)
        return 0

    server = ThreadedHTTPServer((web_bind, web_port), make_handler(ctrl, web_token))
    print(f"[Web] 控制台已启动: http://{web_bind}:{web_port} (v{PLUGIN_VERSION})", flush=True)

    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    while not stop_done.is_set():
        stop_done.wait(0.5)

    server.shutdown()
    server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
