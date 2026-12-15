# -*- coding: utf-8 -*-
"""本地网络工具（#6）：DNS 解析 + TCP 连通性探测。

只读探测，不发起应用层请求、不改任何配置。面板用：
  GET /nettools/dns?host=example.com[&server=8.8.8.8]
  GET /nettools/tcp?host=example.com&port=443[&timeout=3]
"""
import socket
import time

MAX_HOST_LEN = 253
DEFAULT_TIMEOUT = 3.0
MAX_TIMEOUT = 15.0


def _clean_host(host):
    h = (host or "").strip()
    if not h or len(h) > MAX_HOST_LEN:
        return ""
    if any(c in h for c in " \t\r\n/\\"):
        return ""
    return h


def dns_lookup(host, server=None):
    h = _clean_host(host)
    if not h:
        return {"ok": False, "host": host, "error": "invalid host"}
    started = time.time()
    try:
        infos = socket.getaddrinfo(h, None, proto=socket.IPPROTO_TCP)
    except Exception as exc:
        return {"ok": False, "host": h, "error": "%s: %s" % (type(exc).__name__, exc),
                "elapsed_ms": int((time.time() - started) * 1000)}
    addresses, families = [], {}
    for family, _type, _proto, _canon, sockaddr in infos:
        ip = sockaddr[0]
        if ip in addresses:
            continue
        addresses.append(ip)
        families[ip] = "IPv6" if family == socket.AF_INET6 else "IPv4"
    return {"ok": bool(addresses), "host": h, "addresses": addresses, "families": families,
            "count": len(addresses), "elapsed_ms": int((time.time() - started) * 1000)}


def tcp_probe(host, port, timeout=DEFAULT_TIMEOUT):
    h = _clean_host(host)
    try:
        p = int(port)
    except Exception:
        return {"ok": False, "host": host, "error": "invalid port"}
    if not (1 <= p <= 65535):
        return {"ok": False, "host": host, "port": p, "error": "port out of range"}
    if not h:
        return {"ok": False, "host": host, "port": p, "error": "invalid host"}
    try:
        t = float(timeout)
    except Exception:
        t = DEFAULT_TIMEOUT
    t = max(0.5, min(MAX_TIMEOUT, t))
    started = time.time()
    sock = None
    try:
        sock = socket.create_connection((h, p), timeout=t)
        elapsed = int((time.time() - started) * 1000)
        try:
            peer = sock.getpeername()
        except Exception:
            peer = None
        return {"ok": True, "host": h, "port": p, "connect_ms": elapsed, "peer": peer, "timeout_s": t}
    except Exception as exc:
        elapsed = int((time.time() - started) * 1000)
        return {"ok": False, "host": h, "port": p, "elapsed_ms": elapsed,
                "error": "%s: %s" % (type(exc).__name__, exc), "timeout_s": t}
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def system_proxy():
    """读注册表里的系统代理（只读，用于面板显示当前出口）。"""
    try:
        import winreg
        key = winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                             r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
        try:
            enable, _ = winreg.QueryValueEx(key, "ProxyEnable")
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except Exception:
                server = ""
        finally:
            winreg.CloseKey(key)
        return {"enabled": bool(enable), "server": server or ""}
    except Exception as exc:
        return {"enabled": None, "server": "", "error": str(exc)}