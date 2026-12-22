# -*- coding: utf-8 -*-
"""外部中转站自动签到子系统（Sub2API / New API / One API / Veloera / Session Cookie / 自定义 HTTP）。

数据存放在受保护目录 ``accounts/relay-checkins.json``（原子写入、绝不随仓库提交、
前端响应全程脱敏，不下发任何明文 Token / RefreshToken / Cookie / 密码）。

支持协议适配器（均支持通过网址自动探测识别）：
1. ``sub2api_redeem``         : GET/POST ``/api/v1/redeem/checkin``（Sub2API 兑换页每日签到）
2. ``sub2api_user_checkin``   : GET/POST ``/api/v1/user/checkin``（Sub2API 仪表盘每日签到）
3. ``sub2api_custom_checkin`` : GET ``/api/checkin/status`` + POST ``/api/checkin``（Sub2API 独立签到页，
                                精确解析 ``period_key`` 与 ``next_reset_at``，兼容 00:00/12:00 周期刷新）
4. ``sub2api_perks``          : GET ``/perks/api/status`` + POST ``/perks/api/checkin``（Sub2API 福利补给页，
                                同步读取连签天数、上限提示、今日消费/返还与补给箱状态）
5. ``newapi_checkin``         : GET ``/api/user/self`` + POST ``/api/user/checkin`` / ``/api/user/check_in``
6. ``session_api_checkin``    : GET ``/api/me`` + POST ``/api/checkin``（HttpOnly Cookie 会话类控制台，
                                支持浏览器 Network 复制为 cURL 一键导入，自动读取额度、连签与等级状态）
7. ``custom_http``            : 自定义 URL / Method / Headers / Cookie / 成功关键字兜底

长效保活机制：
- 纯标准库解码 JWT ``exp``，展示剩余有效时长；
- 对 Sub2API 站点，当 Token 临近过期（<30 分钟）或收到 HTTP 401 且已配置 ``refresh_token`` 时，
  自动调用 ``POST /api/v1/auth/refresh`` 静默轮换并原子持久化新 Token；
- 对未开启 Turnstile / 验证码的 Sub2API 站点，可选账号密码登录换取 Token；
  遇到 Cloudflare 盾或人机验证时立即停止并标记 ``blocked_captcha``，绝不绕过验证码。
"""
import base64
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
import random
import re
import secrets
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

FILENAME = "relay-checkins.json"
SCHEMA_VERSION = 1
DEFAULT_SCHEDULE_HOURS = [0, 9, 12, 21]
MAX_HISTORY = 60
REQUEST_TIMEOUT = 15
DETECT_TIMEOUT = 10
TOKEN_REFRESH_LEAD_SECONDS = 1800
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

ADAPTERS = (
    "auto",
    "sub2api_redeem",
    "sub2api_user_checkin",
    "sub2api_custom_checkin",
    "sub2api_perks",
    "newapi_checkin",
    "session_api_checkin",
    "custom_http",
)

ADAPTER_LABELS = {
    "auto": "自动识别",
    "sub2api_redeem": "Sub2API · 兑换页签到",
    "sub2api_user_checkin": "Sub2API · 仪表盘签到",
    "sub2api_custom_checkin": "Sub2API · 周期签到页",
    "sub2api_perks": "Sub2API · 福利补给页",
    "newapi_checkin": "New API / One API",
    "session_api_checkin": "Session Cookie 面板",
    "custom_http": "自定义 HTTP",
}

PROXY_MODES = ("system", "direct", "slot", "custom")
AUTH_MODES = ("token", "cookie", "newapi_token", "password")

# 通用协议模板（不含任何具体第三方站域名，用户按自己的中转站网址自由添加）
PROTOCOL_TEMPLATES = [
    {
        "id": "tpl-sub2api-auto",
        "label": "Sub2API（自动识别签到路径）",
        "adapter": "auto",
        "hint": "粘贴任意 Sub2API 网址点「自动探测」，兼容兑换页、仪表盘、周期签到与福利补给页",
    },
    {
        "id": "tpl-newapi",
        "label": "New API / One API / Veloera",
        "adapter": "newapi_checkin",
        "hint": "支持 Access Token + User ID 或 Cookie，自动适配 /api/user/checkin 与 /api/user/check_in",
    },
    {
        "id": "tpl-session-api",
        "label": "Session Cookie 面板 (/api/me + /api/checkin)",
        "adapter": "session_api_checkin",
        "hint": "适用于使用 HttpOnly Cookie 会话的开发者控制台；在 F12 网络页右键「复制为 cURL」一键导入",
    },
    {
        "id": "tpl-custom",
        "label": "自定义 HTTP 接口",
        "adapter": "custom_http",
        "hint": "任意小众站自定义签到 URL、请求方法、Cookie/Token 与成功关键字",
    },
]

_BJ_TZ = timezone(timedelta(hours=8))
_LOCK = threading.RLock()
_INFLIGHT = set()
_ORIGIN_LOCKS = {}
_WORKERS = ThreadPoolExecutor(max_workers=8, thread_name_prefix="relay-checkin")


class RelayConfigCorrupt(RuntimeError):
    """The existing file cannot be safely used as the base of a write."""


class RelayConflict(Exception):
    def __init__(self, code, message, candidates=()):
        super().__init__(message)
        self.code = code
        self.candidates = [
            {"id": s["id"], "name": s["name"], "account_name": s["account_name"],
             "account_label": s["state"]["account_label"]}
            for s in candidates
        ]


class _StaleRun(Exception):
    """A newer edit superseded the credentials used by this worker."""


# ---- 时间、URL、脱敏与 JWT 工具 -----------------------------------------------

def beijing_today(now=None):
    dt = datetime.fromtimestamp(time.time() if now is None else float(now), tz=_BJ_TZ)
    return dt.strftime("%Y-%m-%d")


def beijing_iso(now=None):
    dt = datetime.fromtimestamp(time.time() if now is None else float(now), tz=_BJ_TZ)
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _parse_iso_ts(value):
    """解析 ISO 8601 时间戳为 Unix 秒；无效返回 0.0。"""
    if isinstance(value, (int, float)):
        v = float(value)
        return v / 1000.0 if v > 1e12 else v
    s = str(value or "").strip()
    if not s:
        return 0.0
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(s[:19], fmt).replace(tzinfo=_BJ_TZ).timestamp()
        except Exception:
            continue
    return 0.0


def normalize_origin(raw_url):
    """提取规范 origin（scheme://host[:port]），去掉路径/查询/尾部斜杠。"""
    s = str(raw_url or "").strip()
    if not s:
        return ""
    if not re.match(r"^https?://", s, re.I):
        s = "https://" + s.lstrip("/")
    p = urllib.parse.urlparse(s)
    if not p.hostname:
        return ""
    scheme = (p.scheme or "https").lower()
    host = p.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    port = p.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def slug_from_origin(origin):
    host = (urllib.parse.urlparse(origin).hostname or "relay").lower()
    host = re.sub(r"^(www|sub|api|ai)\.", "", host)
    slug = re.sub(r"[^a-z0-9]+", "-", host).strip("-")[:24]
    return slug or "relay"


def mask_secret(secret):
    s = str(secret or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "••••" + s[-2:]
    return s[:4] + "••••" + s[-4:]


def sanitize_error(text, limit=200):
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    s = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]{6,}", r"\1[REDACTED]", s)
    s = re.sub(r"(?i)(cookie\s*[:=]\s*)[^\r\n;]{4,}", r"\1[REDACTED]", s)
    s = re.sub(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b", "[JWT_REDACTED]", s)
    s = re.sub(r"\bsk-[A-Za-z0-9_\-]{8,}\b", "sk-[REDACTED]", s)
    return s[:limit]


def _jwt_claims(token):
    """Unverified hints for matching and expiry display only."""
    s = str(token or "").strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    parts = s.split(".")
    if len(parts) != 3 or len(parts[1]) > 32768:
        return {}
    try:
        seg = parts[1]
        seg += "=" * ((4 - len(seg) % 4) % 4)
        payload = json.loads(base64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8", "replace"))
        return payload if isinstance(payload, dict) else {}
    except (ValueError, UnicodeError, RecursionError):
        return {}


def decode_jwt_exp(token):
    try:
        exp = int(_jwt_claims(token).get("exp") or 0)
        return exp if exp > 0 else 0
    except Exception:
        return 0


def _normalize_hours(value):
    if isinstance(value, str):
        raw = re.split(r"[,，\s]+", value.strip()) if value.strip() else []
    elif isinstance(value, (list, tuple)):
        raw = list(value)
    else:
        return None
    out = set()
    for item in raw:
        if isinstance(item, bool):
            continue
        try:
            h = int(str(item).strip())
        except (TypeError, ValueError):
            continue
        if 0 <= h <= 23:
            out.add(h)
    return sorted(out) if out else None


def _to_float(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        return round(float(val), 4)
    except (TypeError, ValueError):
        return None


def _to_int(val):
    if val is None or isinstance(val, bool):
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _mask_email_or_name(val):
    s = str(val or "").strip()
    if not s:
        return ""
    if "@" in s:
        local, dom = s.split("@", 1)
        if len(local) <= 2:
            return local[:1] + "***@" + dom
        return local[:2] + "***@" + dom
    if len(s) > 18:
        return s[:15] + "…"
    return s


# ---- 磁盘读写与脱敏视图 -------------------------------------------------------

def _file_path(accounts_dir):
    return os.path.join(accounts_dir, FILENAME)


def _default_doc():
    return {
        "schema_version": SCHEMA_VERSION,
        "identity_salt": "",
        "revision": 0,
        "auto_enabled": True,
        "schedule_hours": list(DEFAULT_SCHEDULE_HOURS),
        "sites": [],
        "history": [],
    }


def _normalize_state(raw):
    s = raw if isinstance(raw, dict) else {}
    extra = s.get("extra") if isinstance(s.get("extra"), dict) else {}
    # 旧版查余额会推进 last_date_bj，已知的实际签到时间优先。
    checked_at = float(s.get("last_checkin_at") or 0)
    legacy_date = beijing_today(checked_at) if checked_at else str(s.get("last_date_bj") or "")
    checked_date = str(s.get("last_checkin_date_bj", legacy_date if s.get("checked_in_today") else "") or "")
    reward_date = str(s.get("reward_date_bj", checked_date if s.get("today_reward") is not None else "") or "")
    return {
        "last_checked_at": float(s.get("last_checked_at") or 0),
        "last_checkin_at": checked_at,
        "last_checkin_date_bj": checked_date,
        "reward_date_bj": reward_date,
        "last_status": str(s.get("last_status") or "never"),
        "last_message": sanitize_error(s.get("last_message") or "", 200),
        "last_period_key": str(s.get("last_period_key") or ""),
        "last_date_bj": str(s.get("last_date_bj") or ""),
        "next_reset_at": float(s.get("next_reset_at") or 0),
        "next_reset_iso": str(s.get("next_reset_iso") or ""),
        "checked_in_today": bool(s.get("checked_in_today")),
        "balance": _to_float(s.get("balance")),
        "currency": str(s.get("currency") or "$"),
        "today_reward": _to_float(s.get("today_reward")),
        "streak": _to_int(s.get("streak")),
        "month_count": _to_int(s.get("month_count")),
        "month_total": _to_float(s.get("month_total")),
        "account_label": str(s.get("account_label") or ""),
        "extra": extra,
    }


def _normalize_site(raw):
    if not isinstance(raw, dict):
        return None
    base = normalize_origin(raw.get("base_url") or raw.get("page_url") or "")
    if not base:
        return None
    sid = re.sub(r"[^a-zA-Z0-9_\-.]+", "-", str(raw.get("id") or "").strip()).strip("-")[:48]
    if not sid:
        sid = slug_from_origin(base)
    adapter = str(raw.get("adapter") or "auto").strip().lower()
    if adapter not in ADAPTERS:
        adapter = "auto"
    proxy_mode = str(raw.get("proxy_mode") or "system").strip().lower()
    if proxy_mode not in PROXY_MODES:
        proxy_mode = "system"
    auth_mode = str(raw.get("auth_mode") or "token").strip().lower()
    if auth_mode not in AUTH_MODES:
        auth_mode = "token"
    page_url = str(raw.get("page_url") or "").strip()
    if not page_url or not re.match(r"^https?://", page_url, re.I):
        page_url = base
    api_base_url = str(raw.get("api_base_url") or "").strip().rstrip("/")
    if not api_base_url:
        api_base_url = base + "/v1"
    custom_raw = raw.get("custom") if isinstance(raw.get("custom"), dict) else {}
    custom_headers = {}
    if isinstance(custom_raw.get("headers"), dict):
        for k, v in custom_raw["headers"].items():
            kk = str(k or "").strip()
            if kk:
                custom_headers[kk] = str(v or "")
    return {
        "id": sid,
        "account_name": str(raw.get("account_name") or "").strip()[:40],
        "identity_key": str(raw.get("identity_key") or ""),
        "identity_source": str(raw.get("identity_source") or "unknown"),
        "identity_verified": raw.get("identity_verified") is True,
        "credential_fingerprint": str(raw.get("credential_fingerprint") or ""),
        "credential_revision": int(raw.get("credential_revision") or 0),
        "config_revision": int(raw.get("config_revision") or 0),
        "name": str(raw.get("name") or slug_from_origin(base)).strip()[:64],
        "base_url": base,
        "page_url": page_url[:240],
        "api_base_url": api_base_url[:240],
        "adapter": adapter,
        "enabled": raw.get("enabled") is not False,
        "turnstile_login": bool(raw.get("turnstile_login")),
        "proxy_mode": proxy_mode,
        "proxy_slot": str(raw.get("proxy_slot") or "").strip()[:64],
        "proxy_url": str(raw.get("proxy_url") or "").strip()[:240],
        "insecure_tls": bool(raw.get("insecure_tls")),
        "auth_mode": auth_mode,
        "auth_token": str(raw.get("auth_token") or "").strip(),
        "refresh_token": str(raw.get("refresh_token") or "").strip(),
        "user_id": str(raw.get("user_id") or "").strip()[:64],
        "cookie": str(raw.get("cookie") or "").strip(),
        "email": str(raw.get("email") or "").strip()[:120],
        "password": str(raw.get("password") or "").strip(),
        "custom": {
            "status_url": str(custom_raw.get("status_url") or "").strip()[:240],
            "checkin_url": str(custom_raw.get("checkin_url") or "").strip()[:240],
            "checkin_method": str(custom_raw.get("checkin_method") or "POST").strip().upper() or "POST",
            "headers": custom_headers,
            "body": str(custom_raw.get("body") or "").strip()[:2000],
            "success_keyword": str(custom_raw.get("success_keyword") or "").strip()[:120],
        },
        "note": str(raw.get("note") or "").strip()[:200],
        "state": _normalize_state(raw.get("state")),
    }


def load(accounts_dir):
    with _LOCK:
        path = _file_path(accounts_dir)
        if not accounts_dir:
            return _default_doc()
        try:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            return _normalize_doc(raw)
        except FileNotFoundError:
            return _default_doc()
        except (OSError, ValueError, TypeError, OverflowError, RecursionError) as exc:
            raise RelayConfigCorrupt("relay-checkins.json 无法读取或格式损坏，已保护原文件") from exc


def _normalize_doc(raw):
    if not isinstance(raw, dict) or not isinstance(raw.get("sites"), list):
        raise ValueError("invalid relay document")
    if raw.get("schema_version", 1) != SCHEMA_VERSION or not isinstance(raw.get("history", []), list):
        raise ValueError("unsupported relay document")
    sites = []
    seen = set()
    for item in raw["sites"]:
        norm = _normalize_site(item)
        if not norm or norm["id"] in seen:
            raise ValueError("invalid or duplicate relay account")
        seen.add(norm["id"])
        sites.append(norm)
    return {
        "schema_version": SCHEMA_VERSION,
        "revision": int(raw.get("revision") or 0),
        "identity_salt": str(raw.get("identity_salt") or ""),
        "auto_enabled": raw.get("auto_enabled") is not False,
        "schedule_hours": _normalize_hours(raw.get("schedule_hours")) or list(DEFAULT_SCHEDULE_HOURS),
        "sites": sites,
        "history": [h for h in raw.get("history", []) if isinstance(h, dict)][-MAX_HISTORY:],
    }


def _save_doc(accounts_dir, doc):
    path = _file_path(accounts_dir)
    os.makedirs(accounts_dir, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{random.randint(1000, 9999)}.tmp"
    doc["schema_version"] = SCHEMA_VERSION
    doc["revision"] = int(doc.get("revision") or 0) + 1
    doc["history"] = list(doc.get("history") or [])[-MAX_HISTORY:]
    try:
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass
    return doc


def has_credentials(site):
    if not isinstance(site, dict):
        return False
    if site.get("auth_token") or site.get("refresh_token") or site.get("cookie"):
        return True
    if site.get("email") and site.get("password") and not site.get("turnstile_login"):
        return True
    custom = site.get("custom") or {}
    if site.get("adapter") == "custom_http" and custom.get("checkin_url"):
        return True
    return False


def is_site_checked_in_current_period(site, now=None):
    """判断该站点在当前签到周期内是否已签到（兼容北京时间自然日与 next_reset_at 周期）。"""
    now_ts = time.time() if now is None else float(now)
    st = (site or {}).get("state") or {}
    if not st.get("checked_in_today"):
        return False
    nxt = float(st.get("next_reset_at") or 0)
    if nxt > 0:
        return now_ts < nxt
    return st.get("last_checkin_date_bj", st.get("last_date_bj")) == beijing_today(now_ts)


def is_site_due(site, now=None):
    """判断该站点当前是否需要自动签到。"""
    now_ts = time.time() if now is None else float(now)
    if not site or site.get("enabled") is False:
        return False
    if not has_credentials(site):
        return False
    st = site.get("state") or {}
    if st.get("last_status") == "blocked_captcha" and st.get("last_date_bj") == beijing_today(now_ts):
        return False
    return not is_site_checked_in_current_period(site, now_ts)


def redact_site(site, now=None):
    now_ts = time.time() if now is None else float(now)
    tok = str(site.get("auth_token") or "")
    exp = decode_jwt_exp(tok)
    exp_in = (exp - int(now_ts)) if exp > 0 else None
    if not tok and not site.get("cookie") and not site.get("refresh_token"):
        tok_health = "missing"
    elif exp > 0:
        if exp_in <= 0:
            tok_health = "expired"
        elif exp_in < 86400:
            tok_health = "expiring"
        else:
            tok_health = "ok"
    else:
        tok_health = "ok" if has_credentials(site) else "missing"

    st = dict(_normalize_state(site.get("state")))
    checked_now = is_site_checked_in_current_period(site, now_ts)
    st["checked_in_now"] = checked_now
    st["checked_in_today"] = checked_now
    if st["reward_date_bj"] != beijing_today(now_ts):
        st["today_reward"] = None
    custom = site.get("custom") or {}
    return {
        "id": site["id"],
        "account_name": site.get("account_name", ""),
        "identity_source": site.get("identity_source", "unknown"),
        "identity_verified": bool(site.get("identity_verified")),
        "config_revision": site.get("config_revision", 0),
        "credential_revision": site.get("credential_revision", 0),
        "name": site["name"],
        "base_url": site["base_url"],
        "page_url": site["page_url"],
        "api_base_url": site["api_base_url"],
        "adapter": site["adapter"],
        "adapter_label": ADAPTER_LABELS.get(site["adapter"], site["adapter"]),
        "enabled": bool(site.get("enabled", True)),
        "turnstile_login": bool(site.get("turnstile_login")),
        "proxy_mode": site.get("proxy_mode", "system"),
        "proxy_slot": site.get("proxy_slot", ""),
        "proxy_url_masked": mask_secret(site.get("proxy_url", "")),
        "has_custom_body": bool(custom.get("body")),
        "insecure_tls": bool(site.get("insecure_tls")),
        "auth_mode": site.get("auth_mode", "token"),
        "has_credentials": has_credentials(site),
        "has_token": bool(tok),
        "token_masked": mask_secret(tok),
        "has_refresh_token": bool(site.get("refresh_token")),
        "has_cookie": bool(site.get("cookie")),
        "has_password": bool(site.get("password")),
        "email_masked": _mask_email_or_name(site.get("email") or ""),
        "user_id": site.get("user_id", ""),
        "token_exp_at": exp,
        "token_expires_in_sec": exp_in,
        "token_health": tok_health,
        "custom": {
            "status_url": custom.get("status_url", ""),
            "checkin_url": custom.get("checkin_url", ""),
            "checkin_method": custom.get("checkin_method", "POST"),
            "header_names": sorted((custom.get("headers") or {}).keys()),
            "has_headers": bool(custom.get("headers")),
            "has_custom_body": bool(custom.get("body")),
            "success_keyword": custom.get("success_keyword", ""),
        },
        "note": site.get("note", ""),
        "state": st,
        "due_now": is_site_due(site, now_ts),
    }


def summarize_doc(doc, now=None):
    now_ts = time.time() if now is None else float(now)
    today = beijing_today(now_ts)
    sites = doc.get("sites") or []
    enabled = [s for s in sites if s.get("enabled") is not False]
    ready = [s for s in enabled if has_credentials(s)]
    checked = [s for s in ready if is_site_checked_in_current_period(s, now_ts)]
    pending = [s for s in ready if is_site_due(s, now_ts)]
    auth_expired = [s for s in ready if (s.get("state") or {}).get("last_status") == "auth_expired"]
    blocked = [s for s in ready if (s.get("state") or {}).get("last_status") == "blocked_captcha"]
    total_balance = 0.0
    has_any_balance = False
    today_reward = 0.0
    for s in sites:
        st = s.get("state") or {}
        cur = str(st.get("currency") or "$")
        bal = _to_float(st.get("balance"))
        if bal is not None and cur == "$":
            total_balance += bal
            has_any_balance = True
        rew = _to_float(st.get("today_reward"))
        if rew is not None and cur == "$" and st.get("reward_date_bj") == today:
            today_reward += rew
    counts = Counter(s["base_url"] for s in sites)
    return {
        "total": len(sites),
        "site_count": len(counts),
        "account_count": len(sites),
        "multi_account_sites": sum(n > 1 for n in counts.values()),
        "enabled": len(enabled),
        "ready": len(ready),
        "checked_in_today": len(checked),
        "pending_today": len(pending),
        "auth_expired": len(auth_expired),
        "blocked_captcha": len(blocked),
        "total_balance": round(total_balance, 2) if has_any_balance else None,
        "today_reward_total": round(today_reward, 2),
        "auto_enabled": bool(doc.get("auto_enabled", True)),
        "schedule_hours": list(doc.get("schedule_hours") or DEFAULT_SCHEDULE_HOURS),
        "today_bj": today,
    }


def _site_groups(sites):
    groups = {}
    for site in sites:
        origin = site["base_url"]
        group = groups.setdefault(origin, {
            "origin": origin, "name": site["name"], "site_ids": [], "account_count": 0,
            "enabled_count": 0, "checked_count": 0, "pending_count": 0, "balances_by_currency": {},
        })
        group["site_ids"].append(site["id"])
        group["account_count"] += 1
        group["enabled_count"] += int(site["enabled"])
        st = site["state"]
        group["checked_count"] += int(site["enabled"] and site["has_credentials"] and st["checked_in_now"])
        group["pending_count"] += int(site["due_now"])
        if st["balance"] is not None:
            balances = group["balances_by_currency"]
            currency = st["currency"]
            balances[currency] = round(balances.get(currency, 0) + st["balance"], 4)
    return list(groups.values())


def load_public(accounts_dir):
    return _public_doc(load(accounts_dir))


def _public_doc(doc):
    now_ts = time.time()
    sites = [redact_site(s, now_ts) for s in doc["sites"]]
    return {
        "schema_version": doc["schema_version"],
        "revision": doc["revision"],
        "config": {
            "auto_enabled": doc["auto_enabled"],
            "schedule_hours": list(doc["schedule_hours"]),
        },
        "summary": summarize_doc(doc, now_ts),
        "sites": sites,
        "site_groups": _site_groups(sites),
        "capabilities": {"multi_account_import": True, "group_run": True},
        "history": list(reversed(doc["history"][-40:])),
        "templates": list(PROTOCOL_TEMPLATES),
        "adapters": [{"id": k, "label": ADAPTER_LABELS[k]} for k in ADAPTERS],
    }


def schedule_hours(accounts_dir):
    doc = load(accounts_dir)
    if not doc.get("auto_enabled", True):
        return []
    if not any(s.get("enabled") is not False and has_credentials(s) for s in doc.get("sites") or []):
        return []
    return list(doc.get("schedule_hours") or DEFAULT_SCHEDULE_HOURS)


def has_due_sites(accounts_dir, now=None):
    doc = load(accounts_dir)
    if not doc.get("auto_enabled", True):
        return False
    now_ts = time.time() if now is None else float(now)
    return any(is_site_due(s, now_ts) for s in doc.get("sites") or [])


# ---- 增删改与预设导入 ---------------------------------------------------------

def _new_site_id(origin, existing):
    while True:
        sid = slug_from_origin(origin) + "-" + secrets.token_hex(6)
        if sid not in existing:
            return sid


def _identity_hint(site):
    claims = _jwt_claims(site.get("auth_token"))
    uid = str(site.get("user_id") or "").strip()
    if uid:
        return "uid", uid, "newapi_user"
    for field in ("sub", "user_id", "uid", "email"):
        value = claims.get(field)
        if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
            value = str(value).strip()
            if field == "email":
                return "email", value.casefold(), "jwt"
            return "uid", value, "jwt"
    return None


def _digest(doc, origin, kind, value):
    if not doc.get("identity_salt"):
        doc["identity_salt"] = secrets.token_hex(32)
    data = json.dumps([origin, kind, value], separators=(",", ":")).encode()
    return "v1:" + kind + ":" + hmac.new(doc["identity_salt"].encode(), data, hashlib.sha256).hexdigest()


def _credential_fingerprint(doc, site):
    # Cookie order and separator whitespace can vary between browser exports.
    pairs = []
    for part in site.get("cookie", "").split(";"):
        name, _, value = part.partition("=")
        if name.strip():
            pairs.append((name.strip(), value.strip()))
    pairs.sort()
    auth = site.get("auth_token") or ""
    if auth or pairs:
        return _digest(doc, site["base_url"], "credential", [auth, pairs])
    if site.get("refresh_token"):
        return _digest(doc, site["base_url"], "refresh", site["refresh_token"])
    return ""


def _set_identity(doc, site, verified=None):
    identity = verified or _identity_hint(site)
    site["credential_fingerprint"] = _credential_fingerprint(doc, site)
    site["identity_key"] = _digest(doc, site["base_url"], *identity[:2]) if identity else ""
    site["identity_source"] = identity[2] if identity else ("cookie" if site.get("cookie") else "unknown")
    site["identity_verified"] = bool(verified)


def save_site(accounts_dir, payload, *, verified_identity=None):
    """新增或更新单个中转站（或更新全局定时配置）；留空凭据默认保留磁盘已有值。"""
    if not isinstance(payload, dict):
        raise ValueError("payload must be an object")
    with _LOCK:
        doc = load(accounts_dir)
        # 允许单独保存全局调度配置
        if "config" in payload and isinstance(payload["config"], dict):
            cfg = payload["config"]
            if "auto_enabled" in cfg:
                doc["auto_enabled"] = bool(cfg["auto_enabled"])
            if "schedule_hours" in cfg:
                hrs = _normalize_hours(cfg["schedule_hours"])
                if not hrs:
                    raise ValueError("签到整点须为 0-23 之间的整数列表")
                doc["schedule_hours"] = hrs
            if "site" not in payload and "base_url" not in payload:
                _save_doc(accounts_dir, doc)
                return _public_doc(doc)

        raw = payload.get("site") if isinstance(payload.get("site"), dict) else payload
        if not isinstance(raw, dict):
            raise ValueError("site must be an object")

        existing_map = {s["id"]: s for s in doc["sites"]}
        old = existing_map.get(str(raw.get("id") or "").strip()) or {}
        if old and "config_revision" in raw and raw["config_revision"] != old["config_revision"]:
            raise RelayConflict("revision_conflict", "账号配置已变化，请刷新后再试")

        merged = dict(old)
        for k in (
            "id", "name", "base_url", "page_url", "api_base_url", "adapter",
            "enabled", "turnstile_login", "proxy_mode", "proxy_slot",
            "insecure_tls", "auth_mode", "user_id", "email", "note", "account_name",
        ):
            if k in raw:
                merged[k] = raw[k]

        # 敏感字段：传入非空则更新，显式 clear_* 则清空，否则保留旧值
        for sec_k, clr_k in (
            ("auth_token", "clear_token"),
            ("refresh_token", "clear_refresh_token"),
            ("cookie", "clear_cookie"),
            ("password", "clear_password"),
            ("proxy_url", "clear_proxy_url"),
        ):
            if raw.get(clr_k):
                merged[sec_k] = ""
            elif str(raw.get(sec_k) or "").strip():
                val = str(raw[sec_k]).strip()
                if sec_k == "auth_token" and val.lower().startswith("bearer "):
                    val = val[7:].strip()
                merged[sec_k] = val
            else:
                merged[sec_k] = old.get(sec_k, "")

        # custom_http 合并保留已有 headers
        if isinstance(raw.get("custom"), dict):
            old_c = old.get("custom") if isinstance(old.get("custom"), dict) else {}
            new_c = dict(old_c)
            for ck in ("status_url", "checkin_url", "checkin_method", "success_keyword"):
                if ck in raw["custom"]:
                    new_c[ck] = raw["custom"][ck]
            if raw["custom"].get("clear_body"):
                new_c["body"] = ""
            elif raw["custom"].get("body"):
                new_c["body"] = raw["custom"]["body"]
            if isinstance(raw["custom"].get("headers"), dict) and raw["custom"]["headers"]:
                new_c["headers"] = raw["custom"]["headers"]
            elif raw["custom"].get("clear_headers"):
                new_c["headers"] = {}
            merged["custom"] = new_c

        norm = _normalize_site(merged)
        if not norm:
            raise ValueError("请输入有效的中转站网址（例如 https://your-relay.example.com）")
        # 保留既有运行状态（换了新凭据时自动清除旧 auth_expired 警告）
        norm["state"] = _normalize_state(old.get("state"))
        if str(raw.get("auth_token") or "").strip() or str(raw.get("refresh_token") or "").strip() or str(raw.get("cookie") or "").strip():
            if norm["state"].get("last_status") == "auth_expired":
                norm["state"]["last_status"] = "never"
                norm["state"]["last_message"] = "已更新凭据，待检测"

        if old and old["base_url"] != norm["base_url"] and has_credentials(old):
            raise RelayConflict("origin_mismatch", "已绑定凭据的账号不能更换站点，请新增账号")
        if not old and (not raw.get("id") or norm["id"] in existing_map):
            norm["id"] = _new_site_id(norm["base_url"], existing_map)
        fields = ("base_url", "auth_token", "refresh_token", "cookie", "user_id", "email", "password",
                  "auth_mode", "custom", "adapter", "turnstile_login")
        changed = any(norm[k] != old.get(k) for k in fields)
        # A deleted and re-created explicit ID must also invalidate old workers.
        norm["credential_revision"] = old.get("credential_revision", doc["revision"]) + int(changed)
        norm["config_revision"] = old.get("config_revision", 0) + 1
        if verified_identity or changed or not norm["credential_fingerprint"]:
            _set_identity(doc, norm, verified_identity)
        existing_map[norm["id"]] = norm
        doc["sites"] = list(existing_map.values())
        _save_doc(accounts_dir, doc)
        out = _public_doc(doc)
        out["saved_site"] = redact_site(norm)
        return out


def delete_site(accounts_dir, site_id):
    sid = str(site_id or "").strip()
    if not sid:
        raise ValueError("id required")
    with _LOCK:
        doc = load(accounts_dir)
        before = len(doc["sites"])
        doc["sites"] = [s for s in doc["sites"] if s["id"] != sid]
        if len(doc["sites"]) == before:
            raise KeyError("未找到该中转站: " + sid)
        _save_doc(accounts_dir, doc)
        return load_public(accounts_dir)


def batch_add_urls(accounts_dir, raw_urls, proxy_mode="system", proxy_slot="", proxy_url="", insecure_tls=False):
    """批量解析多行网址（支持纯 URL 或 Markdown 链接 [名称](URL)），并发自动探测并去重添加。"""
    items = []
    seen_origins = set()
    if isinstance(raw_urls, str):
        lines = raw_urls.splitlines()
    elif isinstance(raw_urls, (list, tuple)):
        lines = [str(x or "") for x in raw_urls]
    else:
        raise ValueError("请粘贴至少一个中转站网址（每行一个）")

    for line in lines:
        s = str(line or "").strip()
        if not s:
            continue
        custom_name = ""
        m_md = re.search(r"\[([^\]]+)\]\((https?://[^\s)]+)\)", s)
        if m_md:
            custom_name = m_md.group(1).strip()
            url = m_md.group(2).strip()
        else:
            m_u = re.search(r"https?://[^\s'\"<>]+", s)
            url = m_u.group(0).rstrip("',;\"])") if m_u else s
        origin = normalize_origin(url)
        if not origin or origin in seen_origins:
            continue
        seen_origins.add(origin)
        items.append({"url": url, "origin": origin, "name_hint": custom_name})

    if not items:
        raise ValueError("未识别到有效网址，请粘贴以 https:// 开头的站点地址（支持多行）")
    items = items[:20]

    existing_origins = {s["base_url"] for s in load(accounts_dir).get("sites") or []}
    to_probe = [it for it in items if it["origin"] not in existing_origins]
    skipped = [it["origin"] for it in items if it["origin"] in existing_origins]

    def _probe_one(it):
        det = detect_site(
            it["url"], accounts_dir=accounts_dir,
            proxy_mode=proxy_mode, proxy_slot=proxy_slot, proxy_url=proxy_url,
            insecure_tls=insecure_tls,
        )
        return it, det

    probed = []
    if to_probe:
        with ThreadPoolExecutor(max_workers=min(4, len(to_probe))) as ex:
            probed = list(ex.map(_probe_one, to_probe))

    added = []
    failed = []
    for it, det in probed:
        if det.get("ok"):
            site_payload = {
                "name": det["name"] or it["name_hint"] or slug_from_origin(it["origin"]),
                "base_url": det["base_url"],
                "page_url": it["url"],
                "api_base_url": det["api_base_url"],
                "adapter": det["adapter"],
                "turnstile_login": bool(det.get("turnstile_login")),
                "auth_mode": det.get("auth_mode") or "token",
                "proxy_mode": proxy_mode or "system",
                "proxy_slot": proxy_slot or "",
                "proxy_url": proxy_url or "",
                "insecure_tls": bool(insecure_tls),
                "note": det.get("hint") or "",
            }
        elif det.get("cf_blocked"):
            failed.append({"url": it["url"], "error": det.get("error") or "触发 Cloudflare / 人机验证"})
            continue
        else:
            fallback_name = it["name_hint"] or slug_from_origin(it["origin"])
            site_payload = {
                "name": fallback_name,
                "base_url": it["origin"],
                "page_url": it["url"],
                "api_base_url": it["origin"] + "/v1",
                "adapter": "auto",
                "proxy_mode": proxy_mode or "system",
                "proxy_slot": proxy_slot or "",
                "proxy_url": proxy_url or "",
                "insecure_tls": bool(insecure_tls),
                "note": det.get("error") or "待首次检测自动识别协议",
            }
        with _LOCK:
            if any(s["base_url"] == it["origin"] for s in load(accounts_dir)["sites"]):
                skipped.append(it["origin"])
                continue
            save_site(accounts_dir, site_payload)
        added.append({k: site_payload[k] for k in ("name", "base_url", "adapter")})

    out = load_public(accounts_dir)
    out["added"] = added
    out["skipped"] = skipped
    out["failed"] = failed
    return out


# ---- 代理与 HTTP 底层（单站隔离、绝不修改全局 SSL/Proxy） -----------------------

def _resolve_proxy_url(accounts_dir, site_or_opts):
    mode = str((site_or_opts or {}).get("proxy_mode") or "system").strip().lower()
    if mode == "direct":
        return ""
    if mode == "custom":
        return str((site_or_opts or {}).get("proxy_url") or "").strip()
    if mode == "slot":
        slot_id = str((site_or_opts or {}).get("proxy_slot") or "").strip()
        if slot_id and accounts_dir:
            try:
                import wb_settings
                for entry in wb_settings.proxy_slots(accounts_dir):
                    if str(entry.get("id") or "") == slot_id:
                        return str(entry.get("url") or "").strip()
            except Exception:
                pass
        return ""
    # mode == "system"
    for env_k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        v = str(os.environ.get(env_k) or "").strip()
        if v:
            return v
    try:
        import wb_nettools
        sp = wb_nettools.system_proxy() or {}
        if sp.get("enabled") and sp.get("server"):
            srv = str(sp["server"]).strip()
            if srv and not re.match(r"^[a-z]+://", srv, re.I):
                srv = "http://" + srv
            return srv
    except Exception:
        pass
    try:
        proxies = urllib.request.getproxies() or {}
        return str(proxies.get("https") or proxies.get("http") or "").strip()
    except Exception:
        return ""


class _SameOriginRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if normalize_origin(req.full_url) != normalize_origin(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _build_opener(proxy_url="", insecure_tls=False):
    handlers = [_SameOriginRedirect()]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        # 显式清空代理句柄以支持 direct 模式
        handlers.append(urllib.request.ProxyHandler({}))
    if insecure_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    return urllib.request.build_opener(*handlers)


def _is_cf_or_captcha(status, headers, body):
    hdr_l = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    low = str(body or "").lower()
    if "cf-mitigated" in hdr_l:
        return True
    if status in (403, 503) and any(
        k in low for k in (
            "just a moment", "challenge-platform", "cf-turnstile",
            "attention required! | cloudflare", "enable javascript and cookies to continue",
        )
    ):
        return True
    if any(k in low for k in ("turnstile", "验证码校验失败", "人机验证", "captcha required", "captcha failed")):
        # 仅在非成功页/错误响应里命中
        if status >= 400 or '"code":0' not in low.replace(" ", ""):
            return True
    return False


def _http_request(url, method="GET", headers=None, json_body=None, raw_body=None,
                  proxy_url="", insecure_tls=False, timeout=REQUEST_TIMEOUT, max_bytes=512000):
    hdrs = {
        "User-Agent": BROWSER_UA,
        "Accept": "application/json, text/plain, */*",
    }
    if headers:
        hdrs.update(headers)
    data = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif raw_body is not None:
        data = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
    elif method.upper() in ("POST", "PUT", "PATCH"):
        data = b""
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method.upper())
    opener = _build_opener(proxy_url=proxy_url, insecure_tls=insecure_tls)
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes).decode("utf-8", "replace")
            st = getattr(resp, "status", 200)
            rh = dict(resp.headers.items())
    except urllib.error.HTTPError as exc:
        st = exc.code
        rh = dict(exc.headers.items()) if exc.headers else {}
        try:
            raw = exc.read(65536).decode("utf-8", "replace")
        except Exception:
            raw = ""
    except Exception as exc:
        return {
            "ok": False, "status": 0, "headers": {}, "text": "",
            "json": None, "cf_blocked": False,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": sanitize_error(f"{type(exc).__name__}: {exc}"),
        }
    lat = int((time.monotonic() - t0) * 1000)
    parsed = None
    stripped = raw.lstrip()
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = None
    cf = _is_cf_or_captcha(st, rh, raw)
    return {
        "ok": 200 <= st < 300,
        "status": st,
        "headers": rh,
        "text": raw,
        "json": parsed,
        "cf_blocked": cf,
        "latency_ms": lat,
        "error": "" if (200 <= st < 300) else sanitize_error(f"HTTP {st}"),
    }


# ---- 站点自动识别与浏览器脚本导入解析 -----------------------------------------

def detect_site(raw_url, accounts_dir=None, proxy_mode="system", proxy_slot="", proxy_url="", insecure_tls=False):
    """自动识别中转站面板类型、站点名、签到协议与 Turnstile 状态（不绕过任何验证）。"""
    origin = normalize_origin(raw_url)
    if not origin:
        return {"ok": False, "error": "请输入有效的网址（如 https://your-relay.example.com）"}
    page_url = str(raw_url or "").strip()
    if not re.match(r"^https?://", page_url, re.I):
        page_url = origin
    eff_proxy = _resolve_proxy_url(accounts_dir, {
        "proxy_mode": proxy_mode, "proxy_slot": proxy_slot, "proxy_url": proxy_url,
    })

    # 1. 探测 Sub2API 公开配置
    pub = _http_request(
        origin + "/api/v1/settings/public",
        proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=DETECT_TIMEOUT, max_bytes=3000000,
    )
    if pub.get("cf_blocked"):
        return {
            "ok": False,
            "cf_blocked": True,
            "origin": origin,
            "error": "目标站点触发了 Cloudflare / 人机验证，网关不会绕过验证，请人工在浏览器操作",
        }
    if pub.get("ok") and isinstance(pub.get("json"), dict) and isinstance(pub["json"].get("data"), dict):
        data = pub["json"]["data"]
        site_name = str(data.get("site_name") or slug_from_origin(origin)).strip()
        version = str(data.get("version") or "").strip()
        turnstile = bool(
            data.get("turnstile_enabled")
            or data.get("tencent_captcha_enabled")
            or data.get("aliyun_captcha_enabled")
        )
        api_base = str(data.get("api_base_url") or "").strip().rstrip("/")
        if not api_base:
            api_base = origin + "/v1"
        elif not api_base.endswith("/v1"):
            api_base = api_base + "/v1"

        menu_items = data.get("custom_menu_items") if isinstance(data.get("custom_menu_items"), list) else []
        menu_urls = [str(m.get("url") or "").lower() for m in menu_items if isinstance(m, dict)]

        adapter = ""
        detected_hint = ""
        # 优先根据 custom_menu_items 与页面路径判断
        if any("/perks" in u for u in menu_urls) or "/perks" in page_url.lower():
            p_chk = _http_request(origin + "/perks/api/status", proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=6)
            if p_chk["status"] in (200, 401, 403):
                adapter = "sub2api_perks"
                detected_hint = "检测到 Sub2API 福利补给页 (/perks/api/checkin)"

        if not adapter and (any("/checkin" in u for u in menu_urls) or "/daily-checkin" in page_url.lower()):
            c_chk = _http_request(origin + "/api/checkin/status", proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=6)
            if c_chk["status"] in (200, 401, 403):
                adapter = "sub2api_custom_checkin"
                detected_hint = "检测到 Sub2API 周期签到接口 (/api/checkin)"

        if not adapter:
            for ep, adp, hint in (
                ("/api/v1/redeem/checkin", "sub2api_redeem", "检测到 Sub2API 兑换页签到 (/api/v1/redeem/checkin)"),
                ("/api/v1/user/checkin", "sub2api_user_checkin", "检测到 Sub2API 仪表盘签到 (/api/v1/user/checkin)"),
                ("/api/checkin/status", "sub2api_custom_checkin", "检测到 Sub2API 周期签到接口 (/api/checkin)"),
                ("/perks/api/status", "sub2api_perks", "检测到 Sub2API 福利补给页 (/perks/api/checkin)"),
            ):
                chk = _http_request(origin + ep, proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=6)
                if chk["status"] in (200, 401, 403):
                    adapter = adp
                    detected_hint = hint
                    break

        if not adapter:
            adapter = "sub2api_redeem"
            detected_hint = "识别为 Sub2API 站点（未命中已知签到端点，可在高级设置改选协议）"

        return {
            "ok": True,
            "panel_type": "sub2api",
            "id": slug_from_origin(origin),
            "name": site_name,
            "base_url": origin,
            "page_url": page_url,
            "api_base_url": api_base,
            "adapter": adapter,
            "adapter_label": ADAPTER_LABELS.get(adapter, adapter),
            "version": version,
            "turnstile_login": turnstile,
            "hint": detected_hint,
        }

    # 2. 探测 New API / One API / Veloera
    nap = _http_request(
        origin + "/api/status",
        proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=DETECT_TIMEOUT,
    )
    if nap.get("cf_blocked"):
        return {
            "ok": False,
            "cf_blocked": True,
            "origin": origin,
            "error": "目标站点触发了 Cloudflare / 人机验证，网关不会绕过验证，请人工在浏览器操作",
        }
    if nap.get("ok") and isinstance(nap.get("json"), dict) and isinstance(nap["json"].get("data"), dict):
        d = nap["json"]["data"]
        site_name = str(d.get("system_name") or slug_from_origin(origin)).strip()
        turnstile = bool(d.get("turnstile_check"))
        return {
            "ok": True,
            "panel_type": "newapi",
            "id": slug_from_origin(origin),
            "name": site_name,
            "base_url": origin,
            "page_url": page_url,
            "api_base_url": origin + "/v1",
            "adapter": "newapi_checkin",
            "adapter_label": ADAPTER_LABELS["newapi_checkin"],
            "version": str(d.get("version") or ""),
            "turnstile_login": turnstile,
            "hint": "检测到 New API / One API / Veloera 站点 (/api/user/checkin)",
        }

    # 3. 探测 Session Cookie 类控制台（/api/me + /api/checkin，如开发者控制台/公益中转）
    me_probe = _http_request(
        origin + "/api/me",
        proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=DETECT_TIMEOUT,
    )
    if me_probe.get("cf_blocked"):
        return {
            "ok": False,
            "cf_blocked": True,
            "origin": origin,
            "error": "目标站点触发了 Cloudflare / 人机验证，网关不会绕过验证，请人工在浏览器操作",
        }
    me_j = me_probe.get("json") if isinstance(me_probe.get("json"), dict) else None
    is_session_api = bool(me_j and ("user" in me_j or "checkin" in me_j))
    cfg_j = None
    if is_session_api or me_probe["status"] == 401:
        cfg_probe = _http_request(
            origin + "/api/config",
            proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=6,
        )
        if isinstance(cfg_probe.get("json"), dict):
            cfg_j = cfg_probe["json"]
            if not is_session_api and ("levels" in cfg_j or "models" in cfg_j or "captcha" in cfg_j):
                is_session_api = True
    if is_session_api:
        site_name = ""
        if isinstance(cfg_j, dict):
            site_name = str(cfg_j.get("siteName") or cfg_j.get("site_name") or cfg_j.get("name") or "").strip()
        if not site_name:
            pg = _http_request(origin + "/", proxy_url=eff_proxy, insecure_tls=insecure_tls, timeout=6, max_bytes=32768)
            m_t = re.search(r"<title[^>]*>(.*?)</title>", pg.get("text") or "", re.S | re.I)
            if m_t:
                raw_t = re.sub(r"\s+", " ", m_t.group(1)).strip()
                # 常见标题："站点名 — 副标题" / "控制台 · 站点名"
                if " — " in raw_t:
                    site_name = raw_t.split(" — ", 1)[0].strip()
                elif " - " in raw_t:
                    site_name = raw_t.split(" - ", 1)[0].strip()
                elif " · " in raw_t:
                    site_name = raw_t.split(" · ")[-1].strip()
                else:
                    site_name = raw_t
        if not site_name:
            site_name = slug_from_origin(origin)
        cap = (cfg_j.get("captcha") if isinstance(cfg_j, dict) and isinstance(cfg_j.get("captcha"), dict) else {})
        turnstile = bool(
            cap.get("required")
            or cap.get("enabled")
            or (isinstance(cfg_j, dict) and cfg_j.get("turnstileEnabled"))
        )
        return {
            "ok": True,
            "panel_type": "session_api",
            "id": slug_from_origin(origin),
            "name": site_name[:64],
            "base_url": origin,
            "page_url": page_url,
            "api_base_url": origin + "/v1",
            "adapter": "session_api_checkin",
            "adapter_label": ADAPTER_LABELS["session_api_checkin"],
            "version": "",
            "turnstile_login": turnstile,
            "auth_mode": "cookie",
            "hint": "检测到 Session Cookie 控制台 (/api/me + /api/checkin)；请在 F12 网络页右键「复制为 cURL」一键导入",
        }

    if pub["status"] == 0 and nap["status"] == 0 and me_probe["status"] == 0:
        return {
            "ok": False,
            "origin": origin,
            "error": "无法连接站点（%s）；如果站点在海外或套了 Cloudflare，请切换「跟随系统代理」或绑定代理槽位"
                     % (pub.get("error") or nap.get("error") or me_probe.get("error") or "网络不可达"),
        }

    return {
        "ok": True,
        "panel_type": "custom",
        "id": slug_from_origin(origin),
        "name": slug_from_origin(origin),
        "base_url": origin,
        "page_url": page_url,
        "api_base_url": origin + "/v1",
        "adapter": "custom_http",
        "adapter_label": ADAPTER_LABELS["custom_http"],
        "version": "",
        "turnstile_login": False,
        "hint": "未识别到 Sub2API / New API / Session Cookie 标准接口，已设为自定义 HTTP 模式",
    }


def _normalize_curl_text(text):
    """兼容 Chrome/Edge 复制的 cURL (bash) 与 Windows cURL (cmd) 的 caret(^) 转义。"""
    s = str(text or "")
    # 去掉 bash 与 cmd 的续行符
    s = re.sub(r"\\\r?\n", " ", s)
    s = re.sub(r"\^\r?\n", " ", s)
    # 若存在典型的 Windows cmd curl 转义（如 ^"https://...^"），还原 ^X 转义
    if '^"' in s or "curl ^" in s.lower():
        s = re.sub(r"\^(.)", r"\1", s)
    return s


def parse_paste_import(raw_text):
    """解析用户粘贴的浏览器提取 JSON / cURL (bash & cmd) / URL+Token / Cookie 文本。"""
    text = str(raw_text or "").strip()
    if not text:
        raise ValueError("请粘贴从浏览器提取的 JSON、cURL 命令或网址 + Token/Cookie")
    result = {
        "url": "",
        "page_url": "",
        "auth_token": "",
        "refresh_token": "",
        "cookie": "",
        "user_id": "",
        "name": "",
        "username": "",
        "email": "",
        "account_name": "",
        "account_note": "",
    }
    # 1. JSON 格式（一键浏览器提取脚本输出）
    stripped = text.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                result["url"] = str(obj.get("url") or obj.get("origin") or obj.get("base_url") or "").strip()
                tok = str(obj.get("auth_token") or obj.get("token") or obj.get("access_token") or "").strip()
                if tok.lower().startswith("bearer "):
                    tok = tok[7:].strip()
                result["auth_token"] = tok
                result["refresh_token"] = str(obj.get("refresh_token") or "").strip()
                result["cookie"] = str(obj.get("cookie") or "").strip()
                result["user_id"] = str(obj.get("user_id") or obj.get("new_api_user") or "").strip()
                result["name"] = str(obj.get("name") or obj.get("site_name") or "").strip()
                for field in ("username", "email", "account_name", "account_note"):
                    result[field] = str(obj.get(field) or "").strip()
                if result["auth_token"] or result["refresh_token"] or result["cookie"]:
                    return result
                if result["url"]:
                    raise ValueError(
                        "未从浏览器 localStorage 提取到 Token（该站点使用 HttpOnly Cookie 会话）。"
                        "请按 F12 切到「网络 (Network)」标签 → 刷新页面 → 右键任意 /api/me 或 /api/user 请求 → "
                        "「复制 → 以 cURL (bash) 格式复制」，直接粘贴到此处即可一键导入！"
                    )
        except ValueError:
            raise
        except Exception:
            pass

    # 2. cURL (bash / Windows cmd) 与自由文本提取 URL、Bearer Token、Cookie、New-Api-User
    norm = _normalize_curl_text(text)
    m_url = re.search(r"https?://[^\s'\"<>\\]+", norm)
    if m_url:
        result["url"] = m_url.group(0).rstrip("',;\"\\")
    m_jwt = re.search(r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,})\b", norm)
    if m_jwt:
        result["auth_token"] = m_jwt.group(1)
    else:
        m_bearer = re.search(r"(?i)Authorization\s*:\s*Bearer\s+([A-Za-z0-9._\-~+/=]{12,})", norm)
        if m_bearer:
            result["auth_token"] = m_bearer.group(1).strip()
    m_ref = re.search(r"(?i)refresh_token[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9._\-~+/=]{12,})", norm)
    if m_ref:
        result["refresh_token"] = m_ref.group(1).strip()

    # 提取 Cookie：兼容 Chrome/Edge 的 -b '...' / --cookie '...'、-H 'cookie: ...' 及原始 Cookie: 头
    ck_patterns = (
        r"(?:^|\s)(?:-b|--cookie)\s+'([^']+)'",
        r'(?:^|\s)(?:-b|--cookie)\s+"([^"]+)"',
        r"(?i)(?:-H|--header)\s+'cookie\s*:\s*([^']+)'",
        r'(?i)(?:-H|--header)\s+"cookie\s*:\s*([^"]+)"',
        r"(?i)(?:^|\n)\s*cookie\s*:\s*([^\r\n'\"]+)",
    )
    for pat in ck_patterns:
        m_ck = re.search(pat, norm)
        if m_ck and m_ck.group(1).strip():
            result["cookie"] = m_ck.group(1).strip()
            break

    m_uid = re.search(r"(?i)New-Api-User\s*:\s*([0-9]+)", norm)
    if m_uid:
        result["user_id"] = m_uid.group(1).strip()
    m_ref_hdr = re.search(r"(?i)(?:-H|--header)\s+['\"]referer\s*:\s*(https?://[^'\"\s]+)['\"]", norm)
    if m_ref_hdr:
        result["page_url"] = m_ref_hdr.group(1).strip()

    if not result["url"] and not result["auth_token"] and not result["cookie"]:
        raise ValueError("未能从文本中识别出网址、Token 或 Cookie；Token 站请用提取代码，Cookie 站请在 F12 网络页「复制为 cURL」后粘贴")
    if result["url"] and not result["auth_token"] and not result["refresh_token"] and not result["cookie"]:
        raise ValueError("已识别到网址，但未包含 Token 或 Cookie；请确保在「网络 (Network)」页右键已登录的 API 请求选择「以 cURL (bash) 格式复制」")
    return result


def _verify_import_identity(accounts_dir, site):
    """Read the current principal without using any previously stored credentials."""
    origin = site["base_url"]
    url = urllib.parse.urlsplit(origin)
    if url.scheme != "https" and url.hostname not in ("127.0.0.1", "::1", "localhost"):
        return None
    adapter = site["adapter"]
    if adapter.startswith("sub2api_"):
        path, source = "/api/v1/auth/me", "sub2api_me"
    elif adapter == "newapi_checkin":
        path, source = "/api/user/self", "newapi_self"
    elif adapter == "session_api_checkin":
        path, source = "/api/me", "session_me"
    else:
        return None
    headers = {}
    if site.get("auth_token"):
        headers["Authorization"] = "Bearer " + site["auth_token"]
    if site.get("cookie") and source != "sub2api_me":
        headers["Cookie"] = site["cookie"]
    if not headers:
        return None
    if site.get("user_id") and source == "newapi_self":
        headers["New-Api-User"] = site["user_id"]
    res = _http_request(origin + path, headers=headers, timeout=5,
                        proxy_url=_resolve_proxy_url(accounts_dir, site))
    body = res.get("json")
    if res.get("cf_blocked"):
        raise ValueError("站点要求人工验证，请先在浏览器完成验证")
    if res.get("status") in (401, 403):
        # The supplied principal was explicitly rejected. An unverified hint
        # must not replace a working account on this basis.
        site["identity_rejected"] = True
        return None
    if not res.get("ok") or not isinstance(body, dict):
        return None
    if body.get("success") is False or body.get("ok") is False or body.get("code") not in (None, 0, 200):
        return None
    profile = body.get("user") if source == "session_me" else body.get("data", body)
    if not isinstance(profile, dict):
        return None
    uid = profile.get("id") or profile.get("user_id")
    uid = str(uid).strip() if type(uid) in (int, str) else ""
    if uid:
        if source == "newapi_self" and site.get("user_id") and site["user_id"] != uid:
            raise RelayConflict("identity_mismatch", "站点返回的账号与指定 User ID 不一致")
        return "uid", uid, source
    email = profile.get("email")
    email = email.strip().casefold() if isinstance(email, str) else ""
    return ("email", email, source) if email else None


def _import_candidates(doc, origin, target):
    sites = [s for s in doc["sites"] if s["base_url"] == origin]
    if target:
        selected = next((s for s in doc["sites"] if s["id"] == target), None)
        if not selected:
            raise KeyError("未找到目标账号")
        if selected["base_url"] != origin:
            raise RelayConflict("origin_mismatch", "导入网址与目标账号的站点不一致")
        return [selected]
    return sites


def _resolve_import(doc, candidates, site, mode):
    if mode == "add_new" or not candidates:
        return None, "add_new" if mode == "add_new" else "new_origin"
    if len(candidates) == 1 and not has_credentials(candidates[0]):
        return candidates[0], "placeholder"
    same = []
    distinct = 0
    for old in candidates:
        if not old["credential_fingerprint"] and not old["identity_verified"]:
            _set_identity(doc, old)
        old_key, new_key = old["identity_key"], site["identity_key"]
        comparable = old_key and new_key and old_key.rpartition(":")[0] == new_key.rpartition(":")[0]
        equal_credential = bool(site["credential_fingerprint"]) and (
            old["credential_fingerprint"] == site["credential_fingerprint"])
        if comparable and old_key != new_key:
            if mode == "update" or equal_credential:
                raise RelayConflict("identity_mismatch", "该凭据属于其他账号", [old])
            distinct += 1
        elif mode == "update":
            return old, "target_site_id"
        elif equal_credential:
            same.append((old, "credential_fingerprint"))
        elif comparable and not site.get("identity_rejected") and (
                site["identity_verified"] or not old["identity_verified"]):
            same.append((old, "identity_key"))
    if len(same) == 1:
        return same[0]
    if distinct == len(candidates):
        return None, "distinct_identity"
    raise RelayConflict("identity_ambiguous", "无法唯一确认账号，请选择新增或指定更新账号", candidates)


def import_from_paste(accounts_dir, raw_text, proxy_mode="system", proxy_slot="", proxy_url="",
                      import_mode="auto", target_site_id=None, expected_origin=None, account_name=None,
                      note=None, target_id=None):
    mode = str(import_mode or "auto").strip().lower()
    if mode not in ("auto", "smart", "add_new", "update"):
        raise ValueError("invalid import_mode")
    target = str(target_site_id or target_id or "").strip()
    if target_site_id and target_id and target_site_id != target_id:
        raise ValueError("conflicting target IDs")
    if mode == "update" and not target:
        raise ValueError("target_site_id required")
    if mode == "add_new":
        target = ""
    elif target and mode != "update":
        raise ValueError("target_site_id requires update mode")
    parsed = parse_paste_import(raw_text)
    origin = normalize_origin(parsed["url"])
    if not origin:
        raise ValueError("粘贴内容缺少站点网址（url/origin）")
    if expected_origin and normalize_origin(expected_origin) != origin:
        raise RelayConflict("origin_mismatch", "导入网址与预期站点不一致")
    page = parsed.get("page_url") or parsed["url"]
    if normalize_origin(page) != origin or "/api/" in urllib.parse.urlsplit(page).path.lower():
        page = origin
    page = origin + urllib.parse.urlsplit(page).path if "://" in page else origin
    snapshot = _import_candidates(load(accounts_dir), origin, target)
    template = snapshot[0] if snapshot else {}
    site = {"base_url": origin, "page_url": page, "proxy_mode": proxy_mode,
            "proxy_slot": proxy_slot, "proxy_url": proxy_url}
    if template.get("adapter", "auto") in ("auto", "custom_http"):
        detected = detect_site(page, accounts_dir=accounts_dir, proxy_mode=proxy_mode,
                               proxy_slot=proxy_slot, proxy_url=proxy_url)
        if detected.get("cf_blocked"):
            raise ValueError("站点要求人工验证，请先在浏览器完成验证")
        template = detected if detected.get("ok") else template
    site.update(name=parsed["name"] or template.get("name") or slug_from_origin(origin),
                adapter=template.get("adapter") or "auto",
                api_base_url=template.get("api_base_url") or origin + "/v1",
                turnstile_login=bool(template.get("turnstile_login")))
    credentials = {k: parsed[k] for k in ("auth_token", "refresh_token", "cookie", "user_id") if parsed[k]}
    if parsed["auth_token"]:
        credentials["auth_mode"] = "newapi_token" if site["adapter"] == "newapi_checkin" else "token"
    elif parsed["cookie"]:
        credentials["auth_mode"] = "cookie"
    site.update(credentials)
    verified = _verify_import_identity(accounts_dir, site)
    # Probe outside the file lock, then match against the latest saved accounts.
    with _LOCK:
        doc = load(accounts_dir)
        candidates = _import_candidates(doc, origin, target)
        _set_identity(doc, site, verified)
        matched, reason = _resolve_import(doc, candidates, site, mode)
        if matched:
            prior = next((s for s in snapshot if s["id"] == matched["id"]), None)
            if (prior and prior["credential_revision"] != matched["credential_revision"]
                    and matched["credential_fingerprint"] != site["credential_fingerprint"]):
                raise RelayConflict("revision_conflict", "验证期间目标凭据已更新", candidates)
            payload = dict(credentials, id=matched["id"])
            if matched["adapter"] in ("auto", "custom_http") and site["adapter"] not in ("auto", "custom_http"):
                payload.update(adapter=site["adapter"], turnstile_login=site["turnstile_login"])
            # A replacement session must not inherit a different login method.
            if (matched["credential_fingerprint"] != site["credential_fingerprint"]
                    and reason != "placeholder"):
                payload["clear_cookie"] = not parsed["cookie"]
                payload["clear_token"] = not parsed["auth_token"]
                if not site["identity_key"] or matched["identity_key"] != site["identity_key"]:
                    payload["clear_refresh_token"] = not parsed["refresh_token"]
                    payload["clear_password"] = True
                    payload["email"] = ""
                    payload["user_id"] = parsed["user_id"]
        else:
            payload = site
            payload["id"] = _new_site_id(origin, {s["id"] for s in doc["sites"]})
        alias = account_name if account_name is not None else parsed["account_name"]
        if not matched and not alias:
            alias = _mask_email_or_name(parsed["username"] or parsed["email"])
        if alias or account_name is not None:
            payload["account_name"] = alias
        if note is not None or parsed["account_note"]:
            payload["note"] = note if note is not None else parsed["account_note"]
        result = save_site(accounts_dir, payload, verified_identity=verified)
        result.update(ok=True, matched_existing=bool(matched), match_reason=reason,
                      import_action="updated" if matched else "created")
        return result


# ---- Sub2API 自动续期与状态/签到适配器 ----------------------------------------

def _persist_site_update(accounts_dir, site_id, token_updates=None, state_updates=None, history_entry=None,
                         *, expected_credential_revision=None):
    with _LOCK:
        doc = load(accounts_dir)
        target = None
        for s in doc["sites"]:
            if s["id"] == site_id:
                target = s
                break
        if expected_credential_revision is not None and (
                not target or target["credential_revision"] != expected_credential_revision):
            raise _StaleRun()
        if not target:
            return None
        if token_updates:
            for k in ("auth_token", "refresh_token", "adapter", "turnstile_login"):
                if k in token_updates and token_updates[k] is not None:
                    target[k] = token_updates[k]
            target["credential_revision"] += 1
            if target["identity_verified"]:
                target["credential_fingerprint"] = _credential_fingerprint(doc, target)
            else:
                _set_identity(doc, target)
        if state_updates:
            st = _normalize_state(target.get("state"))
            extra = dict(st.get("extra") or {})
            if isinstance(state_updates.get("extra"), dict):
                extra.update(state_updates["extra"])
            st.update({k: v for k, v in state_updates.items() if k != "extra"})
            st["extra"] = extra
            target["state"] = _normalize_state(st)
        if history_entry:
            doc["history"].append(history_entry)
            doc["history"] = doc["history"][-MAX_HISTORY:]
        _save_doc(accounts_dir, doc)
        return target


def _commit_credentials(accounts_dir, site, **updates):
    saved = _persist_site_update(accounts_dir, site["id"], token_updates=updates,
                                 expected_credential_revision=site["credential_revision"])
    site.update(saved)

def _sub2api_refresh_token(accounts_dir, site, proxy_url):
    """使用 refresh_token 静默轮换 Sub2API JWT；无 Turnstile 时可选邮箱密码兜底。"""
    base = site["base_url"]
    insecure = bool(site.get("insecure_tls"))
    rt = str(site.get("refresh_token") or "").strip()
    if rt:
        res = _http_request(
            base + "/api/v1/auth/refresh",
            method="POST",
            json_body={"refresh_token": rt},
            proxy_url=proxy_url,
            insecure_tls=insecure,
        )
        j = res.get("json") if isinstance(res.get("json"), dict) else {}
        data = j.get("data") if isinstance(j.get("data"), dict) else j
        new_tok = str(data.get("access_token") or data.get("token") or "").strip()
        new_rt = str(data.get("refresh_token") or "").strip()
        if res.get("ok") and new_tok:
            _commit_credentials(accounts_dir, site, auth_token=new_tok,
                                refresh_token=new_rt or site["refresh_token"])
            return True, "refresh_token 自动续期成功"

    # 仅在未开启 Turnstile 且用户显式配置了邮箱密码时尝试密码登录
    if site.get("email") and site.get("password") and not site.get("turnstile_login"):
        res = _http_request(
            base + "/api/v1/auth/login",
            method="POST",
            json_body={"email": site["email"], "password": site["password"]},
            proxy_url=proxy_url,
            insecure_tls=insecure,
        )
        if res.get("cf_blocked"):
            return False, "登录触发了 Turnstile / 验证码，请改用浏览器提取 Token"
        j = res.get("json") if isinstance(res.get("json"), dict) else {}
        data = j.get("data") if isinstance(j.get("data"), dict) else j
        new_tok = str(data.get("access_token") or data.get("token") or "").strip()
        new_rt = str(data.get("refresh_token") or "").strip()
        if res.get("ok") and new_tok:
            _commit_credentials(accounts_dir, site, auth_token=new_tok,
                                refresh_token=new_rt or site["refresh_token"])
            return True, "账号密码重新登录获取 Token 成功"
        msg = (j.get("message") or j.get("error") or res.get("error") or "登录失败")
        return False, sanitize_error(msg)
    return False, ""


def _sub2api_call(accounts_dir, site, path, method="GET", json_body=None, proxy_url="", allow_refresh=True):
    """带自动过期检测 + 401 静默 refresh_token 续期的 Sub2API 请求。"""
    now_ts = time.time()
    exp = decode_jwt_exp(site.get("auth_token") or "")
    if allow_refresh and (not site.get("auth_token") or (exp > 0 and (exp - now_ts) < TOKEN_REFRESH_LEAD_SECONDS)):
        _sub2api_refresh_token(accounts_dir, site, proxy_url)

    tok = str(site.get("auth_token") or "").strip()
    if not tok:
        return {
            "ok": False, "status": 401, "json": None, "text": "",
            "cf_blocked": False, "error": "尚未配置 auth_token（请使用浏览器提取脚本导入）",
        }
    headers = {"Authorization": "Bearer " + tok}
    res = _http_request(
        site["base_url"] + path, method=method, headers=headers, json_body=json_body,
        proxy_url=proxy_url, insecure_tls=bool(site.get("insecure_tls")),
    )
    if res["status"] == 401 and allow_refresh:
        ok_ref, _ = _sub2api_refresh_token(accounts_dir, site, proxy_url)
        if ok_ref and site.get("auth_token"):
            headers = {"Authorization": "Bearer " + site["auth_token"]}
            res = _http_request(
                site["base_url"] + path, method=method, headers=headers, json_body=json_body,
                proxy_url=proxy_url, insecure_tls=bool(site.get("insecure_tls")),
            )
    return res


def _fetch_sub2api_me(accounts_dir, site, proxy_url):
    """查询 Sub2API 账号余额与用户名（/api/v1/auth/me）。"""
    res = _sub2api_call(accounts_dir, site, "/api/v1/auth/me", method="GET", proxy_url=proxy_url)
    if not res.get("ok") or not isinstance(res.get("json"), dict):
        return {}, res
    j = res["json"]
    d = j.get("data") if isinstance(j.get("data"), dict) else j
    out = {}
    bal = _to_float(d.get("balance"))
    if bal is not None:
        out["balance"] = bal
    lbl = d.get("username") or d.get("name") or d.get("email") or ""
    if lbl:
        out["account_label"] = _mask_email_or_name(lbl)
    if d.get("concurrency") is not None:
        out.setdefault("extra", {})["concurrency"] = _to_int(d.get("concurrency"))
    return out, res


def _extract_msg(res, fallback=""):
    j = res.get("json")
    if isinstance(j, dict):
        for k in ("message", "msg", "error"):
            v = j.get(k)
            if isinstance(v, str) and v.strip():
                return sanitize_error(v, 180)
        d = j.get("data")
        if isinstance(d, dict):
            for k in ("message", "msg"):
                v = d.get(k)
                if isinstance(v, str) and v.strip():
                    return sanitize_error(v, 180)
    return sanitize_error(res.get("error") or fallback, 180)


def _is_already_msg(text, status=0, reason=""):
    if status == 409:
        return True
    low = (str(text or "") + " " + str(reason or "")).lower()
    return any(k in low for k in (
        "already", "checked_in", "claimed", "已签到", "已领取", "重复签到", "明天再来", "本轮已签",
    ))


def _ensure_resolved_adapter(accounts_dir, site, proxy_url):
    adp = site.get("adapter") or "auto"
    if adp != "auto":
        return adp
    det = detect_site(
        site.get("page_url") or site["base_url"],
        accounts_dir=accounts_dir,
        proxy_mode=site.get("proxy_mode", "system"),
        proxy_slot=site.get("proxy_slot", ""),
        proxy_url=site.get("proxy_url", ""),
        insecure_tls=bool(site.get("insecure_tls")),
    )
    resolved = det.get("adapter") if det.get("ok") else "sub2api_redeem"
    _commit_credentials(accounts_dir, site, adapter=resolved,
                        turnstile_login=bool(det.get("turnstile_login")) if det.get("ok") else None)
    return resolved


# ---- 各类协议具体执行器 -------------------------------------------------------

def _exec_sub2api_redeem(accounts_dir, site, do_checkin, proxy_url):
    """Sub2API 兑换页每日签到：/api/v1/redeem/checkin"""
    me_info, me_res = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效且续期失败，请重新从浏览器提取导入"}

    st_res = _sub2api_call(accounts_dir, site, "/api/v1/redeem/checkin", method="GET", proxy_url=proxy_url)
    if st_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到页触发 Cloudflare / 人机验证，请人工网页操作"}
    if st_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}

    st_j = st_res.get("json") if isinstance(st_res.get("json"), dict) else {}
    st_d = st_j.get("data") if isinstance(st_j.get("data"), dict) else st_j
    checked = bool(
        st_d.get("checked_in") or st_d.get("checked_in_today") or st_d.get("claimed_today")
        or (st_d.get("can_checkin") is False and st_d.get("enabled", True) is not False)
    )
    reward = _to_float(st_d.get("today_reward") or st_d.get("reward") or st_d.get("amount") or st_d.get("reward_amount"))
    streak = _to_int(st_d.get("streak") or st_d.get("consecutive_days"))
    month_cnt = _to_int(st_d.get("month_count") or st_d.get("total_count"))
    month_tot = _to_float(st_d.get("month_total") or st_d.get("total_amount"))

    out = dict(me_info)
    out.update({
        "checked_in_today": checked,
        "today_reward": reward if checked else None,
        "streak": streak,
        "month_count": month_cnt,
        "month_total": month_tot,
    })

    if not do_checkin:
        return {
            "ok": st_res.get("ok") or me_res.get("ok"),
            "status": "already" if checked else ("pending" if st_res.get("ok") else "error"),
            "message": ("今日已签到" + (f" (+${reward:g})" if reward else "")) if checked else (
                f"今日可签 (预计 +${reward:g})" if (st_res.get("ok") and reward) else (_extract_msg(st_res, "状态已刷新"))
            ),
            "state": out,
        }

    if checked:
        return {
            "ok": True, "status": "already", "reward": reward,
            "message": "今日已签到" + (f" (+${reward:g})" if reward else ""),
            "state": out,
        }

    post_res = _sub2api_call(accounts_dir, site, "/api/v1/redeem/checkin", method="POST", proxy_url=proxy_url)
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到提交触发 Cloudflare / 人机验证"}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    pd = pj.get("data") if isinstance(pj.get("data"), dict) else pj
    msg = _extract_msg(post_res)
    if _is_already_msg(msg, post_res["status"], pj.get("reason") or ""):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "reward": reward, "message": "今日已签到", "state": out}
    if not post_res.get("ok") or (pj.get("code") not in (None, 0)):
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    got = _to_float(pd.get("reward_amount") or pd.get("reward") or pd.get("amount") or pd.get("today_reward"))
    if got is None:
        got = reward
    new_bal = _to_float(pd.get("new_balance") or pd.get("balance"))
    if new_bal is None:
        me2, _ = _fetch_sub2api_me(accounts_dir, site, proxy_url)
        if me2.get("balance") is not None:
            new_bal = me2["balance"]
    out["checked_in_today"] = True
    out["today_reward"] = got
    if new_bal is not None:
        out["balance"] = new_bal
    if pd.get("streak") is not None:
        out["streak"] = _to_int(pd.get("streak"))
    return {
        "ok": True,
        "status": "ok",
        "reward": got,
        "message": (f"签到成功 +${got:g}" if got is not None else "签到成功")
                   + (f" · 余额 ${out['balance']:.2f}" if out.get("balance") is not None else ""),
        "state": out,
    }


def _exec_sub2api_user_checkin(accounts_dir, site, do_checkin, proxy_url):
    """Sub2API 仪表盘每日签到：/api/v1/user/checkin"""
    me_info, me_res = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效且续期失败，请重新从浏览器提取导入"}

    st_res = _sub2api_call(accounts_dir, site, "/api/v1/user/checkin", method="GET", proxy_url=proxy_url)
    if st_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到查询触发 Cloudflare / 人机验证"}
    if st_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    st_j = st_res.get("json") if isinstance(st_res.get("json"), dict) else {}
    st_d = st_j.get("data") if isinstance(st_j.get("data"), dict) else st_j
    checked = bool(st_d.get("claimed_today") or st_d.get("checked_in"))
    amt = _to_float(st_d.get("amount"))
    out = dict(me_info)
    out.update({
        "checked_in_today": checked,
        "today_reward": amt if checked else None,
        "month_count": _to_int(st_d.get("total_count")),
        "month_total": _to_float(st_d.get("total_amount")),
    })
    if st_d.get("enabled") is False:
        return {"ok": True, "status": "pending", "message": "站方当前已暂停每日签到", "state": out}

    if not do_checkin:
        return {
            "ok": st_res.get("ok"),
            "status": "already" if checked else ("pending" if st_res.get("ok") else "error"),
            "message": ("今日已签到" + (f" (+${amt:g})" if amt else "")) if checked else (
                f"今日可领取 +${amt:g}" if (st_res.get("ok") and amt is not None) else _extract_msg(st_res, "已刷新")
            ),
            "state": out,
        }

    if checked:
        return {"ok": True, "status": "already", "reward": amt, "message": "今日已签到", "state": out}

    post_res = _sub2api_call(accounts_dir, site, "/api/v1/user/checkin", method="POST", proxy_url=proxy_url)
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到触发 Cloudflare / 人机验证"}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    pd = pj.get("data") if isinstance(pj.get("data"), dict) else pj
    reason = str(pj.get("reason") or pd.get("reason") or "")
    msg = _extract_msg(post_res)
    if _is_already_msg(msg, post_res["status"], reason):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "reward": amt, "message": "今日已签到", "state": out}
    if not post_res.get("ok") or (pj.get("code") not in (None, 0)):
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    got = _to_float(pd.get("amount"))
    if got is None:
        got = amt
    st2 = pd.get("status") if isinstance(pd.get("status"), dict) else {}
    if st2:
        out["month_count"] = _to_int(st2.get("total_count"))
        out["month_total"] = _to_float(st2.get("total_amount"))
    me2, _ = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me2.get("balance") is not None:
        out["balance"] = me2["balance"]
    out["checked_in_today"] = True
    out["today_reward"] = got
    return {
        "ok": True,
        "status": "ok",
        "reward": got,
        "message": (f"签到成功 +${got:g}" if got is not None else "签到成功")
                   + (f" · 余额 ${out['balance']:.2f}" if out.get("balance") is not None else ""),
        "state": out,
    }


def _exec_sub2api_custom_checkin(accounts_dir, site, do_checkin, proxy_url):
    """Sub2API 独立周期签到页：/api/checkin/status + /api/checkin"""
    me_info, me_res = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效且续期失败，请重新从浏览器提取导入"}

    st_res = _sub2api_call(accounts_dir, site, "/api/checkin/status", method="GET", proxy_url=proxy_url)
    if st_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到页触发 Cloudflare / 人机验证"}
    if st_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    st_j = st_res.get("json") if isinstance(st_res.get("json"), dict) else {}
    if not st_res.get("ok") or st_j.get("code") not in (None, 0):
        return {"ok": False, "status": "error", "message": _extract_msg(st_res, "查询签到状态失败"), "state": me_info}
    d = st_j.get("data") if isinstance(st_j.get("data"), dict) else st_j

    can_ci = d.get("can_checkin")
    checked = bool(d.get("checked_in")) or (can_ci is False and d.get("enabled", True) is not False)
    amt = _to_float(d.get("amount"))
    bal = _to_float(d.get("balance"))
    nxt_iso = str(d.get("next_reset_at") or "").strip()
    nxt_ts = _parse_iso_ts(nxt_iso)

    out = dict(me_info)
    if bal is not None:
        out["balance"] = bal
    out.update({
        "checked_in_today": checked,
        "last_period_key": str(d.get("period_key") or ""),
        "next_reset_at": nxt_ts,
        "next_reset_iso": nxt_iso,
        "today_reward": amt if checked else None,
        "streak": _to_int(d.get("streak")),
        "month_count": _to_int(d.get("month_count")),
        "month_total": _to_float(d.get("month_total")),
    })
    if d.get("tomorrow_amount") is not None:
        out.setdefault("extra", {})["tomorrow_amount"] = _to_float(d.get("tomorrow_amount"))

    if d.get("enabled") is False:
        return {"ok": True, "status": "pending", "message": "站方当前暂停签到", "state": out}

    if not do_checkin:
        return {
            "ok": True,
            "status": "already" if checked else "pending",
            "message": ("本轮已签到" + (f" · 下次重置 {nxt_iso[:16].replace('T', ' ')}" if nxt_iso else "")) if checked else (
                f"本轮可领 +${amt:g}" if amt is not None else "本轮可签到"
            ),
            "state": out,
        }

    if checked:
        return {"ok": True, "status": "already", "reward": amt, "message": "本轮已签到，等待下次重置", "state": out}

    post_res = _sub2api_call(accounts_dir, site, "/api/checkin", method="POST", proxy_url=proxy_url)
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到提交触发 Cloudflare / 人机验证"}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    pd = pj.get("data") if isinstance(pj.get("data"), dict) else pj
    msg = _extract_msg(post_res)
    if _is_already_msg(msg, post_res["status"]):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "reward": amt, "message": msg or "本轮已签到", "state": out}
    if not post_res.get("ok") or pj.get("code") not in (None, 0):
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    got = _to_float(pd.get("amount"))
    if got is None:
        got = amt
    # 回读最新状态与余额
    st2_res = _sub2api_call(accounts_dir, site, "/api/checkin/status", method="GET", proxy_url=proxy_url)
    if st2_res.get("ok") and isinstance(st2_res.get("json"), dict):
        d2 = st2_res["json"].get("data") if isinstance(st2_res["json"].get("data"), dict) else {}
        if _to_float(d2.get("balance")) is not None:
            out["balance"] = _to_float(d2.get("balance"))
        if d2.get("next_reset_at"):
            out["next_reset_iso"] = str(d2["next_reset_at"])
            out["next_reset_at"] = _parse_iso_ts(d2["next_reset_at"])
        if d2.get("streak") is not None:
            out["streak"] = _to_int(d2.get("streak"))
        if d2.get("month_count") is not None:
            out["month_count"] = _to_int(d2.get("month_count"))
        if d2.get("month_total") is not None:
            out["month_total"] = _to_float(d2.get("month_total"))
    if out.get("balance") is None:
        me2, _ = _fetch_sub2api_me(accounts_dir, site, proxy_url)
        if me2.get("balance") is not None:
            out["balance"] = me2["balance"]
    out["checked_in_today"] = True
    out["today_reward"] = got
    return {
        "ok": True,
        "status": "ok",
        "reward": got,
        "message": (f"签到成功 +${got:g}" if got is not None else "签到成功")
                   + (f" · 连签 {out['streak']} 天" if out.get("streak") else "")
                   + (f" · 余额 ${out['balance']:.2f}" if out.get("balance") is not None else ""),
        "state": out,
    }


def _exec_sub2api_perks(accounts_dir, site, do_checkin, proxy_url):
    """Sub2API 福利补给页签到：/perks/api/status + /perks/api/checkin"""
    me_info, me_res = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效且续期失败，请重新从浏览器提取导入"}

    st_res = _sub2api_call(accounts_dir, site, "/perks/api/status", method="GET", proxy_url=proxy_url)
    if st_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "福利页触发 Cloudflare / 人机验证"}
    if st_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    d = st_res.get("json") if isinstance(st_res.get("json"), dict) else {}
    if not st_res.get("ok") or not isinstance(d.get("checkin"), dict):
        return {"ok": False, "status": "error", "message": _extract_msg(st_res, "查询福利状态失败"), "state": me_info}

    ci = d["checkin"]
    user = d.get("user") if isinstance(d.get("user"), dict) else {}
    boxes = d.get("boxes") if isinstance(d.get("boxes"), dict) else {}
    rebate = d.get("rebate") if isinstance(d.get("rebate"), dict) else {}
    boxes_total = sum(int(v or 0) for v in boxes.values() if isinstance(v, (int, float)))
    checked = bool(ci.get("done"))
    amt = _to_float(ci.get("amount"))
    streak = _to_int(ci.get("streak"))
    month_list = ci.get("month") if isinstance(ci.get("month"), list) else []

    out = dict(me_info)
    if user.get("name") and not out.get("account_label"):
        out["account_label"] = _mask_email_or_name(user["name"])
    out.update({
        "checked_in_today": checked,
        "today_reward": amt if checked else None,
        "streak": streak,
        "month_count": len(month_list) if month_list else None,
        "extra": {
            "tomorrow_amount": _to_float(ci.get("tomorrow")),
            "cap": _to_float(ci.get("cap")),
            "spend_today": _to_float(d.get("spend")),
            "boxes_total": boxes_total,
            "rebate_times": _to_int(rebate.get("times")),
            "rebate_max": _to_int(rebate.get("max")),
            "banned": bool(user.get("banned")),
        },
    })

    if user.get("banned"):
        return {"ok": False, "status": "error", "message": "站方提示该账号已停用", "state": out}

    if not do_checkin:
        extra_txt = f" · 未开补给箱 {boxes_total} 个" if boxes_total else ""
        return {
            "ok": True,
            "status": "already" if checked else "pending",
            "message": (f"今日已签 (连签 {streak or 0} 天)" if checked else f"今日可领 +${amt:g}") + extra_txt,
            "state": out,
        }

    if checked:
        return {"ok": True, "status": "already", "reward": amt, "message": f"今日已签到（连签 {streak or 0} 天）", "state": out}

    post_res = _sub2api_call(accounts_dir, site, "/perks/api/checkin", method="POST", proxy_url=proxy_url)
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到提交触发 Cloudflare / 人机验证"}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "Token 已失效，请重新导入"}
    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    msg = _extract_msg(post_res)
    if _is_already_msg(msg, post_res["status"]):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "reward": amt, "message": "今日已签到", "state": out}
    if not post_res.get("ok"):
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    got = _to_float(pj.get("amount"))
    new_streak = _to_int(pj.get("streak")) or streak
    capped = bool(pj.get("capped"))
    cap = _to_float(pj.get("cap"))
    me2, _ = _fetch_sub2api_me(accounts_dir, site, proxy_url)
    if me2.get("balance") is not None:
        out["balance"] = me2["balance"]
    out["checked_in_today"] = True
    out["today_reward"] = got
    out["streak"] = new_streak
    if capped and not (got and got > 0):
        text = f"连签已保（第 {new_streak or 0} 天），签到攒额达 ${cap or 1500:g} 上限"
    elif capped:
        text = f"签到补至上限 +${got:g}（连签第 {new_streak or 0} 天）"
    else:
        text = f"签到成功 +${got:g}（连签第 {new_streak or 0} 天）" if got is not None else "签到成功"
    if out.get("balance") is not None:
        text += f" · 余额 ${out['balance']:.2f}"
    return {"ok": True, "status": "ok", "reward": got, "message": text, "state": out}


def _exec_newapi(accounts_dir, site, do_checkin, proxy_url):
    """New API / One API / Veloera：/api/user/self + /api/user/checkin 或 /api/user/check_in"""
    base = site["base_url"]
    insecure = bool(site.get("insecure_tls"))
    headers = {}
    if site.get("cookie"):
        headers["Cookie"] = site["cookie"]
    if site.get("auth_token"):
        headers["Authorization"] = "Bearer " + site["auth_token"]
    if site.get("user_id"):
        headers["New-Api-User"] = str(site["user_id"])
    if not headers:
        return {"ok": False, "status": "auth_expired", "message": "请配置 Access Token (+ User ID) 或 Cookie"}

    me_res = _http_request(base + "/api/user/self", headers=headers, proxy_url=proxy_url, insecure_tls=insecure)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "凭据无效或已过期，请更新 Access Token / Cookie"}

    out = {}
    mj = me_res.get("json") if isinstance(me_res.get("json"), dict) else {}
    md = mj.get("data") if isinstance(mj.get("data"), dict) else {}
    if md:
        q = _to_float(md.get("quota"))
        if q is not None:
            # New API 默认 500000 quota = $1
            out["balance"] = round(q / 500000.0, 2)
        if md.get("username") or md.get("display_name"):
            out["account_label"] = _mask_email_or_name(md.get("display_name") or md.get("username"))

    if not do_checkin:
        return {
            "ok": me_res.get("ok") and mj.get("success") is not False,
            "status": "pending" if me_res.get("ok") else "error",
            "message": (f"余额 ${out['balance']:.2f}" if out.get("balance") is not None else _extract_msg(me_res, "已刷新")),
            "state": out,
        }

    post_res = None
    for ep in ("/api/user/checkin", "/api/user/check_in"):
        r = _http_request(base + ep, method="POST", headers=headers, proxy_url=proxy_url, insecure_tls=insecure)
        post_res = r
        if r["status"] != 404:
            break
    if not post_res:
        return {"ok": False, "status": "error", "message": "未找到签到接口", "state": out}
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到触发 Cloudflare / 人机验证"}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "凭据无效或已过期", "state": out}

    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    msg = _extract_msg(post_res)
    if _is_already_msg(msg, post_res["status"]):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "message": msg or "今日已签到", "state": out}
    if not post_res.get("ok") or pj.get("success") is False:
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    pd = pj.get("data") if isinstance(pj.get("data"), dict) else {}
    qa = _to_float(pd.get("quota_awarded") or pd.get("quota"))
    rew = round(qa / 500000.0, 2) if (qa is not None and qa > 100) else _to_float(pd.get("amount"))
    out["checked_in_today"] = True
    out["today_reward"] = rew
    me2 = _http_request(base + "/api/user/self", headers=headers, proxy_url=proxy_url, insecure_tls=insecure)
    if me2.get("ok") and isinstance(me2.get("json"), dict):
        q2 = _to_float((me2["json"].get("data") or {}).get("quota"))
        if q2 is not None:
            out["balance"] = round(q2 / 500000.0, 2)
    return {
        "ok": True,
        "status": "ok",
        "reward": rew,
        "message": (f"签到成功 +${rew:g}" if rew is not None else (msg or "签到成功"))
                   + (f" · 余额 ${out['balance']:.2f}" if out.get("balance") is not None else ""),
        "state": out,
    }


def _exec_session_api_checkin(accounts_dir, site, do_checkin, proxy_url):
    """Session Cookie 类控制台（/api/me + /api/checkin）：支持 HttpOnly Cookie 会话签到与额度读取。"""
    base = site["base_url"]
    insecure = bool(site.get("insecure_tls"))
    headers = {
        "Origin": base,
        "Referer": site.get("page_url") or (base + "/console"),
    }
    if site.get("cookie"):
        headers["Cookie"] = site["cookie"]
    if site.get("auth_token"):
        headers["Authorization"] = "Bearer " + site["auth_token"]
    if not site.get("cookie") and not site.get("auth_token"):
        return {"ok": False, "status": "auth_expired", "message": "请通过 F12 网络页「复制为 cURL」导入会话 Cookie"}

    me_res = _http_request(base + "/api/me", headers=headers, proxy_url=proxy_url, insecure_tls=insecure)
    if me_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证，请人工网页操作"}
    if me_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "会话 Cookie 已失效，请在浏览器 F12 网络页重新复制 cURL 导入"}
    mj = me_res.get("json") if isinstance(me_res.get("json"), dict) else {}
    user = mj.get("user") if isinstance(mj.get("user"), dict) else None
    if not me_res.get("ok") or not user:
        if me_res.get("ok") and "user" in mj and mj.get("user") is None:
            return {"ok": False, "status": "auth_expired", "message": "会话 Cookie 未登录或已过期，请在浏览器重新登录并复制 cURL 导入"}
        return {"ok": False, "status": "error", "message": _extract_msg(me_res, "查询账号状态失败")}

    ci = mj.get("checkin") if isinstance(mj.get("checkin"), dict) else {}
    benefits = mj.get("benefits") if isinstance(mj.get("benefits"), dict) else {}
    bal = _to_float(user.get("quotaAvailable"))
    if bal is None:
        bal = _to_float(user.get("quota"))
    if bal is None:
        bal = _to_float(user.get("balance"))
    uname = str(user.get("username") or user.get("name") or user.get("email") or "").strip()
    lvl = _to_int(user.get("level"))
    trust = _to_float(user.get("trustScore"))
    conc = _to_int(benefits.get("effectiveConcurrency") if benefits.get("effectiveConcurrency") is not None else benefits.get("concurrency"))
    checked = bool(ci.get("checkedInToday") or ci.get("checked_in_today") or ci.get("checked_in"))
    rew = _to_float(ci.get("reward"))
    streak = _to_int(ci.get("streak"))
    lbl = ("@" + _mask_email_or_name(uname)) if uname else ""
    if lvl is not None:
        lbl = (lbl + f" · L{lvl}") if lbl else f"L{lvl}"

    out = {
        "balance": bal,
        "currency": "额度",
        "checked_in_today": checked,
        "today_reward": rew if checked else None,
        "streak": streak,
        "account_label": lbl,
        "extra": {
            "level": lvl,
            "trust_score": trust,
            "concurrency": conc,
            "trust_reward": _to_float(ci.get("trustReward")),
        },
    }

    if str(user.get("status") or "ACTIVE").upper() not in ("ACTIVE", "NORMAL", "OK", "1", ""):
        return {"ok": False, "status": "error", "message": f"站方账号状态异常: {user.get('status')}", "state": out}

    if not do_checkin:
        bal_txt = f"剩余额度 {bal:,.2f}" if bal is not None else "状态已刷新"
        ci_txt = (f"今日已签到 (连签 {streak or 0} 天)" if checked else (f"今日可签 +{rew:g} 额度" if rew else "今日可签到"))
        return {
            "ok": True,
            "status": "already" if checked else "pending",
            "message": f"{ci_txt} · {bal_txt}",
            "state": out,
        }

    if checked:
        return {
            "ok": True,
            "status": "already",
            "reward": rew,
            "message": f"今日已签到（连签 {streak or 0} 天）" + (f" · 额度 {bal:,.2f}" if bal is not None else ""),
            "state": out,
        }

    post_res = _http_request(
        base + "/api/checkin", method="POST", headers=headers, json_body={},
        proxy_url=proxy_url, insecure_tls=insecure,
    )
    if post_res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "签到提交触发 Cloudflare / 人机验证", "state": out}
    if post_res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "会话 Cookie 已失效，请重新复制 cURL 导入", "state": out}
    pj = post_res.get("json") if isinstance(post_res.get("json"), dict) else {}
    msg = _extract_msg(post_res)
    if pj.get("alreadyCheckedIn") or _is_already_msg(msg, post_res["status"]):
        out["checked_in_today"] = True
        return {"ok": True, "status": "already", "reward": rew, "message": "今日已签到", "state": out}
    if not post_res.get("ok"):
        return {"ok": False, "status": "error", "message": msg or f"签到失败 (HTTP {post_res['status']})", "state": out}

    got = _to_float(pj.get("reward"))
    if got is None:
        got = rew
    bonus = _to_float(pj.get("levelBonusQuota")) or 0.0
    trust_got = _to_float(pj.get("trustReward")) or 0.0
    new_streak = _to_int(pj.get("streak"))
    if new_streak is not None:
        out["streak"] = new_streak
    new_bal = _to_float(pj.get("quotaAvailable") if pj.get("quotaAvailable") is not None else pj.get("quota"))
    # 回读 /api/me 获取最新可用额度与信任分
    me2 = _http_request(base + "/api/me", headers=headers, proxy_url=proxy_url, insecure_tls=insecure)
    if me2.get("ok") and isinstance(me2.get("json"), dict) and isinstance(me2["json"].get("user"), dict):
        u2 = me2["json"]["user"]
        b2 = _to_float(u2.get("quotaAvailable") if u2.get("quotaAvailable") is not None else u2.get("quota"))
        if b2 is not None:
            new_bal = b2
        if u2.get("trustScore") is not None:
            out["extra"]["trust_score"] = _to_float(u2.get("trustScore"))
        if u2.get("level") is not None:
            out["extra"]["level"] = _to_int(u2.get("level"))
    if new_bal is not None:
        out["balance"] = new_bal
    out["checked_in_today"] = True
    out["today_reward"] = (got + bonus) if (got is not None and bonus > 0) else got

    parts = [f"签到成功 +{got:g} 额度" if got is not None else "签到成功"]
    if trust_got > 0:
        parts.append(f"+{trust_got:g} 信任分")
    if bonus > 0:
        parts.append(f"升级礼包 +{bonus:g} 额度")
    if out.get("streak"):
        parts.append(f"连签 {out['streak']} 天")
    if out.get("balance") is not None:
        parts.append(f"余额 {out['balance']:,.2f}")
    return {
        "ok": True,
        "status": "ok",
        "reward": out["today_reward"],
        "message": " · ".join(parts),
        "state": out,
    }


def _exec_custom_http(site, do_checkin, proxy_url):
    custom = site.get("custom") or {}
    url = custom.get("checkin_url") if do_checkin else (custom.get("status_url") or custom.get("checkin_url"))
    if not url:
        return {"ok": False, "status": "error", "message": "请在高级设置填写自定义签到 URL"}
    if url.startswith("/"):
        url = site["base_url"] + url
    headers = dict(custom.get("headers") or {})
    if site.get("auth_token") and not any(k.lower() == "authorization" for k in headers):
        headers["Authorization"] = "Bearer " + site["auth_token"]
    if site.get("cookie") and not any(k.lower() == "cookie" for k in headers):
        headers["Cookie"] = site["cookie"]
    method = custom.get("checkin_method", "POST") if do_checkin else "GET"
    body = custom.get("body") or None
    res = _http_request(
        url, method=method, headers=headers, raw_body=body,
        proxy_url=proxy_url, insecure_tls=bool(site.get("insecure_tls")),
    )
    if res.get("cf_blocked"):
        return {"ok": False, "status": "blocked_captcha", "message": "触发 Cloudflare / 人机验证"}
    if res["status"] == 401:
        return {"ok": False, "status": "auth_expired", "message": "HTTP 401 凭据已失效"}
    kw = str(custom.get("success_keyword") or "").strip()
    matched_kw = (not kw) or (kw.lower() in (res.get("text") or "").lower())
    msg = _extract_msg(res, f"HTTP {res['status']}")
    if _is_already_msg(msg, res["status"]):
        return {"ok": True, "status": "already", "message": msg or "今日已签到", "state": {"checked_in_today": True}}
    if res.get("ok") and matched_kw:
        return {
            "ok": True,
            "status": "ok" if do_checkin else "pending",
            "message": msg or ("自定义签到成功" if do_checkin else "连接正常"),
            "state": {"checked_in_today": True} if do_checkin else {},
        }
    return {"ok": False, "status": "error", "message": msg or f"响应未命中成功条件 (HTTP {res['status']})"}


# ---- 统一对外执行入口 ---------------------------------------------------------

def run_site(accounts_dir, site_id, do_checkin=True, trigger="manual", force=False, *, batch_site=None):
    """Share the same account reservation and origin gate across HTTP and scheduler runs."""
    directory = os.path.normcase(os.path.realpath(accounts_dir))
    key = (directory, site_id)
    with _LOCK:
        if key in _INFLIGHT:
            return {"ok": True, "skipped": True, "status": "inflight", "site_id": site_id,
                    "message": "该账号已有任务执行中"}
        site = batch_site or next((s for s in load(accounts_dir)["sites"] if s["id"] == site_id), None)
        if not site:
            return {"ok": False, "site_id": site_id, "error": "未找到该中转站"}
        _INFLIGHT.add(key)
        origin = site["base_url"]
        # Keep the gap across concurrent batches and individual HTTP requests.
        now = time.monotonic()
        for group, previous in list(_ORIGIN_LOCKS.items()):
            if not previous.users and previous.ready_at <= now:
                del _ORIGIN_LOCKS[group]
        gate = _ORIGIN_LOCKS.setdefault((directory, origin), _OriginGate())
        gate.users += 1
    started = time.monotonic()
    try:
        with gate.lock:
            wait = gate.ready_at - time.monotonic()
            if gate.last_id != key and wait > 0:
                time.sleep(wait)
            # Credentials may have changed while this account waited behind a sibling.
            current = next((s for s in load(accounts_dir)["sites"] if s["id"] == site_id), None)
            if not current or current["base_url"] != origin or current["credential_revision"] != site["credential_revision"]:
                raise _StaleRun()
            if batch_site and (not current["enabled"] or (do_checkin and not force and not is_site_due(current))):
                return {"ok": True, "skipped": True, "status": "not_due", "site_id": site_id,
                        "message": "账号已停用或当前无需签到"}
            try:
                result = _execute_site(accounts_dir, current, do_checkin, trigger, force)
            finally:
                gate.last_id = key
                gate.ready_at = time.monotonic() + random.uniform(1.2, 2.8)
            result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
            return result
    except _StaleRun:
        return {"ok": False, "skipped": True, "status": "stale_result", "site_id": site_id,
                "message": "凭据已变更或账号已删除，已丢弃旧结果"}
    finally:
        with _LOCK:
            _INFLIGHT.discard(key)
            gate.users -= 1


class _OriginGate:
    def __init__(self):
        self.lock = threading.Lock()
        self.users = 0
        self.last_id = None
        self.ready_at = 0.0


def _execute_site(accounts_dir, site, do_checkin, trigger, force):
    now_ts = time.time()
    if do_checkin and not force and is_site_checked_in_current_period(site, now_ts):
        return {
            "ok": True,
            "site_id": site["id"],
            "site_name": site["name"],
            "status": "already",
            "skipped": True,
            "message": "本周期已签到（已跳过）",
            "site": redact_site(site, now_ts),
        }

    if not has_credentials(site):
        msg = "尚未配置 Token / Cookie，无法执行"
        _persist_site_update(accounts_dir, site["id"], state_updates={
            "last_checked_at": now_ts,
            "last_status": "auth_expired",
            "last_message": msg,
        }, expected_credential_revision=site["credential_revision"])
        return {"ok": False, "site_id": site["id"], "site_name": site["name"], "status": "auth_expired", "message": msg}

    try:
        proxy_url = _resolve_proxy_url(accounts_dir, site)
        adapter = _ensure_resolved_adapter(accounts_dir, site, proxy_url)
        if adapter == "sub2api_redeem":
            res = _exec_sub2api_redeem(accounts_dir, site, do_checkin, proxy_url)
        elif adapter == "sub2api_user_checkin":
            res = _exec_sub2api_user_checkin(accounts_dir, site, do_checkin, proxy_url)
        elif adapter == "sub2api_custom_checkin":
            res = _exec_sub2api_custom_checkin(accounts_dir, site, do_checkin, proxy_url)
        elif adapter == "sub2api_perks":
            res = _exec_sub2api_perks(accounts_dir, site, do_checkin, proxy_url)
        elif adapter == "newapi_checkin":
            res = _exec_newapi(accounts_dir, site, do_checkin, proxy_url)
        elif adapter == "session_api_checkin":
            res = _exec_session_api_checkin(accounts_dir, site, do_checkin, proxy_url)
        else:
            res = _exec_custom_http(site, do_checkin, proxy_url)
    except (_StaleRun, RelayConfigCorrupt):
        raise
    except Exception as exc:
        res = {"ok": False, "status": "error", "message": sanitize_error(f"执行异常: {exc}")}

    now_ts = time.time()
    today = beijing_today(now_ts)
    st_updates = dict(res.get("state") or {})
    st_updates["last_checked_at"] = now_ts
    st_updates["last_status"] = str(res.get("status") or ("ok" if res.get("ok") else "error"))
    st_updates["last_message"] = sanitize_error(res.get("message") or "", 200)
    st_updates["last_date_bj"] = today
    if do_checkin and res.get("ok") and res.get("status") in ("ok", "already"):
        st_updates["last_checkin_at"] = now_ts
        st_updates["checked_in_today"] = True
    if res.get("ok") and st_updates.get("checked_in_today"):
        st_updates["last_checkin_date_bj"] = today
    if res.get("ok") and st_updates.get("today_reward") is not None:
        st_updates["reward_date_bj"] = today
    elif site["state"]["reward_date_bj"] != today:
        st_updates["today_reward"] = None
    if "checked_in_today" not in st_updates and not is_site_checked_in_current_period(site, now_ts):
        st_updates["checked_in_today"] = False

    hist = None
    if do_checkin or not res.get("ok"):
        hist = {
            "ts": beijing_iso(now_ts),
            "site_id": site["id"],
            "site_name": site["name"],
            "account_name": site["account_name"],
            "action": "checkin" if do_checkin else "status",
            "ok": bool(res.get("ok")),
            "status": st_updates["last_status"],
            "reward": _to_float(res.get("reward")),
            "balance": _to_float(st_updates.get("balance")),
            "message": st_updates["last_message"],
            "trigger": str(trigger or "manual"),
        }

    saved = _persist_site_update(accounts_dir, site["id"], state_updates=st_updates, history_entry=hist,
                                 expected_credential_revision=site["credential_revision"])
    return {
        "ok": bool(res.get("ok")),
        "site_id": site["id"],
        "site_name": site["name"],
        "status": st_updates["last_status"],
        "reward": _to_float(res.get("reward")),
        "balance": _to_float((saved or {}).get("state", {}).get("balance")),
        "message": st_updates["last_message"],
        "site": redact_site(saved, now_ts) if saved else None,
    }


def _run_origin(accounts_dir, sites, do_checkin, trigger, force):
    results = []
    for site in sites:
        try:
            result = run_site(accounts_dir, site["id"], do_checkin=do_checkin, trigger=trigger, force=force,
                              batch_site=site)
        except RelayConfigCorrupt:
            raise
        except Exception as exc:
            result = {"site_id": site["id"], "ok": False, "status": "error",
                      "message": "账号执行失败: " + type(exc).__name__}
        results.append(result)
    return results


def _selected_ids(site_ids):
    if not isinstance(site_ids, (list, tuple)) or any(not isinstance(s, str) or not s.strip() for s in site_ids):
        raise ValueError("site_ids must be an array of account IDs")
    return list(dict.fromkeys(s.strip() for s in site_ids))


def run_all(accounts_dir, do_checkin=True, trigger="manual", force=False, logger=None,
            site_ids=None, origin=None):
    """Execute enabled accounts in document order within each origin, up to eight origins at once."""
    doc = load(accounts_dir)
    selected = set(_selected_ids(site_ids)) if site_ids is not None else None
    if origin is not None and not isinstance(origin, str):
        raise ValueError("invalid origin")
    base = normalize_origin(origin) if origin is not None else None
    if origin is not None and not base:
        raise ValueError("invalid origin")
    groups = defaultdict(list)
    skipped = already = 0
    order = {}
    for index, site in enumerate(doc["sites"]):
        if not site["enabled"] or (selected is not None and site["id"] not in selected):
            continue
        if base and site["base_url"] != base:
            continue
        if not has_credentials(site) or (do_checkin and not force and not is_site_due(site)):
            skipped += 1
            already += int(do_checkin and is_site_checked_in_current_period(site))
            continue
        order[site["id"]] = index
        groups[site["base_url"]].append(site)

    futures = [_WORKERS.submit(_run_origin, accounts_dir, sites, do_checkin, trigger, force)
               for sites in groups.values()]
    results = []
    for future in as_completed(futures):
        for result in future.result():
            results.append(result)
            if logger:
                label = result.get("site_name") or result["site_id"]
                logger(f"中转站 [{label}/{result['site_id']}] {result.get('message') or result.get('status')}")
    results.sort(key=lambda r: order[r["site_id"]])
    skipped += sum(bool(r.get("skipped")) for r in results)
    already += sum(r.get("status") == "already" for r in results)
    succeeded = sum(bool(r.get("ok")) and not r.get("skipped") and r.get("status") != "already" for r in results)
    failed = sum(not r.get("ok") and not r.get("skipped") for r in results)
    return dict(load_public(accounts_dir), ok=True, action="checkin" if do_checkin else "status",
                succeeded=succeeded, already=already, failed=failed, skipped=skipped, results=results)


def _canonical_api_url(raw):
    url = urllib.parse.urlsplit(str(raw or "").strip())
    if url.scheme not in ("http", "https") or not url.hostname or url.username or url.query or url.fragment:
        raise ValueError("无效的渠道 API 地址")
    return normalize_origin(raw) + url.path.rstrip("/")


def build_egg_pool_payload(accounts_dir, site_id=None, api_key="", prefix="", *, site_ids=None,
                           keys=None, pools=None, pool_id="", key_policy=None):
    """Merge by canonical endpoint and full account ID. Existing keys and model rules survive."""
    import wb_egg_pools
    if pools is None:
        pools = wb_egg_pools.load(accounts_dir)["pools"]
    if site_id and site_ids is not None:
        raise ValueError("use either id or site_ids")
    items = {}
    if keys is not None:
        if not isinstance(keys, list):
            raise ValueError("keys must be an array")
        for item in keys:
            if not isinstance(item, dict) or not isinstance(item.get("site_id"), str):
                raise ValueError("each key requires site_id")
            sid = item["site_id"].strip()
            if not sid or sid in items:
                raise ValueError("invalid or duplicate site_id")
            items[sid] = item
    if site_id:
        ids = [site_id]
    else:
        ids = _selected_ids(site_ids) if site_ids is not None else list(items)
    if not ids or not set(items).issubset(ids):
        raise ValueError("请指定匹配的中转站账号和渠道 Key")
    if api_key:
        if len(ids) != 1 or items:
            raise ValueError("多账号请按 site_id 分别提供 keys")
        items[ids[0]] = {"api_key": api_key}
    by_id = {s["id"]: s for s in load(accounts_dir)["sites"]}
    if any(sid not in by_id for sid in ids):
        raise KeyError("未找到中转站账号")
    first = by_id[ids[0]]
    base = _canonical_api_url(first["api_base_url"])
    for sid in ids:
        site = by_id[sid]
        if (_canonical_api_url(site["api_base_url"]) != base or site["base_url"] != first["base_url"]
                or site["insecure_tls"] != first["insecure_tls"]):
            raise ValueError("请选择同站、同 API 地址和同 TLS 配置的账号")
    matches = []
    for pool in pools:
        try:
            endpoint = _canonical_api_url(pool["base_url"])
        except ValueError:
            continue
        if endpoint == base and (not pool_id or pool["id"] == pool_id):
            matches.append(pool)
    if len(matches) > 1:
        raise ValueError("同地址存在多个渠道，请指定 pool_id")
    if matches:
        result = dict(matches[0])
        if result.get("protocol", "openai") != "openai" or bool(result.get("insecure_tls")) != first["insecure_tls"]:
            raise ValueError("已有渠道的协议或 TLS 配置不匹配")
    else:
        suffix = hashlib.sha256(base.encode()).hexdigest()[:20]
        pid = pool_id or "relay_" + suffix
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", pid) or any(p["id"] == pid for p in pools):
            raise ValueError("渠道 ID 无效或已用于其他地址")
        pfx = str(prefix or "").strip().rstrip("/") or (slug_from_origin(base) + "-" + suffix[:6])
        if any(p.get("prefix") == pfx + "/" for p in pools):
            raise ValueError("渠道前缀已被使用")
        result = {"id": pid, "name": first["name"], "base_url": base, "protocol": "openai",
                  "prefix": pfx + "/", "models": [], "enabled": True, "insecure_tls": first["insecure_tls"],
                  "note": f"来自中转站签到 ({first['base_url']})", "keys": [],
                  "key_policy": {"strategy": "least_busy", "failover_enabled": False, "max_attempts": 2}}
    if key_policy is not None:
        if not isinstance(key_policy, dict) or key_policy.get("strategy", "primary") not in wb_egg_pools.STRATEGIES:
            raise ValueError("invalid key_policy")
        result["key_policy"] = {**result.get("key_policy", {}), **key_policy}
    merged = {k["id"]: dict(k) for k in result["keys"]}
    for sid in ids:
        item = items.get(sid, {})
        kid = "relay_" + hashlib.sha256(sid.encode()).hexdigest()[:24]
        if "api_key" in item and not isinstance(item["api_key"], str):
            raise ValueError("invalid api_key")
        secret = str(item.get("api_key") or "").strip()
        if not secret and kid not in merged:
            if site_id and keys is None:
                continue  # Legacy single-account request may create a keyless channel.
            raise ValueError("新增账号需要独立的渠道 API Key")
        entry = merged.setdefault(kid, {"id": kid, "note": by_id[sid]["account_name"] or sid,
                                        "enabled": True, "concurrency_limit": 0, "budget_soft": 0.0})
        if secret:
            entry["api_key"] = secret
        if "concurrency_limit" in item:
            limit = item["concurrency_limit"]
            if type(limit) is not int or limit < 0:
                raise ValueError("invalid concurrency_limit")
            entry["concurrency_limit"] = limit
    result["keys"] = list(merged.values())
    return result
