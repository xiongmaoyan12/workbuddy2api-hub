# -*- coding: utf-8 -*-
"""鸡蛋免费网关（#3）：外部 OpenAI 兼容池的管理与探测。

数据存 accounts/egg-pools.json：
  {"pools": [{"id","name","base_url","api_key","protocol":"openai",
              "models": ["..."], "enabled": true, "note": ""}]}

只做「登记 + 探测 + 匹配」，不碰主路由；主路由接线见 wb_proxy。
"""
import concurrent.futures
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

POOLS_FILENAME = "egg-pools.json"
PROTOCOLS = ("openai", "anthropic")
LIST_TIMEOUT_SECONDS = 20
TEST_TIMEOUT_SECONDS = 30
UA = "wb-proxy/egg-pool"

_LOCK = threading.RLock()


def _path(accounts_dir):
    return os.path.join(accounts_dir, POOLS_FILENAME)


def load(accounts_dir):
    try:
        with open(_path(accounts_dir), "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {"pools": []}
    if not isinstance(data, dict) or not isinstance(data.get("pools"), list):
        return {"pools": []}
    return data


def save(accounts_dir, data):
    pools = []
    seen = set()
    for raw in (data or {}).get("pools", []):
        if not isinstance(raw, dict):
            continue
        pid = str(raw.get("id") or "").strip()
        base = str(raw.get("base_url") or "").strip().rstrip("/")
        if not pid or not base or pid in seen:
            continue
        seen.add(pid)
        models = [str(m).strip() for m in (raw.get("models") or []) if str(m).strip()]
        pools.append({
            "id": pid,
            "name": str(raw.get("name") or pid),
            "base_url": base,
            "api_key": str(raw.get("api_key") or ""),
            "protocol": (str(raw.get("protocol") or "openai").lower()
                         if str(raw.get("protocol") or "openai").lower() in PROTOCOLS else "openai"),
            "prefix": str(raw.get("prefix") or "").strip(),
            "models": models,
            "enabled": raw.get("enabled") is not False,
            "note": str(raw.get("note") or ""),
        })
    path = _path(accounts_dir)
    tmp = path + ".tmp"
    with _LOCK:
        os.makedirs(accounts_dir, exist_ok=True)
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"pools": pools}, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)
    return {"pools": pools}


def enabled_pools(accounts_dir):
    return [p for p in load(accounts_dir).get("pools", []) if p.get("enabled")]


def match_model(accounts_dir, model):
    """按前缀或精确模型名找外部渠道；返回 (pool, upstream_model) 或 (None, None)。"""
    name = str(model or "").strip()
    if not name:
        return None, None
    active = enabled_pools(accounts_dir)
    # 1) 优先匹配自定义前缀（例如 prefix="ds/"，客户端发 "ds/deepseek-chat" -> 转发 "deepseek-chat"）
    for pool in active:
        prefix = str(pool.get("prefix") or "").strip()
        if prefix and name.startswith(prefix) and len(name) > len(prefix):
            return pool, name[len(prefix):]
    # 2) 兼容精确模型名列表匹配
    for pool in active:
        for m in pool.get("models") or []:
            if m == name:
                return pool, m
    return None, None


def _apply_probe_headers(req, base_url, api_key, protocol="openai"):
    proto = str(protocol or "openai").lower()
    is_ant = proto == "anthropic" or "anthropic.com" in str(base_url or "").lower()
    if api_key:
        if is_ant:
            req.add_header("x-api-key", str(api_key))
            req.add_header("anthropic-version", "2023-06-01")
        else:
            req.add_header("Authorization", "Bearer " + str(api_key))
    elif is_ant:
        req.add_header("anthropic-version", "2023-06-01")


def fetch_models(pool):
    url = pool["base_url"].rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    _apply_probe_headers(req, pool.get("base_url"), pool.get("api_key"), pool.get("protocol"))
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=LIST_TIMEOUT_SECONDS) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": "%s: %s" % (type(exc).__name__, exc)}
    lat = int((time.monotonic() - t0) * 1000)
    rows = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        return {"ok": False, "latency_ms": lat, "error": "unexpected payload"}
    ids = []
    for row in rows:
        if isinstance(row, dict) and row.get("id"):
            ids.append(str(row["id"]))
    return {"ok": True, "latency_ms": lat, "models": ids, "count": len(ids)}


# ---- 智能识别与本机自动发现 --------------------------------------------------

_KEY_PREFIX_HINTS = [
    ("sk-or-v1-",   {"id": "openrouter",  "name": "OpenRouter",       "base_url": "https://openrouter.ai/api/v1",                            "protocol": "openai",    "prefix": "or/"}),
    ("sk-ant-",     {"id": "anthropic",   "name": "Anthropic Claude", "base_url": "https://api.anthropic.com/v1",                            "protocol": "anthropic", "prefix": "ant/"}),
    ("AIza",        {"id": "gemini",      "name": "Google Gemini",    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "protocol": "openai",    "prefix": "gm/"}),
    ("gsk_",        {"id": "groq",        "name": "Groq 极速推理",     "base_url": "https://api.groq.com/openai/v1",                          "protocol": "openai",    "prefix": "groq/"}),
    ("nvapi-",      {"id": "nvidia",      "name": "NVIDIA NIM",       "base_url": "https://integrate.api.nvidia.com/v1",                     "protocol": "openai",    "prefix": "nv/"}),
    ("ghp_",        {"id": "github",      "name": "GitHub Models",    "base_url": "https://models.inference.ai.azure.com",                   "protocol": "openai",    "prefix": "gh/"}),
    ("github_pat_", {"id": "github",      "name": "GitHub Models",    "base_url": "https://models.inference.ai.azure.com",                   "protocol": "openai",    "prefix": "gh/"}),
    ("ms-",         {"id": "modelscope",  "name": "魔搭 ModelScope",  "base_url": "https://api-inference.modelscope.cn/v1",                  "protocol": "openai",    "prefix": "ms/"}),
    ("xai-",        {"id": "xai",         "name": "xAI Grok",         "base_url": "https://api.x.ai/v1",                                     "protocol": "openai",    "prefix": "xai/"}),
    ("sk-proj-",    {"id": "openai",      "name": "OpenAI 官方",       "base_url": "https://api.openai.com/v1",                               "protocol": "openai",    "prefix": "oai/"}),
]

_GENERIC_SK_CANDIDATES = [
    {"id": "deepseek",    "name": "DeepSeek 官方",  "base_url": "https://api.deepseek.com/v1",                      "protocol": "openai", "prefix": "ds/"},
    {"id": "siliconflow", "name": "硅基流动",        "base_url": "https://api.siliconflow.cn/v1",                    "protocol": "openai", "prefix": "sf/"},
    {"id": "dashscope",   "name": "阿里百炼",        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1","protocol": "openai", "prefix": "ali/"},
    {"id": "kimi",        "name": "Moonshot Kimi",  "base_url": "https://api.moonshot.cn/v1",                       "protocol": "openai", "prefix": "kimi/"},
    {"id": "openai",      "name": "OpenAI 官方",     "base_url": "https://api.openai.com/v1",                        "protocol": "openai", "prefix": "oai/"},
]

_LOCAL_CANDIDATES = [
    {"port": 8317,  "id": "cliproxy", "name": "本机 CLIProxyAPI (8317)", "prefix": "cpa/"},
    {"port": 8791,  "id": "qoder",    "name": "Qoder CN (sidecar 8791)", "prefix": ""},
    {"port": 11434, "id": "ollama",   "name": "本机 Ollama (11434)",     "prefix": "local/"},
    {"port": 1234,  "id": "lmstudio", "name": "本机 LM Studio (1234)",   "prefix": "lms/"},
    {"port": 8045,  "id": "local8045","name": "本机反代 (8045)",          "prefix": "l8045/"},
    {"port": 8000,  "id": "local8000","name": "本机服务 (8000)",          "prefix": "l8000/"},
    {"port": 8080,  "id": "local8080","name": "本机服务 (8080)",          "prefix": "l8080/"},
    {"port": 3000,  "id": "local3000","name": "本机服务 (3000)",          "prefix": "l3000/"},
]


def _normalize_base_url(raw_url):
    u = str(raw_url or "").strip().rstrip("/,;\"'")
    for tail in ("/chat/completions", "/completions", "/messages", "/responses", "/models"):
        if u.lower().endswith(tail):
            u = u[:-len(tail)].rstrip("/")
    parsed = urllib.parse.urlparse(u)
    path = (parsed.path or "").rstrip("/")
    if not path:
        u = u + "/v1"
    return u


def _slug_from_url(url):
    host = (urllib.parse.urlparse(url).hostname or "custom").lower()
    if host in ("127.0.0.1", "localhost"):
        port = urllib.parse.urlparse(url).port or 80
        return f"local{port}", f"l{port}/"
    parts = [p for p in host.split(".") if p and p not in ("api", "www", "open", "integrate", "com", "cn", "ai", "io", "net", "org")]
    slug = re.sub(r"[^a-z0-9]+", "", parts[0] if parts else "relay")[:14] or "relay"
    return slug, slug[:6] + "/"


def _extract_url_and_key(raw_text):
    text = str(raw_text or "").strip()
    url_m = re.search(r"https?://[^\s'\"<>]+", text)
    url = _normalize_base_url(url_m.group(0)) if url_m else ""

    key = ""
    # 优先匹配常见 Key 形态
    for pat in (
        r"\b(sk-or-v1-[A-Za-z0-9_\-]{12,})\b",
        r"\b(sk-ant-[A-Za-z0-9_\-]{12,})\b",
        r"\b(sk-proj-[A-Za-z0-9_\-]{12,})\b",
        r"\b(AIza[A-Za-z0-9_\-]{20,})\b",
        r"\b(gsk_[A-Za-z0-9_\-]{16,})\b",
        r"\b(nvapi-[A-Za-z0-9_\-]{16,})\b",
        r"\b(github_pat_[A-Za-z0-9_]{16,})\b",
        r"\b(ghp_[A-Za-z0-9]{16,})\b",
        r"\b(ms-[A-Za-z0-9_\-]{12,})\b",
        r"\b(xai-[A-Za-z0-9_\-]{12,})\b",
        r"\b(sk-[A-Za-z0-9_\-]{12,})\b",
        r"(?:Bearer\s+|api[_-]?key\s*[:=]\s*['\"]?)([A-Za-z0-9_\-\.]{12,})",
    ):
        m = re.search(pat, text, re.IGNORECASE)
        if m:
            key = m.group(1).strip().rstrip("',;\"")
            break
    # 如果整段文本本身就是单个 token 且不是 URL
    if not key and not url and re.fullmatch(r"[A-Za-z0-9_\-\.]{16,}", text):
        key = text
    return url, key


def _probe_models_fast(base_url, api_key, timeout=6, protocol="openai"):
    url = base_url.rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    _apply_probe_headers(req, base_url, api_key, protocol)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "latency_ms": int((time.monotonic() - t0) * 1000), "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "status": 0, "latency_ms": int((time.monotonic() - t0) * 1000), "error": f"{type(exc).__name__}: {exc}"}
    lat = int((time.monotonic() - t0) * 1000)
    rows = payload.get("data") if isinstance(payload, dict) else (payload if isinstance(payload, list) else None)
    if not isinstance(rows, list):
        return {"ok": False, "status": 200, "latency_ms": lat, "error": "unexpected payload"}
    ids = [str(r["id"]) for r in rows if isinstance(r, dict) and r.get("id")]
    return {"ok": True, "status": 200, "latency_ms": lat, "models": ids[:60], "count": len(ids)}


def smart_detect(raw_text):
    """智能识别用户粘贴的 Key 或文本，自动探测平台与模型列表。"""
    url, key = _extract_url_and_key(raw_text)
    if not url and not key:
        return {"ok": False, "error": "未识别到有效的 API Key 或 Base URL，请粘贴 Key 或包含地址的配置文本"}

    # 情况 A：给了 URL（直接探测该 URL，自动派生名称与前缀）
    if url:
        slug, prefix = _slug_from_url(url)
        matched = None
        for cand in [h for _, h in _KEY_PREFIX_HINTS] + _GENERIC_SK_CANDIDATES:
            if urllib.parse.urlparse(cand["base_url"]).hostname == urllib.parse.urlparse(url).hostname:
                matched = cand
                break
        if matched:
            pool = dict(matched, base_url=url, api_key=key, enabled=True, note="智能识别添加")
        else:
            host = urllib.parse.urlparse(url).netloc or slug
            proto = "anthropic" if "anthropic" in host.lower() else "openai"
            pool = {
                "id": slug, "name": host, "base_url": url, "api_key": key,
                "protocol": proto, "prefix": prefix, "models": [], "enabled": True, "note": "智能识别添加",
            }
        probe = _probe_models_fast(pool["base_url"], key, timeout=8, protocol=pool.get("protocol", "openai"))
        if probe.get("ok"):
            pool["models"] = probe.get("models") or []
        return {"ok": True, "pool": pool, "probe": probe}

    # 情况 B：只给了 Key，按已知前缀直接锁定平台
    for pfx, meta in _KEY_PREFIX_HINTS:
        if key.startswith(pfx):
            pool = dict(meta, api_key=key, models=[], enabled=True, note="智能识别添加")
            probe = _probe_models_fast(pool["base_url"], key, timeout=8, protocol=pool.get("protocol", "openai"))
            if probe.get("ok"):
                pool["models"] = probe.get("models") or []
            return {"ok": True, "pool": pool, "probe": probe}

    # 情况 C：通用 sk- 或自定义 Key，并发探测 5 家主流 OpenAI 兼容平台 /models（不扣费）
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(_GENERIC_SK_CANDIDATES)) as ex:
        futs = {ex.submit(_probe_models_fast, c["base_url"], key, 5): c for c in _GENERIC_SK_CANDIDATES}
        for fut in concurrent.futures.as_completed(futs):
            cand = futs[fut]
            try:
                probe = fut.result()
            except Exception:
                continue
            if probe.get("ok"):
                pool = dict(cand, api_key=key, models=probe.get("models") or [], enabled=True, note="智能探测命中")
                return {"ok": True, "pool": pool, "probe": probe}

    return {"ok": False, "error": "已识别到 Key，但未能自动匹配到主流官方平台；如果是第三方中转站，请把 Base URL 和 Key 一起粘贴进来"}


def discover_local():
    """极速扫描本机 127.0.0.1 常见 AI 服务端口（只探测 /v1/models，不读取任何外部文件）。"""
    def _scan_one(item):
        base = f"http://127.0.0.1:{item['port']}/v1"
        res = _probe_models_fast(base, "", timeout=1.2)
        if res.get("ok"):
            return {
                "id": item["id"], "name": item["name"], "base_url": base,
                "prefix": item["prefix"], "protocol": "openai",
                "online": True, "needs_key": False,
                "models": res.get("models") or [], "count": res.get("count", 0),
            }
        if res.get("status") in (401, 403):
            return {
                "id": item["id"], "name": item["name"], "base_url": base,
                "prefix": item["prefix"], "protocol": "openai",
                "online": True, "needs_key": True, "models": [], "count": 0,
            }
        return None

    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(_LOCAL_CANDIDATES)) as ex:
        for res in ex.map(_scan_one, _LOCAL_CANDIDATES):
            if res:
                found.append(res)
    return {"services": found, "scanned": len(_LOCAL_CANDIDATES)}