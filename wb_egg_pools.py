# -*- coding: utf-8 -*-
"""外部聚合渠道子系统（v2）：多协议、多密钥轮换池、单渠道 TLS 隔离、协议检测与逐模型测活。

数据存 accounts/egg-pools.json（向下 100% 兼容旧单 api_key 格式）：
  {
    "schema_version": 2,
    "revision": 1,
    "pools": [{
      "id", "name", "base_url", "protocol": "openai|openai_responses|anthropic|gemini",
      "prefix", "models": [...], "enabled": true, "note": "", "insecure_tls": false,
      "key_policy": {"strategy": "primary|round_robin|least_busy", "failover_enabled": false, "max_attempts": 2},
      "keys": [{"id", "api_key", "note", "enabled", "concurrency_limit", "budget_soft"}]
    }]
  }

运行态（in_flight、冷却、模型测活缓存）严格驻留内存，绝不污染配置文件。
"""
import concurrent.futures
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

POOLS_FILENAME = "egg-pools.json"
PROTOCOLS = ("openai", "openai_responses", "anthropic", "gemini")
STRATEGIES = ("primary", "round_robin", "least_busy")
LIST_TIMEOUT_SECONDS = 20
TEST_TIMEOUT_SECONDS = 12
MAX_PROBE_MODELS = 20
PROBE_MAX_WORKERS = 4
UA = "wb-proxy/egg-pool"

_LOCK = threading.RLock()

# ---- 纯内存运行态（不落盘） ----------------------------------------------------
# _KEY_RT[(pool_id, key_id)] = {"in_flight": int, "cooldown_until": float, "last_ok": bool|None, "last_error": str, "last_at": float}
_KEY_RT = {}
_RR_CURSOR = {}          # pool_id -> int
_MODEL_PROBES = {}       # pool_id -> {model_id: {ok, status, latency_ms, error, key_id, checked_at}}


def _path(accounts_dir):
    return os.path.join(accounts_dir, POOLS_FILENAME)


def mask_key(secret):
    s = str(secret or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "••••" + s[-2:]
    prefix = s[:4] if s.startswith(("sk-", "gsk_", "AIza", "xai-", "ghp_")) else ""
    return (prefix + "••••" + s[-4:]) if prefix else ("••••" + s[-4:])


def _sanitize_error(text, limit=180):
    s = str(text or "").strip()
    # 剔除可能残留的密钥样式与查询参数 key=
    s = re.sub(r"([?&]key=)[^&\s\"']+", r"\1***", s, flags=re.I)
    s = re.sub(r"\b(sk-[A-Za-z0-9_\-]{6})[A-Za-z0-9_\-]+", r"\1***", s)
    s = re.sub(r"\b(AIza[A-Za-z0-9_\-]{6})[A-Za-z0-9_\-]+", r"\1***", s)
    return s[:limit]


def _ssl_context_for(pool_or_flag):
    """仅对显式开启 insecure_tls=True 的单渠道返回独立非校验上下文；默认 None（系统校验）。"""
    insecure = pool_or_flag if isinstance(pool_or_flag, bool) else bool((pool_or_flag or {}).get("insecure_tls"))
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _normalize_pool_view(raw):
    """把磁盘上的旧单 api_key 或新 v2 多 keys 统一规范为内存结构（不改写磁盘）。"""
    if not isinstance(raw, dict):
        return None
    pid = str(raw.get("id") or "").strip()
    base = str(raw.get("base_url") or "").strip().rstrip("/")
    if not pid or not base:
        return None
    proto = str(raw.get("protocol") or "openai").strip().lower()
    if proto not in PROTOCOLS:
        proto = "openai"
    kp_raw = raw.get("key_policy") if isinstance(raw.get("key_policy"), dict) else {}
    strat = str(kp_raw.get("strategy") or "primary").strip().lower()
    if strat not in STRATEGIES:
        strat = "primary"
    try:
        max_att = max(1, min(3, int(kp_raw.get("max_attempts") or 2)))
    except Exception:
        max_att = 2
    key_policy = {
        "strategy": strat,
        "failover_enabled": bool(kp_raw.get("failover_enabled")),
        "max_attempts": max_att,
    }

    keys = []
    if "keys" in raw and isinstance(raw.get("keys"), list):
        seen_k = set()
        for idx, k in enumerate(raw.get("keys") or []):
            if not isinstance(k, dict):
                continue
            kid = str(k.get("id") or f"k_{idx + 1}").strip()
            if not kid or kid in seen_k:
                continue
            seen_k.add(kid)
            try:
                clim = max(0, int(k.get("concurrency_limit") or 0))
            except Exception:
                clim = 0
            try:
                bsoft = max(0.0, float(k.get("budget_soft") or 0))
            except Exception:
                bsoft = 0.0
            keys.append({
                "id": kid,
                "api_key": str(k.get("api_key") or ""),
                "note": str(k.get("note") or ""),
                "enabled": k.get("enabled") is not False,
                "concurrency_limit": clim,
                "budget_soft": bsoft,
            })
    else:
        # 旧格式兼容：缺省 keys 时，如存在非空顶层 api_key，则派生稳定 ID k_legacy
        legacy_secret = str(raw.get("api_key") or "")
        if legacy_secret:
            keys.append({
                "id": "k_legacy",
                "api_key": legacy_secret,
                "note": "默认密钥",
                "enabled": True,
                "concurrency_limit": 0,
                "budget_soft": 0.0,
            })

    models = [str(m).strip() for m in (raw.get("models") or []) if str(m).strip()]
    return {
        "id": pid,
        "name": str(raw.get("name") or pid),
        "base_url": base,
        "api_key": keys[0]["api_key"] if keys else "",  # 仅内部向后兼容读取，绝不下发前端
        "protocol": proto,
        "prefix": str(raw.get("prefix") or "").strip(),
        "models": models,
        "enabled": raw.get("enabled") is not False,
        "note": str(raw.get("note") or ""),
        "insecure_tls": bool(raw.get("insecure_tls")),
        "key_policy": key_policy,
        "keys": keys,
    }


def load(accounts_dir):
    """读取完整内部配置（含真实密钥，仅供网关内部转发与合并使用）。"""
    path = _path(accounts_dir)
    if not os.path.isfile(path):
        return {"schema_version": 2, "revision": 0, "pools": []}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {"schema_version": 2, "revision": 0, "pools": [], "_corrupt": True}
    if not isinstance(data, dict) or not isinstance(data.get("pools"), list):
        return {"schema_version": 2, "revision": 0, "pools": [], "_corrupt": True}
    pools = []
    for raw in data.get("pools", []):
        norm = _normalize_pool_view(raw)
        if norm:
            pools.append(norm)
    return {
        "schema_version": int(data.get("schema_version") or 1),
        "revision": int(data.get("revision") or 0),
        "pools": pools,
    }


def _key_runtime_view(pool_id, key_id):
    with _LOCK:
        rt = dict(_KEY_RT.get((pool_id, key_id)) or {})
    now = time.time()
    cd_left = max(0, int(round(float(rt.get("cooldown_until") or 0) - now)))
    return {
        "in_flight": int(rt.get("in_flight") or 0),
        "cooldown_left_s": cd_left,
        "last_ok": rt.get("last_ok"),
        "last_error": str(rt.get("last_error") or ""),
    }


def redact_pool(pool):
    """脱敏单个渠道对象，安全返回给前端（绝不含明文 api_key）。"""
    pid = str(pool.get("id") or "")
    red_keys = []
    for k in pool.get("keys") or []:
        sec = str(k.get("api_key") or "")
        red_keys.append({
            "id": k.get("id") or "k_1",
            "has_api_key": bool(sec),
            "masked_api_key": mask_key(sec),
            "note": str(k.get("note") or ""),
            "enabled": k.get("enabled") is not False,
            "concurrency_limit": int(k.get("concurrency_limit") or 0),
            "budget_soft": float(k.get("budget_soft") or 0.0),
            "runtime": _key_runtime_view(pid, k.get("id") or "k_1"),
        })
    any_key = any(rk["has_api_key"] for rk in red_keys)
    first_masked = next((rk["masked_api_key"] for rk in red_keys if rk["has_api_key"]), "")
    with _LOCK:
        probes = dict(_MODEL_PROBES.get(pid) or {})
    return {
        "id": pid,
        "name": str(pool.get("name") or pid),
        "base_url": str(pool.get("base_url") or ""),
        "protocol": str(pool.get("protocol") or "openai"),
        "prefix": str(pool.get("prefix") or ""),
        "models": list(pool.get("models") or []),
        "enabled": pool.get("enabled") is not False,
        "note": str(pool.get("note") or ""),
        "insecure_tls": bool(pool.get("insecure_tls")),
        "key_policy": dict(pool.get("key_policy") or {"strategy": "primary", "failover_enabled": False, "max_attempts": 2}),
        "has_api_key": any_key,
        "masked_api_key": first_masked,
        "keys": red_keys,
        "model_probes": probes,
    }


def load_public(accounts_dir):
    """返回脱敏后的完整前端视图（含 revision 与实时运行态）。"""
    data = load(accounts_dir)
    return {
        "schema_version": 2,
        "revision": data.get("revision", 0),
        "pools": [redact_pool(p) for p in data.get("pools", [])],
    }


def save(accounts_dir, data):
    """原子保存渠道配置：在锁内按 (pool.id, key.id) 自动保留已有真实密钥，杜绝掩码覆盖。"""
    with _LOCK:
        existing_doc = load(accounts_dir)
        if existing_doc.get("_corrupt"):
            raise ValueError("现有 egg-pools.json 格式损坏，已拒绝覆盖以防丢失密钥，请先手工备份修复")
        existing_map = {p["id"]: p for p in existing_doc.get("pools", [])}
        next_rev = int(existing_doc.get("revision") or 0) + 1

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
            old_pool = existing_map.get(pid) or {}
            old_keys_map = {k["id"]: k.get("api_key", "") for k in (old_pool.get("keys") or [])}

            proto = str(raw.get("protocol") or old_pool.get("protocol") or "openai").strip().lower()
            if proto not in PROTOCOLS:
                proto = "openai"
            kp_raw = raw.get("key_policy") if isinstance(raw.get("key_policy"), dict) else (old_pool.get("key_policy") or {})
            strat = str(kp_raw.get("strategy") or "primary").strip().lower()
            if strat not in STRATEGIES:
                strat = "primary"
            try:
                max_att = max(1, min(3, int(kp_raw.get("max_attempts") or 2)))
            except Exception:
                max_att = 2

            merged_keys = []
            if "keys" in raw and isinstance(raw.get("keys"), list):
                seen_k = set()
                for idx, k in enumerate(raw.get("keys") or []):
                    if not isinstance(k, dict):
                        continue
                    kid = str(k.get("id") or f"k_{idx + 1}").strip()
                    if not kid or kid in seen_k:
                        continue
                    seen_k.add(kid)
                    incoming_secret = str(k.get("api_key") or "").strip()
                    if incoming_secret:
                        final_secret = incoming_secret
                    elif k.get("clear_api_key") is True:
                        final_secret = ""
                    else:
                        final_secret = old_keys_map.get(kid, "")
                    try:
                        clim = max(0, int(k.get("concurrency_limit") or 0))
                    except Exception:
                        clim = 0
                    try:
                        bsoft = max(0.0, float(k.get("budget_soft") or 0))
                    except Exception:
                        bsoft = 0.0
                    merged_keys.append({
                        "id": kid,
                        "api_key": final_secret,
                        "note": str(k.get("note") or ""),
                        "enabled": k.get("enabled") is not False,
                        "concurrency_limit": clim,
                        "budget_soft": bsoft,
                    })
            else:
                # 兼容旧客户端仅传顶层 api_key 的情况
                incoming_top = str(raw.get("api_key") or "").strip()
                if incoming_top:
                    merged_keys.append({
                        "id": "k_legacy", "api_key": incoming_top, "note": "默认密钥",
                        "enabled": True, "concurrency_limit": 0, "budget_soft": 0.0,
                    })
                elif old_pool.get("keys"):
                    merged_keys = [dict(k) for k in old_pool["keys"]]

            models = [str(m).strip() for m in (raw.get("models") or []) if str(m).strip()]
            pools.append({
                "id": pid,
                "name": str(raw.get("name") or pid),
                "base_url": base,
                "protocol": proto,
                "prefix": str(raw.get("prefix") or "").strip(),
                "models": models,
                "enabled": raw.get("enabled") is not False,
                "note": str(raw.get("note") or ""),
                "insecure_tls": bool(raw.get("insecure_tls")) if "insecure_tls" in raw else bool(old_pool.get("insecure_tls")),
                "key_policy": {
                    "strategy": strat,
                    "failover_enabled": bool(kp_raw.get("failover_enabled")),
                    "max_attempts": max_att,
                },
                "keys": merged_keys,
            })

        path = _path(accounts_dir)
        tmp = path + ".tmp"
        os.makedirs(accounts_dir, exist_ok=True)
        doc = {"schema_version": 2, "revision": next_rev, "pools": pools}
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, path)

        # 清理已删除渠道的模型测活缓存
        for stale_pid in list(_MODEL_PROBES.keys()):
            if stale_pid not in seen:
                _MODEL_PROBES.pop(stale_pid, None)

        return {"schema_version": 2, "revision": next_rev, "pools": [redact_pool(p) for p in pools]}


def enabled_pools(accounts_dir):
    return [p for p in load(accounts_dir).get("pools", []) if p.get("enabled")]


def match_model(accounts_dir, model):
    """按前缀或精确模型名找外部渠道；返回 (pool, upstream_model) 或 (None, None)。"""
    name = str(model or "").strip()
    if not name:
        return None, None
    active = enabled_pools(accounts_dir)
    for pool in active:
        prefix = str(pool.get("prefix") or "").strip()
        if prefix and name.startswith(prefix) and len(name) > len(prefix):
            return pool, name[len(prefix):]
    for pool in active:
        for m in pool.get("models") or []:
            if m == name:
                return pool, m
    return None, None


# ---- 多密钥运行时调度（线程安全，不持锁做网络调用） ------------------------------

def acquire_key(pool, exclude_ids=None):
    """为单次上游尝试原子选取一个可用 Key 并占位 in_flight；匿名无密钥渠道返回 (None, '')。"""
    pid = str(pool.get("id") or "")
    keys = pool.get("keys") or []
    if not keys:
        # 匿名渠道（如本机 Ollama）
        return ("__anon__", "")
    excl = set(exclude_ids or ())
    strat = str((pool.get("key_policy") or {}).get("strategy") or "primary").lower()
    now = time.time()
    with _LOCK:
        cands = []
        for k in keys:
            kid = k.get("id")
            if k.get("enabled") is False or kid in excl:
                continue
            rt = _KEY_RT.setdefault((pid, kid), {"in_flight": 0, "cooldown_until": 0.0, "last_ok": None, "last_error": "", "last_at": 0.0})
            if float(rt.get("cooldown_until") or 0) > now:
                continue
            clim = int(k.get("concurrency_limit") or 0)
            if clim > 0 and int(rt.get("in_flight") or 0) >= clim:
                continue
            cands.append((k, rt))
        if not cands:
            # 兜底：若都在冷却但未被本次尝试排除，挑冷却剩余最短且启用的 Key
            fallback = [
                (k, _KEY_RT.setdefault((pid, k.get("id")), {"in_flight": 0, "cooldown_until": 0.0, "last_ok": None, "last_error": "", "last_at": 0.0}))
                for k in keys if k.get("enabled") is not False and k.get("id") not in excl
            ]
            if not fallback:
                return (None, None)
            fallback.sort(key=lambda item: float(item[1].get("cooldown_until") or 0))
            picked_k, picked_rt = fallback[0]
        else:
            if strat == "round_robin":
                cur = _RR_CURSOR.get(pid, 0) % len(cands)
                _RR_CURSOR[pid] = cur + 1
                picked_k, picked_rt = cands[cur]
            elif strat == "least_busy":
                cands.sort(key=lambda item: (int(item[1].get("in_flight") or 0), float(item[1].get("last_at") or 0)))
                picked_k, picked_rt = cands[0]
            else:
                picked_k, picked_rt = cands[0]
        picked_rt["in_flight"] = int(picked_rt.get("in_flight") or 0) + 1
        picked_rt["last_at"] = now
        return (picked_k.get("id"), str(picked_k.get("api_key") or ""))


def release_key(pool_id, key_id):
    if not key_id or key_id == "__anon__":
        return
    with _LOCK:
        rt = _KEY_RT.get((str(pool_id or ""), str(key_id)))
        if rt:
            rt["in_flight"] = max(0, int(rt.get("in_flight") or 0) - 1)


def report_key_result(pool_id, key_id, ok, status=0, error="", retry_after=0):
    if not key_id or key_id == "__anon__":
        return
    now = time.time()
    with _LOCK:
        rt = _KEY_RT.setdefault((str(pool_id or ""), str(key_id)), {"in_flight": 0, "cooldown_until": 0.0, "last_ok": None, "last_error": "", "last_at": 0.0})
        rt["last_ok"] = bool(ok)
        rt["last_at"] = now
        if ok:
            rt["last_error"] = ""
            rt["cooldown_until"] = 0.0
        else:
            rt["last_error"] = _sanitize_error(error or (f"HTTP {status}" if status else "request failed"))
            if status == 429:
                cd = min(120, max(5, int(retry_after or 30)))
                rt["cooldown_until"] = now + cd
            elif status == 401:
                rt["cooldown_until"] = now + 120
            elif status == 402:
                rt["cooldown_until"] = now + 300


# ---- 请求头与四协议探测 / 逐模型测活 --------------------------------------------

def _apply_probe_headers(req, base_url, api_key, protocol="openai"):
    proto = str(protocol or "openai").lower()
    is_ant = proto == "anthropic" or "anthropic.com" in str(base_url or "").lower()
    is_gem_native = proto == "gemini" and "/openai" not in str(base_url or "").lower()
    if is_ant:
        req.add_header("anthropic-version", "2023-06-01")
        if api_key:
            req.add_header("x-api-key", str(api_key))
    elif is_gem_native:
        if api_key:
            req.add_header("x-goog-api-key", str(api_key))
    else:
        if api_key:
            req.add_header("Authorization", "Bearer " + str(api_key))


def _resolve_pool_secret(accounts_dir, pool_id, key_id, explicit_key):
    if explicit_key:
        return str(explicit_key).strip()
    if not pool_id:
        return ""
    for p in load(accounts_dir).get("pools", []):
        if p["id"] == pool_id:
            keys = p.get("keys") or []
            if key_id:
                for k in keys:
                    if k.get("id") == key_id:
                        return str(k.get("api_key") or "")
            for k in keys:
                if k.get("enabled") is not False and k.get("api_key"):
                    return str(k.get("api_key") or "")
            return str(p.get("api_key") or "")
    return ""


def fetch_models(pool):
    proto = str(pool.get("protocol") or "openai").lower()
    base = str(pool.get("base_url") or "").rstrip("/")
    keys = [k for k in (pool.get("keys") or []) if k.get("enabled") is not False]
    api_key = str((keys[0].get("api_key") if keys else pool.get("api_key")) or "")
    url = base + "/models"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    _apply_probe_headers(req, base, api_key, proto)
    ctx = _ssl_context_for(pool)
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=LIST_TIMEOUT_SECONDS, context=ctx) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except Exception as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": _sanitize_error("%s: %s" % (type(exc).__name__, exc))}
    lat = int((time.monotonic() - t0) * 1000)
    ids = []
    if isinstance(payload, dict) and isinstance(payload.get("data"), list):
        for row in payload["data"]:
            if isinstance(row, dict) and row.get("id"):
                ids.append(str(row["id"]))
    elif isinstance(payload, dict) and isinstance(payload.get("models"), list):
        # Gemini 原生 /models 返回 {"models": [{"name": "models/gemini-..."}]}
        for row in payload["models"]:
            if isinstance(row, dict) and row.get("name"):
                nm = str(row["name"])
                ids.append(nm[7:] if nm.startswith("models/") else nm)
    else:
        return {"ok": False, "latency_ms": lat, "error": "unexpected payload"}
    return {"ok": True, "latency_ms": lat, "models": ids, "count": len(ids)}


def _probe_single_model(base_url, api_key, protocol, model_id, insecure_tls=False, timeout=TEST_TIMEOUT_SECONDS):
    """按协议发送最小 1-token 测活请求并校验响应结构（拒绝 HTML 登录页伪 200）。"""
    proto = str(protocol or "openai").lower()
    base = str(base_url or "").rstrip("/")
    is_gem_native = proto == "gemini" and "/openai" not in base.lower()
    if proto == "anthropic":
        url = base + "/messages"
        body = {"model": model_id, "max_tokens": 4, "messages": [{"role": "user", "content": "ping"}]}
    elif proto == "openai_responses":
        url = base + "/responses"
        body = {"model": model_id, "max_output_tokens": 16, "input": "ping"}
    elif is_gem_native:
        url = base + "/models/" + urllib.parse.quote(model_id, safe="") + ":generateContent"
        body = {"contents": [{"parts": [{"text": "ping"}]}], "generationConfig": {"maxOutputTokens": 4}}
    else:
        url = base + "/chat/completions"
        body = {"model": model_id, "max_tokens": 4, "messages": [{"role": "user", "content": "ping"}]}

    raw_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=raw_bytes, method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": UA})
    _apply_probe_headers(req, base, api_key, proto)
    ctx = _ssl_context_for(bool(insecure_tls))
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            ctype = str(resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        lat = int((time.monotonic() - t0) * 1000)
        try:
            eb = exc.read(4096).decode("utf-8", "replace")
        except Exception:
            eb = ""
        return {"ok": False, "status": exc.code, "latency_ms": lat,
                "error": _sanitize_error(f"HTTP {exc.code}: {eb}" if eb else f"HTTP {exc.code}")}
    except Exception as exc:
        lat = int((time.monotonic() - t0) * 1000)
        return {"ok": False, "status": 0, "latency_ms": lat,
                "error": _sanitize_error(f"{type(exc).__name__}: {exc}")}

    lat = int((time.monotonic() - t0) * 1000)
    if "text/html" in ctype or raw.lstrip().lower().startswith(("<!doctype", "<html")):
        return {"ok": False, "status": status, "latency_ms": lat, "error": "上游返回了 HTML 页面而非 API JSON"}
    try:
        parsed = json.loads(raw)
    except Exception:
        return {"ok": False, "status": status, "latency_ms": lat, "error": "响应不是合法 JSON"}
    if not isinstance(parsed, dict):
        return {"ok": False, "status": status, "latency_ms": lat, "error": "响应 JSON 结构异常"}
    if parsed.get("error"):
        return {"ok": False, "status": status, "latency_ms": lat, "error": _sanitize_error(str(parsed.get("error")))}
    valid = (
        ("choices" in parsed)
        or ("output" in parsed) or ("output_text" in parsed)
        or ("content" in parsed and parsed.get("type") == "message")
        or ("candidates" in parsed)
    )
    if not valid:
        return {"ok": False, "status": status, "latency_ms": lat, "error": "响应缺少协议标准输出字段"}
    return {"ok": True, "status": status, "latency_ms": lat, "error": ""}


def detect_protocol(accounts_dir, payload):
    """低成本并发探测四协议证据矩阵（不向无关平台广播未知密钥）。"""
    base_url = _normalize_base_url(payload.get("base_url") or "")
    pool_id = str(payload.get("pool_id") or "").strip()
    key_id = str(payload.get("key_id") or "").strip()
    explicit_key = str(payload.get("api_key") or "").strip()
    insecure_tls = bool(payload.get("insecure_tls"))
    test_model = str(payload.get("test_model") or "").strip()
    if not base_url:
        return {"ok": False, "error": "请先填写 Base URL"}
    api_key = _resolve_pool_secret(accounts_dir, pool_id, key_id, explicit_key)

    # 先快速探 /models 目录（OpenAI 兼容 & Gemini 原生）
    def _check_proto(proto):
        if test_model:
            r = _probe_single_model(base_url, api_key, proto, test_model, insecure_tls=insecure_tls, timeout=8)
            if r["ok"]:
                return {"protocol": proto, "verdict": "verified", "status": r["status"], "latency_ms": r["latency_ms"], "detail": "实测生成返回标准结构"}
            st = r.get("status") or 0
            if st in (401, 403):
                return {"protocol": proto, "verdict": "auth_failed", "status": st, "latency_ms": r["latency_ms"], "detail": "鉴权失败（HTTP %d）" % st}
            if st in (404, 405):
                return {"protocol": proto, "verdict": "unsupported", "status": st, "latency_ms": r["latency_ms"], "detail": "端点不存在（HTTP %d）" % st}
            if st == 400:
                return {"protocol": proto, "verdict": "likely", "status": st, "latency_ms": r["latency_ms"], "detail": "端点可达但模型或参数被拒（HTTP 400）"}
            return {"protocol": proto, "verdict": "unknown", "status": st, "latency_ms": r["latency_ms"], "detail": r.get("error") or "无法确认"}
        # 无测试模型时，按协议发轻量目录/结构探针（不扣费）
        is_gem_native = proto == "gemini" and "/openai" not in base_url.lower()
        if proto == "openai":
            r = _probe_models_fast(base_url, api_key, timeout=6, protocol="openai", insecure_tls=insecure_tls)
            if r["ok"]:
                return {"protocol": proto, "verdict": "likely", "status": 200, "latency_ms": r["latency_ms"], "detail": f"/models 返回 {r.get('count', 0)} 个模型（填测试模型可实测验证）"}
            st = r.get("status") or 0
            return {"protocol": proto, "verdict": "auth_failed" if st in (401, 403) else "unknown", "status": st, "latency_ms": r["latency_ms"], "detail": r.get("error") or "目录探测未通过"}
        if proto == "gemini" and is_gem_native:
            r = fetch_models({"base_url": base_url, "api_key": api_key, "protocol": "gemini", "insecure_tls": insecure_tls})
            if r["ok"]:
                return {"protocol": proto, "verdict": "likely", "status": 200, "latency_ms": r["latency_ms"], "detail": f"Gemini 原生 /models 返回 {r.get('count', 0)} 个模型"}
            return {"protocol": proto, "verdict": "unknown", "status": 0, "latency_ms": r["latency_ms"], "detail": r.get("error") or "未匹配原生 Gemini"}
        # 对 openai_responses / anthropic 发空 model 轻量 POST，根据 400 vs 404 判定端点是否存在（不扣费）
        r = _probe_single_model(base_url, api_key, proto, "__wb_probe__", insecure_tls=insecure_tls, timeout=6)
        st = r.get("status") or 0
        if st in (400, 422):
            return {"protocol": proto, "verdict": "likely", "status": st, "latency_ms": r["latency_ms"], "detail": "端点结构可达（HTTP %d）" % st}
        if st in (401, 403):
            return {"protocol": proto, "verdict": "auth_failed", "status": st, "latency_ms": r["latency_ms"], "detail": "鉴权失败（HTTP %d）" % st}
        if st in (404, 405):
            return {"protocol": proto, "verdict": "unsupported", "status": st, "latency_ms": r["latency_ms"], "detail": "端点不存在（HTTP %d）" % st}
        return {"protocol": proto, "verdict": "unknown", "status": st, "latency_ms": r["latency_ms"], "detail": r.get("error") or "无法确认"}

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
        matrix = list(ex.map(_check_proto, PROTOCOLS))
    rec = next((x["protocol"] for x in matrix if x["verdict"] == "verified"), None)
    if not rec:
        rec = next((x["protocol"] for x in matrix if x["verdict"] == "likely"), "openai")
    return {"ok": True, "recommended_protocol": rec, "matrix": matrix}


def probe_models(accounts_dir, payload):
    """受限并发（最多 4 并发、最多 20 模型）逐个测活指定渠道的已选模型。"""
    pool_id = str(payload.get("pool_id") or "").strip()
    key_id = str(payload.get("key_id") or "").strip()
    models = [str(m).strip() for m in (payload.get("models") or []) if str(m).strip()][:MAX_PROBE_MODELS]
    if not pool_id:
        return {"ok": False, "error": "缺少 pool_id"}
    pool = next((p for p in load(accounts_dir).get("pools", []) if p["id"] == pool_id), None)
    if not pool:
        return {"ok": False, "error": "未找到对应外部渠道"}
    if not models:
        models = list(pool.get("models") or [])[:MAX_PROBE_MODELS]
    if not models:
        return {"ok": False, "error": "该渠道尚未配置可测活的模型列表"}
    api_key = _resolve_pool_secret(accounts_dir, pool_id, key_id, "")
    proto = str(pool.get("protocol") or "openai")
    insecure_tls = bool(pool.get("insecure_tls"))

    def _one(mid):
        r = _probe_single_model(pool["base_url"], api_key, proto, mid, insecure_tls=insecure_tls)
        return {
            "model": mid,
            "ok": bool(r["ok"]),
            "status": r.get("status", 0),
            "latency_ms": r.get("latency_ms", 0),
            "error": r.get("error", ""),
            "key_id": key_id or (pool["keys"][0]["id"] if pool.get("keys") else "__anon__"),
            "checked_at": int(time.time()),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=PROBE_MAX_WORKERS) as ex:
        results = list(ex.map(_one, models))

    with _LOCK:
        cache = _MODEL_PROBES.setdefault(pool_id, {})
        for row in results:
            cache[row["model"]] = row
    ok_cnt = sum(1 for r in results if r["ok"])
    return {"ok": True, "pool_id": pool_id, "tested": len(results), "passed": ok_cnt, "results": results}


# ---- 智能识别与本机自动发现 --------------------------------------------------

_KEY_PREFIX_HINTS = [
    ("sk-or-v1-",   {"id": "openrouter",  "name": "OpenRouter",       "base_url": "https://openrouter.ai/api/v1",                            "protocol": "openai",    "prefix": "or/"}),
    ("sk-ant-",     {"id": "anthropic",   "name": "Anthropic Claude", "base_url": "https://api.anthropic.com/v1",                            "protocol": "anthropic", "prefix": "ant/"}),
    ("AIza",        {"id": "gemini",      "name": "Google Gemini",    "base_url": "https://generativelanguage.googleapis.com/v1beta/openai", "protocol": "gemini",    "prefix": "gm/"}),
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
    if u and not path:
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
    if not key and not url and re.fullmatch(r"[A-Za-z0-9_\-\.]{16,}", text):
        key = text
    return url, key


def _probe_models_fast(base_url, api_key, timeout=6, protocol="openai", insecure_tls=False):
    url = base_url.rstrip("/") + "/models"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    _apply_probe_headers(req, base_url, api_key, protocol)
    ctx = _ssl_context_for(bool(insecure_tls))
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            payload = json.loads(resp.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return {"ok": False, "status": exc.code, "latency_ms": int((time.monotonic() - t0) * 1000), "error": f"HTTP {exc.code}"}
    except Exception as exc:
        return {"ok": False, "status": 0, "latency_ms": int((time.monotonic() - t0) * 1000), "error": _sanitize_error(f"{type(exc).__name__}: {exc}")}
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

    def _wrap_keys(k):
        return [{"id": "k_1", "api_key": k, "note": "主密钥", "enabled": True, "concurrency_limit": 0, "budget_soft": 0.0}] if k else []

    if url:
        slug, prefix = _slug_from_url(url)
        matched = None
        for cand in [h for _, h in _KEY_PREFIX_HINTS] + _GENERIC_SK_CANDIDATES:
            if urllib.parse.urlparse(cand["base_url"]).hostname == urllib.parse.urlparse(url).hostname:
                matched = cand
                break
        if matched:
            pool = dict(matched, base_url=url, keys=_wrap_keys(key), enabled=True, note="智能识别添加")
        else:
            host = urllib.parse.urlparse(url).netloc or slug
            proto = "anthropic" if "anthropic" in host.lower() else "openai"
            pool = {
                "id": slug, "name": host, "base_url": url, "keys": _wrap_keys(key),
                "protocol": proto, "prefix": prefix, "models": [], "enabled": True, "note": "智能识别添加",
            }
        probe = _probe_models_fast(pool["base_url"], key, timeout=8, protocol=pool.get("protocol", "openai"))
        if probe.get("ok"):
            pool["models"] = probe.get("models") or []
        return {"ok": True, "pool": pool, "probe": probe}

    for pfx, meta in _KEY_PREFIX_HINTS:
        if key.startswith(pfx):
            pool = dict(meta, keys=_wrap_keys(key), models=[], enabled=True, note="智能识别添加")
            probe = _probe_models_fast(pool["base_url"], key, timeout=8, protocol=pool.get("protocol", "openai"))
            if probe.get("ok"):
                pool["models"] = probe.get("models") or []
            return {"ok": True, "pool": pool, "probe": probe}

    return {"ok": False, "error": "已识别到通用 Key；为避免向无关平台广播未知密钥，请把 Base URL 和 Key 一起粘贴进来，或在下方选好平台模板后填入"}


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
