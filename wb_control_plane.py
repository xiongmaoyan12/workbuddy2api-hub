#!/usr/bin/env python3
"""
WorkBuddy2API-Hub 运行控制面（Runtime Control Plane）

独立承载三项核心控制面能力（由 ziro/gpt-6.1-sol 主导架构定稿）：
1. JourneyStore       : 线程安全有界请求旅程（500 条环形缓冲，64-bit 高熵 request_id，零敏感内容）
2. RevisionAuditStore : 全局单调递增 config_revision + Write-Ahead Journal 崩溃恢复
                        + 正向字段白名单脱敏快照 + 三分组回退预览 + 高风险 428 门禁
3. ProbeTaskManager   : 有界异步探测任务（202 任务 ID / 协作取消 / 脱敏持久化 / 重启标 interrupted
                        / config_revision 过期检测）
"""

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import secrets
import threading
import time


# ---------------------------------------------------------------------------
# 通用工具：高熵 ID、时间、零敏感脱敏、原子写盘
# ---------------------------------------------------------------------------

_BASE36_ALPHABET = "0123456789abcdefghijklmnopqrstuvwxyz"


def _to_base36(num):
    num = max(0, int(num))
    if num == 0:
        return "0"
    out = []
    while num:
        num, rem = divmod(num, 36)
        out.append(_BASE36_ALPHABET[rem])
    return "".join(reversed(out))


def generate_request_id():
    """服务端生成高熵请求 ID：毫秒时间戳(base36) + 64-bit 随机数(16 hex)。"""
    ts36 = _to_base36(int(time.time() * 1000))
    return f"gw_{ts36}_{secrets.token_hex(8)}"


def generate_task_id(prefix="tsk"):
    ts36 = _to_base36(int(time.time() * 1000))
    return f"{prefix}_{ts36}_{secrets.token_hex(6)}"


def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_SECRET_PATTERNS = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]{6,}"),
    re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n;]{4,}"),
    re.compile(r"(?i)(authorization\s*[:=]\s*)[^\r\n]{6,}"),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|session)\s*[:=]\s*[\"']?)[^\"'\s,;}{]{4,}"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z\-_]{16,}\b"),
)


def sanitize_summary(text, max_len=160):
    """脱敏并截断错误摘要，严禁泄露密钥、Bearer、Cookie 或超长响应正文。"""
    if text is None:
        return ""
    s = str(text).replace("\r", " ").replace("\n", " ").strip()
    if not s:
        return ""
    for pat in _SECRET_PATTERNS:
        if pat.groups >= 1:
            s = pat.sub(r"\1[REDACTED]", s)
        else:
            s = pat.sub("[REDACTED]", s)
    if len(s) > max_len:
        s = s[: max(0, max_len - 1)].rstrip() + "…"
    return s


def _canonical_digest(obj):
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _atomic_write_json(path, data, do_fsync=True):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    encoded = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
    try:
        with open(tmp, "wb") as fh:
            fh.write(encoded)
            fh.flush()
            if do_fsync:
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


def _read_json_safe(path, default=None):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return default


# ---------------------------------------------------------------------------
# 控制面自定义异常（精确映射 HTTP 状态码）
# ---------------------------------------------------------------------------

class ControlPlaneError(Exception):
    status_code = 400
    error_code = "control_plane_error"

    def __init__(self, message, *, code=None, status_code=None, details=None):
        super().__init__(message)
        if code:
            self.error_code = code
        if status_code:
            self.status_code = status_code
        self.details = dict(details or {})

    def to_payload(self):
        err = {"code": self.error_code, "message": str(self)}
        err.update(self.details)
        return {"error": err}


class RevisionConflictError(ControlPlaneError):
    status_code = 409
    error_code = "revision_conflict"


class ConfirmationRequiredError(ControlPlaneError):
    status_code = 428
    error_code = "confirmation_required"


class PreviewExpiredError(ControlPlaneError):
    status_code = 410
    error_code = "preview_expired"


class TaskLimitError(ControlPlaneError):
    status_code = 429
    error_code = "task_queue_full"


class RecoveryRequiredError(ControlPlaneError):
    status_code = 503
    error_code = "audit_recovery_required"


# ---------------------------------------------------------------------------
# 1. JourneyStore：线程安全 500 条请求旅程环形缓冲
# ---------------------------------------------------------------------------

class JourneyStore:
    def __init__(self, max_entries=500, max_events_per_journey=32):
        self._max_entries = max(10, int(max_entries))
        self._max_events = max(8, int(max_events_per_journey))
        self._lock = threading.Lock()
        self._order = deque()
        self._by_id = {}

    def start_journey(self, request_id, *, protocol="openai", model="", config_revision=0,
                      path="", method="POST", key_label=""):
        now = utc_now_iso()
        entry = {
            "request_id": str(request_id),
            "started_at": now,
            "finished_at": None,
            "config_revision": int(config_revision or 0),
            "route": {
                "protocol": str(protocol or "openai"),
                "model": str(model or ""),
                "path": str(path or ""),
                "method": str(method or "POST"),
                "key_label": sanitize_summary(key_label, 48),
            },
            "outcome": {
                "status": None,
                "state": "in_progress",
                "latency_ms": 0,
                "ttft_ms": None,
                "error_summary": "",
            },
            "events": [
                {
                    "seq": 1,
                    "phase": "ingress",
                    "at": now,
                    "latency_ms": 0,
                    "outcome": "received",
                }
            ],
        }
        with self._lock:
            if request_id not in self._by_id:
                while len(self._order) >= self._max_entries:
                    oldest = self._order.popleft()
                    self._by_id.pop(oldest, None)
                self._order.append(request_id)
            self._by_id[request_id] = entry
        return entry

    def add_event(self, request_id, phase, *, provider_id="", key_id="", status=None,
                  outcome="", latency_ms=0, error_summary="", detail=""):
        with self._lock:
            entry = self._by_id.get(request_id)
            if not entry:
                return None
            events = entry["events"]
            if len(events) >= self._max_events:
                # 保留前几条与最新进展，避免无限增长
                events = events[: self._max_events - 1]
                entry["events"] = events
            seq = (events[-1]["seq"] + 1) if events else 1
            ev = {
                "seq": seq,
                "phase": str(phase or "event"),
                "at": utc_now_iso(),
                "latency_ms": max(0, int(latency_ms or 0)),
            }
            if provider_id:
                ev["provider_id"] = sanitize_summary(provider_id, 64)
            if key_id:
                ev["key_id"] = sanitize_summary(key_id, 64)
            if status is not None:
                ev["status"] = int(status)
            if outcome:
                ev["outcome"] = sanitize_summary(outcome, 48)
            if error_summary:
                ev["error_summary"] = sanitize_summary(error_summary, 160)
            if detail:
                ev["detail"] = sanitize_summary(detail, 120)
            events.append(ev)
            return dict(ev)

    def update_route(self, request_id, **fields):
        allowed = ("protocol", "model", "provider_id", "realm", "key_label")
        with self._lock:
            entry = self._by_id.get(request_id)
            if not entry:
                return
            for k in allowed:
                if k in fields and fields[k] is not None:
                    entry["route"][k] = sanitize_summary(fields[k], 80)

    def finish_journey(self, request_id, *, status=200, latency_ms=0, ttft_ms=None,
                       outcome=None, error_summary=""):
        with self._lock:
            entry = self._by_id.get(request_id)
            if not entry:
                return None
            # 终态收尾保证恰好一次（幂等，绝不重复追加 complete）
            if entry.get("finished_at"):
                return json.loads(json.dumps(entry))
            st = int(status or 0)
            state = outcome or ("ok" if 200 <= st < 400 else "error")
            entry["finished_at"] = utc_now_iso()
            entry["outcome"] = {
                "status": st,
                "state": str(state),
                "latency_ms": max(0, int(latency_ms or 0)),
                "ttft_ms": None if ttft_ms is None else max(0, int(ttft_ms)),
                "error_summary": sanitize_summary(error_summary, 160),
            }
            events = entry["events"]
            if not events or events[-1].get("phase") != "complete":
                seq = (events[-1]["seq"] + 1) if events else 1
                ev = {
                    "seq": seq,
                    "phase": "complete",
                    "at": entry["finished_at"],
                    "status": st,
                    "outcome": str(state),
                    "latency_ms": max(0, int(latency_ms or 0)),
                }
                if error_summary:
                    ev["error_summary"] = sanitize_summary(error_summary, 160)
                if len(events) < self._max_events:
                    events.append(ev)
            return json.loads(json.dumps(entry))

    def get(self, request_id):
        with self._lock:
            entry = self._by_id.get(str(request_id or ""))
            if not entry:
                return None
            return json.loads(json.dumps(entry))

    def list_recent(self, limit=50):
        limit = max(1, min(int(limit or 50), self._max_entries))
        with self._lock:
            ids = list(self._order)[-limit:]
            ids.reverse()
            out = []
            for rid in ids:
                e = self._by_id.get(rid)
                if e:
                    out.append({
                        "request_id": e["request_id"],
                        "started_at": e["started_at"],
                        "finished_at": e["finished_at"],
                        "config_revision": e["config_revision"],
                        "route": dict(e["route"]),
                        "outcome": dict(e["outcome"]),
                        "event_count": len(e["events"]),
                    })
            return out

    def count(self):
        with self._lock:
            return len(self._by_id)


# ---------------------------------------------------------------------------
# 2. 正向字段白名单快照与差异引擎（严禁写入任何明文秘密）
# ---------------------------------------------------------------------------

EGG_POOL_ALLOWED_FIELDS = (
    "id",
    "name",
    "enabled",
    "protocol",
    "base_url",
    "models",
    "default_model",
    "strategy",
    "failover_enabled",
    "insecure_tls",
)

EGG_KEY_ALLOWED_FIELDS = (
    "id",
    "label",
    "enabled",
    "max_concurrency",
    "monthly_budget",
    "has_api_key",
    "masked_api_key",
)

SETTINGS_AUDIT_WHITELIST = (
    "default_realm",
    "deploy_mode",
    "tls_mode",
    "codearts_enabled",
    "auto_checkin_enabled",
    "checkin_enabled",
    "log_db_enabled",
    "rate_limit_enabled",
    "max_concurrency",
    "chat_slot_wait",
    "anthropic_messages_enabled",
    "enable_anthropic_messages",
    "realm_fallback_enabled",
    "model_aliases_enabled",
    "daily_activity",
    "daily_chat_prefer_flash",
    "auth_disabled",
    "pricing_enabled",
    "filter_models_by_key",
    "models_only_available",
    "model_aliases",
    "routing_rules",
    "daily_credit_budget",
    "proxy_mode",
)

SETTINGS_PROTECTED_SECRETS = (
    "api_keys",
    "panel_password",
    "panel_password_hash",
    "panel_sessions",
    "cookies",
    "oauth_tokens",
    "device_token",
    "proxy_slots_credentials",
)


def _mask_secret_hint(raw_key):
    s = str(raw_key or "").strip()
    if not s:
        return ""
    if len(s) <= 8:
        return "••••"
    return f"{s[:3]}••••{s[-4:]}"


def snapshot_egg_pools(raw_data):
    """按正向白名单生成 egg_pools 脱敏快照（零明文 api_key）。"""
    pools = []
    if isinstance(raw_data, dict):
        src_pools = raw_data.get("pools") or []
    elif isinstance(raw_data, list):
        src_pools = raw_data
    else:
        src_pools = []

    for p in src_pools:
        if not isinstance(p, dict):
            continue
        item = {}
        for f in EGG_POOL_ALLOWED_FIELDS:
            val = p.get(f)
            if f == "models":
                item[f] = [str(m) for m in (val or []) if str(m).strip()]
            elif f in ("enabled", "failover_enabled", "insecure_tls"):
                item[f] = bool(val) if val is not None else (f != "insecure_tls")
            else:
                item[f] = "" if val is None else val
        # 自定义请求头只记录键名，不记录头值
        eh = p.get("extra_headers")
        if isinstance(eh, dict):
            item["extra_header_names"] = sorted(str(k) for k in eh.keys())
        else:
            item["extra_header_names"] = []

        # 多密钥池仅保留白名单元数据
        clean_keys = []
        raw_keys = p.get("keys")
        if isinstance(raw_keys, list):
            for k in raw_keys:
                if not isinstance(k, dict):
                    continue
                rk = str(k.get("api_key") or "").strip()
                has_key = bool(k.get("has_api_key")) or bool(rk)
                masked = str(k.get("masked_api_key") or "") or (_mask_secret_hint(rk) if rk else "")
                clean_keys.append({
                    "id": str(k.get("id") or ""),
                    "label": str(k.get("label") or ""),
                    "enabled": bool(k.get("enabled", True)),
                    "max_concurrency": int(k.get("max_concurrency") or 0),
                    "monthly_budget": float(k.get("monthly_budget") or 0.0),
                    "has_api_key": has_key,
                    "masked_api_key": masked,
                })
        elif str(p.get("api_key") or "").strip():
            rk = str(p.get("api_key") or "").strip()
            clean_keys.append({
                "id": "k_legacy",
                "label": "主密钥",
                "enabled": True,
                "max_concurrency": 0,
                "monthly_budget": 0.0,
                "has_api_key": True,
                "masked_api_key": _mask_secret_hint(rk),
            })
        item["keys"] = clean_keys
        pools.append(item)
    return {"scope": "egg_pools", "pools": pools}


def snapshot_settings(raw_settings):
    """按正向白名单生成 settings 脱敏快照（零明文密码/API Key/Cookie/Token）。"""
    src = raw_settings if isinstance(raw_settings, dict) else {}
    out = {}
    for k in SETTINGS_AUDIT_WHITELIST:
        if k in src:
            out[k] = json.loads(json.dumps(src[k]))
    # api_keys 只记录脱敏元数据（id/label/realm/enabled/models），不存 key 明文
    if isinstance(src.get("api_keys"), list):
        meta = []
        for entry in src["api_keys"]:
            if not isinstance(entry, dict):
                continue
            meta.append({
                "id": str(entry.get("id") or ""),
                "label": str(entry.get("label") or ""),
                "realm": str(entry.get("realm") or ""),
                "enabled": bool(entry.get("enabled", True)),
            })
        out["_api_keys_meta_count"] = len(meta)
    return {"scope": "settings", "fields": out}


def make_scope_snapshot(scope, raw_data):
    if scope == "egg_pools":
        return snapshot_egg_pools(raw_data)
    if scope == "settings":
        return snapshot_settings(raw_data)
    raise ControlPlaneError(f"unsupported scope: {scope}", code="invalid_scope", status_code=400)


def compute_diff_summary(scope, before_snap, after_snap):
    """生成人类可读、脱敏的字段级差异摘要。"""
    changes = []
    if scope == "egg_pools":
        b_map = {p["id"]: p for p in (before_snap or {}).get("pools", [])}
        a_map = {p["id"]: p for p in (after_snap or {}).get("pools", [])}
        for pid in sorted(set(b_map.keys()) | set(a_map.keys())):
            bp = b_map.get(pid)
            ap = a_map.get(pid)
            if bp is None:
                changes.append(f"新增渠道 {ap.get('name') or pid} ({len(ap.get('models') or [])} 模型)")
                continue
            if ap is None:
                changes.append(f"删除渠道 {bp.get('name') or pid}")
                continue
            diffs = []
            for f in ("name", "enabled", "protocol", "base_url", "strategy", "failover_enabled", "insecure_tls"):
                if bp.get(f) != ap.get(f):
                    diffs.append(f"{f}: {bp.get(f)} → {ap.get(f)}")
            if bp.get("models") != ap.get("models"):
                diffs.append(f"models: {len(bp.get('models') or [])} → {len(ap.get('models') or [])}")
            if bp.get("keys") != ap.get("keys"):
                diffs.append(f"keys: {len(bp.get('keys') or [])} → {len(ap.get('keys') or [])}")
            if diffs:
                changes.append(f"更新渠道 {ap.get('name') or pid} ({', '.join(diffs[:4])})")
    elif scope == "settings":
        bf = (before_snap or {}).get("fields", {})
        af = (after_snap or {}).get("fields", {})
        for k in sorted(set(bf.keys()) | set(af.keys())):
            if bf.get(k) != af.get(k):
                changes.append(f"{k}: {bf.get(k)} → {af.get(k)}")
    if not changes:
        changes.append("元数据或密钥材料更新（无白名单结构差异）")
    return changes[:16]


def detect_high_risk_actions(scope, before_snap, after_snap):
    """检测高风险变更动作，用于后端 428 confirmation_required 门禁。"""
    risks = []
    if scope == "egg_pools":
        b_pools = (before_snap or {}).get("pools", [])
        a_pools = (after_snap or {}).get("pools", [])
        b_map = {p["id"]: p for p in b_pools}
        if len(b_pools) > 0 and len(a_pools) == 0:
            risks.append("clear_all_pools")
        for ap in a_pools:
            bp = b_map.get(ap["id"])
            if ap.get("insecure_tls") and not (bp and bp.get("insecure_tls")):
                risks.append(f"enable_insecure_tls:{ap['id']}")
    elif scope == "settings":
        bf = (before_snap or {}).get("fields", {})
        af = (after_snap or {}).get("fields", {})
        if "deploy_mode" in af and bf.get("deploy_mode") and af.get("deploy_mode") != bf.get("deploy_mode"):
            risks.append(f"change_deploy_mode:{bf.get('deploy_mode')}->{af.get('deploy_mode')}")
    return risks


# ---------------------------------------------------------------------------
# 3. RevisionAuditStore：全局 revision + Write-Ahead Journal + 安全回退
# ---------------------------------------------------------------------------

class RevisionAuditStore:
    def __init__(self, accounts_dir, max_revisions=50, preview_ttl_sec=600):
        self._accounts_dir = os.path.abspath(accounts_dir)
        self._max_revisions = max(5, int(max_revisions))
        self._preview_ttl_sec = max(30, int(preview_ttl_sec))
        self._lock = threading.RLock()
        self._previews = {}  # preview_id -> dict
        self._recovery_error = None
        self._state = self._load_or_init()

    @property
    def revisions_path(self):
        return os.path.join(self._accounts_dir, "control-plane-revisions.json")

    @property
    def journal_path(self):
        return os.path.join(self._accounts_dir, "control-plane-journal.json")

    def _load_or_init(self):
        data = _read_json_safe(self.revisions_path)
        if isinstance(data, dict) and isinstance(data.get("revisions"), list):
            data.setdefault("current_revision", len(data["revisions"]))
            return data
        return {"schema_version": 1, "current_revision": 0, "revisions": []}

    def current_revision(self):
        with self._lock:
            return int(self._state.get("current_revision") or 0)

    def recovery_status(self):
        with self._lock:
            return {
                "ok": self._recovery_error is None,
                "error": self._recovery_error,
                "has_pending_journal": os.path.exists(self.journal_path),
            }

    def recover_on_startup(self, scope_readers):
        """启动时检查未完成 write-ahead journal，幂等收敛。
        scope_readers: dict[scope, callable() -> raw_data]
        """
        with self._lock:
            j = _read_json_safe(self.journal_path)
            if not isinstance(j, dict):
                return {"recovered": False, "action": "none"}
            scope = j.get("scope")
            reader = (scope_readers or {}).get(scope)
            if not callable(reader):
                return {"recovered": False, "action": "no_reader"}
            try:
                cur_raw = reader()
                cur_snap = make_scope_snapshot(scope, cur_raw)
                cur_digest = _canonical_digest(cur_snap)
            except Exception as exc:
                self._recovery_error = f"failed reading {scope} during recovery: {exc}"
                return {"recovered": False, "action": "error", "error": self._recovery_error}

            target_digest = j.get("after_digest")
            before_digest = j.get("before_digest")
            if cur_digest == target_digest:
                # 目标配置已生效但提交标记未完成 → 幂等补记提交
                existing_revs = {int(r.get("revision") or 0) for r in self._state["revisions"]}
                next_rev = int(j.get("next_revision") or (self.current_revision() + 1))
                if next_rev not in existing_revs:
                    self._append_revision_locked(j["record"])
                self._remove_journal_locked()
                self._recovery_error = None
                return {"recovered": True, "action": "committed_pending", "revision": next_rev}
            if cur_digest == before_digest:
                # 尚未替换目标文件 → 安全撤销未完成意图
                self._remove_journal_locked()
                self._recovery_error = None
                return {"recovered": True, "action": "aborted_pending"}

            self._recovery_error = (
                f"journal digest mismatch for scope={scope}; manual check required before further writes"
            )
            return {"recovered": False, "action": "mismatch", "error": self._recovery_error}

    def _remove_journal_locked(self):
        if os.path.exists(self.journal_path):
            try:
                os.remove(self.journal_path)
            except OSError:
                pass

    def _append_revision_locked(self, record):
        revs = self._state.setdefault("revisions", [])
        revs.append(record)
        if len(revs) > self._max_revisions:
            del revs[:-self._max_revisions]
        self._state["current_revision"] = max(
            int(self._state.get("current_revision") or 0),
            int(record.get("revision") or 0),
        )
        _atomic_write_json(self.revisions_path, self._state, do_fsync=True)

    def _gc_previews_locked(self):
        now = time.time()
        expired = [pid for pid, p in self._previews.items() if p.get("expires_at", 0) < now]
        for pid in expired:
            self._previews.pop(pid, None)

    def create_risk_preview(self, scope, before_snap, after_snap, risk_actions, base_revision):
        with self._lock:
            self._gc_previews_locked()
            pid = generate_task_id("prv")
            digest = _canonical_digest(after_snap)
            entry = {
                "preview_id": pid,
                "kind": "high_risk_write",
                "scope": scope,
                "base_revision": int(base_revision),
                "after_digest": digest,
                "risk_actions": list(risk_actions),
                "diff_summary": compute_diff_summary(scope, before_snap, after_snap),
                "created_at": utc_now_iso(),
                "expires_at": time.time() + self._preview_ttl_sec,
            }
            self._previews[pid] = entry
            return dict(entry)

    def execute_atomic_write(
        self,
        scope,
        *,
        read_current_fn,
        apply_fn,
        proposed_raw,
        before_raw=None,
        base_revision=None,
        confirm_preview_id="",
        allow_high_risk=False,
        reason="",
        source="api",
        rollback_from=None,
    ):
        """统一串行化配置写入事务（含 base_revision 检查、高风险 428 门禁、WAL journal 与原子提交）。"""
        with self._lock:
            if self._recovery_error:
                raise RecoveryRequiredError(self._recovery_error)
            self._gc_previews_locked()

            cur_rev = self.current_revision()
            if base_revision is not None and int(base_revision) != cur_rev:
                raise RevisionConflictError(
                    f"配置已被其他操作修改（期望 r#{base_revision}，当前 r#{cur_rev}）",
                    details={"current_revision": cur_rev, "expected_revision": int(base_revision)},
                )

            before_raw = read_current_fn() if before_raw is None else before_raw
            before_snap = make_scope_snapshot(scope, before_raw)
            after_snap = make_scope_snapshot(scope, proposed_raw)

            # 高风险检测
            risks = detect_high_risk_actions(scope, before_snap, after_snap)
            if risks and not allow_high_risk:
                confirmed = False
                if confirm_preview_id:
                    prv = self._previews.get(str(confirm_preview_id))
                    if not prv or prv.get("kind") != "high_risk_write":
                        raise PreviewExpiredError("高风险确认预览已失效或不存在，请重新触发预览")
                    if prv.get("scope") != scope or prv.get("after_digest") != _canonical_digest(after_snap):
                        raise RevisionConflictError(
                            "提交内容与确认预览不一致，请重新预览确认",
                            details={"current_revision": cur_rev},
                        )
                    if int(prv.get("base_revision")) != cur_rev:
                        raise RevisionConflictError(
                            f"预览后配置已变化（当前 r#{cur_rev}），请重新预览",
                            details={"current_revision": cur_rev},
                        )
                    self._previews.pop(str(confirm_preview_id), None)
                    confirmed = True
                if not confirmed:
                    prv = self.create_risk_preview(scope, before_snap, after_snap, risks, cur_rev)
                    raise ConfirmationRequiredError(
                        "此变更包含高风险操作，请预览影响范围后确认提交",
                        details={
                            "preview_id": prv["preview_id"],
                            "risk_actions": risks,
                            "diff_summary": prv["diff_summary"],
                            "current_revision": cur_rev,
                        },
                    )

            next_rev = cur_rev + 1
            diff_summary = compute_diff_summary(scope, before_snap, after_snap)
            record = {
                "revision": next_rev,
                "parent_revision": cur_rev,
                "scope": scope,
                "at": utc_now_iso(),
                "source": str(source or "api"),
                "reason": sanitize_summary(reason, 120),
                "risk_actions": risks,
                "rollback_from": int(rollback_from) if rollback_from is not None else None,
                "diff_summary": diff_summary,
                "snapshot": after_snap,
            }
            journal = {
                "tx_id": generate_task_id("tx"),
                "scope": scope,
                "next_revision": next_rev,
                "before_digest": _canonical_digest(before_snap),
                "after_digest": _canonical_digest(after_snap),
                "started_at": utc_now_iso(),
                "record": record,
            }
            # Step 2: 写 WAL journal 并 fsync
            _atomic_write_json(self.journal_path, journal, do_fsync=True)

            # Step 3: 原子替换真实配置
            try:
                apply_result = apply_fn()
            except Exception:
                self._remove_journal_locked()
                raise

            # 落盘后以真实读回状态作为最终快照（如 egg_pools 合并保留密钥后的精确 masked 状态）
            try:
                final_raw = read_current_fn()
                final_snap = make_scope_snapshot(scope, final_raw)
                record["snapshot"] = final_snap
                record["diff_summary"] = compute_diff_summary(scope, before_snap, final_snap)
            except Exception:
                pass

            # Step 4: 提交 revision 并清理 journal
            try:
                self._append_revision_locked(record)
                self._remove_journal_locked()
            except Exception as exc:
                # 配置已生效但审计写入暂时失败：绝不伪装成普通保存失败
                raise ControlPlaneError(
                    f"配置已生效但审计写入待恢复：{exc}",
                    code="applied_audit_pending_recovery",
                    status_code=500,
                    details={"applied": True, "pending_revision": next_rev},
                )

            return {
                "revision": next_rev,
                "record": json.loads(json.dumps(record)),
                "apply_result": apply_result,
            }

    def list_revisions(self, limit=50, cursor=None):
        limit = max(1, min(int(limit or 50), self._max_revisions))
        with self._lock:
            revs = list(reversed(self._state.get("revisions") or []))
            if cursor is not None and str(cursor).strip() != "":
                try:
                    c_rev = int(cursor)
                    revs = [r for r in revs if int(r.get("revision") or 0) < c_rev]
                except ValueError:
                    raise ControlPlaneError("invalid cursor", code="invalid_cursor", status_code=400)
            page = revs[:limit]
            next_cursor = str(page[-1]["revision"]) if len(revs) > limit and page else None
            # 列表页不回传巨大 snapshot 原文，只给摘要元数据
            items = []
            for r in page:
                items.append({
                    "revision": r.get("revision"),
                    "parent_revision": r.get("parent_revision"),
                    "scope": r.get("scope"),
                    "at": r.get("at"),
                    "source": r.get("source"),
                    "reason": r.get("reason"),
                    "risk_actions": r.get("risk_actions") or [],
                    "rollback_from": r.get("rollback_from"),
                    "diff_summary": r.get("diff_summary") or [],
                })
            return {
                "current_revision": self.current_revision(),
                "revisions": items,
                "next_cursor": next_cursor,
            }

    def get_revision(self, rev):
        with self._lock:
            for r in self._state.get("revisions") or []:
                if int(r.get("revision") or 0) == int(rev):
                    return json.loads(json.dumps(r))
            return None

    def preview_rollback(self, target_rev, *, read_current_fn, base_revision=None):
        with self._lock:
            self._gc_previews_locked()
            cur_rev = self.current_revision()
            if base_revision is not None and int(base_revision) != cur_rev:
                raise RevisionConflictError(
                    f"配置已变更为 r#{cur_rev}，请刷新后再预览回退",
                    details={"current_revision": cur_rev},
                )
            rec = self.get_revision(target_rev)
            if not rec:
                raise ControlPlaneError(
                    f"目标版本 r#{target_rev} 不存在或已超出保留窗口",
                    code="revision_not_found",
                    status_code=404,
                )
            scope = rec["scope"]
            target_snap = rec["snapshot"]
            cur_raw = read_current_fn(scope)
            cur_snap = make_scope_snapshot(scope, cur_raw)

            will_restore = compute_diff_summary(scope, cur_snap, target_snap)
            will_keep_current = []
            needs_reentry = []

            if scope == "egg_pools":
                cur_key_index = set()
                for p in cur_snap.get("pools", []):
                    for k in p.get("keys", []):
                        if k.get("has_api_key"):
                            cur_key_index.add((p["id"], k["id"]))
                will_keep_current.append("所有现存渠道的真实 API Key 密钥材料（按 pool.id + key.id 保留）")
                will_keep_current.append("自定义请求头密钥值（extra_headers）")
                for p in target_snap.get("pools", []):
                    for k in p.get("keys", []):
                        if k.get("has_api_key") and (p["id"], k["id"]) not in cur_key_index:
                            needs_reentry.append({
                                "pool_id": p["id"],
                                "pool_name": p.get("name") or p["id"],
                                "key_id": k["id"],
                                "label": k.get("label") or k["id"],
                                "reason": "密钥材料已从当前配置删除，恢复后需手动重新填写",
                            })
            elif scope == "settings":
                will_keep_current.extend([
                    "面板密码与会话认证状态（panel_password / sessions）",
                    "API Key 真实密钥材料（api_keys[].key）",
                    "账号 OAuth Token、Cookie 与代理槽凭据",
                ])

            pid = generate_task_id("rbk")
            preview = {
                "preview_id": pid,
                "kind": "rollback",
                "target_revision": int(target_rev),
                "base_revision": cur_rev,
                "scope": scope,
                "will_restore": will_restore,
                "will_keep_current": will_keep_current,
                "needs_reentry": needs_reentry,
                "target_snapshot": target_snap,
                "created_at": utc_now_iso(),
                "expires_at": time.time() + self._preview_ttl_sec,
            }
            self._previews[pid] = preview
            return {
                "preview_id": pid,
                "target_revision": int(target_rev),
                "base_revision": cur_rev,
                "scope": scope,
                "will_restore": will_restore,
                "will_keep_current": will_keep_current,
                "needs_reentry": needs_reentry,
            }

    def execute_rollback(self, target_rev, *, preview_id, base_revision, read_current_fn, apply_rollback_fn):
        with self._lock:
            self._gc_previews_locked()
            cur_rev = self.current_revision()
            if base_revision is None or int(base_revision) != cur_rev:
                raise RevisionConflictError(
                    f"基准版本冲突（期望 r#{base_revision}，当前 r#{cur_rev}），请重新预览",
                    details={"current_revision": cur_rev},
                )
            prv = self._previews.get(str(preview_id or ""))
            if not prv or prv.get("kind") != "rollback":
                raise PreviewExpiredError("回退预览已过期或不存在，请重新生成预览")
            if int(prv.get("target_revision")) != int(target_rev):
                raise ControlPlaneError("preview_id 与目标版本不匹配", code="preview_mismatch", status_code=400)
            if int(prv.get("base_revision")) != cur_rev:
                raise RevisionConflictError(
                    f"预览生成后配置已变更为 r#{cur_rev}，请重新预览",
                    details={"current_revision": cur_rev},
                )

            scope = prv["scope"]
            target_snap = prv["target_snapshot"]
            self._previews.pop(str(preview_id), None)

            return self.execute_atomic_write(
                scope,
                read_current_fn=lambda: read_current_fn(scope),
                apply_fn=lambda: apply_rollback_fn(scope, target_snap),
                proposed_raw=target_snap,
                base_revision=cur_rev,
                allow_high_risk=True,  # 已通过 rollback 预览确认
                reason=f"rollback to r#{target_rev}",
                source="rollback",
                rollback_from=int(target_rev),
            )


# ---------------------------------------------------------------------------
# 4. ProbeTaskManager：异步探测任务 + 协作取消 + 脱敏持久化 + 重启标 interrupted
# ---------------------------------------------------------------------------

class ProbeTaskManager:
    def __init__(self, accounts_dir, get_revision_fn, *, max_workers=4, max_active=20, max_history=50):
        self._accounts_dir = os.path.abspath(accounts_dir)
        self._get_revision = get_revision_fn
        self._max_active = max(2, int(max_active))
        self._max_history = max(10, int(max_history))
        self._lock = threading.RLock()
        self._executor = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="wb-probe")
        self._tasks = {}
        self._order = deque()
        self._cancel_events = {}
        self._load_and_mark_interrupted()

    @property
    def tasks_path(self):
        return os.path.join(self._accounts_dir, "control-plane-tasks.json")

    def _load_and_mark_interrupted(self):
        data = _read_json_safe(self.tasks_path)
        if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
            return
        changed = False
        for t in data["tasks"][-self._max_history :]:
            if not isinstance(t, dict) or not t.get("id"):
                continue
            if t.get("status") in ("queued", "running", "cancel_requested"):
                t["status"] = "interrupted"
                t["finished_at"] = t.get("finished_at") or utc_now_iso()
                t["error"] = "网关重启导致进行中的探测任务中断"
                changed = True
            self._tasks[t["id"]] = t
            self._order.append(t["id"])
        if changed:
            self._persist_locked()

    def _persist_locked(self):
        items = [self._tasks[tid] for tid in self._order if tid in self._tasks][-self._max_history :]
        try:
            _atomic_write_json(self.tasks_path, {"schema_version": 1, "tasks": items}, do_fsync=False)
        except Exception:
            pass

    def _active_count_locked(self):
        return sum(1 for t in self._tasks.values() if t.get("status") in ("queued", "running", "cancel_requested"))

    def start_probe_task(self, *, pool_id, pool_name="", key_id="", models, probe_one_fn):
        clean_models = []
        seen = set()
        for m in (models or []):
            ms = str(m or "").strip()
            if ms and ms not in seen:
                seen.add(ms)
                clean_models.append(ms)
        if not clean_models:
            raise ControlPlaneError("请至少指定 1 个待检测模型", code="empty_models", status_code=400)
        if len(clean_models) > 20:
            clean_models = clean_models[:20]

        with self._lock:
            if self._active_count_locked() >= self._max_active:
                raise TaskLimitError(
                    f"同时运行/排队中的探测任务已达上限（{self._max_active}），请稍候再试",
                    details={"max_active": self._max_active},
                )
            tid = generate_task_id("prb")
            rev = int(self._get_revision() or 0)
            now = utc_now_iso()
            task = {
                "id": tid,
                "kind": "probe_models",
                "status": "queued",
                "pool_id": str(pool_id or ""),
                "pool_name": sanitize_summary(pool_name or pool_id, 64),
                "key_id": str(key_id or ""),
                "config_revision": rev,
                "created_at": now,
                "started_at": None,
                "finished_at": None,
                "total": len(clean_models),
                "completed": 0,
                "ok_count": 0,
                "fail_count": 0,
                "models": clean_models,
                "results": [],
                "error": "",
            }
            while len(self._order) >= self._max_history:
                old_id = self._order.popleft()
                self._tasks.pop(old_id, None)
                self._cancel_events.pop(old_id, None)
            self._order.append(tid)
            self._tasks[tid] = task
            cancel_ev = threading.Event()
            self._cancel_events[tid] = cancel_ev
            self._persist_locked()

        self._executor.submit(self._run_probe_task, tid, clean_models, probe_one_fn, cancel_ev)
        return self.get_task(tid)

    def _run_probe_task(self, tid, models, probe_one_fn, cancel_ev):
        with self._lock:
            task = self._tasks.get(tid)
            if not task:
                return
            if cancel_ev.is_set() or task["status"] == "cancelled":
                task["status"] = "cancelled"
                task["finished_at"] = utc_now_iso()
                self._persist_locked()
                return
            task["status"] = "running"
            task["started_at"] = utc_now_iso()
            self._persist_locked()

        for model_id in models:
            if cancel_ev.is_set():
                break
            t0 = time.monotonic()
            try:
                res = probe_one_fn(model_id) or {}
                item = {
                    "model": model_id,
                    "ok": bool(res.get("ok")),
                    "status": res.get("status"),
                    "latency_ms": int(res.get("latency_ms") or round((time.monotonic() - t0) * 1000)),
                    "error": sanitize_summary(res.get("error") or "", 160),
                    "checked_at": utc_now_iso(),
                }
            except Exception as exc:
                item = {
                    "model": model_id,
                    "ok": False,
                    "status": 0,
                    "latency_ms": int(round((time.monotonic() - t0) * 1000)),
                    "error": sanitize_summary(exc, 160),
                    "checked_at": utc_now_iso(),
                }
            with self._lock:
                task = self._tasks.get(tid)
                if not task:
                    return
                task["results"].append(item)
                task["completed"] = len(task["results"])
                if item["ok"]:
                    task["ok_count"] += 1
                else:
                    task["fail_count"] += 1
                self._persist_locked()

        with self._lock:
            task = self._tasks.get(tid)
            if not task:
                return
            task["status"] = "cancelled" if cancel_ev.is_set() else "completed"
            task["finished_at"] = utc_now_iso()
            self._persist_locked()

    def cancel_task(self, tid):
        with self._lock:
            task = self._tasks.get(str(tid or ""))
            if not task:
                return None
            if task["status"] in ("completed", "cancelled", "failed", "interrupted"):
                return self._decorate_task_locked(task)
            ev = self._cancel_events.get(tid)
            if ev:
                ev.set()
            if task["status"] == "queued":
                task["status"] = "cancelled"
                task["finished_at"] = utc_now_iso()
            else:
                task["status"] = "cancel_requested"
            self._persist_locked()
            return self._decorate_task_locked(task)

    def _decorate_task_locked(self, task):
        out = json.loads(json.dumps(task))
        cur_rev = int(self._get_revision() or 0)
        out["current_revision"] = cur_rev
        out["stale_for_current_config"] = int(out.get("config_revision") or 0) != cur_rev
        return out

    def get_task(self, tid):
        with self._lock:
            task = self._tasks.get(str(tid or ""))
            if not task:
                return None
            return self._decorate_task_locked(task)

    def list_tasks(self, kind="", limit=50):
        limit = max(1, min(int(limit or 50), self._max_history))
        with self._lock:
            ids = list(self._order)
            ids.reverse()
            out = []
            for tid in ids:
                t = self._tasks.get(tid)
                if not t:
                    continue
                if kind and t.get("kind") != kind and not (kind == "probe" and t.get("kind") == "probe_models"):
                    continue
                out.append(self._decorate_task_locked(t))
                if len(out) >= limit:
                    break
            return out


# ---------------------------------------------------------------------------
# 5. ControlPlane 统一门面（按 accounts_dir 惰性绑定，完全兼容测试隔离目录）
# ---------------------------------------------------------------------------

class ControlPlane:
    def __init__(self, accounts_dir):
        self.accounts_dir = os.path.abspath(accounts_dir)
        self.journeys = JourneyStore(max_entries=500)
        self.revisions = RevisionAuditStore(self.accounts_dir, max_revisions=50)
        self.tasks = ProbeTaskManager(self.accounts_dir, self.revisions.current_revision)

    def summary(self):
        return {
            "config_revision": self.revisions.current_revision(),
            "recovery": self.revisions.recovery_status(),
            "journeys_buffered": self.journeys.count(),
            "active_tasks": sum(
                1 for t in self.tasks.list_tasks(limit=50)
                if t.get("status") in ("queued", "running", "cancel_requested")
            ),
            "capabilities": {
                "revisions": True,
                "rollback_preview": True,
                "high_risk_428": True,
                "async_probe_tasks": True,
                "request_journeys": True,
            },
            "server_time": utc_now_iso(),
        }


_CP_LOCK = threading.Lock()
_CP_CACHE = {}


def get_control_plane(accounts_dir):
    """按 accounts_dir 获取（或惰性创建）对应 ControlPlane 实例，确保测试隔离目录零串线。"""
    key = os.path.abspath(accounts_dir)
    with _CP_LOCK:
        cp = _CP_CACHE.get(key)
        if cp is None:
            cp = ControlPlane(key)
            _CP_CACHE[key] = cp
        return cp


# ---------------------------------------------------------------------------
# 6. 显式请求上下文 + 共享后端路由决策内核（Route Planner & Explain）
# ---------------------------------------------------------------------------

class RequestJourneyContext:
    """单个入站 HTTP 请求的显式追踪上下文（绝不依赖线程局部状态）。"""

    def __init__(self, request_id, *, realm="", protocol="openai", model=""):
        self.request_id = str(request_id or "")
        self.realm = str(realm or "")
        self.protocol = str(protocol or "openai")
        self.model = str(model or "")
        self.attempts = 0
        self.fallback_from = ""
        self.fallback_to = ""
        self.provider_id = ""
        self.started_monotonic = time.monotonic()

    def note_attempt(self, *, realm="", provider_id=""):
        self.attempts += 1
        if realm:
            self.realm = str(realm)
        if provider_id:
            self.provider_id = str(provider_id)

    def note_fallback(self, from_realm, to_realm):
        self.fallback_from = str(from_realm or "")
        self.fallback_to = str(to_realm or "")
        if to_realm:
            self.realm = str(to_realm)

    def build_route_summary(self):
        """生成 ≤80 字符的非敏感紧凑路由摘要，供持久化用量行使用。"""
        if self.provider_id:
            base = f"pool:{self.provider_id}"
        elif self.fallback_from and self.fallback_to:
            base = f"{self.fallback_from}→fallback:{self.fallback_to}"
        elif self.realm:
            base = self.realm
        else:
            base = "gateway"
        if self.attempts > 0:
            base = f"{base} · {self.attempts}次尝试"
        return sanitize_summary(base, 80)


_EXPLAIN_ALLOWED_KEYS = frozenset({"model", "key_id", "explicit_realm", "protocol", "capabilities"})
_EXPLAIN_VALID_REALMS = frozenset({"", "intl", "cn", "codearts"})
_EXPLAIN_VALID_PROTOCOLS = frozenset({"openai", "openai_responses", "anthropic", "gemini"})
_EXPLAIN_VALID_CAPS = frozenset({"tools", "vision", "reasoning"})


def validate_explain_input(payload):
    """严格白名单校验 POST /admin/route/explain 请求体，非法输入抛 400。"""
    if not isinstance(payload, dict):
        raise ControlPlaneError("请求体必须是 JSON 对象", code="invalid_payload", status_code=400)
    unknown = sorted(set(payload.keys()) - _EXPLAIN_ALLOWED_KEYS)
    if unknown:
        raise ControlPlaneError(
            f"包含不支持的参数字段：{', '.join(unknown)}",
            code="unknown_fields",
            status_code=400,
        )
    model = payload.get("model", "")
    if not isinstance(model, str):
        raise ControlPlaneError("model 必须是字符串", code="invalid_model", status_code=400)
    key_id = payload.get("key_id", "")
    if key_id is None:
        key_id = ""
    if not isinstance(key_id, str):
        raise ControlPlaneError("key_id 必须是字符串", code="invalid_key_id", status_code=400)
    explicit_realm = payload.get("explicit_realm", "")
    if explicit_realm is None:
        explicit_realm = ""
    if not isinstance(explicit_realm, str) or explicit_realm.strip().lower() not in _EXPLAIN_VALID_REALMS:
        raise ControlPlaneError(
            "explicit_realm 仅支持空值、intl、cn 或 codearts",
            code="invalid_realm",
            status_code=400,
        )
    protocol = payload.get("protocol", "openai")
    if protocol is None or protocol == "":
        protocol = "openai"
    if not isinstance(protocol, str) or protocol.strip().lower() not in _EXPLAIN_VALID_PROTOCOLS:
        raise ControlPlaneError(
            "protocol 仅支持 openai、openai_responses、anthropic 或 gemini",
            code="invalid_protocol",
            status_code=400,
        )
    caps = payload.get("capabilities", [])
    if caps is None:
        caps = []
    if not isinstance(caps, list) or any(not isinstance(c, str) for c in caps):
        raise ControlPlaneError("capabilities 必须是字符串数组", code="invalid_capabilities", status_code=400)
    clean_caps = []
    for c in caps:
        cn = c.strip().lower()
        if cn not in _EXPLAIN_VALID_CAPS:
            raise ControlPlaneError(
                f"不支持的能力约束：{c}（仅支持 tools、vision、reasoning）",
                code="invalid_capability",
                status_code=400,
            )
        if cn not in clean_caps:
            clean_caps.append(cn)
    return {
        "model": model.strip(),
        "key_id": key_id.strip(),
        "explicit_realm": explicit_realm.strip().lower(),
        "protocol": protocol.strip().lower(),
        "capabilities": clean_caps,
    }


def _match_wildcard_list(patterns, model_name):
    import fnmatch
    if not patterns:
        return True
    m_low = str(model_name or "").lower()
    for pat in patterns:
        p = str(pat or "").strip().lower()
        if not p:
            continue
        if p == "*" or fnmatch.fnmatch(m_low, p):
            return True
    return False


def plan_route(
    req_input,
    *,
    config_revision=0,
    default_realm="intl",
    model_aliases=None,
    api_keys=None,
    egg_pools=None,
    accounts=None,
    models_catalog=None,
    codearts_enabled=False,
    single_realm_models=None,
):
    """共享后端确定性路由决策内核（纯内存快照推演，不发上游请求、不改配置）。

    同时服务于：
      - POST /admin/route/explain（前端 Route Contract Lab Dry-Run）
      - 主链路派发决策说明与一致性单测
    """
    inp = validate_explain_input(req_input)
    steps = []
    req_model = inp["model"]
    key_id = inp["key_id"]
    explicit_realm = inp["explicit_realm"]
    protocol = inp["protocol"]
    capabilities = inp["capabilities"]

    def _blocked_result(reason, *, resolved_model="", realm="", realm_source="none",
                        target_type="blocked", target_id="", skipped=None, fallback_pol=None, cap_checks=None):
        return {
            "mode": "dry_run_backend_planner",
            "snapshot_note": "current_runtime_snapshot",
            "config_revision": int(config_revision or 0),
            "steps": steps,
            "decision": {
                "allowed": False,
                "blocked_reason": reason,
                "requested_model": req_model,
                "resolved_model": resolved_model or req_model,
                "protocol": protocol,
                "target_type": target_type,
                "target_id": target_id,
                "realm": realm,
                "realm_source": realm_source,
                "available_accounts": 0,
                "skipped_reasons": skipped or {},
                "fallback_policy": fallback_pol or {"eligible": False, "to_realm": "", "reason": reason},
                "capability_checks": cap_checks or [],
            },
        }

    # Step 1: 模型名必填校验（绝不静默推断默认模型）
    if not req_model:
        steps.append({"step": "input_check", "status": "block", "summary": "模型名为空，网关不会静默推断默认模型"})
        return _blocked_result("模型名不能为空")

    # Step 2: 模型别名改写
    aliases = model_aliases if isinstance(model_aliases, dict) else {}
    resolved_model = req_model
    alias_hit = None
    if req_model in aliases and str(aliases[req_model] or "").strip():
        resolved_model = str(aliases[req_model]).strip()
        alias_hit = f"{req_model} → {resolved_model}"
        steps.append({"step": "alias_rewrite", "status": "rewrite", "summary": f"命中模型别名：{alias_hit}"})
    else:
        steps.append({"step": "alias_rewrite", "status": "pass", "summary": "未命中模型别名，保持原模型名"})

    # Step 3: API Key 身份与模型白名单校验
    key_entry = None
    keys_list = api_keys if isinstance(api_keys, list) else []
    if key_id:
        for k in keys_list:
            if isinstance(k, dict) and str(k.get("id") or "") == key_id:
                key_entry = k
                break
        if key_entry is None:
            steps.append({"step": "key_auth", "status": "block", "summary": f"未找到指定的 API Key（id={key_id}）"})
            return _blocked_result("指定的 API Key 不存在或已被删除", resolved_model=resolved_model)
        if key_entry.get("enabled") is False:
            steps.append({"step": "key_auth", "status": "block", "summary": f"API Key（{key_entry.get('name') or key_id}）已停用"})
            return _blocked_result("该 API Key 处于停用状态", resolved_model=resolved_model)
        allowed_models = key_entry.get("models") or key_entry.get("allowed_models") or []
        if allowed_models and not (_match_wildcard_list(allowed_models, req_model) or _match_wildcard_list(allowed_models, resolved_model)):
            steps.append({
                "step": "key_whitelist",
                "status": "block",
                "summary": f"Key 模型白名单拒绝了 {resolved_model}",
            })
            return _blocked_result(f"API Key 模型白名单不允许访问 {resolved_model}", resolved_model=resolved_model)
        steps.append({
            "step": "key_auth",
            "status": "pass",
            "summary": f"API Key（{key_entry.get('name') or key_id}）校验通过",
        })
    else:
        steps.append({"step": "key_auth", "status": "info", "summary": "未指定 API Key，按默认网关策略推演"})

    # Step 4: 外部聚合渠道匹配（前缀匹配优先，其次精确模型清单匹配）
    pools = egg_pools if isinstance(egg_pools, list) else []
    matched_pool = None
    match_kind = ""
    for p in pools:
        if not isinstance(p, dict) or p.get("enabled") is False:
            continue
        pref = str(p.get("prefix") or "").strip()
        if pref and (req_model.startswith(pref) or resolved_model.startswith(pref)):
            matched_pool = p
            match_kind = f"prefix:{pref}"
            break
    if matched_pool is None:
        for p in pools:
            if not isinstance(p, dict) or p.get("enabled") is False:
                continue
            p_models = [str(m) for m in (p.get("models") or [])]
            if req_model in p_models or resolved_model in p_models:
                matched_pool = p
                match_kind = "exact_model"
                break

    if matched_pool is not None:
        p_keys = matched_pool.get("keys") if isinstance(matched_pool.get("keys"), list) else []
        active_keys = [k for k in p_keys if isinstance(k, dict) and k.get("enabled", True)]
        has_any_key = bool(active_keys) or bool(matched_pool.get("has_api_key")) or bool(matched_pool.get("api_key"))
        kp = matched_pool.get("key_policy") if isinstance(matched_pool.get("key_policy"), dict) else {}
        strat = kp.get("strategy") or "primary"
        fo = bool(kp.get("failover_enabled"))
        steps.append({
            "step": "external_pool_match",
            "status": "match",
            "summary": f"命中外部渠道「{matched_pool.get('name') or matched_pool.get('id')}」（{match_kind}，策略 {strat}）",
        })
        fb_pol = {
            "eligible": fo and len(active_keys) > 1,
            "to_realm": "",
            "reason": (
                f"渠道内已开启首字节前 401/402/429 自动切 Key（共 {len(active_keys)} 把启用密钥）"
                if (fo and len(active_keys) > 1)
                else "外部渠道仅在渠道内支持多 Key 切活，不自动跨回 WorkBuddy 出口"
            ),
        }
        steps.append({"step": "fallback_policy", "status": "info", "summary": fb_pol["reason"]})
        return {
            "mode": "dry_run_backend_planner",
            "snapshot_note": "current_runtime_snapshot",
            "config_revision": int(config_revision or 0),
            "steps": steps,
            "decision": {
                "allowed": True,
                "blocked_reason": "",
                "requested_model": req_model,
                "resolved_model": resolved_model,
                "protocol": str(matched_pool.get("protocol") or protocol),
                "target_type": "external_pool",
                "target_id": str(matched_pool.get("id") or ""),
                "target_name": str(matched_pool.get("name") or matched_pool.get("id") or ""),
                "realm": "external",
                "realm_source": f"egg_pool:{match_kind}",
                "available_accounts": len(active_keys) if p_keys else (1 if has_any_key else 0),
                "skipped_reasons": {},
                "fallback_policy": fb_pol,
                "capability_checks": [
                    {"capability": c, "supported": None, "note": "外部渠道静态能力以目标上游为准"}
                    for c in capabilities
                ],
            },
        }
    steps.append({"step": "external_pool_match", "status": "pass", "summary": "未命中外部聚合渠道，进入内置出口路由"})

    # Step 5: 出口（realm）判定（优先级：显式 realm > Key 绑定 > 默认出口）
    key_realm = str((key_entry or {}).get("realm") or "").strip().lower()
    if explicit_realm:
        chosen_realm = explicit_realm
        realm_source = "explicit_request"
    elif key_realm and key_realm != "all":
        chosen_realm = key_realm
        realm_source = "key_binding"
    else:
        chosen_realm = str(default_realm or "intl").strip().lower() or "intl"
        realm_source = "gateway_default"

    if chosen_realm == "codearts" and not codearts_enabled:
        steps.append({"step": "realm_select", "status": "block", "summary": "目标出口为 CodeArts，但当前网关未启用 CodeArts"})
        return _blocked_result("CodeArts 出口未启用", resolved_model=resolved_model, realm=chosen_realm, realm_source=realm_source)

    steps.append({
        "step": "realm_select",
        "status": "match",
        "summary": f"选定出口 {chosen_realm}（来源：{realm_source}）",
    })

    # Step 6: 账号池可用性快照（按当前状态分类统计跳过原因，不泄露完整 UID）
    acct_list = accounts if isinstance(accounts, list) else []
    key_acct_allow = set(str(x) for x in ((key_entry or {}).get("accounts") or []) if str(x))

    def _inspect_realm_accounts(target_r):
        avail = 0
        skipped = {}
        for a in acct_list:
            if not isinstance(a, dict):
                continue
            if str(a.get("realm") or "intl").lower() != target_r:
                continue
            if key_acct_allow and str(a.get("uid") or a.get("id") or "") not in key_acct_allow:
                skipped["not_in_key_whitelist"] = skipped.get("not_in_key_whitelist", 0) + 1
                continue
            if a.get("enabled") is False:
                skipped["disabled"] = skipped.get("disabled", 0) + 1
                continue
            if a.get("accountBanned"):
                skipped["account_banned"] = skipped.get("account_banned", 0) + 1
                continue
            if a.get("tokenExpired"):
                skipped["token_expired"] = skipped.get("token_expired", 0) + 1
                continue
            if a.get("breakerFor"):
                skipped["circuit_breaker"] = skipped.get("circuit_breaker", 0) + 1
                continue
            if a.get("inCooldown"):
                skipped["in_cooldown"] = skipped.get("in_cooldown", 0) + 1
                continue
            if a.get("reserveBlocked"):
                skipped["reserve_blocked"] = skipped.get("reserve_blocked", 0) + 1
                continue
            if a.get("dailyLimitBlocked"):
                skipped["daily_limit_blocked"] = skipped.get("daily_limit_blocked", 0) + 1
                continue
            if a.get("creditLimitReached"):
                skipped["credit_limit_reached"] = skipped.get("credit_limit_reached", 0) + 1
                continue
            avail += 1
        return avail, skipped

    avail_cnt, skipped_reasons = _inspect_realm_accounts(chosen_realm)
    if avail_cnt <= 0:
        steps.append({
            "step": "account_pool",
            "status": "block",
            "summary": f"出口 {chosen_realm} 当前无可用账号（跳过原因：{skipped_reasons or '无已导入账号'}）",
        })
    else:
        steps.append({
            "step": "account_pool",
            "status": "pass",
            "summary": f"出口 {chosen_realm} 当前有 {avail_cnt} 个可用账号（实时快照）",
        })

    # Step 7: 目录静态能力校验
    catalog = models_catalog if isinstance(models_catalog, list) else []
    cat_entry = None
    for m in catalog:
        if isinstance(m, dict) and str(m.get("id") or "") in (resolved_model, req_model):
            if str(m.get("realm") or chosen_realm).lower() == chosen_realm or cat_entry is None:
                cat_entry = m
    cap_checks = []
    cap_blocked = False
    cap_field_map = {"tools": "supports_tool_calls", "vision": "supports_vision", "reasoning": "supports_reasoning"}
    for c in capabilities:
        if cat_entry is None:
            cap_checks.append({"capability": c, "supported": None, "note": "目录中无该模型静态声明"})
        else:
            sup = bool(cat_entry.get(cap_field_map[c]))
            cap_checks.append({"capability": c, "supported": sup, "note": "目录静态支持" if sup else "目录声明不支持"})
            if not sup:
                cap_blocked = True
    if capabilities:
        steps.append({
            "step": "capability_check",
            "status": "block" if cap_blocked else "pass",
            "summary": "静态能力不满足全部约束" if cap_blocked else f"目录静态能力满足 {', '.join(capabilities)}",
        })

    # Step 8: 既有 intl → cn 受限回退资格说明
    single_set = set(single_realm_models or ())
    if chosen_realm != "intl":
        fb_pol = {"eligible": False, "to_realm": "", "reason": f"当前出口为 {chosen_realm}（内置自动回退仅支持 intl → cn）"}
    elif explicit_realm:
        fb_pol = {"eligible": False, "to_realm": "", "reason": "请求显式指定了出口，网关尊重用户意图不跨出口回退"}
    elif key_realm and key_realm != "all":
        fb_pol = {"eligible": False, "to_realm": "", "reason": f"API Key 已绑定出口 {key_realm}，不允许越权跨出口回退"}
    elif resolved_model in single_set:
        fb_pol = {"eligible": False, "to_realm": "", "reason": f"模型 {resolved_model} 为单出口专属模型，无法回退到 cn"}
    else:
        cn_avail, _ = _inspect_realm_accounts("cn")
        if cn_avail > 0:
            fb_pol = {"eligible": True, "to_realm": "cn", "reason": f"主出口限流或无可用账号时，可在首字节前自动回退到 cn（当前 {cn_avail} 个可用账号）"}
        else:
            fb_pol = {"eligible": False, "to_realm": "cn", "reason": "备用出口 cn 当前无可用账号，暂无法触发回退"}

    steps.append({"step": "fallback_policy", "status": "info", "summary": fb_pol["reason"]})

    # 综合放行判定（如果主出口无可用账号但满足 intl->cn 回退，仍可放行并提示将触发回退）
    allowed = (avail_cnt > 0 or fb_pol["eligible"]) and not cap_blocked
    blocked_reason = ""
    if cap_blocked:
        blocked_reason = "所选模型在目录中不支持请求的全部能力约束"
    elif not allowed:
        blocked_reason = f"出口 {chosen_realm} 无可用账号且不满足自动回退条件"

    return {
        "mode": "dry_run_backend_planner",
        "snapshot_note": "current_runtime_snapshot",
        "config_revision": int(config_revision or 0),
        "steps": steps,
        "decision": {
            "allowed": allowed,
            "blocked_reason": blocked_reason,
            "requested_model": req_model,
            "resolved_model": resolved_model,
            "protocol": protocol,
            "target_type": "codearts" if chosen_realm == "codearts" else "workbuddy",
            "target_id": chosen_realm,
            "realm": chosen_realm,
            "realm_source": realm_source,
            "available_accounts": avail_cnt,
            "skipped_reasons": skipped_reasons,
            "fallback_policy": fb_pol,
            "capability_checks": cap_checks,
        },
    }
