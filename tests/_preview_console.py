#!/usr/bin/env python3
"""Synthetic, loopback-only dashboard preview; never import the real backend.

Run: python -I path/to/tests/_preview_console.py --port 18794
The sole application file read is ../dashboard.html, served byte-for-byte.
All JSON is fabricated below. The intl catalogue includes one explicit synthetic
alias whose alias_target identifies its existing base model. The separate CodeArts
catalogue has two fictional entries, including a benefit with no declared credits;
benefit does not imply free. POST /realm and POST /agents/model-selection change
RAM only until exit; WorkBuddy model selection accepts only known intl/cn synthetic
IDs, never CodeArts-only IDs. Model health and disabled-model data are fixed fixtures.
Model testing and model toggles are intentionally unsupported: no provider is ever
probed. No proxying, directory serving, credentials, subprocesses, or persistent
writes.
"""

import argparse
import json
import math
import socket
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingTCPServer
from urllib.parse import parse_qs, urlsplit


REALMS = ("intl", "cn", "codearts")
NOW = int(datetime(2026, 12, 3, 12, tzinfo=timezone.utc).timestamp())
KEYS = [{"id": "preview-key-" + str(i), "name": name, "realm": "",
         "masked": "SYNTHETIC - not a credential", "enabled": True}
        for i, name in enumerate(("Preview Console", "Preview Batch"), 1)]
ACCOUNTS = [
    {"uid": "preview-" + realm + "-" + str(i), "realm": realm,
     "nickname": "Preview " + realm.upper() + " " + str(i),
     "enabled": True, "tasksEnabled": False, "group": "Synthetic demo",
     "note": "Fabricated account; no login or token", "weight": 1,
     "poolScope": "text", "expiresIn": "30 days", "disabledModels": [],
     "credits": {"remain": 2400 - i * 300, "size": 3000, "used": 600 + i * 300,
                 "packages": [], "updated_iso": "2026-12-03T12:00:00Z"}}
    for realm in ("intl", "cn") for i in (1, 2)
]
MODEL_DEFINITIONS = [
    {"id": "preview-fast", "name": "Preview Fast", "credits": "x0.50",
     "context_length": 64000, "max_output_tokens": 8192,
     "supports_tool_calls": True, "supports_reasoning": False,
     "supports_vision": False},
    {"id": "preview-reasoner", "name": "Preview Reasoner", "credits": "x1.25",
     "context_length": 128000, "max_output_tokens": 16384,
     "supports_tool_calls": True, "supports_reasoning": True,
     "reasoning_efforts": ["low", "high"], "supports_vision": False},
    {"id": "preview-vision", "name": "Preview Vision", "credits": "x2.00",
     "context_length": 96000, "max_output_tokens": 8192,
     "supports_tool_calls": False, "supports_reasoning": False,
     "supports_vision": True, "input_modalities": ["text", "image"]},
    {"id": "preview-free", "name": "Preview Free", "credits": "x0.00",
     "context_length": 32000, "max_output_tokens": 4096,
     "supports_tool_calls": False, "supports_reasoning": False,
     "supports_vision": False},
    {"id": "preview-pro-only", "name": "Preview Pro Only", "credits": "x3.50",
     "context_length": 200000, "max_output_tokens": 32000,
     "supports_tool_calls": True, "supports_reasoning": True,
     "reasoning_efforts": ["medium", "high"], "supports_vision": True,
     "entitlement": {"source": "catalog", "required": "standard",
                     "checked_at": NOW}},
    {"id": "preview-compact", "name": "Preview Compact", "credits": "x0.75",
     "context_length": 48000, "max_output_tokens": 6144,
     "supports_tool_calls": False, "supports_reasoning": True,
     "supports_vision": False},
]
MODEL_REALMS = {
    "intl": ("preview-fast", "preview-reasoner", "preview-vision",
             "preview-pro-only"),
    "cn": ("preview-fast", "preview-reasoner", "preview-free", "preview-compact"),
    "codearts": ("preview-codearts-benefit", "preview-codearts-partial"),
}
# Fictional CodeArts entries stay in their own catalogue, never intl/cn.
CODEARTS_MODELS = [
    {"object": "model", "owned_by": "synthetic-preview", "realm": "codearts",
     "id": "preview-codearts-benefit", "name": "Preview CodeArts Benefit (Fictional)",
     "description": "Fabricated CodeArts preview entry; no upstream request. "
                    "Benefit does not imply free; credits intentionally omitted.",
     "benefit": True, "category": "Synthetic coding",
     "tags": ["synthetic-codearts", "benefit-demo"],
     "context_length": 128000, "max_output_tokens": 16384,
     "supports_tool_calls": True, "supports_reasoning": True,
     "reasoning_efforts": ["low", "high"], "supports_vision": True,
     "input_modalities": ["text", "image"]},
    {"object": "model", "owned_by": "synthetic-preview", "realm": "codearts",
     "id": "preview-codearts-partial", "name": "Preview CodeArts Partial (Fictional)",
     "description": "Fabricated CodeArts preview entry with intentionally missing fields; no upstream request.",
     "model_category": "Synthetic text", "tags": ["synthetic-partial"],
     "supports_tool_calls": False},
]
MODELS = [
    {"object": "model", "owned_by": "synthetic-preview", "realm": "intl",
     "description": "Synthetic alias for preview-fast; not an independent model; no upstream request.",
     "tags": ["synthetic-alias"], "id": "preview-fast-alias",
     "name": "Preview Fast Alias", "alias_target": "preview-fast",
     "credits": "x0.50", "context_length": 64000, "max_output_tokens": 8192,
     "supports_tool_calls": True, "supports_reasoning": False,
     "supports_vision": False},
    *[
        {"object": "model", "owned_by": "synthetic-preview", "realm": realm,
         "description": "Fabricated preview catalogue entry; no upstream request.",
         "tags": [], **model}
        for realm in ("intl", "cn")
        for model in MODEL_DEFINITIONS
        if model["id"] in MODEL_REALMS[realm]
    ],
    *CODEARTS_MODELS,
]
# WorkBuddy client selection is global across intl/cn, not across providers.
MODEL_IDS = frozenset(model["id"] for model in MODELS if model["realm"] in ("intl", "cn"))
SELECTION_INITIAL = ["preview-fast", "preview-vision", "preview-compact"]
MODEL_HEALTH = {
    "preview-fast": {"ok": True, "status": 200, "elapsed_ms": 123, "realm": "intl",
                     "checked_at": NOW - 60, "age_seconds": 60, "error": "", "reply": "synthetic ok"},
    "preview-reasoner": {"ok": False, "status": 503, "elapsed_ms": 456, "realm": "intl",
                         "checked_at": NOW - 120, "age_seconds": 120,
                         "error": "Synthetic preview failure; no provider request.", "reply": ""},
}
MODEL_DISABLED = ["preview-compact"]
TOTAL_FIELDS = ("prompt_tokens", "completion_tokens", "reasoning_tokens",
                "cached_tokens", "total_tokens", "credit", "cost_cny")


def iso(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat().replace("+00:00", "Z")


def make_rows():
    rows = []
    for realm_index, realm in enumerate(("intl", "cn")):
        for i in range(120 - 12 * realm_index):  # Both realms exceed the largest page size (100).
            outcome = {0: "failed", 7: "upstream_aborted", 13: "client_aborted"}.get(i % 17, "completed")
            failed = outcome != "completed"
            at = NOW - 60 - i * 300 - realm_index * 30
            prompt, completion = (0, 0) if failed else (1600 + i * 37, 240 + i * 11)
            elapsed = 1200 + i * 47
            key = KEYS[i % 2]
            rows.append({
                "id": "preview-" + realm + "-" + str(i), "at": at, "iso": iso(at),
                "realm": realm, "model": "preview-reasoner" if i % 3 == 0 else "preview-fast",
                "account": "preview-" + realm + "-" + str(1 + i % 2),
                "key": key["id"], "key_name": key["name"], "kind": "chat",
                "stream": i % 4 != 0, "reasoning_effort": "high" if i % 3 == 0 else "",
                "outcome": outcome, "error": failed, "status": 503 if failed else 200,
                "message": ("Synthetic preview failure: upstream unavailable. No request was sent."
                            if failed else ""),
                "elapsed_ms": elapsed, "ttft_ms": None if failed else 180 + i * 3,
                "gen_ms": None if failed else elapsed - (180 + i * 3),
                "tokens_per_sec": 0 if failed else round(completion / (elapsed / 1000), 2),
                "prompt_tokens": prompt, "completion_tokens": completion,
                "reasoning_tokens": 0 if failed else completion // 4,
                "cached_tokens": prompt // 4, "cache_hit_pct": 0 if failed else 25,
                "total_tokens": prompt + completion,
                "credit": 0 if failed else round((prompt + completion) / 10000, 4),
                "cost_cny": 0 if failed else round((prompt + completion) / 100000, 6),
            })
    return sorted(rows, key=lambda row: row["at"], reverse=True)


ROWS = make_rows()
CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
    "frame-src 'none'; frame-ancestors 'none'; object-src 'none'; worker-src 'none'; "
    # No allow-popups: the shipped target=_blank external links cannot open.
    "sandbox allow-scripts allow-same-origin allow-modals"
)
STATIC = {
    "/panel/status": {"authenticated": True, "crypto_ok": True,
                      "panel_password_is_default": False, "preview": True},
    "/health": {"ok": True, "version": "synthetic-preview", "accounts": 4,
                "accounts_ready": 4, "crypto_ok": True, "api_key_required": False,
                "panel_password_is_default": False, "recent_errors": [],
                "outbound_tls": {"bridge_state": "off", "requested_mode": "off",
                                 "last_route": "synthetic; no upstream requests"}},
    "/settings": {"project": "Synthetic preview (no backend)", "version": "synthetic-preview",
                  "api_keys": KEYS, "deleted_api_keys": [], "hidden_pages": [],
                  "panel_password_is_default": False, "accounts_separate_tab": True,
                  "accounts_collapsed": False, "ui_language": "zh", "section_max_height": 640,
                  "daily_activity": False, "daily_chat_web": False, "pricing_enabled": False,
                  "model_aliases": {"preview-fast-alias": "preview-fast"},
                  "model_aliases_enabled": True, "codearts": {"enabled": True, "base_url": ""},
                  "media": {"enabled": False}, "update_check_proxy_slots": [],
                  "outbound_tls": {"bridge_state": "off", "requested_mode": "off"}},
    "/codearts/overview": {"enabled": True, "online": True, "base_url": "",
                          "accounts": [], "models": CODEARTS_MODELS, "preview": True,
                          "stats": {"healthy": 0, "total": 0, "credits": 0,
                                    "credits_total": 0, "credits_used": 0,
                                    "cooling": 0, "disabled": 0}},
    "/proxy/slots": {"slots": []},
    "/scheduler": {"enabled": False, "windows": [], "quota_scans": [],
                   "mode": "Synthetic preview; no jobs run", "daily_chat": {"times": [], "live": []}},
    "/tasks": {"tasks": [], "accounts": [], "summary": {}},
    "/tasks/progress": {"accounts": [], "progress": {}},
    "/activity/history": {"rows": [], "total": 0},
    "/accounts/credits/grants": {"rows": [], "summary": {"count": 0, "size": 0, "remain": 0}},
    "/agents/available": {"enabled": False},
    "/agents": {"clients": [], "keys": [], "models": [], "gateway": {"base_url": ""}},
    "/models/health": {"models": MODEL_HEALTH},
    "/models/disabled": {"disabled": MODEL_DISABLED},
    "/pricing": {"enabled": False, "models": 0, "policies": 0, "current": {}, "gaps": []},
    "/updates": {"enabled": False, "install_enabled": False, "update_available": False,
                 "current_version": "synthetic-preview", "installation": {"state": "unavailable"}},
    "/updates/backups": {"backups": [], "keep_backups": 0, "rollback_enabled": False},
    "/v1/media/models": {"enabled": False, "models": [], "realm": "synthetic"},
    "/v1/media/tasks": {"tasks": []},
    "/logs": {"rows": [], "logs": [], "last_id": 0, "next_id": 0, "total": 0},
    "/egg/pools": {"pools": [
        {"id": "deepseek", "name": "DeepSeek 官方", "base_url": "https://api.deepseek.com/v1",
         "api_key": "", "protocol": "openai", "prefix": "ds/", "models": ["deepseek-chat", "deepseek-reasoner"],
         "enabled": True, "note": "合成预览示例渠道"},
        {"id": "ollama", "name": "本机 Ollama", "base_url": "http://127.0.0.1:11434/v1",
         "api_key": "", "protocol": "openai", "prefix": "local/", "models": ["qwen2.5-coder:7b"],
         "enabled": False, "note": "本机免费模型示例"}
    ]},
    "/qoder/status": {"online": False, "port": 8791, "models": []},
    "/usage/remaining": {"window_seconds": 86400, "rows": [], "models": [], "budgets": []},
}


def value(query, key, default=""):
    return query.get(key, [default])[0]


def number(query, key, default, low, high):
    result = int(value(query, key, str(default)))
    if not low <= result <= high:
        raise ValueError("Invalid query value")
    return result


def bounds(query):
    # A fixed fixture clock, never wall-clock-dependent or backed by real logs.
    until = number(query, "until", NOW, 0, 4102444800)
    span = {"today": NOW % 86400, "week": 7 * 86400, "month": 31 * 86400,
            "7d": 7 * 86400, "30d": 30 * 86400, "all": 366 * 86400}.get(value(query, "range"), 86400)
    since = number(query, "since", max(0, until - span), 0, until)
    return max(since, until - 367 * 86400), until


def select_rows(query, ranged=False):
    realm = value(query, "realm", "all")
    if realm not in ("all",) + REALMS:
        raise ValueError("Invalid realm")
    rows = [r for r in ROWS if realm == "all" or r["realm"] == realm]
    if ranged:
        since, until = bounds(query)
        rows = [r for r in rows if since <= r["at"] < until]
    return rows


def recent(query):
    rows = select_rows(query)
    scanned = len(rows)
    outcome = value(query, "outcome")
    if outcome:
        if outcome in ("failed", "failure"):
            rows = [r for r in rows if r["outcome"] != "completed"]
        elif outcome in ("completed", "upstream_aborted", "client_aborted"):
            rows = [r for r in rows if r["outcome"] == outcome]
        else:
            rows = []
    for key in ("account", "model", "key"):
        if value(query, key):
            rows = [r for r in rows if r[key] == value(query, key)]
    limit = number(query, "limit", 20, 1, 100)
    pages = max(1, math.ceil(len(rows) / limit))
    page = min(number(query, "page", 1, 1, 100000), pages)
    page_rows = [dict(r) for r in rows[(page - 1) * limit:page * limit]]
    if page == 1 and page_rows:
        page_rows[0]["request_id"] = "gw_demo_0001"
        page_rows[0]["route_summary"] = "intl→fallback:cn · 2次尝试"
    return {"rows": page_rows, "total": len(rows),
            "page": page, "limit": limit, "total_pages": pages,
            "scanned": scanned, "total_exact": True}


def stats(rows):
    count = len(rows)
    good = [r for r in rows if r["outcome"] == "completed"]
    aborted = sum(r["outcome"] == "client_aborted" for r in rows)
    finished = count - aborted  # Match performance samples: client cancellations are separate.
    result = {key: round(sum(r[key] for r in rows), 6) for key in TOTAL_FIELDS}
    result.update(requests=count, success=len(good), errors=finished - len(good),
                  client_aborted=aborted, sampled=count, sample_from=rows[0]["at"] if rows else None,
                  sample_capped=False, tokens=result["total_tokens"],
                  success_rate_pct=round(100 * len(good) / finished, 1) if finished else None,
                  speed_avg=round(sum(r["tokens_per_sec"] for r in good) / len(good), 2) if good else None,
                  elapsed_ms_avg=round(sum(r["elapsed_ms"] for r in rows) / count, 2) if count else None,
                  ttft_ms_avg=round(sum(r["ttft_ms"] for r in good) / len(good), 2) if good else None,
                  cache_hit_pct=25 if good else 0)
    return result


def grouped(rows, fields):
    groups = {}
    for r in rows:
        groups.setdefault(r[fields[0]], []).append(r)
    return {k: grouped(v, fields[1:]) if len(fields) > 1 else stats(v) for k, v in groups.items()}


def distribution(values):
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    count = len(values)
    result = {"avg": round(sum(values) / count, 1), "min": values[0], "max": values[-1]}
    result.update({name: values[int(round((count - 1) * p))]
                   for name, p in (("p50", .5), ("p90", .9), ("p99", .99))})
    result["samples"] = count
    return result


def performance(rows):
    """Synthetic /usage/perf schema; client aborts are outside its success denominator."""
    good = [row for row in rows if row["outcome"] == "completed"]
    errors = sum(row["outcome"] not in ("completed", "client_aborted") for row in rows)
    success = len(good)
    result = {
        "sampled": len(rows), "sample_from": rows[-1]["at"] if rows else None,
        "sample_capped": False, "success": success, "errors": errors,
        "client_aborted": sum(row["outcome"] == "client_aborted" for row in rows),
        "upstream_aborted": sum(row["outcome"] == "upstream_aborted" for row in rows),
        "success_rate_pct": round(100 * success / (success + errors), 1)
                           if success + errors else None,
    }
    for name, field, source in (
        ("ttft_ms", "ttft_ms", good), ("generation_ms", "gen_ms", good),
        ("wall_ms", "elapsed_ms", rows),
        ("tokens_per_sec", "tokens_per_sec", good),
        ("cache_hit_pct", "cache_hit_pct", good),
    ):
        result[name] = distribution([row[field] for row in source])
    return result


def grouped_performance(rows, fields):
    groups = {}
    for row in rows:
        groups.setdefault(row[fields[0]], []).append(row)
    return {key: grouped_performance(group, fields[1:]) if len(fields) > 1
            else performance(group) for key, group in groups.items()}


def normalise_model_selection(data):
    """Validate a checkbox save without accepting arbitrary/live catalogue IDs."""
    if not isinstance(data, dict) or set(data) != {"models"}:
        raise ValueError("Expected a model list")
    models = data["models"]
    if not isinstance(models, list) or len(models) > 80:
        raise ValueError("Expected at most 80 model IDs")
    selected = []
    for model_id in models:
        if not isinstance(model_id, str) or model_id not in MODEL_IDS:
            raise ValueError("Unknown synthetic model ID")
        if model_id not in selected:
            selected.append(model_id)
    return selected


def payload(path, query, active, selected_models=None):
    if path == "/agents/model-selection":
        selected = SELECTION_INITIAL if selected_models is None else selected_models
        return {"configured": True, "models": list(selected),
                "selected_models": list(selected)}
    if path in STATIC:
        return STATIC[path]
    if path == "/realm":
        return {"current": active, "options": list(REALMS), "preview": True}
    if path == "/accounts":
        realm = value(query, "realm", "all")
        return {"accounts": [a for a in ACCOUNTS if realm == "all" or a["realm"] == realm]}
    if path == "/v1/models":
        realm = value(query, "realm", active)
        models = {m["id"]: m for m in MODELS if realm == "all" or m["realm"] == realm}
        return {"object": "list", "data": list(models.values()), "catalog": {"source": "synthetic-preview"}}
    if path == "/usage/recent":
        return recent(query)
    if path == "/admin/control-plane":
        return {
            "config_revision": 12,
            "recovery": {"ok": True, "error": None, "has_pending_journal": False},
            "journeys_buffered": 2,
            "active_tasks": 0,
            "capabilities": {
                "revisions": True,
                "rollback_preview": True,
                "high_risk_428": True,
                "async_probe_tasks": True,
                "request_journeys": True,
            },
            "server_time": "2026-12-16T13:00:00.000Z",
        }
    if path == "/admin/revisions":
        return {
            "current_revision": 12,
            "next_cursor": None,
            "revisions": [
                {
                    "revision": 12,
                    "parent_revision": 11,
                    "scope": "egg_pools",
                    "at": "2026-12-16T12:40:00.000Z",
                    "source": "egg_save",
                    "reason": "更新外部渠道多密钥轮换策略",
                    "risk_actions": [],
                    "rollback_from": None,
                    "diff_summary": ["更新渠道 Demo OpenAI Pool (strategy: primary → round_robin, keys: 1 → 2)"],
                },
                {
                    "revision": 11,
                    "parent_revision": 10,
                    "scope": "settings",
                    "at": "2026-12-16T11:15:00.000Z",
                    "source": "settings_save",
                    "reason": "切换默认出口为国内版",
                    "risk_actions": [],
                    "rollback_from": None,
                    "diff_summary": ["default_realm: intl → cn"],
                },
            ],
        }
    if path == "/admin/tasks":
        return {
            "current_revision": 12,
            "tasks": [
                {
                    "id": "prb_demo_001",
                    "kind": "probe_models",
                    "status": "completed",
                    "pool_id": "deepseek",
                    "pool_name": "DeepSeek 官方",
                    "config_revision": 11,
                    "current_revision": 12,
                    "stale_for_current_config": True,
                    "created_at": "2026-12-16T12:20:00.000Z",
                    "finished_at": "2026-12-16T12:20:03.000Z",
                    "total": 2,
                    "completed": 2,
                    "ok_count": 2,
                    "fail_count": 0,
                    "models": ["preview-fast", "preview-pro"],
                    "results": [
                        {"model": "preview-fast", "ok": True, "status": 200, "latency_ms": 218, "error": ""},
                        {"model": "preview-pro", "ok": True, "status": 200, "latency_ms": 486, "error": ""},
                    ],
                    "error": "",
                }
            ],
        }
    if path == "/admin/journeys":
        return {
            "buffered": 2,
            "journeys": [
                {
                    "request_id": "gw_demo_0001",
                    "started_at": "2026-12-16T12:55:00.000Z",
                    "finished_at": "2026-12-16T12:55:01.420Z",
                    "config_revision": 12,
                    "route": {"protocol": "openai", "model": "preview-pro", "provider_id": "demo-openai"},
                    "outcome": {"status": 200, "state": "ok", "latency_ms": 1420, "ttft_ms": 410, "error_summary": ""},
                    "event_count": 5,
                }
            ],
        }
    if path.startswith("/admin/journeys/"):
        rid = path[len("/admin/journeys/"):].strip("/") or "gw_demo_0001"
        return {
            "request_id": rid,
            "started_at": "2026-12-16T12:55:00.000Z",
            "finished_at": "2026-12-16T12:55:01.420Z",
            "config_revision": 12,
            "route": {"protocol": "openai", "model": "preview-pro", "provider_id": "demo-openai", "path": "/v1/chat/completions"},
            "outcome": {"status": 200, "state": "ok", "latency_ms": 1420, "ttft_ms": 410, "error_summary": ""},
            "events": [
                {"seq": 1, "phase": "ingress", "at": "2026-12-16T12:55:00.000Z", "latency_ms": 0, "outcome": "received"},
                {"seq": 2, "phase": "route_decision", "at": "2026-12-16T12:55:00.004Z", "provider_id": "demo-openai", "outcome": "external_pool", "latency_ms": 4},
                {"seq": 3, "phase": "upstream_attempt", "at": "2026-12-16T12:55:00.210Z", "provider_id": "demo-openai", "key_id": "k_primary", "status": 429, "outcome": "retryable_failover", "latency_ms": 206, "error_summary": "HTTP 429 rate limited"},
                {"seq": 4, "phase": "first_byte", "at": "2026-12-16T12:55:00.410Z", "provider_id": "demo-openai", "key_id": "k_backup", "status": 200, "outcome": "streaming", "latency_ms": 410},
                {"seq": 5, "phase": "complete", "at": "2026-12-16T12:55:01.420Z", "status": 200, "outcome": "ok", "latency_ms": 1420},
            ],
        }
    if path == "/relay-checkins":
        return {
            "schema_version": 1,
            "revision": 3,
            "config": {"auto_enabled": True, "schedule_hours": [0, 9, 12, 21]},
            "summary": {
                "total": 6, "enabled": 6, "ready": 5, "checked_in_today": 3,
                "pending_today": 2, "auth_expired": 0, "blocked_captcha": 0,
                "total_balance": 2486.35, "today_reward_total": 410.0,
                "auto_enabled": True, "schedule_hours": [0, 9, 12, 21], "today_bj": "2026-12-19",
            },
            "proxy_slots": [{"id": "slot-demo", "name": "演示代理槽", "url_masked": "http••••7890"}],
            "presets": [
                {"id": "apikey-casa", "name": "大肥鱼", "base_url": "https://apikey.casa", "page_url": "https://apikey.casa/redeem", "api_base_url": "https://apikey.casa/v1", "adapter": "sub2api_redeem", "turnstile_login": False},
                {"id": "omniai", "name": "OmniAi", "base_url": "https://sub.omniai.cc", "page_url": "https://sub.omniai.cc/custom/daily-checkin", "api_base_url": "https://sub.omniai.cc/v1", "adapter": "sub2api_custom_checkin", "turnstile_login": False},
                {"id": "apifuli", "name": "AI福利站", "base_url": "https://apifuli.com", "page_url": "https://apifuli.com/checkin", "api_base_url": "https://apifuli.com/v1", "adapter": "sub2api_redeem", "turnstile_login": False},
                {"id": "chatflowsai", "name": "ChatflowsAI", "base_url": "https://ai.chatflowsai.com", "page_url": "https://ai.chatflowsai.com/custom/daily-checkin", "api_base_url": "https://ai.chatflowsai.com/v1", "adapter": "sub2api_custom_checkin", "turnstile_login": False},
                {"id": "jarvisai", "name": "贾维斯公益站", "base_url": "https://jarvisai.to", "page_url": "https://jarvisai.to/custom/perks", "api_base_url": "https://jarvisai.to/v1", "adapter": "sub2api_perks", "turnstile_login": True},
                {"id": "xingchiapi", "name": "星驰API公益站", "base_url": "https://xingchiapi.com", "page_url": "https://xingchiapi.com/dashboard", "api_base_url": "https://api.xingchiapi.com/v1", "adapter": "sub2api_user_checkin", "turnstile_login": True},
            ],
            "sites": [
                {
                    "id": "apikey-casa", "name": "大肥鱼", "base_url": "https://apikey.casa",
                    "page_url": "https://apikey.casa/redeem", "api_base_url": "https://apikey.casa/v1",
                    "adapter": "sub2api_redeem", "adapter_label": "Sub2API · 兑换页签到",
                    "enabled": True, "turnstile_login": False, "proxy_mode": "system",
                    "has_credentials": True, "has_token": True, "token_masked": "SYNTHETIC",
                    "has_refresh_token": True, "token_health": "ok", "token_expires_in_sec": 518400,
                    "state": {"checked_in_now": True, "last_status": "ok", "balance": 1716.35, "today_reward": 20, "last_checked_at": NOW, "last_message": "签到成功 +$20 · 余额 $1716.35", "extra": {}},
                },
                {
                    "id": "jarvisai", "name": "贾维斯公益站", "base_url": "https://jarvisai.to",
                    "page_url": "https://jarvisai.to/custom/perks", "api_base_url": "https://jarvisai.to/v1",
                    "adapter": "sub2api_perks", "adapter_label": "Sub2API · 福利补给页",
                    "enabled": True, "turnstile_login": True, "proxy_mode": "system",
                    "has_credentials": True, "has_token": True, "token_masked": "SYNTHETIC",
                    "has_refresh_token": True, "token_health": "ok", "token_expires_in_sec": 432000,
                    "state": {"checked_in_now": True, "last_status": "ok", "balance": 420.0, "today_reward": 340, "streak": 3, "last_checked_at": NOW, "last_message": "签到成功 +$340（连签第 3 天）", "extra": {"boxes_total": 2, "rebate_times": 2, "rebate_max": 10}},
                },
                {
                    "id": "chatflowsai", "name": "ChatflowsAI", "base_url": "https://ai.chatflowsai.com",
                    "page_url": "https://ai.chatflowsai.com/custom/daily-checkin", "api_base_url": "https://ai.chatflowsai.com/v1",
                    "adapter": "sub2api_custom_checkin", "adapter_label": "Sub2API · 周期签到页",
                    "enabled": True, "turnstile_login": False, "proxy_mode": "system",
                    "has_credentials": True, "has_token": True, "token_masked": "SYNTHETIC",
                    "has_refresh_token": True, "token_health": "ok", "token_expires_in_sec": 259200,
                    "state": {"checked_in_now": True, "last_status": "ok", "balance": 150.0, "today_reward": 50, "next_reset_iso": "2026-12-19T12:00:00+08:00", "last_checked_at": NOW, "last_message": "签到成功 +$50 · 等待下次 12:00", "extra": {}},
                },
                {
                    "id": "omniai", "name": "OmniAi", "base_url": "https://sub.omniai.cc",
                    "page_url": "https://sub.omniai.cc/custom/daily-checkin", "api_base_url": "https://sub.omniai.cc/v1",
                    "adapter": "sub2api_custom_checkin", "adapter_label": "Sub2API · 周期签到页",
                    "enabled": True, "turnstile_login": False, "proxy_mode": "system",
                    "has_credentials": True, "has_token": True, "token_masked": "SYNTHETIC",
                    "has_refresh_token": False, "token_health": "expiring", "token_expires_in_sec": 14400,
                    "state": {"checked_in_now": False, "last_status": "pending", "balance": 120.0, "streak": 4, "month_count": 12, "last_checked_at": NOW, "last_message": "本轮可领 +$40", "extra": {}},
                },
                {
                    "id": "xingchiapi", "name": "星驰API公益站", "base_url": "https://xingchiapi.com",
                    "page_url": "https://xingchiapi.com/dashboard", "api_base_url": "https://api.xingchiapi.com/v1",
                    "adapter": "sub2api_user_checkin", "adapter_label": "Sub2API · 仪表盘签到",
                    "enabled": True, "turnstile_login": True, "proxy_mode": "system",
                    "has_credentials": True, "has_token": True, "token_masked": "SYNTHETIC",
                    "has_refresh_token": True, "token_health": "ok", "token_expires_in_sec": 604800,
                    "state": {"checked_in_now": False, "last_status": "pending", "balance": 80.0, "month_count": 9, "last_checked_at": NOW, "last_message": "今日可领取 +$25", "extra": {}},
                },
                {
                    "id": "apifuli", "name": "AI福利站", "base_url": "https://apifuli.com",
                    "page_url": "https://apifuli.com/checkin", "api_base_url": "https://apifuli.com/v1",
                    "adapter": "sub2api_redeem", "adapter_label": "Sub2API · 兑换页签到",
                    "enabled": True, "turnstile_login": False, "proxy_mode": "system",
                    "has_credentials": False, "has_token": False, "token_masked": "",
                    "has_refresh_token": False, "token_health": "missing", "token_expires_in_sec": None,
                    "state": {"checked_in_now": False, "last_status": "never", "balance": None, "last_message": "点击导入 Token 即可自动签到", "extra": {}},
                },
            ],
            "history": [
                {"ts": "2026-12-19 09:00:12", "site_id": "jarvisai", "site_name": "贾维斯公益站", "action": "checkin", "ok": True, "status": "ok", "reward": 340, "balance": 420.0, "message": "签到成功 +$340（连签第 3 天）", "trigger": "scheduler"},
                {"ts": "2026-12-19 09:00:08", "site_id": "apikey-casa", "site_name": "大肥鱼", "action": "checkin", "ok": True, "status": "ok", "reward": 20, "balance": 1716.35, "message": "签到成功 +$20 · 余额 $1716.35", "trigger": "scheduler"},
            ],
        }
    if path not in ("/usage", "/usage/perf", "/usage/by-account", "/usage/analytics", "/usage/timeseries"):
        raise KeyError(path)
    rows = select_rows(query, ranged=True)
    summary = stats(rows)
    by_model = grouped(rows, ("model",))
    if path in ("/usage", "/usage/perf"):
        result = dict(summary, by_model=by_model, by_model_realm=grouped(rows, ("model", "realm")),
                      by_model_acct=grouped(rows, ("model", "realm", "account")))
        if path == "/usage":
            result.update(realm=value(query, "realm", "all"), usd_cny=7.2, log_file="",
                          accounts_map={a["uid"]: {"nickname": a["nickname"], "realm": a["realm"]} for a in ACCOUNTS})
        else:
            result.update(performance(rows), by_model=grouped_performance(rows, ("model",)),
                          by_model_realm=grouped_performance(rows, ("model", "realm")),
                          by_model_acct=grouped_performance(rows, ("model", "realm", "account")))
        return result
    if path in ("/usage/by-account", "/usage/analytics"):
        by_acct = grouped(rows, ("account",))
        names = {a["uid"]: a for a in ACCOUNTS}
        if path == "/usage/by-account":
            return {"accounts": [dict(account=uid, **s) for uid, s in by_acct.items()]}
        by_acct_model = grouped(rows, ("account", "model"))
        by_key = grouped(rows, ("key",))
        return {"summary": {"window": summary, "all_time": stats(select_rows(query))},
                "accounts": [dict(uid=uid, nickname=names[uid]["nickname"], realm=names[uid]["realm"],
                                  window=s, window_models=by_acct_model[uid]) for uid, s in by_acct.items()],
                "models": [{"model": k, "window": v} for k, v in by_model.items()],
                "keys": [dict(key=k["id"], name=k["name"], source="synthetic", window=by_key[k["id"]])
                         for k in KEYS if k["id"] in by_key]}
    since, until = bounds(query)
    step = number(query, "bucket_seconds", 3600 if until - since <= 172800 else 86400, 60, 86400)
    step = max(step, math.ceil(max(1, until - since) / 400))
    series = [dict(at=at, **stats([r for r in rows if at <= r["at"] < at + step]))
              for at in range(since, until, step)]
    return {"since": since, "until": until, "bucket_seconds": step, "series": series,
            "credits": [r for r in rows if r["credit"]][:50]}


DASHBOARD = Path(__file__).resolve().parent.parent / "dashboard.html"
HUB = Path(__file__).resolve().parent.parent / "hub.html"


class PreviewServer(ThreadingTCPServer):
    # TCPServer binds the numeric address without HTTPServer's reverse DNS lookup.
    allow_reuse_address = False
    daemon_threads = True
    def __init__(self, port):
        self.realm = "intl"
        self.selected_models = list(SELECTION_INITIAL)
        super().__init__(("127.0.0.1", port), PreviewHandler)

    def server_bind(self):
        # On Windows, never share a port with an existing (possibly real) service.
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class PreviewHandler(BaseHTTPRequestHandler):
    server_version = "SyntheticPreview"
    sys_version = ""

    def log_message(self, *_):
        pass  # Never log headers, supplied credentials, paths, or request bodies.

    def reply(self, status, data, html=False):
        body = data if html else json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-DNS-Prefetch-Control", "off")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Connection", "close")
        if status == 405:
            self.send_header("Allow", "GET, HEAD, POST" if self.path in ("/realm", "/agents/model-selection") else "GET, HEAD")
        self.end_headers()
        self.close_connection = True
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error(self, code, message=None, explain=None):
        self.reply(code, {"error": {"message": "Synthetic preview request rejected"}})

    def target(self):
        port = self.server.server_address[1]
        hosts = {"127.0.0.1:" + str(port), "localhost:" + str(port)}
        if port == 80:
            hosts.update(("127.0.0.1", "localhost"))
        host = self.headers.get("Host", "").lower()
        origin = self.headers.get("Origin")
        if host not in hosts or (origin and origin != "http://" + host):
            raise ValueError("Non-local origin")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            raise ValueError("Cross-site request")
        # BaseHTTPRequestHandler normalizes leading //; accept only the original path.
        if (len(self.path) > 8192 or self.requestline.split()[1] != self.path
                or not self.path.startswith("/") or "\\" in self.path or "#" in self.path):
            raise ValueError("Invalid request target")
        url = urlsplit(self.path)
        if url.scheme or url.netloc:
            raise ValueError("Not an origin-form request")
        return url.path, parse_qs(url.query, max_num_fields=24)

    def do_GET(self):
        try:
            path, query = self.target()
            if path in ("/", "/next"):
                self.reply(200, DASHBOARD.read_bytes(), html=True)
            elif path in ("/hub", "/hub/"):
                self.reply(200, HUB.read_bytes(), html=True)
            else:
                self.reply(200, payload(path, query, self.server.realm,
                                        getattr(self.server, "selected_models", None)))
        except (KeyError, FileNotFoundError):
            self.reply(404, {"error": {"message": "No such synthetic preview endpoint"}})
        except (ValueError, OverflowError):
            self.reply(400, {"error": {"message": "Invalid synthetic preview request"}})

    do_HEAD = do_GET

    def do_POST(self):
        try:
            path, query = self.target()
            if path not in ("/realm", "/agents/model-selection"):
                self.read_only()
                return
            if query or self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length", [])) != 1:
                raise ValueError("Invalid body framing")
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 1024 or self.headers.get_content_type() != "application/json":
                raise ValueError("Expected a small JSON body")
            self.connection.settimeout(5)
            data = json.loads(self.rfile.read(size))
            if path == "/realm":
                if not isinstance(data, dict) or set(data) != {"realm"} or data["realm"] not in REALMS:
                    raise ValueError("Expected a preview realm")
                self.server.realm = data["realm"]
                response = {"ok": True, **payload("/realm", {}, self.server.realm)}
            else:
                selected = normalise_model_selection(data)
                self.server.selected_models = selected
                response = {"ok": True, **payload(path, {}, self.server.realm, selected)}
            self.reply(200, response)
        except (ValueError, UnicodeError, OSError, TypeError):
            self.reply(400, {"error": {"message": "Invalid synthetic preview POST body"}})

    def read_only(self):
        self.reply(405, {"error": {"message": "Read-only synthetic preview; only POST /realm and POST /agents/model-selection are supported"}})

    do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = do_CONNECT = read_only


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=18794)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    with PreviewServer(args.port) as server:
        print("Synthetic dashboard preview at http://127.0.0.1:" + str(args.port)
              + " (no backend; realm changes vanish on exit)", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
