# -*- coding: utf-8 -*-
"""本机会话统计（#4）：从 usage.jsonl 里只算「本机客户端」的账。

usage.jsonl 每行一条请求记录，字段含 at/iso/model/prompt_tokens/completion_tokens/
total_tokens/elapsed_ms/ttft_ms/account/reasoning_effort 等；没有 UA，所以只能按
「模型名 + 是否来自本机网关进程」粗分。这里不做客户端画像，只做总量/模型/小时分布。
"""
import json
import os
import time

MAX_BYTES = 64 * 1024 * 1024
DEFAULT_DAYS = 7


def _usage_path(accounts_dir):
    hub = os.path.dirname(os.path.abspath(accounts_dir.rstrip("\\/")))
    return os.path.join(hub, "usage", "usage.jsonl")


def _iter_rows(path, max_bytes=MAX_BYTES):
    try:
        size = os.path.getsize(path)
    except Exception:
        return
    start = max(0, size - max_bytes)
    try:
        with open(path, "rb") as fh:
            if start:
                fh.seek(start)
                fh.readline()
            for raw in fh:
                try:
                    row = json.loads(raw.decode("utf-8", "replace"))
                except Exception:
                    continue
                if isinstance(row, dict):
                    yield row
    except Exception:
        return


def summarize(accounts_dir, days=DEFAULT_DAYS):
    try:
        days = max(1, min(90, int(days)))
    except Exception:
        days = DEFAULT_DAYS
    path = _usage_path(accounts_dir)
    cutoff = time.time() - days * 86400
    total = {"requests": 0, "prompt_tokens": 0, "completion_tokens": 0,
             "reasoning_tokens": 0, "total_tokens": 0, "errors": 0}
    by_model, by_day, by_account = {}, {}, {}
    latencies = []
    for row in _iter_rows(path):
        at = row.get("at")
        try:
            at = float(at)
        except Exception:
            at = 0.0
        if at and at < cutoff:
            continue
        total["requests"] += 1
        for key in ("prompt_tokens", "completion_tokens", "reasoning_tokens", "total_tokens"):
            try:
                total[key] += int(row.get(key) or 0)
            except Exception:
                pass
        outcome = str(row.get("outcome") or "").lower()
        bad = outcome in ("failed", "error", "failed_upstream")
        if bad:
            total["errors"] += 1
        model = str(row.get("model") or "unknown")
        m = by_model.setdefault(model, {"requests": 0, "total_tokens": 0, "errors": 0})
        m["requests"] += 1
        try:
            m["total_tokens"] += int(row.get("total_tokens") or 0)
        except Exception:
            pass
        if bad:
            m["errors"] += 1
        acct = str(row.get("account") or "unknown")
        by_account[acct] = by_account.get(acct, 0) + 1
        if at:
            day = time.strftime("%Y-%m-%d", time.localtime(at))
            by_day[day] = by_day.get(day, 0) + 1
        try:
            el = float(row.get("elapsed_ms") or 0)
            if el > 0:
                latencies.append(el)
        except Exception:
            pass
    latencies.sort()
    p50 = latencies[len(latencies) // 2] if latencies else 0
    p90 = latencies[int(len(latencies) * 0.9)] if latencies else 0
    return {
        "path": path,
        "days": days,
        "total": total,
        "latency_ms": {"p50": int(p50), "p90": int(p90), "samples": len(latencies)},
        "by_model": dict(sorted(by_model.items(), key=lambda kv: -kv[1]["requests"])[:40]),
        "by_day": dict(sorted(by_day.items())),
        "by_account": by_account,
        "generated_at": int(time.time()),
    }