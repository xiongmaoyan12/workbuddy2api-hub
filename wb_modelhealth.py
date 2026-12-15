# -*- coding: utf-8 -*-
"""wb_modelhealth.py — 模型可用性台账（面板「可用性」列的数据源）。

为什么单独存一份：
    `/v1/models` 给的是「上游宣称有这条模型」，和「这条模型现在真的能跑通」
    是两件事。上游改名（gpt-6-astra → gpt-6.1-sol）、限流（429）、账号额度用光
    （额度不足的号会让某条模型必失败）……这些都只有真发一次请求才知道。

存哪、存多久：
    `accounts/model-health.json`，跟着其它运行期状态一起落盘；结论 24 小时内
    有效（TTL_SECONDS），过期就当没测过 —— 面板上显示「未测」而不是拿旧结论
    骗人。

写盘：
    一律 `os.replace` 原子替换，写坏一次不会留下半个文件；读的时候遇到坏 JSON
    退化成空表（面板显示「未测」），绝不因为台账坏了让网关起不来。
"""
import json
import os
import threading
import time

FILENAME = "model-health.json"
#: 一条结论的有效期。上游一天之内可能换名、加限额，隔夜的绿点没有意义。
TTL_SECONDS = 24 * 3600
#: 台账最多留多少条，防止有人把几千个模型全测一遍把文件撑大。
MAX_ROWS = 500

_LOCK = threading.Lock()


def _path(accounts_dir):
    return os.path.join(accounts_dir, FILENAME)


def load(accounts_dir):
    """读台账；坏文件/不存在都退化成空 dict。"""
    try:
        with open(_path(accounts_dir), "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    rows = data.get("models")
    if not isinstance(rows, dict):
        return {}
    out = {}
    for key, row in rows.items():
        if isinstance(row, dict):
            out[str(key)] = row
    return out


def _write(accounts_dir, rows):
    path = _path(accounts_dir)
    tmp = path + ".tmp"
    payload = {"updated_at": int(time.time()), "models": rows}
    try:
        os.makedirs(accounts_dir, exist_ok=True)
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=1, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except Exception:
            pass


def record(accounts_dir, model, ok, status=None, elapsed_ms=None,
           error="", uid="", realm="", reply=""):
    """记一条结论。同一秒内多条写入串行化，避免互相覆盖。"""
    key = str(model or "").strip()
    if not key:
        return None
    row = {
        "ok": bool(ok),
        "status": status,
        "elapsed_ms": int(elapsed_ms) if elapsed_ms is not None else None,
        "checked_at": int(time.time()),
        "error": (error or "")[:300],
        "uid": uid or "",
        "realm": realm or "",
        "reply": (reply or "")[:120],
    }
    with _LOCK:
        rows = load(accounts_dir)
        rows[key] = row
        if len(rows) > MAX_ROWS:
            # 只保留最新的一批
            ordered = sorted(rows.items(),
                             key=lambda kv: kv[1].get("checked_at") or 0,
                             reverse=True)[:MAX_ROWS]
            rows = dict(ordered)
        _write(accounts_dir, rows)
    return row


def fresh(accounts_dir, now=None):
    """只回未过期的结论：{model: row}。"""
    now = int(now or time.time())
    out = {}
    for key, row in load(accounts_dir).items():
        checked = row.get("checked_at") or 0
        if checked and now - int(checked) <= TTL_SECONDS:
            row = dict(row)
            row["age_seconds"] = now - int(checked)
            out[key] = row
    return out


def forget(accounts_dir, model):
    """删掉一条结论（模型被停用/重新启用时用）。"""
    with _LOCK:
        rows = load(accounts_dir)
        if str(model) in rows:
            rows.pop(str(model), None)
            _write(accounts_dir, rows)
            return True
    return False
