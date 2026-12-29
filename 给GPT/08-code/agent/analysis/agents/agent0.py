"""Agent0 — 确定性 PITAX 前置扫描（规则层，无 LLM）（H1/H8）。

职责（实施计划 ①.2 #7）：`run_agent0(files, journal) -> Agent0Result`：
对内存 files 字典跑 `agent.analysis.tools.pitax_scan`（P1 迁移工具），
产出确定性基线 findings；真实执行轨迹写 journal（tool_call_started /
tool_call_completed 十事件内的工具轨迹，F5/M5 时序：started 先于工具执行）。

边界：无 LLM、无网络、无文件 IO；只调用 `agent/analysis/tools/**` 与注入的
RunJournalPort；失败吞掉并进 error 字段（pitax_scan 非 strict 本就返回空表）。
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from agent.analysis.tools.pitax_scan import scan_repo

__all__ = ["Agent0Result", "run_agent0"]


@dataclass
class Agent0Result:
    """Agent0 一次确定性扫描的完整结果。"""
    findings: list[dict] = field(default_factory=list)
    tool_calls: list[dict] = field(default_factory=list)   # ToolCallRecord.to_dict 形状
    files_scanned: int = 0
    elapsed_ms: float = 0.0
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "findings": self.findings,
            "tool_calls": self.tool_calls,
            "files_scanned": self.files_scanned,
            "elapsed_ms": self.elapsed_ms,
            "error": self.error,
        }


def run_agent0(files: dict[str, str], journal=None) -> Agent0Result:
    """对仓库 files 字典跑 PITAX 确定性规则扫描（9 条 AI 提示注入/欺骗规则）。

    Args:
        files: {仓库相对路径: 文件内容字符串}（已过输入边界，纯 str）。
        journal: RunJournalPort 可选注入；提供时写 tool_call_started/completed
            真实轨迹（M5 时序：started append 返回（fsync）后才执行工具）。
    """
    result = Agent0Result(files_scanned=len(files))
    tool_call_id = "TC:agent0:0001"
    t0 = time.monotonic()

    # F4 全量 10 字段（ToolCallRecord 形状）
    record = {
        "tool_call_id": tool_call_id,
        "stage": "agent0",
        "tool": "pitax_scan",
        "hypothesis_id": "",
        "args_digest": "",
        "result_sha256": "",
        "output_bytes": 0,
        "truncated": False,
        "elapsed_ms": 0.0,
        "status": "ok",
    }
    record["args_digest"] = hashlib.sha256(
        "\x1e".join(sorted(files)).encode("utf-8")).hexdigest()[:16]

    if journal is not None:
        journal.append("tool_call_started", {
            "tool_call_id": tool_call_id, "stage": "agent0", "tool": "pitax_scan",
        })
    try:
        findings = scan_repo(files)
    except Exception as exc:  # 防御：pitax_scan 非 strict 不抛；strict/意外失败不拖垮流水线
        findings = []
        result.error = f"{type(exc).__name__}: {exc}"
        record["status"] = "error"
    result.findings = findings

    elapsed = (time.monotonic() - t0) * 1000.0
    record["elapsed_ms"] = round(elapsed, 3)
    result.elapsed_ms = round(elapsed, 3)
    import json as _json
    payload = _json.dumps(findings, ensure_ascii=False, sort_keys=True).encode("utf-8")
    record["result_sha256"] = hashlib.sha256(payload).hexdigest()
    record["output_bytes"] = len(payload)
    result.tool_calls.append(record)

    if journal is not None:
        journal.append("tool_call_completed", {
            "tool_call_id": tool_call_id, "stage": "agent0", "tool": "pitax_scan",
            "status": record["status"],
            "result_sha256": record["result_sha256"],
            "output_bytes": record["output_bytes"],
        })
    return result
