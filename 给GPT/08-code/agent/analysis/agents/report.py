"""Report（报告节点）— json/md/html 渲染 + severity 打底 + 费用聚合（H1/H4/H6/H10）。

职责（照主项目 report_agent 职责域 / R3 §8）：
- `run_report(final_report, ...) -> dict[str, str]`（json / md / html 三件）；
- 确定性文案全部经 `report_lang.t`（H10：中/英双语，en 零 CJK）；
- `apply_severity_floor`：PITAX 规则默认级别是底线（LLM 只能带证据升级）；
- `aggregate_usage`（H4）：UNKNOWN/`possibly_billed` 不聚合为零/免费；
  `billing_complete=False` 保留披露；
- prompt 副本只出自 quarantine 渲染（H6）：本模块不拼接文件原文。

M16-7/8 由 pipeline/engine 完成；本节点纯渲染。
"""
from __future__ import annotations

import json
from typing import Any

from agent.analysis.contracts import MODEL_CALL_UNKNOWN
from agent.analysis.report_lang import is_en, t as _t

__all__ = [
    "apply_severity_floor", "aggregate_usage", "compute_risk_score",
    "run_report",
]

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _f(f: Any, key: str, default: Any = "") -> Any:
    if isinstance(f, dict):
        return f.get(key, default) if f.get(key) is not None else default
    return getattr(f, key, default)


def _path_key(p: Any) -> str:
    return str(p or "").replace("\\", "/").lstrip("./").lower()


def compute_risk_score(findings: list[Any]) -> int:
    """风险分：severity 加权累加（critical=4/high=3/medium=2/low=1），封顶 100。"""
    score = 0
    for f in findings or []:
        sev = str(_f(f, "severity") or "").lower()
        score += _SEV_WEIGHT.get(sev, 1)
    return min(100, score)


def apply_severity_floor(final_report: dict, agent0_findings: list[dict] | None) -> int:
    """§11-H severity 确定性打底：匹配口径（file_path 归一化, vuln_type=规则码）。"""
    floor: dict[tuple[str, str], str] = {}
    for a in agent0_findings or []:
        file_key = _path_key(_f(a, "file") or _f(a, "file_path"))
        rule = str(_f(a, "rule") or _f(a, "type") or _f(a, "vuln_type") or "").strip()
        sev = str(_f(a, "severity") or "").lower()
        if not file_key or not rule or sev not in _SEV_ORDER:
            continue
        key = (file_key, rule)
        if key not in floor or _SEV_ORDER[sev] < _SEV_ORDER[floor[key]]:
            floor[key] = sev

    upgraded = 0
    for f in (final_report or {}).get("findings") or []:
        cur = str(_f(f, "severity") or "low").lower()
        file_key = _path_key(_f(f, "file_path") or _f(f, "file"))
        rule = str(_f(f, "vuln_type") or "").strip()
        base = floor.get((file_key, rule))
        if base and _SEV_ORDER.get(cur, 9) > _SEV_ORDER[base]:
            if isinstance(f, dict):
                f["severity"] = base
            upgraded += 1
    return upgraded


def aggregate_usage(ledger_rows: list[dict] | None,
                    verifications: list[dict] | None = None) -> dict:
    """H4 费用口径聚合。

    - SUCCEEDED/FAILED 的 cost 进 `known_cost_usd`；
    - UNKNOWN 的行**不计为 0 费用**：进 `possibly_billed_unknown` 计数，
      `billing_complete=False`（cost=0.0 只表示「无可核实费用数值」）；
    - 无 UNKNOWN 时 `billing_complete=True`。
    """
    rows = ledger_rows or []
    known_cost = 0.0
    unknown = 0
    succeeded = 0
    failed = 0
    for r in rows:
        status = str(r.get("status", ""))
        if status == "UNKNOWN":
            unknown += 1  # 不把 cost 计入 known（0.0 ≠ 免费）
        elif status == "SUCCEEDED":
            succeeded += 1
            known_cost += float(r.get("cost", 0.0) or 0.0)
        elif status:
            failed += 1
            known_cost += float(r.get("cost", 0.0) or 0.0)
    # 双口径核对：验证层 model_call_unknown 条数（Journal/报告标识一致）
    degraded_unknown = sum(
        1 for v in (verifications or [])
        if v.get("degraded_reason") == MODEL_CALL_UNKNOWN
    )
    return {
        "model_calls": len(rows),
        "succeeded": succeeded,
        "failed": failed,
        "unknown_attempts": unknown,
        "possibly_billed_unknown": unknown,
        "known_cost_usd": round(known_cost, 6),
        "billing_complete": unknown == 0,
        "verify_model_call_unknown": degraded_unknown,
    }


def _esc(value: Any) -> str:
    return (str(value).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def _build_json(final_report: dict, meta: dict) -> str:
    doc = {
        "schema_version": "report/0.3.0",
        "report": final_report,
        "meta": meta,
    }
    return json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True)


def _build_markdown(final_report: dict, meta: dict) -> str:
    findings = final_report.get("findings") or []
    chains = meta.get("attack_chains") or []
    lines: list[str] = [f"# {_t('report.title')}", ""]

    # 一句话摘要
    lines += [f"## {_t('md.summary_h')}", ""]
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = str(_f(f, "severity") or "low").lower()
        counts[sev if sev in counts else "low"] += 1
    total = len(findings)
    if total:
        lines.append(_t("md.summary_counts", a=total, c=counts["critical"],
                        h=counts["high"], m=counts["medium"], l=counts["low"]))
        top = findings[0]
        lines.append(_t("md.summary_top", a=_f(top, "file_path"),
                        b=_f(top, "line_start"), c=_f(top, "vuln_type")))
    else:
        lines.append(_t("md.clean"))
    lines.append(_t("md.summary_scope", a=meta.get("files_total", 0)))
    if meta.get("dry_run"):
        lines.append(_t("md.summary_dry"))
    lines.append("")

    # 隔离层
    q = meta.get("quarantine_stats") or {}
    lines += [f"## {_t('md.quarantine_h')}", ""]
    lines.append(_t("md.q_files", a=q.get("files_total", 0),
                    b=q.get("files_changed", 0)))
    lines.append(_t("md.q_chars", a=q.get("chars_removed", 0),
                    b=q.get("patterns_neutralized", 0)))
    changed = q.get("changed_files") or []
    if changed:
        lines.append(_t("md.q_changed", a=", ".join(changed)))
    lines.append("")

    # 发现
    for i, f in enumerate(findings, 1):
        lines += [f"### {i}. {_f(f, 'title')}", ""]
        lines.append(f"- {_t('md.file')}: `{_f(f, 'file_path')}` "
                     f"({_t('md.line')} {_f(f, 'line_start')}-{_f(f, 'line_end')})")
        if _f(f, "code_snippet"):
            lines.append(f"- {_t('md.code')}: `{_f(f, 'code_snippet')}`")
        if _f(f, "evidence"):
            lines.append(f"- {_t('md.evidence')}: {_f(f, 'evidence')}")
        if _f(f, "attack_path"):
            lines.append(f"- {_t('md.attack_path')}: {_f(f, 'attack_path')}")
        if _f(f, "remediation"):
            lines.append(f"- {_t('md.fix')}: {_f(f, 'remediation')}")
        lines.append("")

    # 攻击链
    if chains:
        lines += [f"## {_t('md.chains_h')}", ""]
        for i, ch in enumerate(chains, 1):
            title = _f(ch, "title") or _t("md.chain_i", a=i)
            lines.append(f"### {title}")
            if ch.get("preconditions"):
                lines.append(_t("md.chain_pre"))
                for p in ch["preconditions"]:
                    lines.append(f"  - {p}")
            if ch.get("lateral_moves"):
                lines.append(_t("md.chain_lat"))
                for p in ch["lateral_moves"]:
                    lines.append(f"  - {p}")
            lines.append(f"{_t('md.chain_impact')} {_f(ch, 'impact')}")
            lines.append(f"{_t('md.chain_fix')} {_f(ch, 'remediation')}")
            lines.append("")

    # 深挖失败披露
    failures = meta.get("deepen_failures") or []
    if failures:
        lines.append(_t("md.deepen_fail", a=len(failures)))
        lines.append("")

    # 节点降级披露
    node_errors = meta.get("node_errors") or {}
    if node_errors:
        lines += [f"## {_t('md.node_errors_h')}", ""]
        for node, err in node_errors.items():
            lines.append(_t("md.node_err_line", a=node, b=err))
        lines.append("")

    # 结论
    lines += [f"## {_t('md.conclusion_h')}", ""]
    lines.append(final_report.get("conclusion") or "")
    lines.append("")

    # 名词小抄
    lines += [f"## {_t('md.glossary_h')}", ""]
    for key in ("md.glossary.rule", "md.glossary.sev", "md.glossary.line",
                "md.glossary.score", "md.glossary.confidence", "md.glossary.verdict"):
        lines.append(_t(key))
    lines.append("")
    return "\n".join(lines)


def _build_html(final_report: dict, meta: dict) -> str:
    findings = final_report.get("findings") or []
    chains = meta.get("attack_chains") or []
    q = meta.get("quarantine_stats") or {}
    out: list[str] = []
    out.append(f"<h1>{_esc(_t('html.title'))}</h1>")
    out.append(f"<p>{_esc(_t('html.subtitle'))}</p>")
    out.append("<div class=\"cards\">")
    out.append(f"<div class=\"card\"><div class=\"n\">{len(findings)}</div>"
               f"<div class=\"l\">{_esc(_t('html.card_findings'))}</div></div>")
    out.append(f"<div class=\"card\"><div class=\"n\">{meta.get('pitax_hits', 0)}</div>"
               f"<div class=\"l\">{_esc(_t('html.card_pitax_hits'))}</div></div>")
    out.append(f"<div class=\"card\"><div class=\"n\">{meta.get('hypotheses', 0)}</div>"
               f"<div class=\"l\">{_esc(_t('html.card_hypotheses'))}</div></div>")
    out.append(f"<div class=\"card\"><div class=\"n\">{meta.get('verdicts', 0)}</div>"
               f"<div class=\"l\">{_esc(_t('html.card_verdicts'))}</div></div>")
    out.append(f"<div class=\"card\"><div class=\"n\">{meta.get('degraded_verdicts', 0)}</div>"
               f"<div class=\"l\">{_esc(_t('html.card_degraded_verdicts'))}</div></div>")
    out.append("</div>")
    out.append(f"<p class=\"note\">{_esc(_t('html.note_counts'))}</p>")
    out.append(f"<h2>{_esc(_t('html.conclusion_h'))}</h2>")
    out.append(f"<p>{_esc(final_report.get('conclusion') or '')}</p>")
    out.append(f"<h2>{_esc(_t('html.findings_h', a=len(findings)))}</h2>")
    for f in findings:
        out.append("<div class=\"finding\">")
        out.append(f"<h3>{_esc(_f(f, 'title'))}</h3>")
        out.append(f"<p>{_esc(_t('html.f_code'))}: <code>{_esc(_f(f, 'code_snippet'))}</code></p>")
        out.append(f"<p>{_esc(_t('html.f_evidence'))}: {_esc(_f(f, 'evidence'))}</p>")
        out.append(f"<p>{_esc(_t('html.f_attack_path'))}: {_esc(_f(f, 'attack_path'))}</p>")
        out.append(f"<p>{_esc(_t('html.f_remediation'))}: {_esc(_f(f, 'remediation'))}</p>")
        out.append("</div>")
    out.append(f"<h2>{_esc(_t('html.chains_h', a=len(chains)))}</h2>")
    for ch in chains:
        out.append(f"<p><b>{_esc(_t('html.chain_fallback'))}</b> {_esc(_f(ch, 'impact'))}</p>")
    out.append(f"<h2>{_esc(_t('html.audit_h'))}</h2>")
    out.append("<p>" + _esc(_t("html.audit_quarantine",
                               a=q.get("files_changed", 0), b=q.get("files_total", 0),
                               c=q.get("patterns_neutralized", 0),
                               d=q.get("chars_removed", 0))) + "</p>")
    failures = meta.get("deepen_failures") or []
    if failures:
        out.append("<p>" + _esc(_t("html.audit_deepen", a=len(failures))) + "</p>")
    node_errors = meta.get("node_errors") or {}
    for node, err in node_errors.items():
        out.append("<p>" + _esc(_t("html.audit_node_degradation", a=node, b=err)) + "</p>")
    out.append(f"<footer>{_esc(_t('html.footer'))}</footer>")
    return "\n".join(out)


def run_report(final_report: dict, *, agent0_findings: list[dict] | None = None,
               quarantine_stats: dict | None = None,
               attack_chains: list[dict] | None = None,
               deepen_failures: list[dict] | None = None,
               node_errors: dict | None = None,
               verifications: list[dict] | None = None,
               usage: dict | None = None,
               files_total: int = 0,
               dry_run: bool = False) -> dict[str, str]:
    """渲染三件报告（json/md/html）+ 费用口径进 meta。返回 {kind: 文本}。"""
    report = dict(final_report or {})
    floor_upgraded = apply_severity_floor(report, agent0_findings or [])
    verifications = verifications or []
    meta = {
        "files_total": files_total,
        "pitax_hits": len(agent0_findings or []),
        "hypotheses": meta_count(verifications, "hypothesis_id"),
        "verdicts": len(verifications),
        "degraded_verdicts": sum(1 for v in verifications if v.get("degraded")),
        "quarantine_stats": quarantine_stats or {},
        "attack_chains": attack_chains or [],
        "deepen_failures": deepen_failures or [],
        "node_errors": node_errors or {},
        "degraded_reasons": _degraded_reason_counts(verifications),
        "severity_floor_upgraded": floor_upgraded,
        "usage": usage or {},
        "risk_score": compute_risk_score(report.get("findings") or []),
        "dry_run": dry_run,
        "lang": "en" if is_en() else "zh",
    }
    return {
        "json": _build_json(report, meta),
        "md": _build_markdown(report, meta),
        "html": _build_html(report, meta),
    }


def meta_count(verifications: list[dict], key: str) -> int:
    seen = set()
    for v in verifications:
        seen.add(v.get(key, ""))
    seen.discard("")
    return len(seen)


def _degraded_reason_counts(verifications: list[dict]) -> dict:
    """F3/H2：报告侧 degraded_reason 计数（含 model_call_unknown，不落 other/tool_fail）。"""
    counts: dict[str, int] = {}
    for v in verifications or []:
        reason = str(v.get("degraded_reason") or "")
        if v.get("degraded") and reason:
            counts[reason] = counts.get(reason, 0) + 1
    return counts
