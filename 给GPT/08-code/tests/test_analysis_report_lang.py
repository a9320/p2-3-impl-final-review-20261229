"""P2-3 report_lang 双语迁移测试（H10；M-3 英文金标内嵌本文件）。

覆盖：
- TestBilingualReport：中/英报告关键标题/标签/结论段 + 英文金标逐项比较
  （金标自 arcanum-spark@96626a codeark/report_lang.py 迁移前生成，
  内嵌为常量——回归基准，不能只验证「能生成」）；
- TestKeySetConsistency：静态键集合一致性（98 = md 47/html 41/dry 8/
  report 1/fallback 1）+ 动态键枚举（glossary 6 / note 2 / label 9，
  全部 ⊆ 静态键）+ 未知键显式 KeyError（不静默降级）。

【NOT TESTED 边界】整篇 md/html 与主项目 report_agent（828 行）逐字节金标
不在本批（P2-3 report.py 为 mock 流水线报告构建器，非 report_agent 全量移植）；
本文件金标覆盖 t() 表逐键对照 + 报告关键片段（plan ⑪ 逐段比较口径）。
"""
from __future__ import annotations

import os
import unittest

from agent.analysis.agents.report import run_report
from agent.analysis.report_lang import _STRINGS, is_en, t

# ── 英文金标（迁移前主项目输出；内嵌回归基准，M-3）────────────────────
# 生成方式：ARCA_REPORT_LANG=en 下 codeark.report_lang.t(...) @ a96626a。

GOLDEN_EN: dict[str, str] = {
    "report.title": "Vulnerability Scan Report",
    "md.conclusion_h": "Conclusion",
    "md.quarantine_h": "Audit Protections (Prompt Quarantine)",
    "md.clean": "No known vulnerabilities were found.",
    "md.file": "File",
    "md.line": "Line",
    "md.attack_path": "Attack path",
    "md.fix": "Remediation",
    "md.chains_h": "Attack Chain Derivation (Deepen)",
    "md.summary_h": "At a glance",
    "md.glossary_h": "Glossary (for first-time readers)",
    "dry.coverage_notes":
        "dry-run: agent0 PITAX baseline only; no model-based scan was performed",
    "dry.attack_path": "PITAX deterministic rule hit (dry-run placeholder)",
    "dry.verify_evidence":
        "PITAX deterministic rule hit is treated as verified "
        "(deterministic degradation path)",
    "dry.conclusion": "dry-run: baseline scan complete; awaiting model deliberation",
    "html.title": "CodeRisk Arcanum — Scan Report",
    "html.subtitle":
        "Deterministic rules + AI judge. Generated locally; nothing was sent "
        "to any external channel.",
    "html.conclusion_h": "Conclusion",
    "html.audit_h": "Audit trail",
    "html.footer":
        "Generated locally by CodeRisk Arcanum. Unknown values are reported "
        "as unknown, never as clean. Publication of this report requires "
        "human authorization.",
    "html.clean": "No known vulnerabilities were found by the configured checks.",
}

GOLDEN_EN_FMT: list[tuple[str, dict, str]] = [
    ("md.q_files", {"a": 3, "b": 1},
     "- Scanned 3 file(s), 1 with content that needed sanitization"),
    ("md.summary_counts", {"a": 4, "c": 1, "h": 1, "m": 1, "l": 1},
     "Found 4 issue(s): 1 critical, 1 high, 1 medium, 1 low."),
    ("fallback.conclusion", {"a": "timeout", "b": 2},
     "[Deterministic fallback] Deliberation model output unavailable "
     "(timeout); mechanically aggregated 2 finding(s) from CONFIRMED "
     "verdicts (severity conservatively high; manual review required)."),
    ("html.findings_h", {"a": 5}, "Findings (5)"),
]

# 迁移前中文侧金标（逐字节=历史）
GOLDEN_ZH: dict[str, str] = {
    "report.title": "漏洞扫描报告",
    "md.conclusion_h": "整体结论",
    "md.clean": "未发现已知漏洞。",
    "dry.conclusion": "dry-run：基线扫描完成，待真实模型合议",
}

# ── 键集合期望（主项目 _STRINGS @ a96626a AST 实测；M-2）───────────────
_EXPECTED_KEY_COUNTS = {"md": 47, "html": 41, "dry": 8, "report": 1, "fallback": 1}

# 动态键枚举（report_agent.py @ a96626a 反查；plan ⑪ dynamic_but_enumerable）
_DYNAMIC_KEYS = (
    # glossary 循环元组（6 键）
    "md.glossary.rule", "md.glossary.sev", "md.glossary.line",
    "md.glossary.score", "md.glossary.confidence", "md.glossary.verdict",
    # note_key 二选一（2 键）
    "html.note_counts_slim", "html.note_counts",
    # label_key 元组三处（5 + 2 + 2 = 9 键）
    "html.f_evidence", "html.f_attack_path", "html.f_verdict",
    "html.f_confidence", "html.f_remediation",
    "html.chain_pre", "html.chain_lat",
    "html.chain_impact", "html.chain_fix",
)


class TestKeySetConsistency(unittest.TestCase):
    """H10：翻译键集合一致性（静态 100% + 动态可枚举全覆盖）。"""

    def test_static_key_count_and_distribution(self):
        from collections import Counter
        counts = Counter(k.split(".")[0] for k in _STRINGS)
        self.assertEqual(dict(counts), _EXPECTED_KEY_COUNTS)
        self.assertEqual(len(_STRINGS), 98)

    def test_key_set_matches_main_project_extracts(self):
        """静态键集合 == 主项目 AST 提取的 98 键（内嵌期望集合核对）。"""
        # 期望集合 = 分布核对 + 全部金标键 + 动态键 + 静态锚点键
        expected = set(GOLDEN_EN) | set(GOLDEN_ZH) | set(_DYNAMIC_KEYS)
        expected |= {
            "md.q_files", "md.q_chars", "md.q_changed", "md.deepen_fail", "md.node_errors_h",
            "md.node_err_line", "md.evidence", "md.code",
            "md.evidence_locations_h", "md.evidence_location_item",
            "md.chain_i", "md.chain_i_suffix", "md.chain_pre", "md.chain_lat",
            "md.chain_impact", "md.chain_fix",
            "dry.attack_path", "dry.suggested_verification",
            "dry.chain_pre", "dry.chain_impact", "dry.chain_fix",
            "fallback.conclusion",
            "md.summary_counts", "md.summary_top", "md.summary_clean",
            "md.summary_dry", "md.summary_scope", "md.summary_top_ranked",
            "md.summary_raw_grouped", "md.summary_mode_dry", "md.summary_mode_full",
            "md.summary_note_dry", "md.summary_note_full",
            "md.summary_next_dry", "md.summary_next_full",
            "md.source_dry", "md.source_evidence",
            "html.card_findings", "html.card_pitax_hits", "html.card_hypotheses",
            "html.card_verdicts", "html.card_degraded_verdicts",
            "html.note_raw_grouped", "html.findings_h", "html.chains_h",
            "html.audit_quarantine", "html.audit_deepen",
            "html.audit_severity_floor", "html.audit_node_degradation",
            "html.f_code", "html.evidence_locations_h",
            "html.evidence_location_item", "html.line", "html.untitled",
            "html.chain_fallback", "html.azure_disabled",
            "html.azure_enabled_empty", "html.azure_cs", "html.azure_pii",
            "html.azure_none", "html.azure_h",
        }
        self.assertEqual(set(_STRINGS), expected,
                         "键集合与主项目 98 键期望不一致")
        self.assertEqual(len(_STRINGS), 98)

    def test_dynamic_keys_enumerable_and_subset(self):
        """动态键可完整枚举且 ⊆ 静态键（不计入缺键静默）。"""
        for k in _DYNAMIC_KEYS:
            self.assertIn(k, _STRINGS, f"dynamic key missing: {k}")

    def test_unknown_key_raises_no_silent_fallback(self):
        """未知键显式 KeyError（不静默降级）。"""
        with self.assertRaises(KeyError):
            t("md.no_such_key")

    def test_no_key_deleted_regression(self):
        """删键 → 红（NC-H10 对照）：98 键一个不能少。"""
        self.assertEqual(len(_STRINGS), 98)


class TestBilingualReport(unittest.TestCase):
    """H10：中/英报告输出 + 英文金标逐项比较。"""

    def setUp(self):
        self._old = os.environ.get("ARCA_REPORT_LANG")

    def tearDown(self):
        if self._old is None:
            os.environ.pop("ARCA_REPORT_LANG", None)
        else:
            os.environ["ARCA_REPORT_LANG"] = self._old

    def _set_lang(self, lang: str | None):
        if lang is None:
            os.environ.pop("ARCA_REPORT_LANG", None)
        else:
            os.environ["ARCA_REPORT_LANG"] = lang

    def test_en_golden_items(self):
        """英文金标逐项比较（t() 表迁移回归基准）。"""
        self._set_lang("en")
        self.assertTrue(is_en())
        for key, expected in GOLDEN_EN.items():
            self.assertEqual(t(key), expected, key)
        for key, kw, expected in GOLDEN_EN_FMT:
            self.assertEqual(t(key, **kw), expected, key)

    def test_zh_golden_items(self):
        self._set_lang(None)
        self.assertFalse(is_en())
        for key, expected in GOLDEN_ZH.items():
            self.assertEqual(t(key), expected, key)

    def test_report_en_fragments(self):
        """en 报告（md/html/json）关键片段逐段比较。"""
        self._set_lang("en")
        report = {"findings": [{
            "title": "t1", "vuln_type": "PITAX", "file_path": "a.py",
            "line_start": 1, "line_end": 2, "code_snippet": "bad()",
            "severity": "high", "confidence": 0.9, "evidence": "ev",
            "attack_path": "ap", "remediation": "fx",
        }], "refuted_on_intended": [], "conclusion": "one issue"}
        out = run_report(report, files_total=2, usage={"billing_complete": True})
        md, html, js = out["md"], out["html"], out["json"]
        self.assertIn("Vulnerability Scan Report", md)
        self.assertIn("Conclusion", md)
        self.assertIn("At a glance", md)
        self.assertIn("Glossary (for first-time readers)", md)
        self.assertIn("Attack path", md)
        self.assertIn("CodeRisk Arcanum — Scan Report", html)
        self.assertIn("Audit trail", html)
        self.assertIn("Generated locally by CodeRisk Arcanum", html)
        self.assertIn("one issue", js)

    def test_report_zh_fragments(self):
        self._set_lang(None)
        report = {"findings": [], "refuted_on_intended": [],
                  "conclusion": "无发现"}
        out = run_report(report, files_total=1)
        md = out["md"]
        self.assertIn("漏洞扫描报告", md)
        self.assertIn("整体结论", md)
        self.assertIn("未发现已知漏洞。", md)

    def test_en_deterministic_text_zero_cjk(self):
        """en 模式确定性文案零 CJK（固定 ASCII 输入；模型输出不在此层——边界已知）。"""
        self._set_lang("en")
        report = {"findings": [], "refuted_on_intended": [],
                  "conclusion": "clean run"}
        out = run_report(report, files_total=3,
                         quarantine_stats={"files_total": 3, "files_changed": 1,
                                           "chars_removed": 2,
                                           "patterns_neutralized": 1,
                                           "changed_files": ["x.py"]})
        md, html = out["md"], out["html"]
        for name, text in (("md", md), ("html", html)):
            cjk = [ch for ch in text
                   if "一" <= ch <= "鿿" or "㐀" <= ch <= "䶿"]
            self.assertEqual(cjk, [], f"{name} contains CJK: {cjk[:10]}")


if __name__ == "__main__":
    unittest.main()
