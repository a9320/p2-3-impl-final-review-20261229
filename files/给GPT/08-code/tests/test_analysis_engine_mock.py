"""P2-3 引擎 Mock 流水线测试（H1–H4、H8、H9 内嵌负控对照；M-1 九模型对照 M15 golden）。

覆盖：
- TestRealMockPipeline：真 pipeline（Agent0→quarantine→Scout→Verify 逐条→Deepen
  →Arbiter→Report）；禁 _dry_；Agent0/Report 真实执行轨迹（journal 事件）；
- TestF3Mapping：三情形（timeout/response_lost/unconfirmed）跨层映射（账本/
  Journal 原始事件/报告）；不自动重发（H2；双口径说明见证 docstring 与回执）；
- TestCapacity：H3 四调用点 + 入口 fail-fast；
- TestUnknownBilling：H4 UNKNOWN 不聚合为零/免费；
- TestAgentsAndDegrade：H8 降级语义；
- TestSchemaModels：M-1 八模型手写校验对照 M15 golden（AgentHandoff 不搬，仅基线记录）。

H2 双口径说明（GPT建议64）：
- RecoveryView = **进程中断恢复**口径（requested 无 settled 才进 unknown_model_calls）；
- 原始 Journal 事件 = **业务调用结果 UNKNOWN** 口径（model_call_settled 携带
  status="UNKNOWN" + billing_state="possibly_billed"，按 operation_id 关联 requested）。
H2 验收按**原始 Journal 事件口径**断言（不依赖 RecoveryView）；不改
adapters/analysis_journal.py。
"""
from __future__ import annotations

import inspect
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from adapters.analysis_journal import AnalysisRunJournal
from adapters.model_gateway import FaultType, MockModelGateway
from agent.analysis.agents import ValidationFailure
from agent.analysis.agents.arbiter import (
    FinalReportFindingSpec, FinalReportRefutedSpec, FinalReportSpec,
    validate_final_report,
)
from agent.analysis.agents.deepen import AttackChainSpec, validate_attack_chain
from agent.analysis.agents.scout import (
    HypothesisSetSpec, VulnHypothesisSpec, validate_hypothesis_set,
)
from agent.analysis.agents.verify import (
    VerificationResultSpec, VerificationSetSpec, validate_verification_result,
)
from agent.analysis.contracts import (
    MODEL_CALL_UNKNOWN, AnalysisRequest, ConfigSnapshot, ModelCallRequest,
    ModelResponse, TaskInput,
)
from agent.analysis.engine import CodeRiskGraphEngine
from agent.analysis.ports import BudgetSnapshot, ModelCallUnknownError

# ── 测试辅助：确定性 Mock 网关（实现 ModelGatewayPort 协议；按 stage 队列响应）──


class ScriptedMockGateway:
    """确定性 Mock 模型网关：同输入同输出；按 stage 返回预设 JSON 响应。

    （真 MockModel 语义：无网络、无真实模型；三身份 request_id/attempt/
    operation_id 全记录；用于跑通 schema 有效路径。）
    """

    def __init__(self, responses_by_stage: dict[str, list[str]] | None = None,
                 *, max_model_calls_per_run: int = 64):
        self._resp = {k: list(v) for k, v in (responses_by_stage or {}).items()}
        self._max = max_model_calls_per_run
        self.calls: list[ModelCallRequest] = []
        self.call_count = 0
        self._cancelled: set[str] = set()

    def remaining_budget(self) -> BudgetSnapshot:
        return BudgetSnapshot(remaining=1e9, limit=1e9)

    def cancel(self, request_id: str) -> None:
        self._cancelled.add(request_id)

    def complete(self, call: ModelCallRequest) -> ModelResponse:
        if self.call_count >= self._max:
            raise RuntimeError("model call quota exhausted")
        self.call_count += 1
        self.calls.append(call)
        queue = self._resp.get(call.stage) or []
        if call.attempt <= len(queue):
            content = queue[call.attempt - 1]
        elif queue:
            content = queue[-1]
        else:
            content = json.dumps({"mock": True, "stage": call.stage})
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError:
            parsed = None
        return ModelResponse(
            request_id=call.request_id, attempt=call.attempt,
            operation_id=call.operation_id, content=content, parsed=parsed,
            usage={}, model_id=call.model or "scripted-mock",
        )


def _scout_payload(n: int = 2) -> str:
    hyps = []
    for i in range(1, n + 1):
        hyps.append({
            "title": f"t{i}", "vuln_type": "PITAX",
            "file_path": "a.py", "line_start": i, "line_end": i,
            "code_snippet": f"bad_{i}", "attack_path": f"path_{i}",
            "confidence": "high", "suggested_verification": "pitax_scan",
        })
    return json.dumps({"hypotheses": hyps, "coverage_notes": "full scan"})


def _verify_payload(hyp_id: str, title: str, verdict: str = "CONFIRMED") -> str:
    return json.dumps({
        "hypothesis_id": hyp_id, "hypothesis_title": title,
        "verdict": verdict, "confidence": 0.9, "evidence": f"ev-{hyp_id}",
        "verification_method": "pitax_scan",
    })


def _deepen_payload() -> str:
    return json.dumps({
        "title": "chain", "preconditions": ["p1"], "lateral_moves": [],
        "impact": "impact-x", "remediation": "fix-x",
    })


def _arbiter_payload() -> str:
    return json.dumps({
        "findings": [{
            "title": "t1", "vuln_type": "PITAX", "file_path": "a.py",
            "line_start": 1, "line_end": 1, "code_snippet": "bad_1",
            "severity": "high", "confidence": 0.9, "evidence": "ev-H1",
            "attack_path": "impact-x", "remediation": "fix-x",
        }],
        "refuted_on_intended": [],
        "conclusion": "one confirmed",
    })


def _happy_gateway(n_hyps: int = 2) -> ScriptedMockGateway:
    verifies = [_verify_payload(f"H{i}", f"t{i}") for i in range(1, n_hyps + 1)]
    return ScriptedMockGateway({
        "scout": [_scout_payload(n_hyps)],
        "verify": verifies,
        "deepen": [_deepen_payload() for _ in range(n_hyps)],
        "arbiter": [_arbiter_payload()],
    })


def _config(**kw) -> ConfigSnapshot:
    base = dict(max_model_calls_per_run=64, lang="zh",
                stage_models={"scout": "m", "verify": "m",
                              "deepen": "m", "arbiter": "m"})
    base.update(kw)
    return ConfigSnapshot(**base)


def _request(files: dict[str, str], config: ConfigSnapshot) -> AnalysisRequest:
    return AnalysisRequest(
        task_id="t1", run_id="r1",
        task_input=TaskInput(files=files),
        config_snapshot=config,
    )


_FILES = {"a.py": "print('hi')\n", "b.py": "x = 1\n"}


# ── H1：真 pipeline ───────────────────────────────────────────────────


class TestRealMockPipeline(unittest.TestCase):
    """H1/A4：MockModel 完整 pipeline；Agent0/Report 真实轨迹；禁 _dry_。"""

    def _run(self, gateway=None):
        gw = gateway or _happy_gateway()
        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-h1")
            engine = CodeRiskGraphEngine(gateway=gw, journal=journal)
            result = engine.run(_request(dict(_FILES), config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        return gw, result, events

    def test_full_pipeline_no_dry_shortcut(self):
        """全 pipeline 走完 7 阶段；实现源码无 _dry_ 捷径（NC-A4 对照）。"""
        gw, result, events = self._run()
        stages = [d.stage for d in result.stage_details]
        self.assertEqual(
            stages, ["agent0", "quarantine", "scout", "verify", "deepen",
                     "arbiter", "report"])
        self.assertEqual(result.status, "ok")
        # 禁 _dry_scout/_dry_verify：实现模块源码不得含 _dry_ 标识
        import agent.analysis.graph.pipeline as pl
        import agent.analysis.agents.scout as sc
        import agent.analysis.agents.verify as vf
        for mod in (pl, sc, vf):
            self.assertNotIn("_dry_", inspect.getsource(mod))
        # 逐条验证：2 假设 → 2 次独立 verify 调用（M16-3 禁合并）
        verify_calls = [c for c in gw.calls if c.stage == "verify"]
        self.assertEqual(len(verify_calls), 2)
        self.assertEqual([c.request_id for c in verify_calls],
                         ["r1:verify:H1", "r1:verify:H2"])

    def test_agent0_report_real_trace(self):
        """Agent0/Report 真实执行轨迹（journal 事件 + tool_call 记录）。"""
        gw, result, events = self._run()
        etypes = [e["event"] for e in events]
        # Agent0 真实轨迹：tool_call_started/completed
        self.assertIn("tool_call_started", etypes)
        self.assertIn("tool_call_completed", etypes)
        tc = [e for e in events if e["event"] == "tool_call_started"]
        self.assertEqual(tc[0]["tool"], "pitax_scan")
        self.assertEqual(tc[0]["stage"], "agent0")
        # 全链路 journal 事件（run/stage/model/artifact/persisted）
        for ev in ("run_started", "stage_started", "stage_completed",
                   "model_call_requested", "model_call_settled",
                   "stage_artifact_written", "run_finished", "run_persisted"):
            self.assertIn(ev, etypes, ev)
        # Report 真实产物：三件（json/md/html）
        kinds = sorted(r["kind"] for r in result.reports)
        self.assertEqual(kinds, ["html", "json", "md"])
        self.assertIn("漏洞扫描报告",
                      next(r["content"] for r in result.reports if r["kind"] == "md"))
        # agent0_findings/tool_calls 非伪造：tool_calls 带 result_sha256
        self.assertEqual(len(result.tool_calls), 1)
        self.assertTrue(result.tool_calls[0]["result_sha256"])

    def test_prompt_assembly_uses_quarantine(self):
        """prompt 副本仅出自 quarantine 渲染（H6；NC-H6b 对照）。"""
        gw, result, events = self._run()
        self.assertGreaterEqual(result.quarantine_stats.get("files_total", 0), 2)
        # scout 调用的 user prompt 必须含 UNTRUSTED_DATA 块（quarantine 渲染产物）
        scout_call = next(c for c in gw.calls if c.stage == "scout")
        user_msg = scout_call.messages[1]["content"]
        self.assertIn("<<<UNTRUSTED_DATA", user_msg)
        self.assertIn("UNTRUSTED_DATA>>>", user_msg)

    def test_analysis_result_business_keys(self):
        """AnalysisResult 业务键名齐全（R3 §4.2）。"""
        _, result, _ = self._run()
        self.assertEqual(len(result.hypothesis_set.get("hypotheses")), 2)
        self.assertEqual(len(result.verifications), 2)
        self.assertEqual(len(result.attack_chains), 2)
        self.assertTrue(result.final_report.get("conclusion"))
        self.assertTrue(result.input_hash)


# ── H2：F3 三情形映射 ─────────────────────────────────────────────────


class TestF3Mapping(unittest.TestCase):
    """H2/F3：timeout / response_lost / 无法确认执行状态 → model_call_unknown。

    三层断言：① 账本 UNKNOWN+possibly_billed；② Journal 原始事件
    model_call_settled(data.status=="UNKNOWN") 按 operation_id 关联 requested；
    ③ 报告 degraded_reason=="model_call_unknown"（不落 other/tool_fail/FAILED）；
    ④ 不自动重发（同 operation_id 无第二次 requested）。
    """

    def _run_with_fault(self, fault: str | None = None, *,
                        unknown_raiser=None, verify_only=True):
        gw = MockModelGateway(max_model_calls_per_run=16)
        config = _config()
        if fault:
            gw.inject_fault("verify", fault)
        if verify_only:
            # 只留 1 条假设，聚焦 verify 的 UNKNOWN 映射
            scripted = _happy_gateway(1)
            gw_responses = scripted
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-f3")
            engine = CodeRiskGraphEngine(
                gateway=(unknown_raiser or gw), journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        return gw, result, events

    def _assert_unknown_mapping(self, gw, result, events, operation_id):
        # ① 账本（Mock 网关 ledger 行 / 路由网关 ledger_dict 归一）
        if hasattr(gw, "ledger_dict"):
            rows = list(gw.ledger_dict())
        else:
            rows = [e.to_dict() for e in gw.ledger]
        unknown_rows = [r for r in rows if r.get("status") == "UNKNOWN"]
        self.assertTrue(unknown_rows, "ledger has no UNKNOWN row")
        self.assertTrue(all(r.get("billing_state") == "possibly_billed"
                            for r in unknown_rows))
        # ② Journal 原始事件（业务 UNKNOWN 口径；不依赖 RecoveryView）
        settled = [e for e in events
                   if e["event"] == "model_call_settled"
                   and e.get("operation_id") == operation_id]
        self.assertTrue(settled, "no settled event for operation_id")
        self.assertEqual(settled[0].get("status"), "UNKNOWN")
        self.assertEqual(settled[0].get("billing_state"), "possibly_billed")
        requested = [e for e in events
                     if e["event"] == "model_call_requested"
                     and e.get("operation_id") == operation_id]
        self.assertEqual(len(requested), 1, "auto-resend detected")
        # ③ 报告
        vrec = [v for v in result.verifications
                if v.get("degraded_reason") == MODEL_CALL_UNKNOWN]
        self.assertTrue(vrec, "no verification with model_call_unknown")
        self.assertTrue(all(v.get("degraded") for v in vrec))
        self.assertNotIn("other", {v.get("degraded_reason") for v in result.verifications})
        self.assertNotIn("tool-fail", {v.get("degraded_reason") for v in vrec})
        self.assertNotIn("FAILED", {v.get("degraded_reason") for v in result.verifications})
        report_json = next(r["content"] for r in result.reports if r["kind"] == "json")
        self.assertIn(MODEL_CALL_UNKNOWN, report_json)

    def test_timeout_maps_model_call_unknown(self):
        """发送后超时（FaultType.TIMEOUT）→ model_call_unknown。"""
        gw = MockModelGateway(max_model_calls_per_run=16)
        gw.inject_fault("verify", FaultType.TIMEOUT)
        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-f3-timeout")
            # scout/deepen/arbiter 用脚本响应；verify 走 Mock 网关故障 →
            # 混合网关：stage 路由
            class _Routed:
                def __init__(self, mock_gw, scripted):
                    self.mock_gw, self.scripted = mock_gw, scripted
                    self.ledger = mock_gw.ledger

                def complete(self, call):
                    if call.stage == "verify":
                        return self.mock_gw.complete(call)
                    return self.scripted.complete(call)

                def cancel(self, rid):
                    self.mock_gw.cancel(rid)

                def remaining_budget(self):
                    return self.mock_gw.remaining_budget()

                def ledger_dict(self):
                    rows = self.mock_gw.ledger_dict()
                    rows += [{"status": "SUCCEEDED", "cost": 0.0}
                             for _ in self.scripted.calls]
                    return rows

            routed = _Routed(gw, _happy_gateway(1))
            engine = CodeRiskGraphEngine(gateway=routed, journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        self._assert_unknown_mapping(gw, result, events,
                                     "r1:verify:H1:a1")

    def test_response_lost_maps_model_call_unknown(self):
        """响应丢失（FaultType.RESPONSE_LOST）→ model_call_unknown。"""
        gw = MockModelGateway(max_model_calls_per_run=16)
        gw.inject_fault("verify", FaultType.RESPONSE_LOST)
        config = _config()

        class _Routed:
            def __init__(self, mock_gw, scripted):
                self.mock_gw, self.scripted = mock_gw, scripted
                self.ledger = mock_gw.ledger

            def complete(self, call):
                if call.stage == "verify":
                    return self.mock_gw.complete(call)
                return self.scripted.complete(call)

            def cancel(self, rid):
                self.mock_gw.cancel(rid)

            def remaining_budget(self):
                return self.mock_gw.remaining_budget()

            def ledger_dict(self):
                return self.mock_gw.ledger_dict()

        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-f3-lost")
            routed = _Routed(gw, _happy_gateway(1))
            engine = CodeRiskGraphEngine(gateway=routed, journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        self._assert_unknown_mapping(gw, result, events,
                                     "r1:verify:H1:a1")

    def test_unconfirmed_maps_model_call_unknown(self):
        """无法确认执行状态（网关直接抛 ModelCallUnknownError）→ model_call_unknown。"""

        class _Unconfirmed:
            def __init__(self):
                self.raised = 0

            def complete(self, call):
                self.raised += 1
                raise ModelCallUnknownError(
                    call.request_id, call.attempt, call.operation_id)

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

            def ledger_dict(self):
                return [{"status": "UNKNOWN", "billing_state": "possibly_billed",
                         "cost": 0.0}] * self.raised

        gw_inner = _Unconfirmed()
        scripted = _happy_gateway(1)

        class _Routed:
            def __init__(self):
                self.ledger = []

            def complete(self, call):
                if call.stage == "verify":
                    return gw_inner.complete(call)
                return scripted.complete(call)

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

            def ledger_dict(self):
                return gw_inner.ledger_dict()

        routed = _Routed()
        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-f3-unconfirmed")
            engine = CodeRiskGraphEngine(gateway=routed, journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        self._assert_unknown_mapping(routed, result, events,
                                     "r1:verify:H1:a1")

    def test_unknown_no_auto_resend_same_operation_id(self):
        """UNKNOWN 后不自动重发：同 operation_id 的 requested 恰好 1 次。"""
        gw = MockModelGateway(max_model_calls_per_run=16)
        gw.inject_fault("verify", FaultType.TIMEOUT)
        config = _config()
        scripted = _happy_gateway(1)

        class _Routed:
            ledger = []

            def complete(self, call):
                if call.stage == "verify":
                    return gw.complete(call)
                return scripted.complete(call)

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

            def ledger_dict(self):
                return gw.ledger_dict()

        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-f3-noresend")
            engine = CodeRiskGraphEngine(gateway=_Routed(), journal=journal)
            engine.run(_request({"a.py": "print(1)\n"}, config))
            events = [json.loads(line) for line in
                      journal.path.read_text(encoding="utf-8").splitlines() if line.strip()]
            journal.close()
        reqs = [e for e in events
                if e["event"] == "model_call_requested"
                and e.get("operation_id") == "r1:verify:H1:a1"]
        self.assertEqual(len(reqs), 1)


# ── H3：容量校验 ──────────────────────────────────────────────────────


class TestCapacity(unittest.TestCase):
    """H3/S-1：四调用点各显式调用 model_call_capacity + 入口 fail-fast。"""

    def test_each_call_path_checks_capacity(self):
        """scout/verify/deepen/arbiter 每次 gateway.complete 前都有容量校验。"""
        gw = _happy_gateway(2)
        config = _config()
        calls = {"n": 0}

        real = ConfigSnapshot.model_call_capacity

        def counting(self):
            calls["n"] += 1
            return real(self)

        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-h3")
            engine = CodeRiskGraphEngine(gateway=gw, journal=journal)
            with mock.patch.object(ConfigSnapshot, "model_call_capacity",
                                   counting):
                engine.run(_request(dict(_FILES), config))
            journal.close()
        # 入口 1 + 每次 gateway.complete 前各 1（S-1：4 调用点逐次校验）：
        # 校验次数 == complete 次数 + 1（入口 fail-fast）——绕过任一调用点即不等
        self.assertEqual(calls["n"], gw.call_count + 1,
                         "capacity 校验次数必须 = 入口 1 + 每次 complete 前 1")
        # 四条路径各自至少一次（scout/verify/deepen/arbiter 都实际跑过）
        stages = {c.stage for c in gw.calls}
        self.assertEqual(stages, {"scout", "verify", "deepen", "arbiter"})

    def test_each_call_path_capacity_call_sites(self):
        """源码可定位 4+1 个容量校验调用点（S-1）。"""
        import agent.analysis.agents.scout as sc
        import agent.analysis.agents.verify as vf
        import agent.analysis.agents.deepen as dp
        import agent.analysis.agents.arbiter as ab
        import agent.analysis.engine as en
        for mod in (sc, vf, dp, ab, en):
            src = inspect.getsource(mod)
            self.assertIn("model_call_capacity()", src,
                          f"{mod.__name__} missing capacity check")

    def test_sentinel_zero_rejected(self):
        """sentinel 0/未配置容量 → 引擎入口拒绝（fail-closed）。"""
        gw = _happy_gateway()
        config = ConfigSnapshot(max_model_calls_per_run=0)
        engine = CodeRiskGraphEngine(gateway=gw)
        req = _request({"a.py": "x"}, config)
        with self.assertRaises(Exception) as cm:
            engine.run(req)
        self.assertIn("model_call_capacity", str(cm.exception))
        self.assertEqual(gw.call_count, 0)


# ── H4：UNKNOWN 费用口径 ─────────────────────────────────────────────


class TestUnknownBilling(unittest.TestCase):
    """H4：UNKNOWN 不聚合为零/免费；possibly_billed 保留。"""

    def test_unknown_not_aggregated_zero(self):
        gw = MockModelGateway(max_model_calls_per_run=16)
        gw.inject_fault("verify", FaultType.TIMEOUT)
        config = _config()
        scripted = _happy_gateway(1)

        class _Routed:
            ledger = []

            def complete(self, call):
                if call.stage == "verify":
                    return gw.complete(call)
                return scripted.complete(call)

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

            def ledger_dict(self):
                return gw.ledger_dict()

        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-h4")
            engine = CodeRiskGraphEngine(gateway=_Routed(), journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            journal.close()
        usage = result.usage
        self.assertGreaterEqual(usage["possibly_billed_unknown"], 1)
        self.assertFalse(usage["billing_complete"],
                         "UNKNOWN 必须保持 billing_complete=False")
        # cost=0.0 不得被解读为免费：known_cost 不含 UNKNOWN 行
        self.assertNotEqual(usage.get("unknown_attempts"), 0)
        report_json = next(r["content"] for r in result.reports if r["kind"] == "json")
        self.assertIn("possibly_billed", report_json)


# ── H8：四 Agent + 降级语义 ──────────────────────────────────────────


class TestAgentsAndDegrade(unittest.TestCase):
    """H8：节点降级语义保留（Scout/Verify/Deepen/Arbiter）。"""

    def test_scout_degrade_rule_baseline(self):
        """Scout 调用失败 → 规则基线假设（dry.coverage_notes）。"""
        class _Fail:
            def complete(self, call):
                raise ConnectionError("port unavailable")

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

        config = _config()
        # U+200B 不可见字符触发 PIT-E-23 确定性命中 → 基线假设 1 条
        files = {"a.py": "print(1)\n\u200b\n"}
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-deg-scout")
            engine = CodeRiskGraphEngine(gateway=_Fail(), journal=journal)
            result = engine.run(_request(files, config))
            journal.close()
        self.assertIn("dry-run", result.hypothesis_set.get("coverage_notes", ""))
        self.assertEqual(len(result.hypothesis_set.get("hypotheses")), 1)

    def test_verify_degrade_rule_confirm(self):
        """Verify 解析再败 → 规则证实 + degraded=True + verify_degraded。"""
        class _BadJson:
            """scout/deepen/arbiter 正常；verify 恒返回不可解析输出。"""

            def __init__(self):
                self.scripted = _happy_gateway(1)

            def complete(self, call):
                if call.stage == "verify":
                    return ModelResponse(
                        request_id=call.request_id, attempt=call.attempt,
                        operation_id=call.operation_id,
                        content="NOT_VALID_JSON{{{", parsed=None)
                return self.scripted.complete(call)

            def cancel(self, rid):
                pass

            def remaining_budget(self):
                return BudgetSnapshot()

        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-deg-verify")
            engine = CodeRiskGraphEngine(gateway=_BadJson(), journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            journal.close()
        self.assertTrue(result.verify_degraded)
        self.assertTrue(all(v.get("degraded") for v in result.verifications))
        self.assertEqual(result.verifications[0]["verdict"], "CONFIRMED")
        self.assertEqual(result.verifications[0]["verification_method"],
                         "pitax_scan(deterministic)")

    def test_deepen_failures_placeholder_chain(self):
        """Deepen 失败 → 占位链 + deepen_failures。"""
        gw = ScriptedMockGateway({
            "scout": [_scout_payload(1)],
            "verify": [_verify_payload("H1", "t1")],
            "deepen": ["NOT_JSON{{{"],
            "arbiter": [_arbiter_payload()],
        })
        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-deg-deepen")
            engine = CodeRiskGraphEngine(gateway=gw, journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            journal.close()
        self.assertEqual(len(result.deepen_failures), 1)
        self.assertEqual(result.deepen_failures[0]["reason"], "parse")
        self.assertEqual(len(result.attack_chains), 1)
        self.assertIn("确定性降级占位", result.attack_chains[0]["preconditions"][0])

    def test_arbiter_fallback_deterministic(self):
        """Arbiter 全败 → 确定性兜底（fallback.conclusion + refuted 透传）。"""
        gw = ScriptedMockGateway({
            "scout": [_scout_payload(1)],
            "verify": [json.dumps({
                "hypothesis_id": "H1", "hypothesis_title": "t1",
                "verdict": "REFUTED", "confidence": 0.8,
                "evidence": "no hit", "verification_method": "pitax_scan",
            })],
            "deepen": [],
            "arbiter": ["NOT_JSON{{{", "STILL_BAD"],
        })
        config = _config()
        with tempfile.TemporaryDirectory() as td:
            journal = AnalysisRunJournal(td, "run-deg-arbiter")
            engine = CodeRiskGraphEngine(gateway=gw, journal=journal)
            result = engine.run(_request({"a.py": "print(1)\n"}, config))
            journal.close()
        fr = result.final_report
        self.assertIn("确定性兜底定稿", fr["conclusion"])
        self.assertEqual(len(fr["refuted_on_intended"]), 1)
        self.assertEqual(fr["refuted_on_intended"][0]["reason"], "no hit")

    def test_severity_floor_preserved(self):
        """severity_floor：LLM 降级被打回规则级别（report.apply_severity_floor）。"""
        from agent.analysis.agents.report import apply_severity_floor
        report = {"findings": [{"title": "t", "vuln_type": "PIT-E-23",
                                "file_path": "a.py", "severity": "low"}]}
        n = apply_severity_floor(
            report, [{"file": "a.py", "type": "PIT-E-23", "severity": "high"}])
        self.assertEqual(n, 1)
        self.assertEqual(report["findings"][0]["severity"], "high")


# ── M-1：Schema 模型手写校验 vs M15 golden ────────────────────────────

_GOLDEN_PATH = (Path(__file__).resolve().parents[1] / "reports" /
                "m15-schema-equivalence" / "golden_samples.jsonl")


def _load_golden(model: str) -> list[dict]:
    if not _GOLDEN_PATH.exists():
        return []
    out = []
    with open(_GOLDEN_PATH, encoding="utf-8") as fh:
        for line in fh:
            rec = json.loads(line)
            if rec.get("model") == model:
                out.append(rec)
    return out


class TestSchemaModels(unittest.TestCase):
    """M-1：八模型手写校验对照 M15 golden（不 import 证据目录；golden 作对照输入）。

    AgentHandoff 不搬（仅 M15 基线记录；12 条 golden 样例不参与产品对照）。
    """

    def _check(self, spec, model_name: str):
        samples = _load_golden(model_name)
        self.assertTrue(samples, f"no golden for {model_name}")
        for rec in samples:
            try:
                from agent.analysis.agents import validate_spec
                out = validate_spec(spec, rec["input"])
                accepted = True
            except ValidationFailure:
                out, accepted = None, False
            self.assertEqual(
                accepted, rec["accept"],
                f"{rec['sample_id']}: accept={accepted} expected={rec['accept']}")
            if accepted and rec.get("dump_python") is not None:
                self.assertEqual(out, rec["dump_python"], rec["sample_id"])
                self.assertEqual(list(out.keys()),
                                 list(rec["dump_python"].keys()),
                                 f"{rec['sample_id']}: key order")

    def test_vuln_hypothesis_validate(self):
        self._check(VulnHypothesisSpec, "VulnHypothesis")

    def test_hypothesis_set_nested(self):
        self._check(HypothesisSetSpec, "HypothesisSet")

    def test_verification_result_bounds_and_bool_lax(self):
        self._check(VerificationResultSpec, "VerificationResult")

    def test_verification_set(self):
        self._check(VerificationSetSpec, "VerificationSet")

    def test_attack_chain(self):
        self._check(AttackChainSpec, "AttackChain")

    def test_final_report_finding_conf_coerce(self):
        self._check(FinalReportFindingSpec, "FinalReportFinding")

    def test_final_report_refuted_conf_coerce(self):
        self._check(FinalReportRefutedSpec, "FinalReportRefuted")

    def test_final_report_none_to_empty(self):
        self._check(FinalReportSpec, "FinalReport")

    def test_agenthandoff_not_migrated(self):
        """AgentHandoff 不搬（仅基线记录）——产品侧无对应校验器（标注）。"""
        import agent.analysis.agents.scout as sc
        import agent.analysis.agents.verify as vf
        import agent.analysis.agents.deepen as dp
        import agent.analysis.agents.arbiter as ab
        for mod in (sc, vf, dp, ab):
            self.assertNotIn("AgentHandoff", inspect.getsource(mod))

    def test_bool_lax_semantics_spot(self):
        """bool lax 32 接受 19 拒关键点（M15 patch1 语义）。"""
        from agent.analysis.agents import _coerce_bool
        for ok in (True, False, 0, 1, 0.0, 1.0, "1", "0", "true", "False",
                   "YES", "no", "On", "off", "Y", "n", "T", "f"):
            _coerce_bool(ok, ["x"])  # 不抛
        for bad in ("yes ", " maybe ", -1, 2, 2.0, -1.0, 0.5, None, [], {}):
            with self.assertRaises(ValidationFailure):
                _coerce_bool(bad, ["x"])


if __name__ == "__main__":
    unittest.main()
