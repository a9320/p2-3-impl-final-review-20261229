"""agents 包 — 四 Agent + Agent0/Report 模块导出；九模型手写校验共享支撑（M-1）。

【P2-3 M-1】九个手写 Schema 模型（stdlib dataclass/Field 规格表 + 手写校验）
落点按实施计划修订 1 §①.3：
  VulnHypothesis / HypothesisSet        → agents/scout.py
  VerificationResult / VerificationSet  → agents/verify.py
  AttackChain                           → agents/deepen.py
  FinalReportFinding / FinalReportRefuted / FinalReport → agents/arbiter.py
  AgentHandoff                          → 不搬（仅 M15 基线记录）

本模块只放**跨模型共享**的标量强制器与 Field 规格表校验引擎（移植自 M15
`handwritten_validator.py` 的语义实现：_coerce_str/int/float/bool、
coerce_confidence_number、none_to_empty_list；产品代码不 import 证据目录
`reports/m15-schema-equivalence/**`）。行为对照以 M15 `golden_samples.jsonl`
为仲裁输入（测试层执行，见 tests/test_analysis_engine_mock.py::TestSchemaModels）。

语义要点（M15 semantic_boundaries.md 实测口径）：
- lax 标量：str→int 可 / float 小数→int 拒(int_from_float) / bool→int 可 /
  int→str 拒(string_type)；bool lax 32 接受 19 拒（大小写不敏感、不 strip）；
- None ≠ 缺失：default_factory 字段显式 None → 拒（不回落默认）；
- extra=ignore：未知键不进 dump；
- dump 键序 = 字段定义序；round-trip 保持。
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "ValidationFailure",
    "coerce_confidence_number",
    "none_to_empty_list",
    "Field",
    "validate_spec",
    "model_dump_json",
    "StageContext",
    "invoke_model",
]


# ── 阶段上下文 + 带 journal 的模型调用（四 Agent 共用）────────────────


@runtime_checkable
class _JournalPort(Protocol):
    def append(self, event: str, data: dict[str, Any]) -> None: ...


@dataclass
class StageContext:
    """阶段共用上下文（run_id / 配量快照 / journal 端口注入）。"""
    run_id: str = ""
    config: Any = None            # contracts.ConfigSnapshot（避免循环 import 不写死类型）
    journal: Any = None           # RunJournalPort | None

    def request_id(self, stage: str, local: str) -> str:
        return f"{self.run_id}:{stage}:{local}"

    @staticmethod
    def operation_id(request_id: str, attempt: int) -> str:
        return f"{request_id}:a{attempt}"


def invoke_model(ctx: StageContext, gateway, call) -> Any:
    """带 journal write-ahead 的模型调用（F5/M5：requested fsync 先于端口调用）。

    - `model_call_requested` → gateway.complete(call) → `model_call_settled`；
    - UNKNOWN（ModelCallUnknownError）：settled 记
      ``status="UNKNOWN"``、``billing_state="possibly_billed"``、``cost=0.0``
      （H4：cost=0 不得解读为免费）后**原样抛出**（不自动重发）；
    - 其他异常：settled 记 ``status="FAILED"`` 后原样抛出。
    容量校验不在本函数内——由各调用点在调用本函数前显式执行（H3/S-1）。
    """
    from agent.analysis.ports import ModelCallUnknownError

    journal = ctx.journal
    base = {
        "request_id": call.request_id,
        "attempt": call.attempt,
        "operation_id": call.operation_id,
        "stage": call.stage,
    }
    if journal is not None:
        journal.append("model_call_requested", dict(base))
    try:
        response = gateway.complete(call)
    except ModelCallUnknownError:
        if journal is not None:
            journal.append("model_call_settled", {
                **base, "status": "UNKNOWN",
                "billing_state": "possibly_billed", "cost": 0.0,
            })
        raise
    except Exception:
        if journal is not None:
            journal.append("model_call_settled", {
                **base, "status": "FAILED",
                "billing_state": "", "cost": 0.0,
            })
        raise
    if journal is not None:
        journal.append("model_call_settled", {
            **base, "status": "SUCCEEDED",
            "billing_state": "", "cost": 0.0,
        })
    return response


# ── 错误对象（对齐 pydantic ValidationError.errors() 形状）─────────────
# type 取值按 golden_samples 实测：missing / model_type / string_type /
# int_type / int_from_float / int_parsing / float_parsing / bool_parsing /
# float_type / list_type / dict_type / literal_error /
# greater_than_equal / less_than_equal


class ValidationFailure(Exception):
    """手写校验失败；errors 形状对齐 pydantic ValidationError.errors()。"""

    def __init__(self, errors: list[dict]):
        self.errors = errors
        super().__init__(f"{len(errors)} validation error(s)")


def _err(loc, type_, msg) -> dict:
    return {"loc": list(loc), "type": type_, "msg": msg}


def _prefix_errors(e: ValidationFailure, prefix: list) -> ValidationFailure:
    """把嵌套模型错误的 loc 前缀上父级路径（对齐 pydantic）。"""
    return ValidationFailure(
        [dict(err, loc=list(prefix) + list(err.get("loc", []))) for err in e.errors]
    )


# ── lax 标量强制（M15 实测口径）──────────────────────────────────────


def _coerce_str(v, loc):
    if isinstance(v, str):
        return v
    # int/float/bool → str：pydantic v2 lax 实测拒绝
    raise ValidationFailure([_err(loc, "string_type",
                                  "Input should be a valid string")])


def _coerce_int(v, loc):
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        if v.is_integer() and math.isfinite(v):
            return int(v)
        raise ValidationFailure([_err(
            loc, "int_from_float",
            "Input should be a valid integer, got a number with a fractional part")])
    if isinstance(v, str):
        s = v.strip()
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                raise ValidationFailure([_err(
                    loc, "int_parsing",
                    "Input should be a valid integer, unable to parse string as an integer")])
            if f.is_integer() and math.isfinite(f):
                return int(f)
            raise ValidationFailure([_err(
                loc, "int_from_float",
                "Input should be a valid integer, got a number with a fractional part")])
    raise ValidationFailure([_err(loc, "int_type",
                                  "Input should be a valid integer")])


def _coerce_float(v, loc):
    if isinstance(v, bool):
        return 1.0 if v else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        try:
            return float(v.strip())
        except ValueError:
            raise ValidationFailure([_err(
                loc, "float_parsing",
                "Input should be a valid number, unable to parse string as a number")])
    raise ValidationFailure([_err(loc, "float_type",
                                  "Input should be a valid number")])


def _coerce_bool(v, loc):
    """pydantic 2.13.5 bool lax（M15 patch1 实测口径）。

    接受：bool 原值；int 0/1；float 0.0/1.0；字符串（大小写不敏感、不 strip）：
    1/0/true/false/yes/no/on/off/y/n/t/f。
    拒绝：整数/整值浮点越界（-1/2/2.0/-1.0）与无法解析的串/空白串 → bool_parsing；
    非 0/1 浮点（0.5）、None、list、dict → bool_type。
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, int):  # bool 已在上面
        if v == 0:
            return False
        if v == 1:
            return True
        raise ValidationFailure([_err(loc, "bool_parsing",
                                      "Input should be a valid boolean, unable to interpret input")])
    if isinstance(v, float):
        if v == 0.0:
            return False
        if v == 1.0:
            return True
        if v.is_integer() and math.isfinite(v):
            raise ValidationFailure([_err(loc, "bool_parsing",
                                          "Input should be a valid boolean, unable to interpret input")])
        raise ValidationFailure([_err(loc, "bool_type",
                                      "Input should be a valid boolean")])
    if isinstance(v, str):
        s = v.lower()  # 大小写不敏感；不 strip（" yes " 拒）
        if s in ("1", "true", "yes", "on", "y", "t"):
            return True
        if s in ("0", "false", "no", "off", "n", "f"):
            return False
        raise ValidationFailure([_err(loc, "bool_parsing",
                                      "Input should be a valid boolean, unable to interpret input")])
    raise ValidationFailure([_err(loc, "bool_type",
                                  "Input should be a valid boolean")])


def _coerce_dict(v, loc):
    if isinstance(v, dict):
        return v
    raise ValidationFailure([_err(loc, "dict_type",
                                  "Input should be a valid dictionary")])


# ── 模型自身 before 校验器（照 M15/schemas.py 行为）───────────────────


def coerce_confidence_number(value: object) -> float:
    """FinalReportFinding/Refuted confidence before 校验器（D5）。

    bool→0.5；int/float→夹取 [0,1]；str→三档枚举或 float，失败→0.5。
    """
    try:
        if isinstance(value, bool):
            return 0.5
        if isinstance(value, (int, float)):
            return max(0.0, min(1.0, float(value)))
        s = str(value).strip().lower()
        tiers = {"high": 0.9, "medium": 0.6, "low": 0.3}
        if s in tiers:
            return tiers[s]
        return max(0.0, min(1.0, float(s)))
    except (TypeError, ValueError):
        return 0.5


def none_to_empty_list(v: object) -> object:
    """FinalReport findings/refuted_on_intended before 校验器：None→[]。"""
    return [] if v is None else v


# ── Field 规格表 ─────────────────────────────────────────────────────
# kind: "str"|"int"|"float"|"bool"|"dict"|"literal"|"model"|"list"
# req: True=必填；default / default_factory 二选一（无则必填）
# before: 进入类型校验前的强制器；optional: str|None → None 合法


class Field:
    __slots__ = ("name", "kind", "req", "default", "default_factory", "literal",
                 "spec", "item_kind", "item_spec", "ge", "le", "before", "optional")

    def __init__(self, name, kind, *, req=False, default=...,
                 default_factory=None, literal=None, spec=None,
                 item_kind=None, item_spec=None, ge=None, le=None,
                 before=None, optional=False):
        self.name = name
        self.kind = kind
        self.req = req
        self.default = default
        self.default_factory = default_factory
        self.literal = literal
        self.spec = spec            # 嵌套 model：ModelSpec
        self.item_kind = item_kind  # list 元素类型
        self.item_spec = item_spec  # list 元素 ModelSpec
        self.ge = ge
        self.le = le
        self.before = before
        self.optional = optional


class ModelSpec:
    __slots__ = ("name", "fields")

    def __init__(self, name, fields):
        self.name = name
        self.fields = fields


# ── 校验主流程（对齐 M15 handwritten_validator.validate_model 语义）────


def _validate_field(f: Field, raw, loc_base, errors: list[dict]):
    loc = loc_base + [f.name]
    if raw is ...:  # missing
        if f.req:
            errors.append(_err(loc, "missing", "Field required"))
            return ...
        if f.default_factory is not None:
            return f.default_factory()
        return f.default

    v = raw
    if f.before is not None:
        v = f.before(v)

    try:
        if f.kind == "str":
            if v is None and f.optional:
                return None
            return _coerce_str(v, loc)
        if f.kind == "int":
            return _coerce_int(v, loc)
        if f.kind == "float":
            return _coerce_float(v, loc)
        if f.kind == "bool":
            return _coerce_bool(v, loc)
        if f.kind == "dict":
            return _coerce_dict(v, loc)
        if f.kind == "literal":
            if not isinstance(v, str) or v not in f.literal:
                names = ", ".join(repr(x) for x in f.literal)
                errors.append(_err(loc, "literal_error",
                                   f"Input should be {names}"))
                return ...
            return v
        if f.kind == "list":
            if not isinstance(v, list):
                errors.append(_err(loc, "list_type", "Input should be a valid list"))
                return ...
            out = []
            ok = True
            for i, item in enumerate(v):
                iloc = loc + [i]
                if f.item_spec is not None:
                    try:
                        out.append(validate_spec(f.item_spec, item))
                    except ValidationFailure as e:
                        errors.extend(_prefix_errors(e, iloc).errors)
                        ok = False
                elif f.item_kind == "str":
                    try:
                        out.append(_coerce_str(item, iloc))
                    except ValidationFailure as e:
                        errors.extend(e.errors)
                        ok = False
                else:
                    out.append(item)
            return out if ok else ...
        if f.kind == "model":
            try:
                return validate_spec(f.spec, v)
            except ValidationFailure as e:
                raise _prefix_errors(e, loc)
    except ValidationFailure as e:
        errors.extend(e.errors)
        return ...

    return v


def _apply_number_constraints(f: Field, v, loc, errors):
    if v is ... or v is None:
        return v
    if f.ge is not None and v < f.ge:
        errors.append(_err(loc, "greater_than_equal",
                           f"Input should be greater than or equal to {f.ge}"))
        return ...
    if f.le is not None and v > f.le:
        errors.append(_err(loc, "less_than_equal",
                           f"Input should be less than or equal to {f.le}"))
        return ...
    return v


def validate_spec(spec: ModelSpec, data) -> dict:
    """校验 data 并返回**有序 dump dict**（键序=字段定义序；extra=ignore）。

    失败抛 ValidationFailure（errors 对齐 pydantic 形状）。
    补齐默认字段（保证 dump 含全部字段）。
    """
    if not isinstance(data, dict):
        raise ValidationFailure([_err([], "model_type",
            f"Input should be a valid dictionary or instance of {spec.name}")])
    errors: list[dict] = []
    out: dict[str, Any] = {}
    for f in spec.fields:
        raw = data[f.name] if f.name in data else ...
        v = _validate_field(f, raw, [], errors)
        if v is ...:
            continue
        if f.kind in ("float", "int") and (f.ge is not None or f.le is not None):
            v = _apply_number_constraints(f, v, [f.name], errors)
            if v is ...:
                continue
        out[f.name] = v
    if errors:
        raise ValidationFailure(errors)
    # 补齐默认字段（dump 含全部字段，键序=定义序）
    full: dict[str, Any] = {}
    for f in spec.fields:
        if f.name in out:
            full[f.name] = out[f.name]
        elif f.default_factory is not None:
            full[f.name] = f.default_factory()
        elif f.default is not ...:
            full[f.name] = f.default
        else:
            full[f.name] = None
    return full


def model_dump_json(obj: dict) -> str:
    """dump dict → JSON（保留键序；非 ASCII 不转义，对齐 M15 dump_json）。"""
    import json
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
