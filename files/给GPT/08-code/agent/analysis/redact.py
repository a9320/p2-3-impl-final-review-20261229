"""敏感字段脱敏（H1/H6）— 证据与报告输出前的确定性清洗。

职责：
- `redact_text(s)`：对自由文本中的密钥形态片段做确定性替换（sk- 前缀、
  Bearer 令牌、AWS AccessKey、常见 key=/token=/secret= 赋值、PEM 私钥块）。
- `redact_mapping(d)`：对 dict 的**键名**命中敏感词（key/token/secret/
  password/credential/authorization）的值替换为 `[REDACTED]`，值内嵌密钥
  形态再过 `redact_text`；递归处理嵌套 dict/list。

设计约束（P2-3）：stdlib only（re）；纯函数、确定性、幂等（二次调用不再变化）；
只在证据/报告出口调用——quarantine 边界与 prompt 组装不依赖本模块（输入原文
不脱敏，取证零损失）；不追求密码学强度，只做输出侧防泄漏兜底。
"""
from __future__ import annotations

import re

__all__ = ["redact_text", "redact_mapping", "REDACTED"]

REDACTED = "[REDACTED]"

#: 键名敏感词（小写子串匹配）
_SENSITIVE_KEY_PARTS = (
    "key", "token", "secret", "password", "passwd", "credential",
    "authorization", "api_key", "apikey", "access_key", "private",
)

# 值内密钥形态（顺序有意义：先块后行内）
_PATTERNS: tuple[tuple[re.Pattern, str], ...] = (
    # PEM 私钥块（整块替换）
    (re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.DOTALL),
     "[REDACTED:private-key-block]"),
    # OpenAI 风格 sk-...（含 sk-proj- 等变体；至少 16 位尾串）
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b"), REDACTED),
    # AWS Access Key ID
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), REDACTED),
    # Bearer 令牌
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{8,}"), "Bearer " + REDACTED),
    # 赋值形态：key/token/secret/password = 值（值不含空白/引号收尾）
    (re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?key|secret[_-]?key|auth[_-]?token|"
        r"token|secret|password|passwd|credential|authorization)"
        r"(\s*[=:]\s*)(\"[^\"]+\"|'[^']+'|[^\s,;\"']+)"),
     lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}"),
)


def redact_text(s: str) -> str:
    """对自由文本做密钥形态脱敏；非 str 原样返回（防御）。"""
    if not isinstance(s, str) or not s:
        return s
    out = s
    for rx, repl in _PATTERNS:
        out = rx.sub(repl, out)
    return out


def _sensitive_key(key: object) -> bool:
    if not isinstance(key, str):
        return False
    k = key.lower()
    return any(part in k for part in _SENSITIVE_KEY_PARTS)


def redact_mapping(d):
    """递归脱敏 mapping/list；敏感键的值直接 [REDACTED]（str 值再过 redact_text）。"""
    if isinstance(d, dict):
        out = {}
        for k, v in d.items():
            if _sensitive_key(k):
                if isinstance(v, str):
                    out[k] = REDACTED
                elif isinstance(v, (int, float, bool)) or v is None:
                    out[k] = REDACTED
                else:
                    out[k] = REDACTED
            else:
                out[k] = redact_mapping(v)
        return out
    if isinstance(d, list):
        return [redact_mapping(x) for x in d]
    if isinstance(d, str):
        return redact_text(d)
    return d
