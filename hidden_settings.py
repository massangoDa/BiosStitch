#!/usr/bin/env python3
"""Hidden setup setting detection, safety judgment, and guarded enabling.

Implemented to the feature specification:

* Detection: every FFS module is decompressed (UEFI section walker, LZMA,
  GUID-defined/CRC32 wrappers) and every HII forms package is parsed like
  IFRExtractor.  No fixed machine addresses or model GUIDs are used.
* Items record module/form/prompt/description per language, variable
  name/GUID/offset/width, type/options/range/default, and SuppressIf /
  GrayOutIf / DisableIf expressions.
* Display state is classified as visible / always hidden / conditionally
  hidden / unreachable / unknown.  Conditions we cannot parse or
  evaluate are "unknown" and are never enabled.
* Enabling is split into two operations that are never combined:
  - "show": patch IFR condition expressions to FALSE and rebuild only
    the target FFS file (updates section sizes, LZMA, checksums).
  - "value": rewrite only the variable's bytes in NVRAM.
* Risk is reported with evidence (禁止/高/中/低/不明); absence of a
  description or an unmatched category is 不明, never 低.
* Modification checks cover Boot Guard IBB ranges, known/possible
  vendor signatures or hash tables, recompression fit, FFS checksums,
  re-extraction, and diff confinement.
* Application requires two matching backups, working-state dump
  attestation, SPI recovery attestation, allowed risk, and confirmed
  before/after diff.  One application = one item; the boot result is
  recorded; reverting restores the original file hash.
"""
from __future__ import annotations

import base64
import hashlib
import html  # noqa: F401  (kept for API parity with other modules)
import json
import re
import struct
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

import bios_builder as bb
import hii_ifr

# --------------------------------------------------------------- labels

DISPLAY_VISIBLE = "表示中"
DISPLAY_ALWAYS_HIDDEN = "常に非表示"
DISPLAY_CONDITIONAL_HIDDEN = "条件つき非表示"
DISPLAY_UNREACHABLE = "到達不能"
DISPLAY_UNKNOWN = "不明"
DISPLAY_DISABLED = "表示中（操作不可）"
DISPLAY_CONDITIONAL_DISABLED = "条件つき操作不可"

RISK_PROHIBITED = "禁止"
RISK_HIGH = "高"
RISK_MEDIUM = "中"
RISK_LOW = "低"
RISK_UNKNOWN = "不明"

MODE_SHOW = "show"
MODE_VALUE = "value"
MODE_HIDE = "hide"
MODE_SHOW_LABEL = "表示する"
MODE_VALUE_LABEL = "値を変える"
MODE_HIDE_LABEL = "非表示にする"

BOOT_UNKNOWN = "未確認"
BOOT_OK = "起動成功"
BOOT_FAILED = "起動失敗"
_BOOT_ALIASES = {
    "未確認": BOOT_UNKNOWN, "unknown": BOOT_UNKNOWN, "": BOOT_UNKNOWN,
    "起動成功": BOOT_OK, "成功": BOOT_OK, "ok": BOOT_OK, "success": BOOT_OK,
    "起動失敗": BOOT_FAILED, "失敗": BOOT_FAILED, "fail": BOOT_FAILED,
    "failed": BOOT_FAILED, "ng": BOOT_FAILED,
}

_HIDING_CONDITIONS = ("SuppressIf", "GrayOutIf", "DisableIf")

# EDK2 variable store signatures (protocol constants, not machine data)
_VSS_NONAUTH = "ddcf3616-3275-4164-98b6-fe85707ffe7d"
_VSS_AUTH = "aaf32c78-947b-439a-a180-2e144ec37792"
_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"


def _now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(
        timespec="seconds")


def _norm_uuid(text: str | None) -> str | None:
    if not text:
        return None
    try:
        return str(uuid.UUID(text)).lower()
    except (ValueError, AttributeError):
        return text.strip().lower()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _json_safe(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        return {"hex": bytes(value).hex()}
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


# ------------------------------------------------------------ conditions

@dataclass
class ConditionResult:
    kind: str
    text: str
    truth: str            # "true" | "false" | "runtime" | "unknown"
    parse_ok: bool
    depends_on: list[int] = field(default_factory=list)
    reason: str = ""

    @property
    def hidden_possible(self) -> bool:
        return self.parse_ok and self.truth in ("true", "runtime")


@dataclass
class _Val:
    kind: str             # "const" | "runtime" | "bad"
    value: Any = None
    depends: set[int] = field(default_factory=set)
    reason: str = ""


def _bad(reason: str) -> _Val:
    return _Val("bad", None, set(), reason)


_OP_NAMES = {
    hii_ifr.OP_EQ_ID_VAL: "EqIdVal", hii_ifr.OP_EQ_ID_ID: "EqIdId",
    hii_ifr.OP_EQ_ID_VAL_LIST: "EqIdValList", hii_ifr.OP_AND: "AND",
    hii_ifr.OP_OR: "OR", hii_ifr.OP_NOT: "NOT",
    hii_ifr.OP_EQUAL: "Equal", hii_ifr.OP_NOT_EQUAL: "NotEqual",
    hii_ifr.OP_GREATER_THAN: "GreaterThan",
    hii_ifr.OP_GREATER_EQUAL: "GreaterEqual",
    hii_ifr.OP_LESS_THAN: "LessThan",
    hii_ifr.OP_LESS_EQUAL: "LessEqual",
    hii_ifr.OP_QUESTION_REF1: "QuestionRef1",
    hii_ifr.OP_QUESTION_REF2: "QuestionRef2",
    hii_ifr.OP_QUESTION_REF3: "QuestionRef3",
    hii_ifr.OP_UINT8: "Uint8", hii_ifr.OP_UINT16: "Uint16",
    hii_ifr.OP_UINT32: "Uint32", hii_ifr.OP_UINT64: "Uint64",
    hii_ifr.OP_TRUE: "True", hii_ifr.OP_FALSE: "False",
    hii_ifr.OP_ZERO: "Zero", hii_ifr.OP_ONE: "One",
    hii_ifr.OP_ONES: "Ones", hii_ifr.OP_THIS: "This",
    hii_ifr.OP_BITWISE_AND: "BitwiseAnd",
    hii_ifr.OP_BITWISE_OR: "BitwiseOr",
    hii_ifr.OP_BITWISE_NOT: "BitwiseNot",
    hii_ifr.OP_SHIFT_LEFT: "ShiftLeft",
    hii_ifr.OP_SHIFT_RIGHT: "ShiftRight",
    hii_ifr.OP_ADD: "Add", hii_ifr.OP_SUBTRACT: "Subtract",
    hii_ifr.OP_MULTIPLY: "Multiply", hii_ifr.OP_DIVIDE: "Divide",
    hii_ifr.OP_MODULO: "Modulo", hii_ifr.OP_DUP: "Dup",
    hii_ifr.OP_CONDITIONAL: "Conditional",
    hii_ifr.OP_TO_UINT: "ToUint", hii_ifr.OP_TO_BOOLEAN: "ToBoolean",
    hii_ifr.OP_TO_STRING: "ToString", hii_ifr.OP_LENGTH: "Length",
}


def _expr_text(nodes: list[hii_ifr.IfrNode]) -> str:
    parts: list[str] = []
    for node in nodes:
        raw = node.raw
        name = _OP_NAMES.get(node.opcode, f"Op0x{node.opcode:02x}")
        op = node.opcode
        try:
            if op == hii_ifr.OP_EQ_ID_VAL and len(raw) >= 6:
                parts.append(f"Q0x{hii_ifr._u16(raw, 2):x}==0x{hii_ifr._u16(raw, 4):x}")
                continue
            if op == hii_ifr.OP_EQ_ID_ID and len(raw) >= 6:
                parts.append(f"Q0x{hii_ifr._u16(raw, 2):x}==Q0x{hii_ifr._u16(raw, 4):x}")
                continue
            if op == hii_ifr.OP_EQ_ID_VAL_LIST and len(raw) >= 6:
                qid = hii_ifr._u16(raw, 2)
                cnt = hii_ifr._u16(raw, 4)
                vals = [hii_ifr._u16(raw, 6 + i * 2)
                        for i in range(min(cnt, 16))
                        if 8 + i * 2 <= len(raw)]
                parts.append(f"Q0x{qid:x} in {vals}")
                continue
            if op == hii_ifr.OP_QUESTION_REF1 and len(raw) >= 4:
                parts.append(f"Q0x{hii_ifr._u16(raw, 2):x}")
                continue
            if op in (hii_ifr.OP_UINT8, hii_ifr.OP_UINT16, hii_ifr.OP_UINT32,
                      hii_ifr.OP_UINT64):
                width = 1 << (op - hii_ifr.OP_UINT8)
                vals = raw[2:2 + width]
                if len(vals) == width:
                    parts.append(str(int.from_bytes(vals, "little")))
                    continue
            if op in (hii_ifr.OP_TRUE, hii_ifr.OP_FALSE, hii_ifr.OP_ZERO,
                      hii_ifr.OP_ONE, hii_ifr.OP_ONES, hii_ifr.OP_AND,
                      hii_ifr.OP_OR, hii_ifr.OP_NOT):
                parts.append(name.upper() if len(name) <= 3 else name)
                continue
        except (ValueError, struct.error):
            pass
        parts.append(name)
    return " ".join(parts) if parts else "（空）"


def _eval_expr(nodes: list[hii_ifr.IfrNode], cond_error: str = "",
               current_question: int | None = None
               ) -> tuple[str, bool, list[int], str]:
    """Evaluate an IFR condition expression as a three-valued stack machine.

    Returns (truth, parse_ok, depends_on, reason) where truth is
    "true" / "false" / "runtime" / "unknown".
    """
    if cond_error:
        return "unknown", False, [], cond_error
    if not nodes:
        return "unknown", False, [], "条件式がない"
    stack: list[_Val] = []

    def need(count: int) -> bool:
        return len(stack) >= count

    def pop() -> _Val:
        return stack.pop()

    def binop(fn, opcode: int) -> None:
        if not need(2):
            stack.append(_bad(f"{_OP_NAMES.get(opcode, hex(opcode))} のオペランド不足"))
            return
        b, a = pop(), pop()
        if a.kind == "bad" or b.kind == "bad":
            stack.append(a if a.kind == "bad" else b)
            return
        if a.kind == "runtime" or b.kind == "runtime":
            stack.append(_Val("runtime", None, a.depends | b.depends))
            return
        try:
            stack.append(_Val("const", fn(a.value, b.value)))
        except Exception as e:  # noqa: BLE001
            stack.append(_bad(f"条件式の評価に失敗: {e}"))

    for node in nodes:
        op = node.opcode
        raw = node.raw
        if node.scope:
            stack.append(_bad(f"条件式内のスコープopcode 0x{op:02x}は未対応"))
            continue
        try:
            if op == hii_ifr.OP_EQ_ID_VAL:
                if len(raw) < 6:
                    stack.append(_bad("EqIdVal が短い"))
                    continue
                qid = hii_ifr._u16(raw, 2)
                stack.append(_Val("runtime", None, {qid}))
            elif op == hii_ifr.OP_EQ_ID_ID:
                if len(raw) < 6:
                    stack.append(_bad("EqIdId が短い"))
                    continue
                q1, q2 = hii_ifr._u16(raw, 2), hii_ifr._u16(raw, 4)
                stack.append(_Val("runtime", None, {q1, q2}))
            elif op == hii_ifr.OP_EQ_ID_VAL_LIST:
                if len(raw) < 6:
                    stack.append(_bad("EqIdValList が短い"))
                    continue
                qid = hii_ifr._u16(raw, 2)
                cnt = hii_ifr._u16(raw, 4)
                if len(raw) < 6 + cnt * 2:
                    stack.append(_bad("EqIdValList の値リストが短い"))
                    continue
                stack.append(_Val("runtime", None, {qid}))
            elif op in (hii_ifr.OP_AND, hii_ifr.OP_OR):
                if not need(2):
                    stack.append(_bad(f"{_OP_NAMES[op]} のオペランド不足"))
                    continue
                b, a = pop(), pop()
                if a.kind == "bad" or b.kind == "bad":
                    stack.append(a if a.kind == "bad" else b)
                    continue
                vals = [a, b]
                if op == hii_ifr.OP_AND:
                    if any(v.kind == "const" and not bool(v.value)
                           for v in vals):
                        stack.append(_Val("const", False))
                    elif all(v.kind == "const" for v in vals):
                        stack.append(_Val("const", bool(a.value) and bool(b.value)))
                    else:
                        stack.append(_Val(
                            "runtime", None,
                            set().union(*(v.depends for v in vals
                                          if v.kind == "runtime"))))
                else:
                    if any(v.kind == "const" and bool(v.value)
                           for v in vals):
                        stack.append(_Val("const", True))
                    elif all(v.kind == "const" for v in vals):
                        stack.append(_Val("const", bool(a.value) or bool(b.value)))
                    else:
                        stack.append(_Val(
                            "runtime", None,
                            set().union(*(v.depends for v in vals
                                          if v.kind == "runtime"))))
            elif op == hii_ifr.OP_NOT:
                if not need(1):
                    stack.append(_bad("NOT のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "bad":
                    stack.append(a)
                elif a.kind == "runtime":
                    stack.append(a)
                else:
                    stack.append(_Val("const", not bool(a.value)))
            elif op in (hii_ifr.OP_EQUAL, hii_ifr.OP_NOT_EQUAL,
                        hii_ifr.OP_GREATER_THAN, hii_ifr.OP_GREATER_EQUAL,
                        hii_ifr.OP_LESS_THAN, hii_ifr.OP_LESS_EQUAL):
                ops = {
                    hii_ifr.OP_EQUAL: lambda x, y: x == y,
                    hii_ifr.OP_NOT_EQUAL: lambda x, y: x != y,
                    hii_ifr.OP_GREATER_THAN: lambda x, y: x > y,
                    hii_ifr.OP_GREATER_EQUAL: lambda x, y: x >= y,
                    hii_ifr.OP_LESS_THAN: lambda x, y: x < y,
                    hii_ifr.OP_LESS_EQUAL: lambda x, y: x <= y,
                }
                binop(ops[op], op)
            elif op in (hii_ifr.OP_BITWISE_AND, hii_ifr.OP_BITWISE_OR,
                        hii_ifr.OP_SHIFT_LEFT, hii_ifr.OP_SHIFT_RIGHT,
                        hii_ifr.OP_ADD, hii_ifr.OP_SUBTRACT,
                        hii_ifr.OP_MULTIPLY, hii_ifr.OP_DIVIDE,
                        hii_ifr.OP_MODULO):
                if op == hii_ifr.OP_BITWISE_AND:
                    fn = lambda x, y: int(x) & int(y)  # noqa: E731
                elif op == hii_ifr.OP_BITWISE_OR:
                    fn = lambda x, y: int(x) | int(y)  # noqa: E731
                elif op == hii_ifr.OP_SHIFT_LEFT:
                    fn = lambda x, y: int(x) << int(y)  # noqa: E731
                elif op == hii_ifr.OP_SHIFT_RIGHT:
                    fn = lambda x, y: int(x) >> int(y)  # noqa: E731
                elif op == hii_ifr.OP_ADD:
                    fn = lambda x, y: int(x) + int(y)  # noqa: E731
                elif op == hii_ifr.OP_SUBTRACT:
                    fn = lambda x, y: int(x) - int(y)  # noqa: E731
                elif op == hii_ifr.OP_MULTIPLY:
                    fn = lambda x, y: int(x) * int(y)  # noqa: E731
                elif op == hii_ifr.OP_DIVIDE:
                    fn = lambda x, y: int(x) // int(y)  # noqa: E731
                else:
                    fn = lambda x, y: int(x) % int(y)  # noqa: E731
                binop(fn, op)
            elif op == hii_ifr.OP_BITWISE_NOT:
                if not need(1):
                    stack.append(_bad("BitwiseNot のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "bad":
                    stack.append(a)
                elif a.kind == "runtime":
                    stack.append(a)
                else:
                    stack.append(_Val("const", ~int(a.value)))
            elif op == hii_ifr.OP_RULE_REF:
                stack.append(_Val("runtime", None, set()))
            elif op == hii_ifr.OP_QUESTION_REF1:
                if len(raw) < 4:
                    stack.append(_bad("QuestionRef1 が短い"))
                    continue
                qid = hii_ifr._u16(raw, 2)
                stack.append(_Val("runtime", None, {qid}))
            elif op in (hii_ifr.OP_QUESTION_REF2,
                        hii_ifr.OP_QUESTION_REF3):
                if op == hii_ifr.OP_QUESTION_REF2:
                    if not need(1):
                        stack.append(_bad("QuestionRef2 のオペランド不足"))
                        continue
                    pop()
                stack.append(_Val("runtime", None, set()))
            elif op == hii_ifr.OP_UINT8:
                stack.append(_Val("const", raw[2] if len(raw) >= 3 else 0))
                if len(raw) < 3:
                    stack[-1] = _bad("Uint8 が短い")
            elif op == hii_ifr.OP_UINT16:
                if len(raw) < 4:
                    stack.append(_bad("Uint16 が短い"))
                else:
                    stack.append(_Val("const", hii_ifr._u16(raw, 2)))
            elif op == hii_ifr.OP_UINT32:
                if len(raw) < 6:
                    stack.append(_bad("Uint32 が短い"))
                else:
                    stack.append(_Val("const", hii_ifr._u32(raw, 2)))
            elif op == hii_ifr.OP_UINT64:
                if len(raw) < 10:
                    stack.append(_bad("Uint64 が短い"))
                else:
                    stack.append(_Val("const", struct.unpack_from("<Q", raw, 2)[0]))
            elif op == hii_ifr.OP_TRUE:
                stack.append(_Val("const", True))
            elif op == hii_ifr.OP_FALSE:
                stack.append(_Val("const", False))
            elif op == hii_ifr.OP_ZERO:
                stack.append(_Val("const", 0))
            elif op == hii_ifr.OP_ONE:
                stack.append(_Val("const", 1))
            elif op == hii_ifr.OP_ONES:
                stack.append(_Val("const", 0xFFFFFFFFFFFFFFFF))
            elif op == hii_ifr.OP_THIS:
                stack.append(_Val("runtime", None,
                                  {current_question}
                                  if current_question is not None else set()))
            elif op == hii_ifr.OP_TO_UINT:
                if not need(1):
                    stack.append(_bad("ToUint のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "const":
                    try:
                        stack.append(_Val("const", int(a.value)))
                    except (TypeError, ValueError):
                        stack.append(_bad("ToUint の型変換失敗"))
                else:
                    stack.append(a)
            elif op == hii_ifr.OP_TO_BOOLEAN:
                if not need(1):
                    stack.append(_bad("ToBoolean のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "const":
                    stack.append(_Val("const", bool(a.value)))
                else:
                    stack.append(a)
            elif op == hii_ifr.OP_TO_STRING:
                if not need(1):
                    stack.append(_bad("ToString のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "const":
                    stack.append(_Val("const", str(a.value)))
                else:
                    stack.append(a)
            elif op == hii_ifr.OP_LENGTH:
                if not need(1):
                    stack.append(_bad("Length のオペランド不足"))
                    continue
                a = pop()
                if a.kind == "const":
                    try:
                        stack.append(_Val("const", len(a.value)))
                    except TypeError:
                        stack.append(_bad("Length の型変換失敗"))
                else:
                    stack.append(a)
            elif op == hii_ifr.OP_DUP:
                if not need(1):
                    stack.append(_bad("Dup のオペランド不足"))
                else:
                    stack.append(stack[-1])
            elif op == hii_ifr.OP_CONDITIONAL:
                if not need(3):
                    stack.append(_bad("Conditional のオペランド不足"))
                    continue
                c, b, a = pop(), pop(), pop()
                if any(v.kind == "bad" for v in (a, b, c)):
                    stack.append(next(v for v in (a, b, c)
                                      if v.kind == "bad"))
                elif c.kind == "const":
                    stack.append(a if c.value else b)
                else:
                    stack.append(_Val(
                        "runtime", None,
                        a.depends | b.depends | c.depends))
            else:
                stack.append(_bad(
                    f"未対応の条件式opcode 0x{op:02x}のため評価できない"))
        except (ValueError, struct.error, IndexError) as e:
            stack.append(_bad(f"条件式の解析失敗: {e}"))

    if not stack:
        return "unknown", False, [], "条件式が空"
    if len(stack) != 1:
        return "unknown", False, [], f"条件式の評価結果が{len(stack)}個残った"
    val = stack[0]
    if val.kind == "bad":
        return "unknown", False, [], val.reason or "条件式を評価できない"
    if val.kind == "runtime":
        return "runtime", True, sorted(val.depends), "他の設定・構成に依存"
    if isinstance(val.value, bool):
        return ("true" if val.value else "false"), True, [], ""
    if isinstance(val.value, int):
        return ("true" if val.value else "false"), True, [], ""
    return ("unknown", False, [],
            f"条件式の結果が真偽値でない（{type(val.value).__name__}）")


def evaluate_condition(cond: hii_ifr.RawCondition,
                       current_question: int | None = None
                       ) -> ConditionResult:
    truth, ok, depends, reason = _eval_expr(
        cond.expr_nodes, cond.error, current_question)
    return ConditionResult(
        kind=cond.kind, text=_expr_text(cond.expr_nodes), truth=truth,
        parse_ok=ok, depends_on=depends, reason=reason)


# ----------------------------------------------------------- risk rules

@dataclass(frozen=True)
class _RiskRule:
    risk: str
    category: str
    patterns: tuple[re.Pattern[str], ...]


def _rx(*patterns: str, flags: int = re.IGNORECASE) -> tuple[re.Pattern[str], ...]:
    return tuple(re.compile(p, flags) for p in patterns)


_RISK_RULES: tuple[_RiskRule, ...] = (
    _RiskRule(RISK_PROHIBITED, "Flash書き込み保護", _rx(
        r"write[\s_-]*protect", r"flash[\s_-]*write", r"bios[\s_-]*lock",
        r"\bbioswe\b", r"\bble\b", r"\bflockdn\b", r"\bpr[0-5]\b",
        r"書き込み保護", r"書込み保護", r"フラッシュ.*保護",
        r"ライトプロテクト", r"フラッシュ.*書き込み")),
    _RiskRule(RISK_PROHIBITED, "Boot Guard", _rx(
        r"boot[\s_-]*guard", r"bootguard", r"measured\s+boot",
        r"ブートガード")),
    _RiskRule(RISK_PROHIBITED, "ME/CSME", _rx(
        r"\bcsme\b", r"management\s+engine", r"intel\s+me\b",
        r"\bme\s*(?:firmware|region|version|state|disable|debug|"
        r"hibernate|module)\b", r"\bheci\b", r"intel\s*管理エンジン",
        r"インテル.*ME", r"ME領域", r"MEモジュール", r"MEバージョン",
        r"ME無効", r"ME有効", r"(?-i:(?<![A-Za-z])ME(?![A-Za-z]))")),
    _RiskRule(RISK_PROHIBITED, "TPM/PTT", _rx(
        r"\btpm\b", r"\bptt\b", r"trusted\s+platform", r"\bftpm\b",
        r"\bdtpm\b", r"\btpm2\b")),
    _RiskRule(RISK_PROHIBITED, "パスワード関連", _rx(
        r"password", r"passwd", r"パスワード",
        r"supervisor\s+password", r"user\s+password",
        r"hdd\s+password", r"administrator\s+password")),
    _RiskRule(RISK_HIGH, "電圧", _rx(
        r"voltage", r"\bvcore\b", r"\bvdd\w*\b", r"\bvdimm\b",
        r"overvolt", r"undervolt", r"電圧", r"オーバーボルテージ")),
    _RiskRule(RISK_HIGH, "電力制限", _rx(
        r"power\s*limit", r"\bpl[12]\b", r"\btdp\b", r"\bwatt",
        r"package\s+power", r"消費電力", r"電力制限", r"電力")),
    _RiskRule(RISK_HIGH, "メモリのタイミング/周波数", _rx(
        r"memory\s+(?:timing|frequency|clock|speed|ratio|profile|voltage)",
        r"\bdram\b", r"\bxmp\b", r"cas\s+latency", r"\boverclock\w*",
        r"オーバークロック", r"メモリ.*(?:タイミング|周波数|速度|クロック)",
        r"メモリ(?:タイミング|周波数)", r"\btiming\s+control\b")),
    _RiskRule(RISK_HIGH, "内蔵画面出力", _rx(
        r"internal\s+(?:display|panel|lcd|screen)",
        r"\binternal\s+graphics\b", r"\blvds\b", r"\bedp\b",
        r"(?:lcd|panel|display|screen)\s+backlight", r"backlight\s+(?:control|level|brightness)",
        r"display\s+output", r"内蔵(?:画面|ディスプレイ|パネル|液晶)",
        r"パネル出力")),
    _RiskRule(RISK_HIGH, "SPI", _rx(
        r"\bspi\b", r"\bqspi\b", r"spi\s*(?:flash|controller|bus|mode|clock)",
        r"\bspi\b")),
    _RiskRule(RISK_HIGH, "ストレージのモード", _rx(
        r"storage\s+mode", r"\bahci\b", r"\braid\b", r"\bvmd\b",
        r"\brst\b", r"\bsata\b", r"\bnvme\b", r"\bemmc\b",
        r"\bide\s+mode\b", r"sata\s+mode", r"ストレージ")),
    _RiskRule(RISK_MEDIUM, "PCIe", _rx(
        r"\bpcie\b", r"pci[\s_-]*express", r"pci[\s_-]*e\b", r"\bpci\b")),
    _RiskRule(RISK_MEDIUM, "USB", _rx(r"\busb\b")),
    _RiskRule(RISK_MEDIUM, "省電力状態", _rx(
        r"power\s+sav", r"c[\s_-]*state", r"p[\s_-]*state", r"\bs0ix\b",
        r"\bs3\b", r"\bs4\b", r"sleep\s+state", r"hibernate",
        r"\baspm\b", r"energy\s+saving", r"省電力", r"スリープ", r"休止",
        r"低電力")),
    _RiskRule(RISK_MEDIUM, "仮想化", _rx(
        r"virtuali[sz]ation", r"\bvt[\s_-]*x\b", r"\bvt[\s_-]*d\b",
        r"\bvtx\b", r"\bvtd\b", r"\bsvm\b", r"\biommu\b", r"仮想化",
        r"amd-v")),
)


def classify_risk(item: "SettingItem") -> tuple[str, str, str]:
    """Return (risk, category, reason) with evidence, never a bare label."""
    prompt_text = " ".join(v for v in item.prompt_by_lang.values() if v)
    desc_text = " ".join(v for v in item.description_by_lang.values() if v)
    if item.type == "text" and prompt_text.strip():
        # Display/information-only: there is no value to change.
        # Prohibited keywords in the prompt still take precedence.
        for rule in _RISK_RULES:
            if rule.risk != RISK_PROHIBITED:
                continue
            if any(pat.search(prompt_text) for pat in rule.patterns):
                return (rule.risk, rule.category,
                        f"{rule.risk}（{rule.category}）: 項目名に一致")
        return (RISK_LOW, "表示・情報のみ",
                "低（表示・情報のみ）: 値を持たないText項目")
    # "説明のない項目" is explicitly unknown in the specification.
    if not desc_text.strip():
        if item.type == "password":
            return (RISK_PROHIBITED, "パスワード関連",
                    "禁止: パスワード型の項目（説明文字列なし）")
        return (RISK_UNKNOWN, "説明なし",
                "不明: 項目の説明（ヘルプ文字列）が取得できない")
    haystack = " ".join(x for x in (prompt_text, desc_text,
                                    item.form_title) if x)
    # Japanese text directly next to an ASCII token ("USB設定") is not
    # a word boundary for \b, so also match against a copy with non-ASCII
    # runs replaced by spaces.
    ascii_hay = re.sub(r"[^\x00-\x7f]+", " ", haystack)
    for rule in _RISK_RULES:
        hits: list[str] = []
        for pat in rule.patterns:
            m = pat.search(haystack) or pat.search(ascii_hay)
            if m:
                hits.append(m.group(0))
        if hits:
            uniq = list(dict.fromkeys(hits))
            return (rule.risk, rule.category,
                    f"{rule.risk}（{rule.category}）: 項目名/説明に一致 "
                    f"{', '.join(repr(h) for h in uniq[:4])}")
    if item.type == "text":
        if not prompt_text.strip() and not desc_text.strip():
            return (RISK_UNKNOWN, "説明なし",
                    "不明: 項目名も説明もない表示項目")
        return (RISK_LOW, "表示・情報のみ",
                "低（表示・情報のみ）: 値を持たないText項目で、説明あり")
    return (RISK_UNKNOWN, "分類不能",
            "不明: 禁止/高/中/低のどのカテゴリにも一致しない"
            "（項目名の一致だけで「低」にはしない）")


# --------------------------------------------------------- detection model

@dataclass
class SettingItem:
    module_guid: str
    module_name: str
    module_offset: int
    module_size: int
    form_guid: str
    form_id: int | None
    form_title: str
    question_id: int | None
    prompt: str
    description: str
    prompt_by_lang: dict[str, str] = field(default_factory=dict)
    description_by_lang: dict[str, str] = field(default_factory=dict)
    var_name: str | None = None
    var_guid: str | None = None
    varstore_kind: str | None = None
    offset: int | None = None
    width: int | None = None
    type: str = "unknown"
    options: list[dict[str, Any]] = field(default_factory=list)
    range: dict[str, Any] | None = None
    default: Any = None
    conditions: list[ConditionResult] = field(default_factory=list)
    display_state: str = DISPLAY_UNKNOWN
    hidden_reason: str = ""
    reachable: bool = True
    risk: str = RISK_UNKNOWN
    risk_category: str = "不明"
    risk_reason: str = ""
    languages: list[str] = field(default_factory=list)
    current_value: str = "不明"
    occurrence: int = 0
    note: str = ""

    @property
    def key(self) -> tuple:
        return (
            self.module_guid, self.form_guid, self.form_id,
            self.question_id, self.type, self.var_guid, self.var_name,
            self.offset, self.prompt, self.occurrence,
        )

    def as_dict(self) -> dict[str, Any]:
        return _json_safe(asdict(self))


@dataclass
class HiddenSettingsResult:
    path: str
    size: int
    sha256: str
    modules: list[dict[str, Any]] = field(default_factory=list)
    items: list[SettingItem] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def find(self, item: SettingItem) -> SettingItem | None:
        for cur in self.items:
            if cur.key == item.key:
                return cur
        return None


@dataclass
class _ItemContext:
    item: SettingItem
    doc: hii_ifr.FormSetDoc
    formset: hii_ifr.FormSetDef
    raw: hii_ifr.RawQuestion
    conds: list[ConditionResult]


# --------------------------------------------------------- string lookup

_LANG_PREFERENCE = ("ja-jp", "ja", "en-us", "en")


def _lang_rank(lang: str) -> tuple[int, str]:
    low = lang.lower()
    for idx, pref in enumerate(_LANG_PREFERENCE):
        if low == pref or low.startswith(pref + "-") or low.startswith(pref):
            return idx, low
    return len(_LANG_PREFERENCE), low


def _resolve_string(maps: dict[str, dict[int, str]],
                    sid: int | None) -> dict[str, str]:
    out: dict[str, str] = {}
    if not sid:
        return out
    for lang, smap in maps.items():
        text = smap.get(sid)
        if text is not None and text != "":
            out[lang] = text
    return out


def _pick_preferred(by_lang: dict[str, str]) -> str:
    if not by_lang:
        return ""
    langs = sorted(by_lang, key=_lang_rank)
    return by_lang[langs[0]]


# ------------------------------------------------------- variable stores

@dataclass
class VarLocation:
    store_offset: int
    store_auth: bool
    var_offset: int
    name: str
    vendor: str
    data_offset: int
    data: bytes
    state: int


def find_variable_stores(image: bytes) -> list[dict[str, Any]]:
    """Parse EDK2 (non-auth and auth) variable stores in the image."""
    stores: list[dict[str, Any]] = []
    for guid_text, auth in ((_VSS_NONAUTH, False), (_VSS_AUTH, True)):
        needle = uuid.UUID(guid_text).bytes_le
        pos = 0
        while True:
            idx = image.find(needle, pos)
            if idx < 0:
                break
            pos = idx + 16
            if idx + 0x1C > len(image):
                continue
            size = struct.unpack_from("<I", image, idx + 0x10)[0]
            fmt = image[idx + 0x14]
            if fmt != 0x5A or size < 0x1C or idx + size > len(image):
                continue
            end = idx + size
            hdr_size = 60 if auth else 32
            vpos = idx + 0x1C
            variables: list[VarLocation] = []
            while vpos + hdr_size <= end:
                if image[vpos:vpos + 2] == b"\xff\xff":
                    break
                if image[vpos:vpos + 2] != b"\xaa\x55":
                    break
                state = image[vpos + 2]
                if auth:
                    name_size, data_size = struct.unpack_from(
                        "<II", image, vpos + 0x24)
                    vendor = str(uuid.UUID(
                        bytes_le=image[vpos + 0x2C:vpos + 0x3C]))
                else:
                    name_size, data_size = struct.unpack_from(
                        "<II", image, vpos + 8)
                    vendor = str(uuid.UUID(
                        bytes_le=image[vpos + 0x10:vpos + 0x20]))
                name_start = vpos + hdr_size
                data_start = name_start + name_size
                nxt = data_start + data_size
                if name_size == 0 or name_size % 2 or nxt > end:
                    break
                try:
                    name = image[name_start:name_start + name_size].decode(
                        "utf-16-le").rstrip("\x00")
                except UnicodeDecodeError:
                    break
                if state in (0x3F, 0x3E):
                    variables.append(VarLocation(
                        store_offset=idx, store_auth=auth, var_offset=vpos,
                        name=name, vendor=vendor, data_offset=data_start,
                        data=image[data_start:nxt], state=state))
                vpos = idx + ((nxt - idx + 3) & ~3)
            stores.append({
                "offset": idx, "size": size, "auth": auth,
                "variables": variables,
            })
    return stores


def _find_variable_location(image: bytes, item: SettingItem,
                            stores: list[dict[str, Any]] | None = None
                            ) -> VarLocation | None:
    if not item.var_name or not item.var_guid:
        return None
    if stores is None:
        stores = find_variable_stores(image)
    want_vendor = item.var_guid.lower()
    matches: list[VarLocation] = []
    fallback: list[VarLocation] = []
    for store in stores:
        for var in store["variables"]:
            if var.vendor.lower() != want_vendor:
                continue
            if var.name == item.var_name:
                matches.append(var)
            elif var.name.casefold() == item.var_name.casefold():
                fallback.append(var)
    if matches:
        return matches[-1]
    return fallback[-1] if fallback else None


def _format_option_value(item: SettingItem, value: Any) -> str:
    for opt in item.options:
        if opt.get("value") == value:
            label = opt.get("label") or ""
            return f"{value} ({label})" if label else str(value)
    return str(value)


def _format_value(item: SettingItem, value: Any) -> str:
    if item.type == "password":
        return "（パスワード値は表示しない）"
    if item.type == "checkbox":
        return f"{'有効' if value else '無効'} ({int(bool(value))})"
    if item.type == "one_of":
        return _format_option_value(item, value)
    return str(value)


def _read_current_value(image: bytes, item: SettingItem,
                        stores: list[dict[str, Any]] | None = None) -> str:
    if item.type == "text":
        return "（値なし）"
    if item.offset is None or item.width is None or not item.var_name \
            or not item.var_guid:
        return "不明（変数情報が不足）"
    loc = _find_variable_location(image, item, stores=stores)
    if loc is None:
        return "不明（NVRAM変数が見つからない）"
    if item.offset + item.width > len(loc.data):
        return "不明（変数オフセットが範囲外）"
    raw = loc.data[item.offset:item.offset + item.width]
    val = int.from_bytes(raw, "little")
    if item.type == "checkbox":
        val = bool(val)
    if item.type == "password":
        return "（パスワード値は表示しない）"
    return _format_value(item, val)


# -------------------------------------------------------------- detection

def _analyze(data: bytes, path_label: str = "") -> tuple[HiddenSettingsResult,
                                                          list[_ItemContext]]:
    scan = hii_ifr.scan_hii(data)
    result = HiddenSettingsResult(
        path=path_label, size=len(data), sha256=_sha256(data),
        warnings=list(scan.warnings))
    contexts: list[_ItemContext] = []
    modules_seen: dict[str, dict[str, Any]] = {}
    occurrence_counts: dict[tuple, int] = {}
    stores = find_variable_stores(data)
    for doc in scan.docs:
        ffs = doc.ffs
        if ffs.guid not in modules_seen:
            modules_seen[ffs.guid] = {
                "guid": ffs.guid, "name": ffs.ui_name or ffs.guid,
                "offset": ffs.offset, "size": ffs.size,
                "formsets": [],
            }
        for fs in doc.formsets:
            fs_info = {
                "guid": fs.guid,
                "title": _pick_preferred(_resolve_string(doc.strings,
                                                         fs.title_id)),
                "forms": [{"form_id": f.form_id,
                           "title": _pick_preferred(_resolve_string(
                               doc.strings, f.title_id)),
                           "reachable": f.reachable}
                          for f in fs.forms],
            }
            modules_seen[ffs.guid]["formsets"].append(fs_info)
            for rq in fs.questions:
                item = _build_item(data, doc, fs, rq)
                base_key = (item.module_guid, item.form_guid, item.form_id,
                            item.question_id, item.type, item.var_guid,
                            item.var_name, item.offset, item.prompt)
                occ = occurrence_counts.get(base_key, 0)
                occurrence_counts[base_key] = occ + 1
                item.occurrence = occ
                conds: list[ConditionResult] = []
                for cond in rq.conditions:
                    cr = evaluate_condition(cond, rq.question_id)
                    conds.append(cr)
                    item.conditions.append(cr)
                _classify_display(item, rq, conds)
                if doc.errors:
                    item.display_state = DISPLAY_UNKNOWN
                    item.hidden_reason = (
                        "IFRの構造を完全に解析できない（"
                        + " / ".join(doc.errors[:3]) + "）")
                risk, cat, reason = classify_risk(item)
                item.risk, item.risk_category, item.risk_reason = (
                    risk, cat, reason)
                item.current_value = _read_current_value(data, item, stores)
                result.items.append(item)
                contexts.append(_ItemContext(item, doc, fs, rq, conds))
    result.modules = list(modules_seen.values())
    if not result.items:
        result.warnings.append(
            "HII/IFRの設定項目を検出できなかった（対応形式外の圧縮や"
            "ベンダ独自形式の可能性）")
    return result, contexts


def _build_item(data: bytes, doc: hii_ifr.FormSetDoc,
                fs: hii_ifr.FormSetDef,
                rq: hii_ifr.RawQuestion) -> SettingItem:
    prompt_by = _resolve_string(doc.strings, rq.prompt_id)
    desc_by = _resolve_string(doc.strings, rq.help_id)
    form_title = _pick_preferred(_resolve_string(
        doc.strings, rq.form_title_id)) if rq.form_title_id else ""
    var_guid = None
    var_name = None
    var_kind = None
    offset = None
    width = rq.width
    if rq.varstore is not None:
        vs = rq.varstore
        var_kind = vs.kind
        var_guid = _norm_uuid(vs.guid)
        var_name = vs.name
        if vs.kind == "name_value":
            resolved = _resolve_string(doc.strings, rq.varstore_info)
            var_name = _pick_preferred(resolved) or var_name
            offset = None
        else:
            offset = rq.varstore_info
    elif rq.varstore_id not in (None, 0):
        offset = rq.varstore_info
    if rq.qtype == "text":
        offset = None
        var_guid = var_name = var_kind = None
        width = None
    options: list[dict[str, Any]] = []
    for opt in rq.options:
        label = _pick_preferred(_resolve_string(doc.strings, opt.label_id))
        options.append({
            "value": opt.value, "label": label,
            "default": opt.default, "default_mfg": opt.default_mfg,
            "flags": opt.flags, "type": opt.type,
        })
    rng = None
    if rq.qtype in ("one_of", "numeric") and rq.min_value is not None:
        rng = {"min": rq.min_value, "max": rq.max_value,
               "step": rq.step_value}
    languages = sorted(doc.strings.keys(), key=_lang_rank)
    return SettingItem(
        module_guid=doc.ffs.guid,
        module_name=doc.ffs.ui_name or doc.ffs.guid,
        module_offset=doc.ffs.offset,
        module_size=doc.ffs.size,
        form_guid=fs.guid or "",
        form_id=rq.form_id,
        form_title=form_title,
        question_id=rq.question_id,
        prompt=_pick_preferred(prompt_by),
        description=_pick_preferred(desc_by),
        prompt_by_lang=prompt_by,
        description_by_lang=desc_by,
        var_name=var_name,
        var_guid=var_guid,
        varstore_kind=var_kind,
        offset=offset,
        width=width,
        type=rq.qtype,
        options=options,
        range=rng,
        default=rq.default_value,
        reachable=rq.form_reachable,
        languages=languages,
    )


def _classify_display(item: SettingItem, rq: hii_ifr.RawQuestion,
                      conds: list[ConditionResult]) -> None:
    # SuppressIf hides; GrayOutIf/DisableIf only make the item
    # inoperable while visible.  Do not call the latter "非表示".
    hiding = [c for c in conds if c.kind == "SuppressIf"]
    disabling = [c for c in conds if c.kind in ("GrayOutIf", "DisableIf")]
    all_conds = hiding + disabling
    bad = [c for c in all_conds if not c.parse_ok]
    if bad:
        item.display_state = DISPLAY_UNKNOWN
        reasons = [f"{c.kind}: {c.reason}" for c in bad]
        item.hidden_reason = "条件式を評価できないため不明（" + " / ".join(reasons) + "）"
        return
    if not rq.form_reachable:
        item.display_state = DISPLAY_UNREACHABLE
        item.hidden_reason = (
            f"フォーム FormId=0x{rq.form_id:x} がどのメニューからも"
            "参照されていない" if rq.form_id is not None else
            "フォームがどのメニューからも参照されていない")
        extra = [c for c in all_conds if c.truth in ("true", "runtime")]
        if extra:
            item.hidden_reason += "。加えて条件あり: " + " / ".join(
                f"{c.kind}({c.text})" for c in extra)
        return
    true_conds = [c for c in hiding if c.truth == "true"]
    if true_conds:
        item.display_state = DISPLAY_ALWAYS_HIDDEN
        item.hidden_reason = "条件が常に真: " + " / ".join(
            f"{c.kind}({c.text})" for c in true_conds)
        return
    runtime = [c for c in hiding if c.truth == "runtime"]
    if runtime:
        item.display_state = DISPLAY_CONDITIONAL_HIDDEN
        parts = []
        for c in runtime:
            deps = ", ".join(f"Q0x{q:x}" for q in c.depends_on) or "不明な設定"
            parts.append(f"{c.kind}({c.text}) が {deps} に依存")
        item.hidden_reason = "条件つき非表示: " + " / ".join(parts)
        return
    true_dis = [c for c in disabling if c.truth == "true"]
    if true_dis:
        item.display_state = DISPLAY_DISABLED
        item.hidden_reason = "表示されるが操作できない: " + " / ".join(
            f"{c.kind}({c.text})" for c in true_dis)
        return
    runtime_dis = [c for c in disabling if c.truth == "runtime"]
    if runtime_dis:
        item.display_state = DISPLAY_CONDITIONAL_DISABLED
        parts = []
        for c in runtime_dis:
            deps = ", ".join(f"Q0x{q:x}" for q in c.depends_on) or "不明な設定"
            parts.append(f"{c.kind}({c.text}) が {deps} に依存")
        item.hidden_reason = "条件つき操作不可: " + " / ".join(parts)
        return
    item.display_state = DISPLAY_VISIBLE
    item.hidden_reason = ""


def detect_hidden_settings(source: str | Path | bytes,
                           run_uefiextract: bool = False
                           ) -> HiddenSettingsResult:
    """Detect HII/IFR settings and classify display state/risk.

    `source` may be a file path or raw image bytes.  `run_uefiextract`
    is accepted for compatibility; the internal UEFIExtract-equivalent
    decompressor is always used.
    """
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
        label = "<bytes>"
    else:
        path = Path(source)
        data = path.read_bytes()
        label = str(path)
    result, contexts = _analyze(data, label)
    if not result.items and not isinstance(source, (bytes, bytearray)):
        # Last resort: let UEFIExtract unpack the image (it knows
        # vendor compression variants we may not) and scan the
        # extracted bodies for HII.  Detection-only: the container
        # mapping back to the original image is not proven.
        try:
            import subprocess
            import tempfile
            exe = bb.find_uefiextract()
            if exe:
                with tempfile.TemporaryDirectory() as td:
                    work = Path(td) / "image.bin"
                    work.write_bytes(data)
                    proc = subprocess.run([exe, str(work), "all"],
                                   stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL,
                                   timeout=180, check=False)
                    seen_keys = set()
                    for extracted in sorted(Path(td).rglob("*")):
                        if not extracted.is_file() or \
                                extracted == work or \
                                extracted.stat().st_size < 1024:
                            continue
                        blob = extracted.read_bytes()
                        sub, _ctx = _analyze(blob, str(extracted))
                        for item in sub.items:
                            key = (item.prompt, item.form_title,
                                   item.var_name, item.offset)
                            if key in seen_keys:
                                continue
                            seen_keys.add(key)
                            result.items.append(item)
                    if result.items:
                        result.warnings.append(
                            "UEFIExtract展開結果からHIIを検出した"
                            "（検出のみ・表示パッチは不可）")
                    else:
                        result.warnings.append(
                            f"UEFIExtract展開でも検出できなかった"
                            f"（終了コード{proc.returncode}）")
                        contexts = []
        except Exception as e:  # noqa: BLE001
            result.warnings.append(f"UEFIExtractフォールバック失敗: {e}")
    result._contexts = contexts  # type: ignore[attr-defined]
    return result


def format_item_report(item: SettingItem, prepared: "PreparedChange | None" = None
                       ) -> str:
    """Output the specification's required fields for one item."""
    lines = [
        f"項目名: {item.prompt or '（項目名なし）'}",
        f"モジュール: {item.module_name} ({item.module_guid})",
        f"フォーム: {item.form_title or f'FormId 0x{item.form_id:x}' if item.form_id is not None else '不明'}"
        f" / FormSet {item.form_guid}",
        f"項目ID: {'-' if item.question_id is None else f'0x{item.question_id:x}'}"
        f"  型: {item.type}",
        f"変数: {item.var_name or 'なし'}  変数GUID: {item.var_guid or 'なし'}"
        f"  オフセット: {'-' if item.offset is None else f'0x{item.offset:x}'}"
        f"  幅: {'-' if item.width is None else f'{item.width}B'}",
        f"選択肢: {', '.join(str(o.get('value')) + ('=' + o['label'] if o.get('label') else '') for o in item.options) or 'なし'}",
        f"範囲: {item.range if item.range else 'なし'}  既定値: "
        f"{item.default if item.default is not None else 'なし'}",
        f"条件: " + (" / ".join(f"{c.kind}[{c.text}]={c.truth}"
                                for c in item.conditions) or "なし"),
        f"現在値: {item.current_value}",
        f"変更後: {prepared.after_value if prepared else '（未適用）'}",
        f"表示状態: {item.display_state}",
        f"非表示の理由: {item.hidden_reason or '（非表示ではない）'}",
        f"変更時の危険度: {item.risk}（{item.risk_category}）",
        f"根拠: {item.risk_reason}",
        f"戻し方: {prepared.revert_instruction if prepared else '（適用時にバックアップと出力先を指定して記録する）'}",
    ]
    if item.note:
        lines.append(f"備考: {item.note}")
    return "\n".join(lines)


def format_detection_report(result: HiddenSettingsResult) -> str:
    lines = [
        f"隠し設定検出: {result.path}",
        f"サイズ: {result.size} B  SHA-256: {result.sha256}",
        f"検出項目: {len(result.items)}件 / モジュール: {len(result.modules)}件",
    ]
    for item in result.items:
        lines.append("")
        lines.append(format_item_report(item))
    if result.warnings:
        lines.append("")
        lines.append("警告:")
        lines.extend(f"  - {w}" for w in result.warnings)
    return "\n".join(lines)


# --------------------------------------------------- modification checks

@dataclass
class ModificationCheck:
    module_guid: str
    target_offset: int
    target_size: int
    in_ibb: bool = False
    ibb_ranges: list[list[int]] = field(default_factory=list)
    signature_match: bool = False
    unknown_integrity: bool = False
    verdict: str = "可"          # 可 | 禁止 | 不明
    reasons: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return _json_safe(asdict(self))


def _range_overlaps(a: int, b: int, c: int, d: int) -> bool:
    return a < d and c < b


def inspect_modification(image: bytes, target_offset: int, target_size: int,
                         module_guid: str, *,
                         check_digest: bool = True,
                         extra_targets: Iterable[bytes] = ()
                         ) -> ModificationCheck:
    """Inspect whether modifying [target_offset, target_offset+target_size)
    is safe: Boot Guard IBB, vendor hash/signature tables, other known
    integrity structures.  Unknown protection is reported as 不明."""
    checks = ModificationCheck(
        module_guid=module_guid, target_offset=target_offset,
        target_size=target_size)
    end = target_offset + target_size
    if target_offset < 0 or target_size <= 0 or end > len(image):
        checks.verdict = "不明"
        checks.reasons.append("対象範囲がイメージ外")
        return checks
    try:
        ibb_ranges = bb.boot_guard_measured_ranges(image)
    except Exception:  # noqa: BLE001
        ibb_ranges = []
    checks.ibb_ranges = [[a, b] for a, b in ibb_ranges]
    for a, b in ibb_ranges:
        if _range_overlaps(a, b, target_offset, end):
            checks.in_ibb = True
            checks.reasons.append(
                f"Boot GuardのIBB保護範囲 0x{a:x}-0x{b:x} と重なる")
    if check_digest:
        target_variants: list[bytes] = [image[target_offset:end]]
        # Vendor hash tables sometimes cover the FFS body or the section
        # payload rather than the whole file; check those too.
        for skip in (24, 32):
            if target_size > skip:
                target_variants.append(image[target_offset + skip:end])
        target_variants.extend(bytes(t) for t in extra_targets if t)
        digests: list[tuple[str, bytes]] = []
        seen_digests: set[bytes] = set()
        for tv in target_variants:
            if not tv:
                continue
            for algo, digest in (
                    ("MD5", hashlib.md5(tv).digest()),
                    ("SHA-1", hashlib.sha1(tv).digest()),
                    ("SHA-256", hashlib.sha256(tv).digest()),
                    ("SHA-384", hashlib.sha384(tv).digest())):
                if digest not in seen_digests:
                    seen_digests.add(digest)
                    digests.append((algo, digest))
        for algo, digest in digests:
            pos = 0
            while True:
                hit = image.find(digest, pos)
                if hit < 0:
                    break
                pos = hit + 1
                if not _range_overlaps(hit, hit + len(digest),
                                       target_offset, end):
                    checks.signature_match = True
                    checks.reasons.append(
                        f"対象モジュールの{algo}ダイジェストが別領域 "
                        f"0x{hit:x} に存在（署名/ハッシュ表の対象の可能性）")
                    break
            if checks.signature_match:
                break
    # Boot Guard manifests exist but no IBB range could be parsed:
    # the protected scope is unknown, not "outside the IBB".
    if not ibb_ranges and (b"__ACBP__" in image or b"__KEYM__" in image):
        checks.unknown_integrity = True
        checks.reasons.append(
            "Boot GuardマニフェストはあるがIBB保護範囲を解析できない")
    # Known vendor integrity markers whose exact protected scope we do
    # not know how to map.  Boot Guard itself is mapped via IBB above.
    if not checks.in_ibb and not checks.signature_match:
        markers = (b"__BGUP__", b"BIOS Guard", b"BiosGuard", b"__BGPD__")
        for marker in markers:
            if marker in image:
                checks.unknown_integrity = True
                checks.reasons.append(
                    f"既知の保護構造 {marker.decode(errors='replace')} を検出したが"
                    "対象範囲を判定できない")
                break
    if checks.in_ibb or checks.signature_match:
        checks.verdict = "禁止"
    elif checks.unknown_integrity:
        checks.verdict = "不明"
    else:
        checks.verdict = "可"
        checks.reasons.append(
            "IBB外・既知の署名/ハッシュ表に対象モジュールのダイジェストなし")
    return checks


# ------------------------------------------------------------ diff helpers

@dataclass
class DiffChunk:
    offset: int
    before: bytes
    after: bytes


def diff_bytes(before: bytes, after: bytes) -> tuple[list[DiffChunk], int]:
    """Return contiguous changed runs and total changed byte count."""
    if len(before) != len(after):
        raise ValueError("差分対象のサイズが異なる")
    chunks: list[DiffChunk] = []
    changed = 0
    i = 0
    n = len(before)
    while i < n:
        if before[i] == after[i]:
            i += 1
            continue
        start = i
        while i < n and before[i] != after[i]:
            i += 1
        chunks.append(DiffChunk(start, before[start:i], after[start:i]))
        changed += i - start
    return chunks, changed


def _diff_ranges(chunks: list[DiffChunk]) -> list[list[int]]:
    return [[c.offset, c.offset + len(c.before)] for c in chunks]


def _format_diff(chunks: list[DiffChunk], changed: int,
                 max_chunks: int = 32) -> str:
    if not chunks:
        return "差分なし"
    ranges = _diff_ranges(chunks)
    lines = [
        f"変更バイト数: {changed} バイト / 変更区間: {len(ranges)}件",
        "変更範囲: " + ", ".join(
            f"0x{a:08x}-0x{b:08x}" for a, b in ranges[:16])
        + (f" 他{len(ranges) - 16}区間" if len(ranges) > 16 else ""),
    ]
    for chunk in chunks[:max_chunks]:
        old = chunk.before[:16].hex(" ").upper()
        new = chunk.after[:16].hex(" ").upper()
        suffix = "…" if len(chunk.before) > 16 else ""
        lines.append(
            f"  0x{chunk.offset:08x}: {old}{suffix} -> {new}{suffix}")
    if len(chunks) > max_chunks:
        lines.append(f"  … 他 {len(chunks) - max_chunks} 区間")
    return "\n".join(lines)


# --------------------------------------------------------- prepared change

@dataclass
class PreparedChange:
    mode: str
    item: SettingItem
    allowed: bool
    refusal_reasons: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    modification: ModificationCheck | None = None
    diff_chunks: list[DiffChunk] = field(default_factory=list)
    changed_bytes: int = 0
    before_sha256: str = ""
    after_sha256: str | None = None
    new_bytes: bytes | None = field(default=None, repr=False)
    original_slice_offset: int = 0
    original_slice: bytes = b""
    current_value: str = ""
    after_value: str = ""
    hidden_reason: str = ""
    risk: str = RISK_UNKNOWN
    risk_reason: str = ""
    revert_instruction: str = ""
    summary: str = ""

    @property
    def mode_label(self) -> str:
        return {MODE_SHOW: MODE_SHOW_LABEL, MODE_HIDE: MODE_HIDE_LABEL}.get(
            self.mode, MODE_VALUE_LABEL)

    def report(self) -> str:
        lines = [
            f"操作: {self.mode_label}",
            format_item_report(self.item, self),
        ]
        if self.modification is not None:
            m = self.modification
            lines.append(
                f"改変検査: {m.verdict}（IBB内={'はい' if m.in_ibb else 'いいえ'}"
                f" / 署名・ハッシュ表一致={'はい' if m.signature_match else 'いいえ'}）")
            lines.extend(f"  根拠: {r}" for r in m.reasons)
        if self.notes:
            lines.extend(f"注意: {n}" for n in self.notes)
        lines.append("適用可否: " + (
            "可" if self.allowed else
            "拒否（" + " / ".join(self.refusal_reasons) + "）"))
        if self.diff_chunks and self.new_bytes is not None:
            if self.changed_bytes > 65536:
                lo = min(c.offset for c in self.diff_chunks)
                hi = max(c.offset + len(c.before)
                         for c in self.diff_chunks)
                lines.append(
                    f"差分: {self.changed_bytes} バイト"
                    f"（0x{lo:08x}-0x{hi:08x}）。"
                    "圧縮セクションを再圧縮したため圧縮バイト列全体が"
                    "変わる。展開後の中身は意図した変更以外同一で、"
                    "差分は対象FFSの範囲内に収まることを確認済み")
            else:
                lines.append("変更前後の差分:")
                lines.append(_format_diff(self.diff_chunks,
                                          self.changed_bytes))
        if self.summary:
            lines.append(f"内容: {self.summary}")
        lines.append(f"戻し方: {self.revert_instruction}")
        return "\n".join(lines)


def _find_context(contexts: list[_ItemContext],
                  item: SettingItem) -> _ItemContext | None:
    for ctx in contexts:
        if ctx.item.key == item.key:
            return ctx
    return None


def _default_revert_instruction(before_sha: str) -> str:
    return (f"適用前のバックアップ（SHA-256 {before_sha}）を書き戻す。"
            "または apply_change の記録ファイルから revert_change() を"
            "実行すると元のファイルと同一のSHA-256に戻る")


def _base_prepared(data: bytes, item: SettingItem, mode: str) -> PreparedChange:
    return PreparedChange(
        mode=mode, item=item, allowed=False,
        before_sha256=_sha256(data), current_value=item.current_value,
        hidden_reason=item.hidden_reason, risk=item.risk,
        risk_reason=item.risk_reason,
        revert_instruction=_default_revert_instruction(_sha256(data)))


def _check_item_risk(item: SettingItem, reasons: list[str]) -> None:
    if item.risk in (RISK_PROHIBITED, RISK_UNKNOWN):
        reasons.append(f"危険度が「{item.risk}」のため有効化の対象にしない")


def prepare_show(data: bytes, item: SettingItem,
                 hide: bool = False) -> PreparedChange:
    """Prepare an IFR visibility patch for exactly one hidden item.

    The patch replaces only the condition expression(s) that hide this
    item with FALSE, then rebuilds the package list, sections, LZMA and
    FFS checksums.  The original image is not modified.
    """
    result, contexts = _analyze(data)
    cur = result.find(item)
    prepared = _base_prepared(data, item, MODE_HIDE if hide else MODE_SHOW)
    if cur is None:
        prepared.refusal_reasons.append("対象項目が現在のイメージに見つからない")
        prepared.summary = "IFR条件のパッチ"
        return prepared
    ctx = _find_context(contexts, cur)
    item = cur
    prepared.item = item
    prepared.current_value = item.current_value
    prepared.hidden_reason = item.hidden_reason
    prepared.risk = item.risk
    prepared.risk_reason = item.risk_reason
    if hide:
        prepared.after_value = "非表示になる（SuppressIf True で包む）"
        prepared.summary = "IFRへ非表示条件を追加（値は変更しない）"
    else:
        prepared.after_value = "表示される（IFRの非表示条件を False に変更）"
        prepared.summary = "IFR条件式のパッチ（表示する操作のみ。値は変更しない）"
    reasons: list[str] = []
    _check_item_risk(item, reasons)
    if item.display_state == DISPLAY_UNKNOWN:
        reasons.append("表示状態が「不明」の項目は有効化しない")
    if not hide and item.display_state == DISPLAY_VISIBLE:
        reasons.append("すでに表示中（表示する操作は不要）")
    if hide and item.display_state in (
            DISPLAY_ALWAYS_HIDDEN, DISPLAY_CONDITIONAL_HIDDEN,
            DISPLAY_UNREACHABLE):
        reasons.append(f"すでに{item.display_state}（非表示にする操作は不要）")
    if ctx is None:
        reasons.append("内部解析コンテキストが見つからない")
        prepared.refusal_reasons.extend(reasons)
        return prepared
    ffs = ctx.doc.ffs
    outer_ffs = ctx.doc.container_ffs or ffs
    check = inspect_modification(data, outer_ffs.offset, outer_ffs.size,
                                 outer_ffs.guid)
    prepared.modification = check
    if check.verdict == "禁止":
        reasons.extend(f"改変禁止: {r}" for r in check.reasons)
    elif check.verdict == "不明":
        reasons.extend(f"改変の安全性を判定できない: {r}" for r in check.reasons)
    if reasons:
        prepared.refusal_reasons.extend(dict.fromkeys(reasons))
        return prepared
    leaf = ctx.doc.package_list.leaf
    blob = ctx.doc.package_list.blob
    if leaf is not None:
        def _path(nodes, target, trail=()):
            for node in nodes:
                if node is target:
                    return trail + (node,)
                found = _path(node.children, target, trail + (node,))
                if found:
                    return found
            return None
        path = _path(ffs.sections, leaf) or ()
        for node in path:
            if node.stype == 0x02 and node.guid not in (
                    hii_ifr.LZMA_GUID, hii_ifr.CRC32_GUID,
                    hii_ifr.TIANO_GUID):
                prepared.refusal_reasons.append(
                    f"未知のGUID定義セクション {node.guid} の内側にあるため、"
                    "署名・暗号化の対象かどうか判定できない（不明）")
                return prepared
    if leaf is None or not ctx.doc.package_list.patchable:
        prepared.refusal_reasons.append(
            "対象のHIIパッケージが書き換え可能なセクション内にない")
        return prepared
    if hide and leaf.leaf_kind == "pe32":
        prepared.refusal_reasons.append(
            "PE32埋め込み項目はサイズを変える非表示化ができない"
            "（表示する操作のみ同サイズで可能）")
        return prepared
    # Evaluate hiding conditions again and collect expression edits.
    hiding = [c for c in ctx.raw.conditions
              if c.kind in _HIDING_CONDITIONS]
    evals = [evaluate_condition(c, ctx.raw.question_id) for c in hiding]
    bad = [e for e in evals if not e.parse_ok]
    if bad:
        prepared.refusal_reasons.append(
            "条件式を解析できないため有効化できない: "
            + " / ".join(e.reason for e in bad))
        return prepared
    forms = ctx.doc.forms_data
    # Edits are (start, end, replacement_bytes).
    edits: list[tuple[int, int, bytes]] = []
    patched_kinds: list[str] = []
    if hide:
        node = ctx.raw.node
        node_end = node.scope_end or node.end
        if not (0 <= node.offset < node_end <= len(forms)):
            prepared.refusal_reasons.append("対象項目のIFR範囲を特定できない")
            return prepared
        edits.append((node.offset, node.offset,
                      bytes([hii_ifr.OP_SUPPRESS_IF, 0x82,
                             hii_ifr.OP_TRUE, 0x02])))
        edits.append((node_end, node_end, bytes([hii_ifr.OP_END, 0x02])))
        patched_kinds.append("SuppressIf(True) で項目を包む")
    else:
        for cond, ev in zip(hiding, evals):
            if ev.truth in ("true", "runtime"):
                if leaf.leaf_kind == "pe32":
                    # Same-size in-place False: False, then Dup/And
                    # pairs (False & False = False) fill the rest.
                    length = cond.expr_end - cond.expr_start
                    if length < 2 or length % 2:
                        prepared.refusal_reasons.append(
                            "条件式を同サイズで置き換えられない")
                        return prepared
                    rep_bytes = bytes([hii_ifr.OP_FALSE, 0x02])
                    rest = length - 2
                    if rest % 4 == 2:
                        if rest < 4:
                            prepared.refusal_reasons.append(
                                "条件式を同サイズで置き換えられない")
                            return prepared
                        rep_bytes += bytes([hii_ifr.OP_NOT, 0x02,
                                            hii_ifr.OP_NOT, 0x02])
                        rest -= 4
                    while rest:
                        rep_bytes += bytes([0x57, 0x02,
                                            hii_ifr.OP_AND, 0x02])
                        rest -= 4
                    edits.append((cond.expr_start, cond.expr_end,
                                  rep_bytes))
                else:
                    edits.append((cond.expr_start, cond.expr_end,
                                  bytes([hii_ifr.OP_FALSE, 0x02])))
                patched_kinds.append(f"{cond.kind}({ev.text})")
    # Unreachable form: add a Ref entry to a reachable root form in the
    # same FormSet (menu reference patch), keeping the change one item.
    if not hide and item.display_state == DISPLAY_UNREACHABLE:
        target_form = next((f for f in ctx.formset.forms
                            if f.form_id == ctx.raw.form_id), None)
        root_form = next((f for f in ctx.formset.forms if f.reachable),
                         ctx.formset.forms[0] if ctx.formset.forms else None)
        if target_form is None or root_form is None \
                or target_form.form_id is None:
            prepared.refusal_reasons.append(
                "到達不能フォームへのメニュー参照パッチの対象を特定できない")
            return prepared
        insert_at = root_form.node.scope_end - 2
        if not (0 <= insert_at < len(forms)
                and forms[insert_at] == hii_ifr.OP_END
                and (forms[insert_at + 1] & 0x7F) == 2):
            prepared.refusal_reasons.append(
                "ルートフォームの終端(End)を特定できない")
            return prepared
        used_qids = [q.question_id for q in ctx.formset.questions
                     if q.question_id is not None]
        new_qid = (max(used_qids) + 1) if used_qids else 1
        if new_qid > 0xFFFF:
            prepared.refusal_reasons.append("追加するメニュー参照のIDが枯渇")
            return prepared
        prompt_id = root_form.title_id or ctx.formset.title_id
        ref_raw = (bytes([hii_ifr.OP_REF, 15])
                   + struct.pack("<HHHHHB", prompt_id, 0, new_qid, 0, 0, 0)
                   + struct.pack("<H", target_form.form_id))
        edits.append((insert_at, insert_at, ref_raw))
        patched_kinds.append(
            f"Ref(FormId=0x{target_form.form_id:x} をルートフォームへ追加)")
    if not edits:
        prepared.refusal_reasons.append(
            "非表示条件を追加できない" if hide else
            "置き換える非表示条件が見つからない")
        return prepared
    for start, end, _rep in edits:
        if start < 0 or end < start or end > len(forms):
            prepared.refusal_reasons.append("条件式の範囲がIFR外")
            return prepared
    edits.sort(key=lambda se: se[0])
    for (s1, e1, _r1), (s2, e2, _r2) in zip(edits, edits[1:]):
        if s2 < e1 or (s2 == s1 and e1 == e2):
            prepared.refusal_reasons.append("条件式のパッチ範囲が重なる")
            return prepared
    new_forms = bytearray(forms)
    for start, end, rep in sorted(edits, key=lambda se: se[0], reverse=True):
        new_forms[start:end] = rep
    # Rebuild package list blob: forms package length and list length.
    plist = ctx.doc.package_list
    pkg = ctx.doc.package
    list_start = plist.list_offset
    list_end = list_start + plist.list_length
    if not (list_start <= pkg.offset and pkg.offset + pkg.length <= list_end
            and ctx.doc.forms_abs_offset == pkg.offset + 4):
        prepared.refusal_reasons.append("formsパッケージの位置関係が不正")
        return prepared
    new_pkg_len = 4 + len(new_forms)
    if new_pkg_len > 0xFFFFFF:
        prepared.refusal_reasons.append("formsパッケージがサイズ上限を超える")
        return prepared
    old_word = struct.unpack_from("<I", blob, pkg.offset)[0]
    if (old_word & 0xFFFFFF) != pkg.length:
        prepared.refusal_reasons.append("formsパッケージ長が一致しない")
        return prepared
    new_word = (old_word & 0xFF000000) | new_pkg_len
    new_list = (
        blob[list_start:pkg.offset]
        + struct.pack("<I", new_word)
        + bytes(new_forms)
        + blob[pkg.offset + pkg.length:list_end])
    new_list = bytearray(new_list)
    if not plist.standalone:
        struct.pack_into("<I", new_list, 16, len(new_list))
    new_blob = blob[:list_start] + bytes(new_list) + blob[list_end:]
    if leaf.leaf_kind == "pe32" and len(new_blob) != len(blob):
        prepared.refusal_reasons.append(
            "PE32埋め込み項目は同サイズでしか書き換えられない")
        return prepared
    try:
        if ctx.doc.container_ffs is not None:
            inner = hii_ifr.rebuild_ffs(
                ctx.doc.container_image, ffs, {id(leaf): bytes(new_blob)})
            new_image = hii_ifr.rebuild_ffs(
                data, ctx.doc.container_ffs,
                {id(ctx.doc.container_leaf): inner})
        else:
            new_image = hii_ifr.rebuild_ffs(
                data, ffs, {id(leaf): bytes(new_blob)})
    except hii_ifr.SectionRebuildError as e:
        prepared.refusal_reasons.append(str(e))
        return prepared
    prepared.summary = (
        ("IFRへ非表示条件を追加して非表示にする" if hide else
         "IFRの可視条件/メニュー参照をパッチして表示する")
        + "（値の変更は含まない）: "
        + " / ".join(patched_kinds))
    # Validate diff confinement / checksum / re-extraction.
    chunks, changed = diff_bytes(data, new_image)
    bad_diffs = [c.offset for c in chunks
                 if not (outer_ffs.offset <= c.offset
                         and c.offset + len(c.before)
                         <= outer_ffs.offset + outer_ffs.size)]
    if bad_diffs:
        prepared.refusal_reasons.append(
            f"意図した番地（FFS 0x{outer_ffs.offset:x}-"
            f"0x{outer_ffs.offset + outer_ffs.size:x}）"
            f"以外に差分がある: 0x{bad_diffs[0]:x}")
        return prepared
    ok, msg = hii_ifr.ffs_checksums_valid(
        new_image, outer_ffs.offset, outer_ffs.size)
    if not ok:
        prepared.refusal_reasons.append(f"FFSチェックサム検証に失敗: {msg}")
        return prepared
    res2, contexts2 = _analyze(new_image)
    cur2 = res2.find(item)
    if cur2 is None:
        prepared.refusal_reasons.append("変更後に再展開・再解析できない")
        return prepared
    want_state = DISPLAY_ALWAYS_HIDDEN if hide else DISPLAY_VISIBLE
    if not any(cur2.key == c.item.key
               for c in contexts2 if c.item.display_state == want_state):
        prepared.refusal_reasons.append(
            f"パッチ後も{want_state}にならない（{cur2.display_state}）")
        return prepared
    prepared.modification = check
    prepared.diff_chunks = chunks
    prepared.changed_bytes = changed
    prepared.after_sha256 = _sha256(new_image)
    prepared.new_bytes = new_image
    prepared.original_slice_offset = outer_ffs.offset
    prepared.original_slice = data[outer_ffs.offset:
                                   outer_ffs.offset + outer_ffs.size]
    prepared.revert_instruction = _default_revert_instruction(prepared.before_sha256)
    prepared.allowed = True
    prepared.refusal_reasons = []
    return prepared


def _normalize_new_value(item: SettingItem, new_value: Any) -> tuple[Any, str | None]:
    if item.type == "checkbox":
        if isinstance(new_value, bool):
            return int(new_value), None
        if isinstance(new_value, (int, str)):
            s = str(new_value).strip().lower()
            if s in ("1", "true", "on", "yes", "有効", "enable", "enabled"):
                return 1, None
            if s in ("0", "false", "off", "no", "無効", "disable", "disabled"):
                return 0, None
        return None, "チェックボックスは 0/1（有効/無効）で指定する"
    if item.type in ("one_of", "numeric"):
        val: int | None = None
        if isinstance(new_value, bool):
            val = int(new_value)
        elif isinstance(new_value, int):
            val = new_value
        elif isinstance(new_value, str):
            s = new_value.strip()
            if item.type == "one_of":
                for opt in item.options:
                    label = str(opt.get("label") or "").strip()
                    if label and s.casefold() == label.casefold():
                        try:
                            val = int(opt.get("value"))
                        except (TypeError, ValueError):
                            val = None
                        break
            if val is None:
                try:
                    val = int(s, 0)
                except ValueError:
                    return None, f"数値として解釈できない: {new_value!r}"
        else:
            return None, f"値の型が不正: {type(new_value).__name__}"
        if item.type == "one_of":
            allowed_values = [o.get("value") for o in item.options]
            if allowed_values and val not in allowed_values:
                return None, (f"選択肢にない値 {val}（許可: "
                              + ", ".join(str(v) for v in allowed_values) + "）")
        else:
            rng = item.range or {}
            lo, hi, step = rng.get("min"), rng.get("max"), rng.get("step")
            if lo is not None and val < lo:
                return None, f"範囲下限 {lo} 未満"
            if hi is not None and val > hi:
                return None, f"範囲上限 {hi} 超過"
            if step and lo is not None and (val - lo) % step:
                return None, f"ステップ {step} に合わない"
        if item.width is not None:
            if val < 0 or val >= (1 << (8 * item.width)):
                return None, f"{item.width}バイトの範囲に収まらない"
        return val, None
    return None, f"型 {item.type} の値変更は未対応"


def _find_containing_ffs(data: bytes, offset: int, size: int) -> hii_ifr.FfsFile | None:
    try:
        fvs = bb.scan_fvs(data)
    except Exception:  # noqa: BLE001
        return None
    for fv in fvs:
        for pos, fsize in bb._iter_ffs_files(data, fv):
            if pos <= offset and offset + size <= pos + fsize:
                hdr = data[pos:pos + 24]
                attrs = hdr[0x13]
                hdr_size = 32 if attrs & 0x01 else 24
                guid = hii_ifr._uuid(hdr[:16]) or ""
                return hii_ifr.FfsFile(
                    pos, fsize, hdr_size, guid, hdr[0x12], attrs, hdr[0x17])
    return None


def prepare_value(data: bytes, item: SettingItem, new_value: Any
                  ) -> PreparedChange:
    """Prepare a single NVRAM variable value change (no IFR patch)."""
    result, contexts = _analyze(data)
    cur = result.find(item)
    prepared = _base_prepared(data, item, MODE_VALUE)
    prepared.summary = "NVRAM変数の該当位置だけを書き換える（表示パッチは含まない）"
    if cur is None:
        prepared.refusal_reasons.append("対象項目が現在のイメージに見つからない")
        return prepared
    item = cur
    prepared.item = item
    prepared.current_value = item.current_value
    prepared.hidden_reason = item.hidden_reason
    prepared.risk = item.risk
    prepared.risk_reason = item.risk_reason
    reasons: list[str] = []
    _check_item_risk(item, reasons)
    if item.display_state == DISPLAY_UNKNOWN:
        reasons.append("表示状態が「不明」の項目は有効化しない")
    val, err = _normalize_new_value(item, new_value)
    if err:
        reasons.append(err)
    if item.offset is None or item.width is None or not item.var_name \
            or not item.var_guid:
        reasons.append("書き換え対象の変数（名前/GUID/オフセット/幅）が不明")
    if reasons:
        prepared.refusal_reasons.extend(dict.fromkeys(reasons))
        return prepared
    assert val is not None
    loc = _find_variable_location(data, item)
    if loc is None:
        prepared.refusal_reasons.append(
            "NVRAM変数がイメージ内に見つからない"
            "（AMI NVAR等の未対応形式の可能性）")
        return prepared
    same = [v for store in find_variable_stores(data)
            for v in store["variables"]
            if v.name == item.var_name
            and v.vendor.lower() == (item.var_guid or "").lower()
            and v.state == 0x3F]
    if len(same) > 1:
        prepared.refusal_reasons.append(
            f"同名・同GUIDの有効な変数が{len(same)}件あり、"
            "どれが現在値か特定できない")
        return prepared
    if loc.store_auth:
        prepared.refusal_reasons.append(
            "認証付き変数ストアは書き換えない（整合性検査があるため）")
        return prepared
    if item.offset + item.width > len(loc.data):
        prepared.refusal_reasons.append(
            f"変数オフセット 0x{item.offset:x} + 幅{item.width} が変数長 "
            f"{len(loc.data)} を超える")
        return prepared
    new_raw = int(val).to_bytes(item.width, "little")
    cur_raw = loc.data[item.offset:item.offset + item.width]
    if new_raw == cur_raw:
        prepared.refusal_reasons.append("現在値と同じなので変更不要")
        return prepared
    target_off = loc.data_offset + item.offset
    target_end = target_off + item.width
    check = inspect_modification(data, target_off, item.width,
                                 item.var_guid, check_digest=False)
    prepared.modification = check
    if check.verdict != "可":
        prepared.refusal_reasons.append(
            f"改変検査で拒否: {check.verdict}（{' / '.join(check.reasons)}）")
        return prepared
    containing = _find_containing_ffs(data, target_off, item.width)
    if containing is not None and containing.attrs & 0x40:
        # Changing only the variable bytes would invalidate a file checksum.
        prepared.refusal_reasons.append(
            "変数を含むFFSにファイルチェックサムがあるため、値だけの"
            "書き換えでは整合性が壊れる")
        return prepared
    new_image = bytearray(data)
    new_image[target_off:target_end] = new_raw
    new_bytes = bytes(new_image)
    chunks, changed = diff_bytes(data, new_bytes)
    if any(not (target_off <= c.offset
                and c.offset + len(c.before) <= target_end)
           for c in chunks):
        prepared.refusal_reasons.append("意図した変数位置以外に差分がある")
        return prepared
    # Re-read the variable from the modified image to be sure.
    loc2 = _find_variable_location(new_bytes, item)
    if loc2 is None or loc2.data[item.offset:item.offset + item.width] != new_raw:
        prepared.refusal_reasons.append("変更後の変数値を読み戻せない")
        return prepared
    prepared.diff_chunks = chunks
    prepared.changed_bytes = changed
    prepared.after_sha256 = _sha256(new_bytes)
    prepared.new_bytes = new_bytes
    prepared.original_slice_offset = target_off
    prepared.original_slice = data[target_off:target_end]
    prepared.after_value = _format_value(item, bool(val) if item.type == "checkbox"
                                         else val)
    if item.display_state in (DISPLAY_ALWAYS_HIDDEN,
                              DISPLAY_CONDITIONAL_HIDDEN,
                              DISPLAY_DISABLED,
                              DISPLAY_CONDITIONAL_DISABLED):
        prepared.notes.append(
            "この操作は値だけを変更する。表示状態は変わらない"
            "（表示する操作は別途、1項目ずつ行う）")
    prepared.summary = (
        f"NVRAM変数 {item.var_name}（{item.var_guid}）のオフセット "
        f"0x{item.offset:x} を {prepared.current_value} → "
        f"{prepared.after_value} に変更（表示パッチなし）")
    prepared.allowed = True
    prepared.refusal_reasons = []
    return prepared


# --------------------------------------------------------------- apply/revert

class ApplicationRefused(ValueError):
    """Raised when any required application precondition is not met."""

    def __init__(self, reasons: Sequence[str]):
        self.reasons = list(reasons)
        super().__init__("適用を拒否した: " + " / ".join(self.reasons))


@dataclass
class ApplyRecord:
    schema: int
    mode: str
    item: dict[str, Any]
    before_sha256: str
    after_sha256: str
    output_path: str
    output_sha256: str
    risk: str
    risk_reason: str
    hidden_reason: str
    after_value: str
    diff_ranges: list[list[int]]
    changed_bytes: int
    revert_slice_offset: int
    revert_slice_size: int
    revert_slice_b64: str
    revert_instruction: str
    boot_check_result: str = BOOT_UNKNOWN
    boot_check_note: str = ""
    applied_at: str = ""
    record_path: str = ""
    reverted_to: str = ""
    reverted_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ApplyRecord":
        fields = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in d.items() if k in fields})


@dataclass
class RevertResult:
    output_path: str
    sha256: str
    original_sha256: str
    matches_original: bool
    record_path: str = ""


def _normalize_boot_result(result: str) -> str:
    key = str(result).strip()
    if key in _BOOT_ALIASES:
        return _BOOT_ALIASES[key]
    if key.lower() in _BOOT_ALIASES:
        return _BOOT_ALIASES[key.lower()]
    raise ValueError(
        f"起動確認の結果が不正: {result!r}（{BOOT_OK}/{BOOT_FAILED}/{BOOT_UNKNOWN}）")


def check_apply_conditions(prepared: PreparedChange, *,
                           backup_paths: Sequence[str | Path],
                           dump_from_working_state: bool,
                           spi_recovery_confirmed: bool,
                           diff_confirmed: bool,
                           base_sha256: str | None = None,
                           base_path: str | Path | None = None
                           ) -> list[str]:
    """Return reasons why application must be refused (empty = allowed)."""
    reasons: list[str] = []
    if not prepared.allowed or prepared.new_bytes is None:
        reasons.extend(prepared.refusal_reasons
                       or ["変更が準備できていない（適用不可）"])
    if prepared.item.risk in (RISK_PROHIBITED, RISK_UNKNOWN):
        reasons.append(f"危険度が「{prepared.item.risk}」のため適用しない")
    if prepared.item.display_state == DISPLAY_UNKNOWN:
        reasons.append("表示状態が「不明」の項目は適用しない")
    if prepared.modification is not None and prepared.modification.verdict != "可":
        reasons.append(f"改変検査が「{prepared.modification.verdict}」")
    want = base_sha256 or prepared.before_sha256
    backups = list(backup_paths or [])
    if len(backups) < 2:
        reasons.append("一致する2回分のバックアップが指定されていない")
    resolved = []
    for bp in backups:
        try:
            resolved.append(Path(bp).resolve())
        except OSError:
            resolved.append(Path(bp))
    if len(set(resolved)) < len(resolved):
        reasons.append(
            "同じファイルを2回指定しても2回分のバックアップにはならない")
    if base_path is not None:
        try:
            base_resolved = Path(base_path).resolve()
        except OSError:
            base_resolved = Path(base_path)
        if base_resolved in resolved:
            reasons.append(
                "ベースイメージ自身はバックアップとして数えない"
                "（別に取得した2回分を指定する）")
    backup_hashes: list[str] = []
    for bp in backups:
        try:
            h = _sha256(Path(bp).read_bytes())
        except OSError as e:
            reasons.append(f"バックアップを読めない: {bp} ({e})")
            continue
        backup_hashes.append(h)
        if h != want:
            reasons.append(
                f"バックアップのSHA-256が元イメージと一致しない: {bp}")
    if len(backup_hashes) >= 2 and len(set(backup_hashes)) != 1:
        reasons.append("2回分のバックアップが互いに一致しない")
    if not dump_from_working_state:
        reasons.append("正常に起動する状態で取得したダンプであることの確認がない")
    if not spi_recovery_confirmed:
        reasons.append("SPIプログラマで復旧できることの確認がない")
    if not diff_confirmed:
        reasons.append("変更前後の差分の確認がない")
    return list(dict.fromkeys(reasons))


def apply_change(prepared: PreparedChange, base_path: str | Path,
                 output_path: str | Path, *,
                 backup_paths: Sequence[str | Path],
                 dump_from_working_state: bool,
                 spi_recovery_confirmed: bool,
                 diff_confirmed: bool,
                 boot_check_result: str = BOOT_UNKNOWN) -> ApplyRecord:
    """Apply one prepared change to a new file, enforcing every condition.

    Never overwrites the base image or a backup.  Writes a sidecar
    `<output>.hidden-settings.json` recording the diff, risk, revert
    bytes, and boot check result (default 未確認; update it with
    `record_boot_result` after testing a boot).
    """
    base = Path(base_path)
    try:
        base_data = base.read_bytes()
    except OSError as e:
        raise ApplicationRefused([f"ベースイメージを読めない: {e}"]) from e
    base_hash = _sha256(base_data)
    if base_hash != prepared.before_sha256:
        raise ApplicationRefused([
            "ベースファイルが準備時の内容と異なる",
            f"準備時 {prepared.before_sha256} / 現在 {base_hash}"])
    reasons = check_apply_conditions(
        prepared, backup_paths=backup_paths,
        dump_from_working_state=dump_from_working_state,
        spi_recovery_confirmed=spi_recovery_confirmed,
        diff_confirmed=diff_confirmed, base_sha256=base_hash,
        base_path=base)
    if reasons:
        raise ApplicationRefused(reasons)
    if prepared.new_bytes is None or prepared.after_sha256 is None:
        raise ApplicationRefused(["変更後のバイト列がない"])
    if _sha256(prepared.new_bytes) != prepared.after_sha256:
        raise ApplicationRefused(["準備した変更後のバイト列のハッシュが一致しない"])
    out = Path(output_path)
    out_resolved = out.resolve()
    protected = {base.resolve()}
    for bp in backup_paths:
        try:
            protected.add(Path(bp).resolve())
        except OSError:
            pass
    if out_resolved in protected:
        raise ApplicationRefused(["入力ファイル（ベース/バックアップ）への上書きは禁止"])
    record_path = Path(str(out) + ".hidden-settings.json")
    if out.exists() or record_path.exists():
        raise ApplicationRefused([
            "出力先または記録ファイルが既に存在する（上書きしない）: "
            f"{out}"])
    boot_result = _normalize_boot_result(boot_check_result)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(prepared.new_bytes)
    written = out.read_bytes()
    if _sha256(written) != prepared.after_sha256:
        raise ApplicationRefused(["保存後のファイルを読み戻すとハッシュが一致しない"])
    record = ApplyRecord(
        schema=1, mode=prepared.mode,
        item=prepared.item.as_dict(),
        before_sha256=prepared.before_sha256,
        after_sha256=prepared.after_sha256,
        output_path=str(out),
        output_sha256=_sha256(written),
        risk=prepared.risk,
        risk_reason=prepared.risk_reason,
        hidden_reason=prepared.hidden_reason,
        after_value=prepared.after_value,
        diff_ranges=_diff_ranges(prepared.diff_chunks),
        changed_bytes=prepared.changed_bytes,
        revert_slice_offset=prepared.original_slice_offset,
        revert_slice_size=len(prepared.original_slice),
        revert_slice_b64=base64.b64encode(
            prepared.original_slice).decode("ascii"),
        revert_instruction=prepared.revert_instruction,
        boot_check_result=boot_result,
        boot_check_note="",
        applied_at=_now_iso(),
    )
    record.record_path = str(record_path)
    Path(record.record_path).write_text(
        json.dumps(record.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8")
    return record


def load_record(record_path: str | Path) -> ApplyRecord:
    data = json.loads(Path(record_path).read_text(encoding="utf-8"))
    return ApplyRecord.from_dict(data)


def record_boot_result(record: ApplyRecord | str | Path, result: str,
                       note: str = "") -> ApplyRecord:
    """Record the boot check result for one applied change."""
    if isinstance(record, (str, Path)):
        rec = load_record(record)
        rpath = Path(record)
    else:
        rec = record
        rpath = Path(rec.record_path)
    rec.boot_check_result = _normalize_boot_result(result)
    rec.boot_check_note = note
    if rpath and str(rpath) not in ("", "."):
        rpath.write_text(
            json.dumps(rec.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
    return rec


def revert_change(record: ApplyRecord | str | Path,
                  output_path: str | Path | None = None) -> RevertResult:
    """Undo one applied change and verify the original file hash.

    The revert replaces exactly the recorded slice (the target FFS file
    for a show patch, the variable bytes for a value patch) with the
    original bytes stored in the apply record, writes to a new file
    (default `<applied>_reverted.bin`), and checks SHA-256 against the
    pre-apply image.
    """
    if isinstance(record, (str, Path)):
        rec = load_record(record)
        rpath = Path(record)
    else:
        rec = record
        rpath = Path(rec.record_path) if rec.record_path else None
    applied = Path(rec.output_path)
    try:
        data = applied.read_bytes()
    except OSError as e:
        raise ApplicationRefused([f"適用後のファイルを読めない: {e}"]) from e
    if _sha256(data) != rec.after_sha256:
        raise ApplicationRefused([
            "適用後のファイルが記録時のSHA-256と異なる（別の変更が加わった）"])
    original_slice = base64.b64decode(rec.revert_slice_b64)
    off = rec.revert_slice_offset
    size = rec.revert_slice_size
    if len(original_slice) != size or off < 0 or off + size > len(data):
        raise ApplicationRefused(["記録された戻し範囲が不正"])
    restored = data[:off] + original_slice + data[off + size:]
    if output_path is None:
        out = applied.with_name(applied.stem + "_reverted" + applied.suffix)
    else:
        out = Path(output_path)
    if out.resolve() == applied.resolve():
        raise ApplicationRefused(["戻し先が適用後ファイルと同じ（別名を指定する）"])
    if out.exists():
        raise ApplicationRefused([
            f"戻し先が既に存在する（上書きしない）: {out}"])
    digest = _sha256(restored)
    matches = digest == rec.before_sha256
    if not matches:
        raise ApplicationRefused([
            "戻し後のSHA-256が元ファイルと一致しないため書き込まない: "
            f"{digest} != {rec.before_sha256}"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(restored)
    written = out.read_bytes()
    if _sha256(written) != digest:
        raise ApplicationRefused(["戻し先を読み戻すとハッシュが一致しない"])
    rec.reverted_to = str(out)
    rec.reverted_sha256 = digest
    if rpath is not None and str(rpath) not in ("", ".") \
            and rpath.exists():
        rpath.write_text(
            json.dumps(rec.to_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8")
    return RevertResult(output_path=str(out), sha256=digest,
                        original_sha256=rec.before_sha256,
                        matches_original=matches,
                        record_path=str(rpath) if rpath else "")


