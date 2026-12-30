"""Structural feature extraction for the Random Forest payload classifier.

Turns a raw input string into a fixed-length numeric vector (Report Ch 2.5.3,
step 2 "Feature Extraction"). The first three features are the ones stored in
the payload_features table: special_char_ratio, sql_keyword_count and
html_tag_count.
"""

from __future__ import annotations

import html
import math
import re
from collections import Counter
from urllib.parse import unquote_plus

MAX_TEXT_LENGTH = 4000

SQL_KEYWORDS = (
    "select", "union", "insert", "update", "delete", "drop", "from", "where",
    "and", "or", "having", "group", "order", "by", "exec", "execute", "sleep",
    "benchmark", "waitfor", "delay", "information_schema", "table", "database",
    "char", "concat", "cast", "convert", "null", "like", "limit", "into", "values",
)
_SQL_KEYWORD_RE = re.compile(r"\b(" + "|".join(SQL_KEYWORDS) + r")\b", re.I)
_HTML_TAG_RE = re.compile(r"<\s*/?\s*[a-z][a-z0-9]*[^>]*>", re.I)
_SCRIPT_RE = re.compile(r"<\s*/?\s*script|javascript\s*:|vbscript\s*:", re.I)
_EVENT_RE = re.compile(r"\bon[a-z]{3,}\s*=", re.I)
_JS_FUNC_RE = re.compile(r"\b(alert|prompt|confirm|eval|document\.cookie|document\.write|window\.location|fromcharcode|atob)\b", re.I)
_SQL_COMMENT_RE = re.compile(r"(--|#|/\*|\*/)")
_TAUTOLOGY_RE = re.compile(r"\b(or|and)\b\s*['\"]?\s*\w+\s*['\"]?\s*(=|like|<|>)\s*['\"]?\s*\w+", re.I)
_SQL_FUNC_RE = re.compile(r"\b(sleep|benchmark|pg_sleep|waitfor|version|user|database|substring|ascii|char|concat|load_file|outfile)\s*\(", re.I)
_DANGEROUS_TAGS_RE = re.compile(r"<\s*(script|iframe|img|svg|body|object|embed|link|style|meta|input|video|audio|details|marquee)\b", re.I)
_UNION_SELECT_RE = re.compile(r"union(\s+all)?\s*(/\*.*?\*/)?\s*select", re.I)
_SELECT_FROM_RE = re.compile(r"select[^;]{0,200}?from", re.I)
_STACKED_RE = re.compile(r";\s*(select|insert|update|delete|drop|create|alter|exec|declare|shutdown)", re.I)
_SPECIAL = set("'\";-#()=<>/\\*%&|!@$^`{}[]+,")

FEATURE_NAMES = [
    "special_char_ratio",   # stored in payload_features
    "sql_keyword_count",    # stored in payload_features
    "html_tag_count",       # stored in payload_features
    "length",
    "single_quote_count",
    "double_quote_count",
    "sql_comment_count",
    "semicolon_count",
    "equals_count",
    "parenthesis_count",
    "angle_bracket_count",
    "tautology_count",
    "sql_function_count",
    "script_keyword_count",
    "event_handler_count",
    "js_function_count",
    "dangerous_tag_count",
    "percent_encoded_count",
    "whitespace_ratio",
    "digit_ratio",
    "uppercase_ratio",
    "shannon_entropy",
    "union_select_count",
    "select_from_count",
    "stacked_query_count",
    "at_sign_count",
]


def normalise(text: str) -> str:
    """Pre-processing (Report Ch 2.5.3, step 1): decode URL/HTML encoding twice."""
    value = (text or "")[:MAX_TEXT_LENGTH]
    for _ in range(2):
        decoded = html.unescape(unquote_plus(value))
        if decoded == value:
            break
        value = decoded
    return value


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = len(value)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def extract_features(raw: str) -> list[float]:
    """Return the numeric feature vector in FEATURE_NAMES order."""
    percent_encoded = len(re.findall(r"%[0-9a-fA-F]{2}", raw or ""))
    text = normalise(raw)
    length = len(text)
    safe_len = max(length, 1)
    special = sum(1 for ch in text if ch in _SPECIAL)
    return [
        round(special / safe_len, 3),
        float(len(_SQL_KEYWORD_RE.findall(text))),
        float(len(_HTML_TAG_RE.findall(text))),
        float(length),
        float(text.count("'")),
        float(text.count('"')),
        float(len(_SQL_COMMENT_RE.findall(text))),
        float(text.count(";")),
        float(text.count("=")),
        float(text.count("(") + text.count(")")),
        float(text.count("<") + text.count(">")),
        float(len(_TAUTOLOGY_RE.findall(text))),
        float(len(_SQL_FUNC_RE.findall(text))),
        float(len(_SCRIPT_RE.findall(text))),
        float(len(_EVENT_RE.findall(text))),
        float(len(_JS_FUNC_RE.findall(text))),
        float(len(_DANGEROUS_TAGS_RE.findall(text))),
        float(percent_encoded),
        round(sum(ch.isspace() for ch in text) / safe_len, 3),
        round(sum(ch.isdigit() for ch in text) / safe_len, 3),
        round(sum(ch.isupper() for ch in text) / safe_len, 3),
        round(_entropy(text), 3),
        float(len(_UNION_SELECT_RE.findall(text))),
        float(len(_SELECT_FROM_RE.findall(text))),
        float(len(_STACKED_RE.findall(text))),
        float(text.count("@")),
    ]
