"""DSQL Lexer and Recursive-Descent Parser with AST Caching (SQLite-compatible lexical rules).

Implements the DSQL EBNF grammar:
  Variable (?):      ?[name][:default][/*comment*/]  |  ?[:]default[/*comment*/]
  Variable Word (#): #[name:]default[/*comment*/]
  Variable Block ({}): {content}[name][/*comment*/]  (non-nested, scoped indexing)

Shared SQLite lexical scanner preserves single-quoted strings ('...'), double-quoted
identifiers ("..."), line comments (--...\n), and block comments (/*...*/) verbatim.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from .ast_nodes import (
    AstNode,
    BlockNode,
    DsqlAst,
    StaticNode,
    VariableNode,
    WordCategory,
    WordNode,
)

COMP_OP_ABBREV: Dict[str, str] = {
    "=": "EQ",
    "<>": "NEQ",
    "!=": "NEQ",
    ">": "GT",
    ">=": "GTE",
    "!>": "NGT",
    "<": "LT",
    "<=": "LTE",
    "!<": "NLT",
    "like": "Like",
    "in": "In",
}

COMP_OPERATORS = {"=", "<>", "!=", ">", ">=", "!>", "<", "<=", "!<", "like", "in"}
LOGICAL_OPERATORS = {"and", "or", "not"}
SQL_KEYWORDS = {
    "asc",
    "desc",
    "distinct",
    "all",
    "inner",
    "left",
    "right",
    "outer",
    "cross",
    "union",
    "null",
    "is",
}
COMMON_FUNCTIONS = {
    "trim",
    "ltrim",
    "rtrim",
    "upper",
    "lower",
    "length",
    "substr",
    "substring",
    "coalesce",
    "ifnull",
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "replace",
    "abs",
    "round",
    "date",
    "strftime",
}

_CLAUSE_KEYWORDS_ALT = (
    r"where|on|using|join|left|right|inner|outer|cross|full|natural|"
    r"group|order|having|limit|union|set|values|select|from|as|except|intersect"
)
_TABLE_SCOPE_RE = re.compile(
    rf"\b(?:from|join|update|into)\s+"
    rf'(?:(?:"main"|main)\s*\.\s*)?'
    rf'(?:"((?:[^"]|"")+)"|([A-Za-z_][A-Za-z0-9_]*))(?!\s*\.)'
    rf"(?:\s+(?:as\s+)?(?!(?:{_CLAUSE_KEYWORDS_ALT})\b)([A-Za-z_][A-Za-z0-9_]*))?",
    re.IGNORECASE,
)


class DsqlSyntaxError(ValueError):
    """Raised when a DSQL template violates the DSQL EBNF grammar."""


def scan_sql_protected(text: str, i: int) -> Optional[int]:
    """If text[i:] starts a SQLite string literal, quoted identifier, or comment,
    return the exclusive end index; otherwise return None."""
    n = len(text)
    ch = text[i]

    if ch == "'":
        j = i + 1
        while j < n:
            if text[j] == "'":
                if j + 1 < n and text[j + 1] == "'":
                    j += 2
                    continue
                return j + 1
            j += 1
        raise DsqlSyntaxError(f"Unterminated string literal at position {i}")

    if ch == '"':
        j = i + 1
        while j < n:
            if text[j] == '"':
                if j + 1 < n and text[j + 1] == '"':
                    j += 2
                    continue
                return j + 1
            j += 1
        raise DsqlSyntaxError(f"Unterminated quoted identifier at position {i}")

    if ch == "-" and i + 1 < n and text[i + 1] == "-":
        nl = text.find("\n", i + 2)
        return n if nl == -1 else nl + 1

    if ch == "/" and i + 1 < n and text[i + 1] == "*":
        end = text.find("*/", i + 2)
        if end == -1:
            raise DsqlSyntaxError(f"Unterminated comment at position {i}")
        return end + 2

    return None


def scan_sql_protected_kind(text: str, i: int) -> Optional[Tuple[str, int]]:
    """Return ('COMMENT', end) or ('LITERAL', end) or None for SQLite protected tokens."""
    n = len(text)
    ch = text[i]
    if ch in ("'", '"'):
        end = scan_sql_protected(text, i)
        return ("LITERAL", end) if end is not None else None
    if (ch == "-" and i + 1 < n and text[i + 1] == "-") or (
        ch == "/" and i + 1 < n and text[i + 1] == "*"
    ):
        end = scan_sql_protected(text, i)
        return ("COMMENT", end) if end is not None else None
    return None


def _strip_strings_and_comments_keep_quoted_idents(s: str) -> str:
    """Blank out single-quoted strings and comments, but KEEP double-quoted identifiers."""
    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == '"':
            end = scan_sql_protected(s, i)
            assert end is not None
            out.append(s[i:end])
            i = end
        elif ch == "'" or (ch == "-" and i + 1 < n and s[i + 1] == "-") or (
            ch == "/" and i + 1 < n and s[i + 1] == "*"
        ):
            end = scan_sql_protected(s, i)
            assert end is not None
            out.append(" ")
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def extract_table_scope(
    nodes: Tuple[AstNode, ...],
    runtime_table_words: Optional[Dict[str, str]] = None,
) -> Tuple[Tuple[str, ...], Tuple[Tuple[str, str], ...]]:
    """Extract referenced table names and aliases from FROM / JOIN / UPDATE / INTO clauses.

    Supports double-quoted table names (e.g. `"items" a`), plain JOINs without aliases,
    and runtime-rebound Table Variable Words (`#table:items a` -> `archive a`).
    """
    rt_tables = runtime_table_words or {}
    code_chunks: List[str] = []
    for node in nodes:
        if isinstance(node, StaticNode):
            code_chunks.append(_strip_strings_and_comments_keep_quoted_idents(node.text))
        elif isinstance(node, WordNode) and node.category == WordCategory.TABLE:
            t_val = rt_tables.get(node.ref_name, node.default_value)
            code_chunks.append(f" {t_val} ")
        else:
            code_chunks.append(" ")

    code = "".join(code_chunks)
    tables: List[str] = []
    aliases: Dict[str, str] = {}

    for m in _TABLE_SCOPE_RE.finditer(code):
        quoted_tbl, plain_tbl, alias = m.group(1), m.group(2), m.group(3)
        raw_tbl = quoted_tbl.replace('""', '"') if quoted_tbl is not None else plain_tbl
        if not raw_tbl:
            continue
        tbl = raw_tbl.lower()
        if tbl not in tables:
            tables.append(tbl)
        if alias:
            aliases[alias.lower()] = tbl

    return tuple(tables), tuple(aliases.items())


class DsqlParser:
    """DSQL parser with optional AST cache."""

    def __init__(self, enable_cache: bool = True) -> None:
        self.enable_cache = enable_cache
        self._cache: Dict[str, DsqlAst] = {}

    def clear_cache(self) -> None:
        self._cache.clear()

    def parse(self, dsql: str) -> DsqlAst:
        if self.enable_cache and dsql in self._cache:
            return self._cache[dsql]
        ast = self._parse_internal(dsql, allow_blocks=True)
        if self.enable_cache:
            self._cache[dsql] = ast
        return ast

    def _parse_internal(self, text: str, allow_blocks: bool) -> DsqlAst:
        nodes: List[AstNode] = []
        variables: List[VariableNode] = []
        words: List[WordNode] = []
        blocks: List[BlockNode] = []

        static_buf: List[str] = []
        i = 0
        n = len(text)
        var_idx = 0
        word_idx = 0
        block_idx = 0

        def flush_static() -> None:
            if static_buf:
                nodes.append(StaticNode("".join(static_buf)))
                static_buf.clear()

        while i < n:
            prot_end = scan_sql_protected(text, i)
            if prot_end is not None:
                static_buf.append(text[i:prot_end])
                i = prot_end
                continue

            ch = text[i]

            if ch == "{":
                if not allow_blocks:
                    raise DsqlSyntaxError(f"Nested Variable Block is forbidden at position {i}")
                flush_static()
                block_idx += 1
                block_node, i = self._parse_block(text, i, block_idx)
                nodes.append(block_node)
                blocks.append(block_node)
                continue

            if ch == "}":
                raise DsqlSyntaxError(f"Unmatched '}}' at position {i}")

            if ch == "?":
                prev_context = "".join(static_buf)
                flush_static()
                var_idx += 1
                var_node, i = self._parse_variable(text, i, var_idx, prev_context)
                nodes.append(var_node)
                variables.append(var_node)
                continue

            if ch == "#":
                prev_context = "".join(static_buf)
                flush_static()
                word_idx += 1
                word_node, i = self._parse_word(text, i, word_idx, prev_context)
                nodes.append(word_node)
                words.append(word_node)
                continue

            static_buf.append(ch)
            i += 1

        flush_static()
        nodes_tuple = tuple(nodes)
        ref_tables, aliases = extract_table_scope(nodes_tuple) if allow_blocks else ((), ())
        return DsqlAst(
            source=text,
            nodes=nodes_tuple,
            variables=tuple(variables),
            words=tuple(words),
            blocks=tuple(blocks),
            referenced_tables=ref_tables,
            table_aliases=aliases,
        )

    def _parse_comment(self, text: str, i: int) -> Tuple[Optional[str], int]:
        if i + 1 < len(text) and text[i] == "/" and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise DsqlSyntaxError(f"Unterminated element comment at position {i}")
            return text[i + 2 : end], end + 2
        return None, i

    def _parse_block(self, text: str, start: int, index: int) -> Tuple[BlockNode, int]:
        i = start + 1
        n = len(text)
        while i < n:
            prot_end = scan_sql_protected(text, i)
            if prot_end is not None:
                i = prot_end
                continue
            ch = text[i]
            if ch == "{":
                raise DsqlSyntaxError(f"Nested Variable Block is forbidden at position {i}")
            if ch == "}":
                break
            i += 1
        else:
            raise DsqlSyntaxError(f"Unterminated Variable Block starting at position {start}")

        content = text[start + 1 : i]
        i += 1  # consume '}'

        name: Optional[str] = None
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
        if m:
            name = m.group(0)
            i += len(name)

        comment, i = self._parse_comment(text, i)
        inner_ast = self._parse_internal(content, allow_blocks=False)
        ref_name = name if name else f"block{index}"
        return (
            BlockNode(
                ref_name=ref_name,
                explicit_name=name,
                comment=comment,
                index=index,
                children=inner_ast.nodes,  # type: ignore[arg-type]
            ),
            i,
        )

    def _parse_variable(
        self, text: str, start: int, index: int, prev_context: str
    ) -> Tuple[VariableNode, int]:
        i = start + 1
        n = len(text)
        explicit_name: Optional[str] = None
        default_value: Optional[Any] = None

        m_ident = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
        if m_ident:
            explicit_name = m_ident.group(0)
            i += len(explicit_name)
            if i < n and text[i] == ":":
                i += 1
                default_value, i = self._parse_literal(text, i)
        elif i < n and text[i] == ":":
            i += 1
            default_value, i = self._parse_literal(text, i)
        elif i < n and (
            text[i] == "'"
            or text[i].isdigit()
            or (text[i] == "." and i + 1 < n and text[i + 1].isdigit())
            or (
                text[i] == "-"
                and i + 1 < n
                and (
                    text[i + 1].isdigit()
                    or (text[i + 1] == "." and i + 2 < n and text[i + 2].isdigit())
                )
            )
        ):
            default_value, i = self._parse_literal(text, i)

        comment, i = self._parse_comment(text, i)

        left_col, left_op = self._infer_left_comparison(prev_context)
        if explicit_name:
            ref_name = f"para{index}{explicit_name}"
        elif left_col and left_op and left_op.lower() in COMP_OP_ABBREV:
            col_short = left_col.split(".")[-1]
            ref_name = f"para{index}{col_short}_{COMP_OP_ABBREV[left_op.lower()]}"
        else:
            ref_name = f"para{index}"

        return (
            VariableNode(
                ref_name=ref_name,
                explicit_name=explicit_name,
                default_value=default_value,
                comment=comment,
                index=index,
                left_column=left_col,
                left_operator=left_op,
            ),
            i,
        )

    def _parse_literal(self, text: str, i: int) -> Tuple[Any, int]:
        n = len(text)
        if i >= n:
            raise DsqlSyntaxError(f"Expected default literal at position {i}")
        if text[i] == "'":
            j = i + 1
            chars: List[str] = []
            while j < n:
                if text[j] == "'" and j + 1 < n and text[j + 1] == "'":
                    chars.append("'")
                    j += 2
                    continue
                if text[j] == "'":
                    return "".join(chars), j + 1
                chars.append(text[j])
                j += 1
            raise DsqlSyntaxError(f"Unterminated string default at position {i}")
        m_kw = re.match(r"(NULL|TRUE|FALSE)\b", text[i:], re.IGNORECASE)
        if m_kw:
            kw = m_kw.group(1).upper()
            val_kw: Any = None if kw == "NULL" else (kw == "TRUE")
            return val_kw, i + len(m_kw.group(0))
        m_num = re.match(r"-?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?", text[i:])
        if m_num:
            raw = m_num.group(0)
            end = i + len(raw)
            if end < n and (text[end].isalnum() or text[end] == "_"):
                raise DsqlSyntaxError(
                    f"Invalid variable default literal at position {i}: {text[i:end+4]!r}"
                )
            val: Any = float(raw) if ("." in raw or "e" in raw or "E" in raw) else int(raw)
            return val, end
        raise DsqlSyntaxError(f"Invalid variable default literal at position {i}: {text[i:i+10]!r}")

    def _parse_word(
        self, text: str, start: int, index: int, prev_context: str
    ) -> Tuple[WordNode, int]:
        i = start + 1
        n = len(text)
        if i >= n:
            raise DsqlSyntaxError(f"Empty Variable Word '#' at position {start}")

        explicit_name: Optional[str] = None
        m_named = re.match(r"([A-Za-z_][A-Za-z0-9_]*):", text[i:])
        if m_named:
            explicit_name = m_named.group(1)
            i += len(m_named.group(0))

        m_op = re.match(r"(<>|!=|>=|<=|!>|!<|=|>|<)", text[i:])
        if m_op:
            default_val = m_op.group(1)
            i += len(default_val)
        else:
            m_tok = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?", text[i:])
            if not m_tok:
                raise DsqlSyntaxError(f"Missing default token for Variable Word at position {start}")
            default_val = m_tok.group(0)
            i += len(default_val)

        comment, i = self._parse_comment(text, i)
        next_char = text[i] if i < n else ""
        category = self._infer_word_category(default_val, prev_context, next_char)
        ref_name = f"word{index}{explicit_name}" if explicit_name else f"word{index}{category.value}"

        return (
            WordNode(
                ref_name=ref_name,
                explicit_name=explicit_name,
                default_value=default_val,
                category=category,
                comment=comment,
                index=index,
            ),
            i,
        )

    def _infer_left_comparison(self, prev_context: str) -> Tuple[Optional[str], Optional[str]]:
        ctx = prev_context.rstrip()
        m = re.search(
            r"([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s*(<>|!=|>=|<=|!>|!<|=|>|<|\blike\b|\bin\b)\s*$",
            ctx,
            flags=re.IGNORECASE,
        )
        if m:
            return m.group(1), m.group(2)
        return None, None

    def _infer_word_category(
        self, default_val: str, prev_context: str, next_char: str
    ) -> WordCategory:
        low = default_val.lower()
        if low in COMP_OPERATORS:
            return WordCategory.COMP
        if low in LOGICAL_OPERATORS:
            return WordCategory.LOGICAL
        if next_char == "(" or low in COMMON_FUNCTIONS:
            return WordCategory.FUNCTION
        if low in SQL_KEYWORDS:
            return WordCategory.KEYWORD
        ctx_low = prev_context.rstrip().lower()
        if re.search(r"\b(from|join|into|update)\s*$", ctx_low):
            return WordCategory.TABLE
        return WordCategory.FIELD
