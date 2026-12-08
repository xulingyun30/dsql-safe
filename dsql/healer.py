"""Lexer-Aware Syntactic Healer: Comment-Transparent Clause Pruning & Context-Safe NULL Rewriting.

- Preserves all SQLite string literals ('...'), double-quoted identifiers ("..."),
  line comments (--...\n), and block comments (/*...*/) byte-for-byte verbatim.
- Treats comments as transparent whitespace during empty-clause detection while preserving them.
- Rewrites `=` / `!=` / `<>` NULL comparisons ONLY when the `?` variable is the sole right-hand
  operand (never when followed by arithmetic/concatenation continuation like `+ 0`, and never in
  `UPDATE ... SET` assignments), even across dynamic `#op` words or intervening comments.
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from .parser import scan_sql_protected_kind


class SyntacticHealer:
    """Repairs dangling clauses after Variable Block expansion (0..N) and NULL binding."""

    # Whitespace or comment sentinel (transparent for clause boundary detection)
    _WSC = r"(?:\s|__DSQL_CMT_\d+__)*"
    _CLAUSE_END = r"(?:ORDER\s+BY|GROUP\s+BY|HAVING|LIMIT|UNION|\)|;|$)"

    _WHERE_LEADING_LOGIC = re.compile(
        rf"\b(WHERE)({_WSC})\b(AND|OR)\b", re.IGNORECASE
    )
    _TRAILING_LOGIC = re.compile(
        rf"\s+\b(AND|OR)\b(?={_WSC}{_CLAUSE_END})", re.IGNORECASE
    )
    _EMPTY_WHERE = re.compile(
        rf"\s*\bWHERE\b(?={_WSC}{_CLAUSE_END})", re.IGNORECASE
    )
    _EMPTY_GROUP_BY = re.compile(
        rf"\s*\bGROUP\s+BY\b(?={_WSC}(?:ORDER\s+BY|HAVING|LIMIT|UNION|\)|;|$))",
        re.IGNORECASE,
    )
    _EMPTY_ORDER_BY = re.compile(
        rf"\s*\bORDER\s+BY\b(?={_WSC}(?:LIMIT|UNION|\)|;|$))", re.IGNORECASE
    )
    _TRAILING_COMMA = re.compile(
        rf",(?={_WSC}(?:FROM|WHERE|{_CLAUSE_END}))", re.IGNORECASE
    )
    _MULTI_SPACE = re.compile(r"[ \t]{2,}")

    # Strict allowlist of tokens that legally terminate a comparison RHS (safe for NULL rewrite)
    _COMP_TERMINATOR_RE = re.compile(
        r"^(?:$|;|\)|,|\b(?:AND|OR|ORDER|GROUP|HAVING|LIMIT|UNION|EXCEPT|INTERSECT|WHEN|THEN|ELSE|END)\b)",
        re.IGNORECASE,
    )

    # Longest-match comparison operator followed by optional whitespace/comments at end of prefix
    # Note: '==' is matched as a complete SQLite operator before '=' so it is NOT partially rewritten!
    _TAIL_OP_WITH_WSC_RE = re.compile(
        r"(<>|!=|>=|<=|!>|!<|==|=|>|<)((?:\s|__DSQL_CMT_\d+__)*)$"
    )

    @classmethod
    def _mask_sql(cls, sql: str) -> Tuple[str, List[str], List[str]]:
        literals: List[str] = []
        comments: List[str] = []
        masked: List[str] = []
        i = 0
        n = len(sql)
        while i < n:
            res = scan_sql_protected_kind(sql, i)
            if res is not None:
                kind, end = res
                if kind == "COMMENT":
                    cid = len(comments)
                    comments.append(sql[i:end])
                    masked.append(f"__DSQL_CMT_{cid}__")
                else:
                    lid = len(literals)
                    literals.append(sql[i:end])
                    masked.append(f"__DSQL_LIT_{lid}__")
                i = end
            else:
                masked.append(sql[i])
                i += 1
        return "".join(masked), literals, comments

    @classmethod
    def _unmask_sql(cls, masked: str, literals: List[str], comments: List[str]) -> str:
        cur = masked
        if comments:
            cur = re.sub(r"__DSQL_CMT_(\d+)__", lambda m: comments[int(m.group(1))], cur)
        if literals:
            cur = re.sub(r"__DSQL_LIT_(\d+)__", lambda m: literals[int(m.group(1))], cur)
        return cur

    @classmethod
    def heal(cls, sql: str) -> str:
        """Heal dangling clauses in unprotected SQL code; preserve literals & comments verbatim."""
        cur, literals, comments = cls._mask_sql(sql)
        prev = None
        for _ in range(5):
            if cur == prev:
                break
            prev = cur
            cur = cls._WHERE_LEADING_LOGIC.sub(r"\1\2", cur)
            cur = cls._TRAILING_LOGIC.sub("", cur)
            cur = cls._TRAILING_COMMA.sub(" ", cur)
            cur = cls._EMPTY_WHERE.sub("", cur)
            cur = cls._EMPTY_GROUP_BY.sub("", cur)
            cur = cls._EMPTY_ORDER_BY.sub("", cur)

        cur = cls._MULTI_SPACE.sub(" ", cur).strip()
        cur = re.sub(r"\s+;", ";", cur)
        return cls._unmask_sql(cur, literals, comments)

    @classmethod
    def _next_code_token_terminates_comparison(cls, remaining_text: str) -> bool:
        """Return True ONLY if the next non-whitespace, non-comment SQL token is a verified
        comparison terminator (end, ';', ')', ',', or clause/boolean keyword).
        Any expression continuation (e.g., `+ 0`, `COLLATE NOCASE`, `||`) returns False."""
        i = 0
        n = len(remaining_text)
        while i < n:
            if remaining_text[i].isspace():
                i += 1
                continue
            res = scan_sql_protected_kind(remaining_text, i)
            if res is not None and res[0] == "COMMENT":
                i = res[1]
                continue
            return bool(cls._COMP_TERMINATOR_RE.match(remaining_text[i:]))
        return True

    @classmethod
    def rewrite_null_prefix(
        cls,
        sql_parts: List[str],
        in_update_set: bool,
        remaining_text: str,
    ) -> Optional[str]:
        """Attempt context-safe NULL predicate rewrite on accumulated sql_parts.

        Returns the rewritten full prefix string ONLY if:
          1) Not inside `UPDATE ... SET`,
          2) The next non-comment token in `remaining_text` is a verified comparison terminator,
          3) The immediately preceding non-comment operator is strict `=` or `!=`/`<>`.
        Otherwise returns None so `?` stays parameterized.
        """
        if in_update_set:
            return None
        if not cls._next_code_token_terminates_comparison(remaining_text):
            return None

        full_prefix = "".join(sql_parts)
        masked, literals, comments = cls._mask_sql(full_prefix)
        m = cls._TAIL_OP_WITH_WSC_RE.search(masked)
        if not m:
            return None

        op = m.group(1)
        trailing_wsc = m.group(2)
        if op == "=":
            replacement = " IS NULL"
        elif op in ("!=", "<>"):
            replacement = " IS NOT NULL"
        else:
            # Preserve >=, <=, >, <, !>, !< as standard parameterized '?'
            return None

        # Preserve any trailing comments between the operator and '?'
        preserved_comments = " ".join(re.findall(r"__DSQL_CMT_\d+__", trailing_wsc))
        suffix = f" {preserved_comments}" if preserved_comments else ""
        rewritten_masked = masked[: m.start()].rstrip() + replacement + suffix
        return cls._unmask_sql(rewritten_masked, literals, comments)
