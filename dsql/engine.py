"""DSQL Runtime Engine: Expand Active Blocks -> Resolve Per-Scope Tables/Aliases -> Verify -> Heal -> BoundSql."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from .ast_nodes import BlockNode, BoundSql, DsqlAst, StaticNode, VariableNode, WordCategory, WordNode
from .healer import SyntacticHealer
from .parser import DsqlParser, _TABLE_SCOPE_RE, _strip_strings_and_comments_keep_quoted_idents, scan_sql_protected_kind
from .security import (
    DsqlSecurityError,
    SecurityPolicy,
    Tier1LexicalValidator,
    Tier2SchemaPolicyValidator,
)

_CLAUSE_TRACK_RE = re.compile(r"\b(SET|WHERE|HAVING|ON|VALUES|SELECT)\b", re.IGNORECASE)
_SET_OP_SPLIT_RE = re.compile(r"\b(UNION\s+ALL|UNION|EXCEPT|INTERSECT)\b", re.IGNORECASE)

# Expanded item: (node, scope_id, local_vars, local_words)
_ExpandedItem = Tuple[Union[StaticNode, VariableNode, WordNode], int, Dict[str, Any], Dict[str, str]]


class DsqlEngine:
    """Two-tier verified DSQL engine emitting parameterized SQL (BoundSql)."""

    def __init__(
        self,
        policy: Optional[SecurityPolicy] = None,
        enable_tier2: bool = True,
        enable_cache: bool = True,
    ) -> None:
        self.policy = policy or SecurityPolicy()
        self.policy.normalize()
        self.enable_tier2 = enable_tier2
        self.parser = DsqlParser(enable_cache=enable_cache)

    def compile(self, dsql: str) -> DsqlAst:
        return self.parser.parse(dsql)

    def generate(
        self,
        dsql: str,
        variables: Optional[Dict[str, Any]] = None,
        words: Optional[Dict[str, str]] = None,
        blocks: Optional[Dict[str, Any]] = None,
    ) -> BoundSql:
        ast = self.parser.parse(dsql)
        return self.generate_from_ast(ast, variables=variables, words=words, blocks=blocks)

    def _expand_active_nodes(
        self,
        ast: DsqlAst,
        var_map: Dict[str, Any],
        word_map: Dict[str, str],
        block_map: Dict[str, Any],
    ) -> Tuple[List[_ExpandedItem], Dict[int, Optional[int]], Dict[int, List[str]]]:
        """Pass 1: Expand active Variable Blocks (validating repeat bounds) and partition SQL into
        parenthesis-delimited lexical scopes (so subquery aliases never overwrite outer aliases)."""
        expanded: List[_ExpandedItem] = []
        scope_parent: Dict[int, Optional[int]] = {0: None}
        scope_code_chunks: Dict[int, List[str]] = {0: []}
        scope_stack: List[int] = [0]
        next_scope_id = 1

        def flush_buf_with_set_ops(buf_chars: List[str]) -> None:
            nonlocal next_scope_id
            if not buf_chars:
                return
            segment = "".join(buf_chars)
            buf_chars.clear()
            # Mask double-quoted identifiers before splitting on UNION / EXCEPT / INTERSECT
            quoted: List[str] = []
            masked_parts: List[str] = []
            qi = 0
            qn = len(segment)
            while qi < qn:
                if segment[qi] == '"':
                    qj = qi + 1
                    while qj < qn:
                        if segment[qj] == '"':
                            if qj + 1 < qn and segment[qj + 1] == '"':
                                qj += 2
                                continue
                            qj += 1
                            break
                        qj += 1
                    qid = len(quoted)
                    quoted.append(segment[qi:qj])
                    masked_parts.append(f"__DSQL_QID_{qid}__")
                    qi = qj
                else:
                    masked_parts.append(segment[qi])
                    qi += 1
            masked_seg = "".join(masked_parts)
            unmask = lambda s: re.sub(r"__DSQL_QID_(\d+)__", lambda m: quoted[int(m.group(1))], s) if quoted else s

            parts = _SET_OP_SPLIT_RE.split(masked_seg)
            scope_code_chunks[scope_stack[-1]].append(unmask(parts[0]))
            for k in range(1, len(parts), 2):
                cur_parent = scope_parent[scope_stack[-1]]
                new_sib = next_scope_id
                next_scope_id += 1
                scope_parent[new_sib] = cur_parent
                scope_code_chunks[new_sib] = []
                scope_stack[-1] = new_sib
                if k + 1 < len(parts):
                    scope_code_chunks[scope_stack[-1]].append(unmask(parts[k + 1]))

        def process_static(text: str, l_vars: Dict[str, Any], l_words: Dict[str, str]) -> None:
            nonlocal next_scope_id
            expanded.append((StaticNode(text), scope_stack[-1], l_vars, l_words))
            clean = _strip_strings_and_comments_keep_quoted_idents(text)
            buf: List[str] = []
            i = 0
            n = len(clean)
            while i < n:
                ch = clean[i]
                if ch == '"':
                    j = i + 1
                    while j < n:
                        if clean[j] == '"':
                            if j + 1 < n and clean[j + 1] == '"':
                                j += 2
                                continue
                            j += 1
                            break
                        j += 1
                    buf.append(clean[i:j])
                    i = j
                    continue
                if ch == "(":
                    flush_buf_with_set_ops(buf)
                    new_id = next_scope_id
                    next_scope_id += 1
                    scope_parent[new_id] = scope_stack[-1]
                    scope_code_chunks[new_id] = []
                    scope_stack.append(new_id)
                elif ch == ")":
                    flush_buf_with_set_ops(buf)
                    if len(scope_stack) > 1:
                        scope_stack.pop()
                else:
                    buf.append(ch)
                i += 1
            flush_buf_with_set_ops(buf)

        def process_leaf(
            node: Union[StaticNode, VariableNode, WordNode],
            l_vars: Dict[str, Any],
            l_words: Dict[str, str],
        ) -> None:
            if isinstance(node, StaticNode):
                process_static(node.text, l_vars, l_words)
            elif isinstance(node, WordNode):
                sid = scope_stack[-1]
                if node.category == WordCategory.TABLE:
                    found, raw_t = self._lookup(l_words, node.ref_name, node.explicit_name)
                    val_t = raw_t if found else node.default_value
                    checked_t = Tier1LexicalValidator.validate_word(val_t, WordCategory.TABLE)
                    if self.enable_tier2:
                        checked_t = Tier2SchemaPolicyValidator.validate_word(
                            checked_t, WordCategory.TABLE, node.ref_name, self.policy
                        )
                    scope_code_chunks[sid].append(f" {checked_t} ")
                    # Store pre-validated table value in local override
                    expanded.append((node, sid, l_vars, {**l_words, node.ref_name: checked_t}))
                else:
                    scope_code_chunks[sid].append(" ")
                    expanded.append((node, sid, l_vars, l_words))
            else:
                scope_code_chunks[scope_stack[-1]].append(" ")
                expanded.append((node, scope_stack[-1], l_vars, l_words))

        for node in ast.nodes:
            if isinstance(node, BlockNode):
                found, spec = self._lookup(block_map, node.ref_name, node.explicit_name)
                if not found:
                    continue
                if isinstance(spec, (list, tuple)):
                    repeat_count = Tier1LexicalValidator.validate_block_count(
                        len(spec), self.policy.max_block_repeats
                    )
                    items: Sequence[Dict[str, Any]] = spec
                else:
                    repeat_count = Tier1LexicalValidator.validate_block_count(
                        spec, self.policy.max_block_repeats
                    )
                    items = [{} for _ in range(repeat_count)]

                for item in items:
                    if not isinstance(item, dict):
                        raise DsqlSecurityError(
                            f"Tier-1: Block item for {node.ref_name} must be a dict",
                            tier=1,
                            category="Block",
                        )
                    b_words = item.get("words", {})
                    b_vars = item.get("variables", {})
                    for child in node.children:
                        process_leaf(child, b_vars, b_words)
                    process_static(" ", var_map, word_map)
            else:
                process_leaf(node, var_map, word_map)

        return expanded, scope_parent, scope_code_chunks

    def _build_per_scope_tables(
        self,
        scope_parent: Dict[int, Optional[int]],
        scope_code_chunks: Dict[int, List[str]],
    ) -> Tuple[Dict[int, Tuple[str, ...]], Dict[int, Dict[str, str]]]:
        """Extract tables & aliases per parenthesis scope; child scopes inherit parent scopes
        for correlated subqueries, while child aliases NEVER leak outward into parent scopes."""
        own_tables: Dict[int, List[str]] = {}
        own_aliases: Dict[int, Dict[str, str]] = {}

        for sid, chunks in scope_code_chunks.items():
            code = "".join(chunks)
            tbls: List[str] = []
            als: Dict[str, str] = {}
            for m in _TABLE_SCOPE_RE.finditer(code):
                quoted_tbl, plain_tbl, alias = m.group(1), m.group(2), m.group(3)
                raw_tbl = quoted_tbl.replace('""', '"') if quoted_tbl is not None else plain_tbl
                if not raw_tbl:
                    continue
                tbl = raw_tbl.lower()
                if tbl not in tbls:
                    tbls.append(tbl)
                if alias:
                    als[alias.lower()] = tbl
            own_tables[sid] = tbls
            own_aliases[sid] = als

        eff_tables: Dict[int, Tuple[str, ...]] = {}
        eff_aliases: Dict[int, Dict[str, str]] = {}

        for sid in scope_parent:
            chain: List[int] = []
            cur: Optional[int] = sid
            while cur is not None:
                chain.append(cur)
                cur = scope_parent[cur]
            chain.reverse()  # root -> ... -> sid (inner shadows outer)
            merged_t: List[str] = []
            merged_a: Dict[str, str] = {}
            for cid in chain:
                for t in own_tables[cid]:
                    if t not in merged_t:
                        merged_t.append(t)
                merged_a.update(own_aliases[cid])
            eff_tables[sid] = tuple(merged_t)
            eff_aliases[sid] = merged_a

        return eff_tables, eff_aliases

    def generate_from_ast(
        self,
        ast: DsqlAst,
        variables: Optional[Dict[str, Any]] = None,
        words: Optional[Dict[str, str]] = None,
        blocks: Optional[Dict[str, Any]] = None,
    ) -> BoundSql:
        var_map = variables or {}
        word_map = words or {}
        block_map = blocks or {}

        # Pass 1: Expand active blocks & compute per-scope tables/aliases (supports optional JOINs & subqueries)
        expanded, scope_parent, scope_code_chunks = self._expand_active_nodes(
            ast, var_map, word_map, block_map
        )
        eff_tables, eff_aliases = self._build_per_scope_tables(scope_parent, scope_code_chunks)

        # Pass 2: Pre-resolve all WordNodes with exact per-scope tables/aliases so full lookahead is exact
        resolved_items: List[Tuple[Union[StaticNode, VariableNode], Any]] = []
        for node, sid, l_vars, l_words in expanded:
            if isinstance(node, StaticNode):
                resolved_items.append((node, None))
            elif isinstance(node, WordNode):
                val = self._resolve_word(node, l_words, eff_tables[sid], eff_aliases[sid])
                resolved_items.append((StaticNode(val), None))
            else:
                found, val = self._lookup(l_vars, node.ref_name, node.explicit_name)
                resolved_items.append((node, val if found else node.default_value))

        # Pass 3: Emit SQL & params with exact remaining-text lookahead for NULL rewriting
        sql_parts: List[str] = []
        params: List[Any] = []
        in_update_set = False

        def update_clause_state(static_text: str) -> None:
            nonlocal in_update_set
            buf: List[str] = []
            i = 0
            n = len(static_text)
            while i < n:
                res = scan_sql_protected_kind(static_text, i)
                if res is not None:
                    buf.append(" ")
                    i = res[1]
                else:
                    buf.append(static_text[i])
                    i += 1
            clauses = _CLAUSE_TRACK_RE.findall("".join(buf))
            if clauses:
                in_update_set = clauses[-1].upper() == "SET"

        n_items = len(resolved_items)
        for idx, (item_node, bound_val) in enumerate(resolved_items):
            if isinstance(item_node, StaticNode):
                sql_parts.append(item_node.text)
                update_clause_state(item_node.text)
            else:
                # VariableNode: collect immediate static lookahead across expanded blocks
                if bound_val is None and sql_parts:
                    rem_chunks: List[str] = []
                    for j in range(idx + 1, n_items):
                        nxt_node, _ = resolved_items[j]
                        if isinstance(nxt_node, StaticNode):
                            rem_chunks.append(nxt_node.text)
                        else:
                            rem_chunks.append("?")
                        if any(not c.isspace() for c in rem_chunks[-1]):
                            # Keep collecting if last chunk was only a comment; stop once code token seen
                            pass
                    remaining_text = "".join(rem_chunks)
                    rewritten = SyntacticHealer.rewrite_null_prefix(
                        sql_parts, in_update_set, remaining_text
                    )
                    if rewritten is not None:
                        sql_parts.clear()
                        sql_parts.append(rewritten)
                        continue
                sql_parts.append("?")
                params.append(bound_val)

        raw_sql = "".join(sql_parts)
        healed_sql = SyntacticHealer.heal(raw_sql)
        return BoundSql(sql=healed_sql, params=tuple(params))

    def _lookup(self, mapping: Dict[str, Any], ref_name: str, explicit_name: Optional[str]) -> tuple[bool, Any]:
        if ref_name in mapping:
            return True, mapping[ref_name]
        if explicit_name and explicit_name in mapping:
            return True, mapping[explicit_name]
        return False, None

    def _resolve_word(
        self,
        node: WordNode,
        word_map: Dict[str, str],
        ref_tables: Tuple[str, ...],
        alias_map: Dict[str, str],
    ) -> str:
        found, raw_val = self._lookup(word_map, node.ref_name, node.explicit_name)
        val = raw_val if found else node.default_value
        checked = Tier1LexicalValidator.validate_word(val, node.category)
        if self.enable_tier2:
            checked = Tier2SchemaPolicyValidator.validate_word(
                checked,
                node.category,
                node.ref_name,
                self.policy,
                referenced_tables=ref_tables,
                alias_map=alias_map,
            )
        return checked
