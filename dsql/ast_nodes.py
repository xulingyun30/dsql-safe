"""AST node definitions for DSQL (patent ZL 2021 1 0979341.8 + formal EBNF extension)."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Tuple, Union


class WordCategory(str, Enum):
    """Six lexical categories for DSQL Variable Words (#)."""

    FIELD = "Field"
    TABLE = "Table"
    COMP = "Comp"
    LOGICAL = "Logical"
    FUNCTION = "Function"
    KEYWORD = "Keyword"


@dataclass(frozen=True)
class StaticNode:
    """Immutable SQL fragment from the trusted DSQL template."""

    text: str


@dataclass(frozen=True)
class VariableNode:
    """Variable (?) representing a dynamic literal data value (string/number/NULL)."""

    ref_name: str
    explicit_name: Optional[str]
    default_value: Optional[Any]
    comment: Optional[str]
    index: int
    left_column: Optional[str] = None
    left_operator: Optional[str] = None


@dataclass(frozen=True)
class WordNode:
    """Variable Word (#) representing a single dynamic SQL token."""

    ref_name: str
    explicit_name: Optional[str]
    default_value: str
    category: WordCategory
    comment: Optional[str]
    index: int


@dataclass(frozen=True)
class BlockNode:
    """Variable Block ({...}) representing a repeatable (0..N) SQL fragment (non-nested)."""

    ref_name: str
    explicit_name: Optional[str]
    comment: Optional[str]
    index: int
    children: Tuple[Union[StaticNode, VariableNode, WordNode], ...]


AstNode = Union[StaticNode, VariableNode, WordNode, BlockNode]


@dataclass(frozen=True)
class DsqlAst:
    """Parsed immutable DSQL template AST (safe to cache and reuse across requests)."""

    source: str
    nodes: Tuple[AstNode, ...]
    variables: Tuple[VariableNode, ...] = field(default_factory=tuple)
    words: Tuple[WordNode, ...] = field(default_factory=tuple)
    blocks: Tuple[BlockNode, ...] = field(default_factory=tuple)
    referenced_tables: Tuple[str, ...] = field(default_factory=tuple)
    table_aliases: Tuple[Tuple[str, str], ...] = field(default_factory=tuple)

    def alias_map(self) -> Dict[str, str]:
        return dict(self.table_aliases)


@dataclass(frozen=True)
class BoundSql:
    """Final verified parameterized SQL ready for DB execution."""

    sql: str
    params: Tuple[Any, ...]
