"""Parse a search-engine dork and evaluate it with the engine's own precedence.

``OR`` (or ``|``) binds tighter than the implicit AND between terms, so
``site:x ext:env OR ext:yml intext:key`` means ``site:x AND (ext:env OR ext:yml)
AND intext:key``. Evaluation is three-valued: a URL alone cannot settle
``intext:`` or a quoted phrase, and "unknown" must not be reported as a match.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator


_TOKEN = re.compile(r'-?\(|\)|-?(?:[A-Za-z]+:)?"[^"]*"|-?(?:[A-Za-z]+:)?[^\s()"]+')
_OPERATOR = re.compile(r"^([A-Za-z]+):(.*)$", re.DOTALL)
_ALIASES = {
    "filetype": "ext",
    "allinurl": "inurl",
    "allintitle": "intitle",
    "allintext": "intext",
}
_KNOWN = frozenset({"site", "ext", "inurl", "intitle", "intext", "before", "after"})
URL_OPERATORS = frozenset({"site", "ext", "inurl"})


@dataclass(frozen=True)
class Term:
    """One condition: ``op`` is ``text`` for a bare word or quoted phrase."""

    op: str
    value: str


@dataclass(frozen=True)
class Node:
    kind: Literal["and", "or", "not", "term"]
    children: tuple[Node, ...] = ()
    term: Term | None = None


def _term(token: str) -> Node:
    match = _OPERATOR.match(token)
    op, value = "text", token
    if match:
        name = _ALIASES.get(match[1].lower(), match[1].lower())
        if name in _KNOWN:
            op, value = name, match[2]
    value = value.strip('"').strip()
    if op == "site":
        value = value.lower().removeprefix("https://").removeprefix("http://")
        value = value.lstrip("*.").rstrip("/")
    elif op == "ext":
        value = value.lower().lstrip(".")
    elif op != "text":
        value = value.lower()
    return Node("term", term=Term(op, value))


def parse(query: str) -> Node:
    """The dork as a tree. Unbalanced parentheses are tolerated, as engines do."""
    tokens = _TOKEN.findall(query or "")
    position = 0

    def sequence() -> Node:
        nonlocal position
        groups: list[list[Node]] = []
        joined = False
        while position < len(tokens):
            piece = tokens[position]
            if piece == ")":
                break
            position += 1
            if piece in ("OR", "|"):
                joined = bool(groups)
                continue
            if piece == "AND":
                continue
            negated = piece.startswith("-") and len(piece) > 1
            body = piece[1:] if negated else piece
            if body == "(":
                node = sequence()
                position += 1  # the closing parenthesis, or past the end
            else:
                node = _term(body)
                if node.term is None or not node.term.value:
                    continue
            if negated:
                node = Node("not", (node,))
            if joined:
                groups[-1].append(node)
            else:
                groups.append([node])
            joined = False
        clauses = [g[0] if len(g) == 1 else Node("or", tuple(g)) for g in groups]
        return clauses[0] if len(clauses) == 1 else Node("and", tuple(clauses))

    result = sequence()
    while position < len(tokens):  # a stray ")": keep what follows it
        position += 1
        result = Node("and", (result, sequence()))
    return result


def terms(node: Node, *, negated: bool = False) -> Iterator[tuple[Term, bool]]:
    """Every term with whether it is negated."""
    if node.term is not None:
        yield node.term, negated
    for child in node.children:
        yield from terms(child, negated=negated != (node.kind == "not"))


def evaluate(node: Node, leaf: Callable[[Term], bool | None]) -> bool | None:
    """Three-valued result; None means the leaves could not settle it."""
    if node.term is not None:
        return leaf(node.term)
    values = [evaluate(child, leaf) for child in node.children]
    if node.kind == "not":
        return None if values[0] is None else not values[0]
    decisive = node.kind == "or"
    if any(value is decisive for value in values):
        return decisive
    return None if None in values else not decisive


def narrows(node: Node) -> bool:
    """Whether ``inurl:``/``ext:`` must hold for a match, so URLs alone cut the candidates.

    ``ext:pem OR intext:"BEGIN KEY"`` does not: any page could satisfy the text half.
    """
    if node.term is not None:
        return node.term.op in ("ext", "inurl")
    if node.kind == "or":
        return all(narrows(child) for child in node.children)
    return node.kind == "and" and any(narrows(child) for child in node.children)


def on_site(host: str, path: str, site: str) -> bool:
    """``site:`` semantics: the host or a subdomain, plus an optional path prefix."""
    wanted_host, _, wanted_path = site.partition("/")
    if host != wanted_host and not host.endswith("." + wanted_host):
        return False
    return not wanted_path or path.lstrip("/").startswith(wanted_path)


def describe_unsettled(node: Node) -> str:
    """The page conditions a URL cannot settle, for the agent to check."""
    wanted = [
        f'{"-" if negated else ""}{"" if term.op == "text" else term.op + ":"}"{term.value}"'
        for term, negated in terms(node)
        if term.op not in URL_OPERATORS
    ]
    return " ".join(wanted[:6])
