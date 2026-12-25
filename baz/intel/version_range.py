"""Which versions an advisory says are affected, read from its description.

vulnx records have no version field: the range is only in the prose, "Next.js
versions 11.1.4 through 15.2.2 contain ...". Without reading it, every CVE a
product ever had looks like a match for the version in front of you.

The reader starts at the product's own name and stops at the first word that is
not part of a range, so "OpenSSL before 0.9.8" in an nginx advisory never
decides anything about nginx. What it cannot read is ``None``, never a guess.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

Release = tuple[int, ...]

# Product as fingerprinted -> the spellings the CVE data uses for it.
_ALIASES: dict[str, tuple[str, ...]] = {
    "nextjs": ("next.js",),
    "next": ("next.js",),
    "apache": ("http_server",),
    "httpd": ("http_server",),
    "apache_httpd": ("http_server",),
    "apache_http_server": ("http_server",),
    "iis": ("internet_information_services", "internet_information_server"),
    "microsoft_iis": ("internet_information_services", "internet_information_server"),
    "kestrel": ("asp.net_core",),
    "aspnet_core": ("asp.net_core",),
    "aspnet": ("asp.net", ".net_framework"),
    "node": ("node.js",),
    "nodejs": ("node.js",),
    "nuxt": ("nuxt", "nuxt.js"),
    "nuxt.js": ("nuxt", "nuxt.js"),
    "nuxtjs": ("nuxt", "nuxt.js"),
    "rails": ("rails", "ruby_on_rails"),
    "ruby_on_rails": ("rails", "ruby_on_rails"),
    "spring": ("spring_framework", "spring_boot"),
    "varnish": ("varnish_cache", "varnish"),
    "elementor": ("elementor", "website_builder"),
    "wordpress_core": ("wordpress",),
}

# How advisories write the name when it is not the slug with spaces.
_DISPLAY: dict[str, tuple[str, ...]] = {
    "http_server": ("apache http server", "apache httpd", "apache"),
    "internet_information_services": ("iis", "internet information services"),
    "internet_information_server": ("iis", "internet information server"),
    "website_builder": ("elementor",),
}


def slugs(product: str) -> tuple[str, ...]:
    """The names to look a product up by in the CVE data."""
    slug = re.sub(r"[\s-]+", "_", product.strip().lower().rsplit("/", 1)[-1])
    if slug in _ALIASES:
        return _ALIASES[slug]
    return tuple(dict.fromkeys((slug, slug.replace("_", "-")))) if slug else ()


def _names(product: str) -> list[str]:
    names = [product.strip().lower()]
    for slug in slugs(product):
        names += [slug, *_DISPLAY.get(slug, ())]
    return sorted(dict.fromkeys(n for n in names if n), key=len, reverse=True)


def release(version: str) -> Release | None:
    """The numeric part of a version: ``v2.4.49-1ubuntu3`` is ``(2, 4, 49)``."""
    match = re.match(r"\s*v?(\d+(?:\.\d+)*)", version, re.IGNORECASE)
    return tuple(int(p) for p in match.group(1).split(".")) if match else None


@dataclass(slots=True)
class _Range:
    low: Release | None = None
    highs: list[tuple[Release, bool]] = field(default_factory=list)
    """Upper bounds and whether each is itself affected. Several are fixed releases
    of parallel branches ("before 1.15.6 and 1.14.1")."""

    def holds(self, version: Release) -> bool:
        if self.low is not None and _pad(version) < _pad(self.low):
            return False
        if not self.highs:
            return True
        branch = [h for h in self.highs if len(h[0]) > 2 and h[0][:2] == version[:2]]
        return any(_below(version, high, inclusive) for high, inclusive in branch or self.highs)


def _pad(version: Release) -> Release:
    return (version + (0,) * 6)[:6]


def _below(version: Release, high: Release, inclusive: bool) -> bool:
    if inclusive:  # "through 6.2" covers 6.2.3
        return _pad(version[: len(high)]) <= _pad(high)
    return _pad(version) < _pad(high)


_TOKEN = re.compile(
    r"""\s*(?:
      (?P<le_post>(?:and|or)\s+(?:earlier|below|prior|older|lower)(?:\s+versions?)?)
    | (?P<ge_post>(?:and|or)\s+(?:later|above|newer|higher)(?:\s+versions?)?|onwards?)
    | (?P<le><=|≤|up\s+to(?:\s+and\s+including)?)
    | (?P<lt><|prior\s+to|before|(?:earlier|lower|less|older)\s+than|below)
    | (?P<ge>>=|≥|since|starting\s+(?:from|with))
    | (?P<through>through|thru|to|until|-|\u2013|\u2014)
    | (?P<between>between)
    | (?P<version>v?\d+(?:\.\d+)*(?P<wild>\.[x*])?(?:[-+~_.]?[a-z][\w.+~-]*)?)
    | (?P<and>and\b|&)
    | (?P<skip>,|;|\(|\)|or\b|versions?\b|releases?\b|from\b|all\b|the\b)
    )""",
    re.IGNORECASE | re.VERBOSE,
)

# Words that may stand between a product's name and its versions.
_FILLER = re.compile(
    r"\s*(?:(?:open\s+source|core|http\s+server|server|web\s+server|cms|plugin|software|"
    r"community|enterprise|edition|ce/ee|ce|ee|framework|lts|weekly|package|library|"
    r"website\s+builder|(?:on|for)\s+windows|/windows|for\s+wordpress|\(npm\))\b[\s,]*)*",
    re.IGNORECASE,
)


def _read(text: str, name: str) -> tuple[list[_Range], list[Release]]:
    """Ranges and lone versions at the start of ``text``, up to the first other word.

    ``name`` is the product's pattern, skipped when the advisory repeats it.
    """
    ranges: list[_Range] = []
    alone: list[Release] = []
    again = re.compile(rf"\s*{name}(?!\w)", re.IGNORECASE)
    low: Release | None = None  # a version seen with no upper bound yet
    wild = open_ended = between = False
    op = ""
    pos = 0

    def close() -> None:
        """A version left without a bound: a branch, an open range or another fix."""
        nonlocal low, wild, open_ended
        if low is None:
            return
        if open_ended:
            ranges.append(_Range(low))
        elif wild:
            ranges.append(_Range(low, [(low, True)]))
        elif ranges and ranges[-1].highs and not ranges[-1].highs[-1][1]:
            ranges[-1].highs.append((low, False))  # "before 1.15.6 and 1.14.1"
        else:
            alone.append(low)
        low, wild, open_ended = None, False, False

    while True:
        if repeated := again.match(text, pos):
            pos = repeated.end()
        match = _TOKEN.match(text, pos)
        if match is None:
            break
        kind = match.lastgroup if match.lastgroup != "wild" else "version"
        pos = match.end()
        if kind == "version":
            value = release(match.group("version"))
            if value is None:
                break
            if op in ("lt", "le", "through"):
                bound = (value, op != "lt")
                if low is None and ranges and ranges[-1].low is None and ranges[-1].highs:
                    ranges[-1].highs.append(bound)  # "< 5.13.2 and < 4.16.18"
                else:
                    ranges.append(_Range(low, [bound]))
                low, wild, open_ended, between = None, False, False, False
            else:
                close()
                low, wild, open_ended = value, bool(match.group("wild")), op == "ge"
            op = ""
        elif kind == "le_post":
            if low is not None:
                ranges.append(_Range(None, [(low, True)]))
                low, wild, open_ended = None, False, False
        elif kind == "ge_post":
            open_ended = low is not None
        elif kind == "between":
            between = True
        elif kind == "and":
            if between and low is not None:
                op = "through"
        elif kind in ("lt", "le", "ge", "through"):
            op = str(kind)
    close()
    return ranges, alone


def is_affected(product: str, version: str, text: str) -> bool | None:
    """Whether the advisory ``text`` puts ``version`` of ``product`` in range.

    ``None`` when it does not say: no range next to the product's name, or only
    the single version somebody tested.
    """
    target = release(version)
    if target is None:
        return None
    for name in _names(product):
        pattern = r"[\s._-]*".join(re.escape(p) for p in re.split(r"[\s._-]+", name) if p)
        for mention in list(re.finditer(rf"(?<![\w.]){pattern}(?!\w)", text, re.IGNORECASE))[:4]:
            filler = _FILLER.match(text, mention.end())
            start = filler.end() if filler else mention.end()
            ranges, alone = _read(text[start:], pattern)
            if any(_pad(v) == _pad(target) for v in alone):
                return True
            # A full list ("5.0, 5.1 and 6.0") is a claim; one version is only what was tested.
            if ranges or len(alone) > 1:
                return any(r.holds(target) for r in ranges)
    return None
