"""Load MISP warning lists and match IoC values against them (used by Baseline B).

MISP warning lists (https://github.com/MISP/misp-warninglists) are JSON files of
values known to cause false positives, such as public DNS resolvers, CDN ranges
or CRL/OCSP hosts. Each file has `name`, `version`, `type`,
`matching_attributes` and `list`. `type` decides how an entry matches a value:

    cidr       the IP lies in an IPv4/IPv6 network (a bare IP is a /32 or /128)
    hostname   the domain itself or any subdomain of it
    string     the exact value (case-insensitive)
    substring  the entry occurs anywhere in the value
    regex      a pattern, optionally written PCRE-style as /pattern/flags

`matching_attributes` names the MISP attribute types a list is meant for. They
are mapped onto IOCulus IoC types in MISP_ATTRIBUTES (no attributes = every type).

Lists are stored in the MISP repository layout, `<slug>/list.json`, under
`ioculus/misp_warninglists/`. Install or update them with
`python scripts/update_warninglists.py`.
"""
import ipaddress
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_DIR = Path(__file__).resolve().parent / "misp_warninglists"
INSTALL_HINT = "run `python scripts/update_warninglists.py` to install them"
SUPPORTED_TYPES = ("cidr", "hostname", "string", "substring", "regex")

# The MISP attribute types that each IOCulus IoC type corresponds to.
MISP_ATTRIBUTES: dict[str, frozenset[str]] = {
    "ip": frozenset({"ip-src", "ip-dst", "ip-src|port", "ip-dst|port", "domain|ip"}),
    "domain": frozenset({"domain", "hostname", "domain|ip", "hostname|port"}),
    "url": frozenset({"url", "uri", "link"}),
    "md5": frozenset({"md5", "filename|md5"}),
    "sha1": frozenset({"sha1", "filename|sha1"}),
    "sha256": frozenset({"sha256", "filename|sha256"}),
}
_REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


class WarninglistsMissing(RuntimeError):
    """No MISP warning lists are installed where Baseline B expects them."""


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _url_host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


@dataclass(frozen=True)
class Warninglist:
    slug: str                      # folder name in the MISP repository, e.g. "public-dns-v4"
    name: str
    version: str
    type: str
    ioc_types: frozenset[str]      # IOCulus IoC types the list applies to
    size: int                      # usable entries
    skipped: int = 0               # entries that could not be parsed (bad CIDR or regex)
    values: frozenset[str] = frozenset()                         # hostname / string lists
    networks: tuple[tuple[int, int, frozenset[int]], ...] = ()   # cidr: (ip version, prefix, nets)
    substrings: tuple[str, ...] = ()
    patterns: tuple[re.Pattern, ...] = ()

    def applies_to(self, ioc_type: str) -> bool:
        return ioc_type in self.ioc_types

    def match(self, ioc_type: str, value: str) -> str | None:
        """Return the list entry that `value` matches, or None."""
        v = value.strip().lower()
        if self.type == "cidr":
            return self._match_ip(v)
        if self.type == "hostname":
            return self._match_host(_url_host(v) if ioc_type == "url" else v)
        if self.type == "string":
            v = v.rstrip("/")
            return v if v in self.values else None
        if self.type == "substring":
            return next((s for s in self.substrings if s in v), None)
        return next((p.pattern for p in self.patterns if p.search(value)), None)

    def _match_ip(self, v: str) -> str | None:
        ip = _ip(v)
        if ip is None:
            return None
        bits, n = ip.max_prefixlen, int(ip)
        for version, prefix, nets in self.networks:    # most specific prefix first
            if version == ip.version:
                net = n >> (bits - prefix) << (bits - prefix)
                if net in nets:
                    cls = ipaddress.IPv4Network if version == 4 else ipaddress.IPv6Network
                    return str(cls((net, prefix)))
        return None

    def _match_host(self, host: str | None) -> str | None:
        host = (host or "").rstrip(".")
        if not host:
            return None
        if _ip(host) is not None:                      # IPs only match exactly
            return host if host in self.values else None
        labels = host.split(".")
        suffixes = (".".join(labels[i:]) for i in range(len(labels)))
        return next((s for s in suffixes if s in self.values), None)


def _compile_regex(entry: str) -> re.Pattern:
    m = re.fullmatch(r"/(.*)/([a-zA-Z]*)", entry, re.DOTALL)
    pattern, letters = (m.group(1), m.group(2)) if m else (entry, "")
    flags = 0
    for ch in letters.lower():
        flags |= _REGEX_FLAGS.get(ch, 0)
    return re.compile(pattern, flags)


def parse_warninglist(slug: str, data: dict) -> Warninglist:
    """Build a Warninglist from the JSON of one MISP `list.json` file."""
    if not isinstance(data, dict) or not isinstance(data.get("list"), list):
        raise ValueError(f"{slug}: not a MISP warning list (no 'list' array)")
    wtype = str(data.get("type") or "string").lower()
    if wtype not in SUPPORTED_TYPES:
        raise ValueError(f"{slug}: unsupported warning list type {wtype!r}")
    attrs = {str(a).lower() for a in data.get("matching_attributes") or []}
    ioc_types = frozenset(t for t, misp in MISP_ATTRIBUTES.items() if not attrs or attrs & misp)
    raw = (e.get("value", "") if isinstance(e, dict) else e for e in data["list"])
    entries = [s for s in (str(e).strip() for e in raw) if s]

    index: dict = {}
    skipped = 0
    if wtype == "cidr":
        groups: dict[tuple[int, int], set[int]] = {}
        for e in entries:
            try:
                net = ipaddress.ip_network(e, strict=False)
            except ValueError:
                skipped += 1
                continue
            groups.setdefault((net.version, net.prefixlen), set()).add(int(net.network_address))
        index["networks"] = tuple((v, p, frozenset(nets)) for (v, p), nets
                                  in sorted(groups.items(), key=lambda g: -g[0][1]))
    elif wtype == "hostname":
        hosts = (e.lower().removeprefix("*.").strip(".") for e in entries)
        index["values"] = frozenset(h for h in hosts if h)
    elif wtype == "string":
        index["values"] = frozenset(e.lower().rstrip("/") for e in entries)
    elif wtype == "substring":
        index["substrings"] = tuple(e.lower() for e in entries)
    else:
        patterns = []
        for e in entries:
            try:
                patterns.append(_compile_regex(e))
            except re.error:
                skipped += 1
        index["patterns"] = tuple(patterns)

    return Warninglist(
        slug=slug,
        name=str(data.get("name") or slug),
        version=str(data.get("version", "")),
        type=wtype,
        ioc_types=ioc_types,
        size=len(entries) - skipped,
        skipped=skipped,
        **index,
    )


def load_warninglists(directory: Path | None = None) -> tuple[Warninglist, ...]:
    """Load every `<slug>/list.json` in `directory` (default: the installed snapshot)."""
    return _load(str(Path(directory or DEFAULT_DIR).resolve()))


@lru_cache(maxsize=8)
def _load(directory: str) -> tuple[Warninglist, ...]:
    files = sorted(Path(directory).glob("*/list.json"))
    if not files:
        raise WarninglistsMissing(f"no MISP warning lists in {directory}; {INSTALL_HINT}")
    return tuple(
        parse_warninglist(f.parent.name, json.loads(f.read_text(encoding="utf-8-sig")))
        for f in files
    )


def first_match(
    lists: Iterable[Warninglist], ioc_type: str, value: str
) -> tuple[Warninglist, str] | None:
    """Return the first applicable list that flags `value`, with the matched entry."""
    for wl in lists:
        if wl.applies_to(ioc_type):
            entry = wl.match(ioc_type, value)
            if entry is not None:
                return wl, entry
    return None
