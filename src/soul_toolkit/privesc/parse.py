"""Parse the collector's sectioned output into structured facts.

The collector prints read-only facts between `##BEGIN <name>` / `##END <name>`
markers (see data/privesc-collect.sh). Nothing here trusts the target to judge
anything - it only turns text into data for analyze.py to score.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

_BEGIN = re.compile(r"^##BEGIN (\S+)\s*$")
_END = re.compile(r"^##END (\S+)\s*$")
_HEADER = re.compile(r"^##SOUL-PRIVESC v(\d+)\s*$")


class CollectorError(ValueError):
    """The text doesn't look like collector output."""


@dataclass
class MarkedPath:
    """A path the collector tested: W writable, R readable, '-' neither, x absent, N absent but creatable."""

    mark: str
    path: str

    @property
    def writable(self) -> bool:
        return self.mark == "W"

    @property
    def readable(self) -> bool:
        return self.mark in ("W", "R")

    @property
    def present(self) -> bool:
        return self.mark not in "xN"


@dataclass
class Facts:
    version: int = 0
    meta: dict[str, str] = field(default_factory=dict)
    sections: dict[str, list[str]] = field(default_factory=dict)

    # convenience accessors --------------------------------------------------
    @property
    def user(self) -> str:
        return self.meta.get("user", "unknown")

    @property
    def hostname(self) -> str:
        return self.meta.get("hostname", "")

    @property
    def os(self) -> str:
        return self.meta.get("os", "")

    @property
    def kernel(self) -> str:
        return self.meta.get("kernel", "")

    @property
    def groups(self) -> list[str]:
        """Group names from the `id` line, e.g. ['www-data', 'docker']."""
        m = re.search(r"groups=(.*)$", self.meta.get("id", ""))
        if not m:
            return []
        names = []
        for part in m.group(1).split(","):
            name = re.search(r"\(([^)]+)\)", part)
            if name:
                names.append(name.group(1))
        return names

    @property
    def is_root(self) -> bool:
        return self.meta.get("id", "").startswith("uid=0(")

    def lines(self, section: str) -> list[str]:
        return self.sections.get(section, [])

    def marked(self, section: str) -> list[MarkedPath]:
        """Parse a section of `<mark> <path>` lines."""
        out = []
        for line in self.lines(section):
            if len(line) > 2 and line[1] == " " and line[0] in "WR-xN":
                out.append(MarkedPath(line[0], line[2:]))
        return out


# Everything here comes from the target and is printed to our terminal later, so escape codes and
# stray carriage returns (from a copied terminal) are dropped.
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def parse(text: str) -> Facts:
    lines = [_CONTROL.sub("", line) for line in text.split("\n")]
    facts = Facts()
    for line in lines:
        m = _HEADER.match(line)
        if m:
            facts.version = int(m.group(1))
            break
    if facts.version == 0:
        raise CollectorError(
            "this doesn't look like soul-toolkit privesc collector output "
            "(no '##SOUL-PRIVESC' header). Did the script run on the target?"
        )

    current: str | None = None
    buf: list[str] = []
    for line in lines:
        begin = _BEGIN.match(line)
        end = _END.match(line)
        if begin:
            current, buf = begin.group(1), []
            continue
        if end:
            if current is not None:
                facts.sections[current] = [ln for ln in buf if ln.strip()]
            current = None
            continue
        if current is not None:
            buf.append(line)

    for line in facts.sections.get("meta", []):
        if "=" in line:
            key, _, value = line.partition("=")
            facts.meta[key] = value
    return facts
