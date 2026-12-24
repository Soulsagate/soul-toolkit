"""Rebuild src/soul_toolkit/data/gtfobins.txt from a clone of the GTFOBins project.

    git clone --depth 1 https://github.com/GTFOBins/GTFOBins.github.io.git /tmp/gtfobins
    pip install pyyaml
    python3 scripts/update_gtfobins.py /tmp/gtfobins

Only program names and what each one gives you are kept (see privesc/gtfobins.py for the words).
The commands themselves stay on GTFOBins, which the reports link to.
"""

from __future__ import annotations

import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "src/soul_toolkit/data/gtfobins.txt"
HEADER = """\
# What a program gives you when sudo lets you run it as root, and when it is SUID root.
# name <sudo> <suid>: shell, write, read, limited or -. Meanings: privesc/gtfobins.py.
# Facts from the GTFOBins project (https://gtfobins.github.io), built by scripts/update_gtfobins.py.
"""


def effect(entries: dict, name: str, context: str) -> str:
    """The most useful thing *name* does in *context* ("sudo" or "suid"), or "-"."""
    entry = entries.get(name) or {}
    if "alias" in entry:
        return effect(entries, entry["alias"], context)
    got = set()
    for function, examples in (entry.get("functions") or {}).items():
        for example in examples or []:
            contexts = example.get("contexts") or {}
            if context not in contexts:
                continue
            detail = contexts[context] or {}
            if function in ("shell", "command", "library-load"):
                # A SUID program that goes through the system shell only works where that shell keeps
                # SUID rights, which most distributions' shells don't.
                direct = context == "sudo" or function == "library-load" or detail.get("shell") is False
                got.add("shell" if direct else "limited")
            elif function == "inherit" and context == "sudo":
                got.add("shell")      # it opens another program, such as a pager or an editor, still as root
            elif function in ("file-write", "privilege-escalation"):
                got.add("write")
            elif function == "file-read":
                got.add("read")
    return next((x for x in ("shell", "write", "read", "limited") if x in got), "-")


def main(clone: Path) -> None:
    import yaml

    entries = {}
    for path in sorted((clone / "_gtfobins").iterdir()):
        entries[path.name.removesuffix(".md")] = next(yaml.safe_load_all(path.read_text(encoding="utf-8")), None) or {}
    rows = [(name, effect(entries, name, "sudo"), effect(entries, name, "suid")) for name in entries]
    lines = [" ".join(row) for row in rows if row[1:] != ("-", "-") and " " not in row[0]]
    OUT.write_text(HEADER + "\n".join(lines) + "\n", encoding="utf-8")
    print(f"{len(lines)} programs written to {OUT}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: update_gtfobins.py PATH_TO_CLONE")
    main(Path(sys.argv[1]))
