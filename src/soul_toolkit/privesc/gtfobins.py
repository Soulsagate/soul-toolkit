"""Which programs matter when they are SUID or allowed in sudo, and what each one gives you.

The names and effects come from the GTFOBins project (data/gtfobins.txt, rebuilt with
scripts/update_gtfobins.py). The commands themselves stay on GTFOBins, which every entry links to.

A program has one effect for sudo and one for SUID, because they differ: `sudo awk` gives a root
shell, but a SUID awk can only change files, since the shell it starts drops the extra rights.

  shell    a root shell
  write    change any file as the owner (then e.g. /etc/passwd)
  read     read files as the owner (then e.g. /etc/shadow)
  limited  a shell, but only on distributions whose sh keeps SUID rights
  ""       no known use
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from importlib import resources


@dataclass(frozen=True)
class Gtfo:
    name: str
    sudo: str
    suid: str

    @property
    def url(self) -> str:
        return f"https://gtfobins.github.io/gtfobins/{self.name}/"


@cache
def table() -> dict[str, Gtfo]:
    text = resources.files("soul_toolkit").joinpath("data", "gtfobins.txt").read_text(encoding="utf-8")
    rows = (line.split() for line in text.splitlines() if line and not line.startswith("#"))
    return {name: Gtfo(name, sudo.strip("-"), suid.strip("-")) for name, sudo, suid in rows}


# When several programs would do, suggest the one that takes the least typing.
_EASY = ("bash", "dash", "zsh", "env", "find", "vim", "less", "awk", "python", "perl", "man", "more", "nano")


def easiest(paths: list[str]) -> str:
    def rank(path: str) -> int:
        entry = lookup(path)
        return _EASY.index(entry.name) if entry and entry.name in _EASY else len(_EASY)
    return min(paths, key=rank)


# Same program under another name: Debian's vim.basic, python3.8, perl5.30.0, mawk...
_ALIASES = {"rvim": "vim", "view": "vim", "vimdiff": "vim", "pico": "nano", "mawk": "awk", "nodejs": "node",
            "sh": "dash"}

# SUID files that ship with common distros and are not routes on their own. Keeping them out of
# the results is most of what makes the output readable next to a raw `find -perm -4000`.
COMMON_SUID = frozenset({
    "sudo", "sudoedit", "su", "mount", "umount", "passwd", "gpasswd", "chsh", "chfn", "newgrp",
    "newuidmap", "newgidmap", "pkexec", "fusermount", "fusermount3", "ping", "ping6", "traceroute6.iputils",
    "ntfs-3g", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "snap-confine", "ssh-keysign",
    "ssh-agent", "pppd", "at", "chage", "expiry", "crontab", "wall", "write", "write.ul", "bsd-write",
    "unix_chkpwd", "pam_extrausers_chkpwd", "mount.nfs", "umount.nfs", "mount.cifs",
    "vmware-user-suid-wrapper", "login", "utempter", "locate", "mlocate", "plocate", "dotlockfile", "Xorg.wrap",
    "lxc-user-nic", "eject", "dmcrypt-get-device", "pt_chown", "unix_update",
    "userhelper", "chrome-sandbox",
})


# Programs that ship with capabilities by design and drop them safely.
COMMON_CAPS = frozenset({
    "newuidmap", "newgidmap", "snap-confine", "gst-ptp-helper", "ping", "mtr-packet", "traceroute6.iputils",
    "dumpcap", "arping", "clockdiff", "rcp", "rlogin", "rsh",
})


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def lookup(path: str) -> Gtfo | None:
    """Match a path like /usr/bin/python3.8 to its entry, if any."""
    name = basename(path)
    stem = name.split(".", 1)[0]                                        # vim.basic -> vim
    for candidate in (name, stem, re.sub(r"[\d.]+$", "", name)):        # python3.8 -> python
        found = table().get(candidate) or table().get(_ALIASES.get(candidate, ""))
        if found:
            return found
    return None
