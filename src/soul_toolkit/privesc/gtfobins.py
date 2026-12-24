"""A small, static table of binaries that matter when they are SUID or allowed in sudo.

This is not a mirror of GTFOBins - it is the common set that turns up on CTF boxes, so the
analyzer can say *why* an entry matters and link to the full technique.

Each binary has an effect for sudo and one for SUID, because they differ. `sudo less` gives a
root shell, but a SUID `less` only reads root's files (the shell it spawns drops privileges):

  shell    a root shell
  write    change any file as the owner (then e.g. /etc/passwd)
  read     read any file as the owner (then e.g. /etc/shadow)
  limited  only works on some versions or distros
  ""       no known use
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Gtfo:
    name: str
    sudo: str
    suid: str

    @property
    def url(self) -> str:
        return f"https://gtfobins.github.io/gtfobins/{self.name}/"


# (sudo effect, SUID effect) -> names
_TABLE: dict[tuple[str, str], str] = {
    ("shell", "shell"): "bash dash zsh ksh find env python perl php node gdb make nohup flock ionice nice "
                        "stdbuf time timeout xargs start-stop-daemon busybox systemctl docker taskset setarch",
    ("shell", "write"): "vim vi nano sed ed",
    ("shell", "read"): "less more awk gawk nawk",
    ("shell", "limited"): "tar zip nmap lua",
    ("shell", ""): "sh ash ruby man ftp socat apt apt-get git mysql journalctl screen tmux watch iftop",
    ("write", "write"): "tee dd cp mv chmod chown wget",
    ("read", "read"): "cat head tail base64 xxd curl strings cut sort diff",
}

BY_NAME = {n: Gtfo(n, sudo, suid) for (sudo, suid), names in _TABLE.items() for n in names.split()}
ORDER = tuple(BY_NAME)   # simplest first within each effect

# Same program under another name: Debian's vim.basic, python3.8, perl5.30.0, mawk...
_ALIASES = {"rvim": "vim", "view": "vim", "vimdiff": "vim", "pico": "nano", "mawk": "awk", "nodejs": "node"}

# SUID files that ship with common distros and are not routes on their own. Keeping them out of
# the results is most of what makes the output readable next to a raw `find -perm -4000`.
COMMON_SUID = frozenset({
    "sudo", "sudoedit", "su", "mount", "umount", "passwd", "gpasswd", "chsh", "chfn", "newgrp",
    "newuidmap", "newgidmap", "pkexec", "fusermount", "fusermount3", "ping", "ping6", "traceroute6.iputils",
    "ntfs-3g", "dbus-daemon-launch-helper", "polkit-agent-helper-1", "snap-confine", "ssh-keysign",
    "ssh-agent", "pppd", "at", "chage", "expiry", "crontab", "wall", "write", "write.ul", "bsd-write",
    "unix_chkpwd", "pam_extrausers_chkpwd", "mount.nfs", "umount.nfs", "mount.cifs",
    "vmware-user-suid-wrapper", "login", "utempter", "locate", "mlocate", "plocate", "dotlockfile", "Xorg.wrap",
    "lxc-user-nic", "eject", "dmcrypt-get-device",
})


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]


def lookup(path: str) -> Gtfo | None:
    """Match a path like /usr/bin/python3.8 to its entry, if any."""
    name = basename(path)
    if name in BY_NAME:
        return BY_NAME[name]
    stem = name.split(".", 1)[0]                      # vim.basic -> vim
    for candidate in (name, stem, re.sub(r"[\d.]+$", "", name)):   # python3.8 -> python
        candidate = _ALIASES.get(candidate, candidate)
        if candidate in BY_NAME:
            return BY_NAME[candidate]
    return None
