"""A small, static table of binaries that give a shell via SUID or sudo.

This is not a mirror of GTFOBins - it is the common set that actually turns up on
CTF boxes, so the analyzer can say *why* a SUID file or sudo entry matters and
link to the full technique. Each entry links to its GTFOBins page.

`suid` means "exploitable when the file is SUID-root"; `sudo` means "exploitable
when you can run it via sudo". Most entries are both.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Gtfo:
    name: str
    suid: bool
    sudo: bool
    note: str = ""

    @property
    def url(self) -> str:
        return f"https://gtfobins.github.io/gtfobins/{self.name}/"


# Keyed by binary basename. Kept deliberately short and high-signal.
_ENTRIES = [
    Gtfo("bash", True, True, "spawns a shell directly"),
    Gtfo("sh", True, True),
    Gtfo("dash", True, True),
    Gtfo("ash", True, True),
    Gtfo("zsh", True, True),
    Gtfo("ksh", True, True),
    Gtfo("find", True, True, "find ... -exec /bin/sh runs as the owner"),
    Gtfo("vim", True, True, "vim -c ':!/bin/sh'"),
    Gtfo("vi", True, True),
    Gtfo("rvim", True, True),
    Gtfo("nano", True, True, "nano can run commands and read any file"),
    Gtfo("pico", True, True),
    Gtfo("less", True, True, "!/bin/sh from the pager"),
    Gtfo("more", True, True),
    Gtfo("man", True, True),
    Gtfo("awk", True, True, "awk 'BEGIN{system(\"/bin/sh\")}'"),
    Gtfo("gawk", True, True),
    Gtfo("nawk", True, True),
    Gtfo("sed", True, True),
    Gtfo("ed", True, True),
    Gtfo("python", True, True, "python -c 'import os; os.execl(...)'"),
    Gtfo("python2", True, True),
    Gtfo("python3", True, True),
    Gtfo("perl", True, True),
    Gtfo("ruby", True, True),
    Gtfo("lua", True, True),
    Gtfo("node", True, True),
    Gtfo("php", True, True),
    Gtfo("env", True, True, "env /bin/sh"),
    Gtfo("nmap", True, True, "old nmap has --interactive"),
    Gtfo("tar", True, True, "tar --to-command or checkpoint action"),
    Gtfo("zip", True, True),
    Gtfo("gdb", True, True),
    Gtfo("make", True, True),
    Gtfo("tee", True, True, "write to any file as the owner"),
    Gtfo("dd", True, True, "overwrite any file as the owner"),
    Gtfo("cp", True, True, "copy over a file you don't own"),
    Gtfo("mv", True, True),
    Gtfo("cat", True, True, "read any file as the owner"),
    Gtfo("head", True, True),
    Gtfo("tail", True, True),
    Gtfo("base64", True, True, "read any file, base64-encoded"),
    Gtfo("xxd", True, True),
    Gtfo("chmod", True, True),
    Gtfo("chown", True, True),
    Gtfo("socat", True, True),
    Gtfo("wget", True, True, "write files / exfiltrate as the owner"),
    Gtfo("curl", True, True),
    Gtfo("ftp", True, True),
    Gtfo("systemctl", True, True, "run a unit as root"),
    Gtfo("docker", False, True, "docker run -v /:/mnt mounts the host as root"),
    Gtfo("nohup", True, True),
    Gtfo("start-stop-daemon", True, True),
    Gtfo("busybox", True, True, "busybox sh"),
    Gtfo("flock", True, True),
    Gtfo("ionice", True, True),
    Gtfo("stdbuf", True, True),
    Gtfo("time", True, True),
    Gtfo("timeout", True, True),
    Gtfo("xargs", True, True),
]

BY_NAME = {e.name: e for e in _ENTRIES}

# SUID files that ship on every Linux box and are not privesc routes on their own.
# Keeping them out of the "Where to start" list is most of what makes the output
# readable compared with a raw `find -perm -4000`.
COMMON_SUID = frozenset({
    "sudo", "su", "mount", "umount", "passwd", "gpasswd", "chsh", "chfn",
    "newgrp", "pkexec", "fusermount", "fusermount3", "ping", "ping6",
    "ntfs-3g", "dbus-daemon-launch-helper", "polkit-agent-helper-1",
    "snap-confine", "ssh-keysign", "pppd", "at", "chage", "expiry",
    "unix_chkpwd", "mount.nfs", "umount.nfs", "vmware-user-suid-wrapper",
    "login", "utempter",
})


def lookup(path: str) -> Gtfo | None:
    """Match a full path like /usr/bin/find to its GTFOBins entry, if any."""
    return BY_NAME.get(path.rsplit("/", 1)[-1])


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1]
