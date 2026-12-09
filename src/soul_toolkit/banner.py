"""The S0UL start-up banner, shown when recon runs in an interactive terminal.

Piped or redirected output (logs, CI, `| tee`) never gets it, so anything that reads the
tool's output sees the same lines as before. `-q` and `--no-banner` turn it off too.
"""

from __future__ import annotations

import sys
from typing import TextIO

from soul_toolkit import __version__

# "S0UL" in the figlet font larry3d. Stored as text so the toolkit stays dependency-free.
ART = r"""
 ____       __   __  __  __
/\  _`\   /'__`\/\ \/\ \/\ \
\ \,\L\_\/\ \/\ \ \ \ \ \ \ \
 \/_\__ \\ \ \ \ \ \ \ \ \ \ \  __
   /\ \L\ \ \ \_\ \ \ \_\ \ \ \L\ \
   \ `\____\ \____/\ \_____\ \____/
    \/_____/\/___/  \/_____/\/___/
""".strip("\n")

WIDTH = max(len(line) for line in ART.splitlines())

_CYAN = "\033[36m"
_DIM = "\033[2m"
_RESET = "\033[0m"


def render(colour: bool) -> str:
    """The banner as one string: the art, the version under it, then a rule."""
    art = ART
    version = f"   v{__version__}"
    rule = "-" * (WIDTH + 2)
    if colour:
        art = "\n".join(f"{_CYAN}{line}{_RESET}" for line in ART.splitlines())
        version = f"{_DIM}{version}{_RESET}"
        rule = f"{_DIM}{rule}{_RESET}"
    return f"{art}\n\n{version}\n{rule}\n"


def should_show(stream: TextIO | None = None, *, quiet: bool = False, disabled: bool = False) -> bool:
    stream = stream if stream is not None else sys.stderr
    if quiet or disabled:
        return False
    try:
        return stream.isatty()
    except (AttributeError, ValueError):
        return False


def show(colour: bool, stream: TextIO | None = None) -> None:
    stream = stream if stream is not None else sys.stderr
    stream.write(render(colour))
    stream.flush()
