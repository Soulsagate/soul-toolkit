"""Privilege-escalation orchestration: collect facts -> analyze -> report.

Three ways to get the facts, all read-only on the target:
  serve  - host the collector over HTTP; you paste a one-liner in the target shell
  ssh    - pipe the collector over an existing SSH login and read the result back
  file   - analyze collector output you captured yourself

The analysis and the report are the same whichever way the facts arrive.
"""

from __future__ import annotations

import http.server
import ipaddress
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path

from soul_toolkit.core import runner
from soul_toolkit.core.log import Logger
from soul_toolkit.privesc import collector
from soul_toolkit.privesc.analyze import PrivescResult, analyze, runs_on
from soul_toolkit.privesc.parse import CollectorError, parse
from soul_toolkit.privesc.report import write_reports
from soul_toolkit.recon.engine import display_path, hand_back, open_command, sudo_owner
from soul_toolkit.recon.leads import WHERE_TO_START


@dataclass
class PrivescConfig:
    mode: str                      # "serve" | "ssh" | "file"
    output: Path = Path("results")
    name: str = ""                 # subfolder under results/ (default: the target's address)
    host: str = ""                 # ssh: user@host or host
    ssh_options: list[str] = field(default_factory=list)  # ssh: extra `-o` options
    port: int = 8000               # serve: listen port
    bind_ip: str = ""              # serve: address shown in the one-liner (auto if empty)
    wget: bool = False             # serve: offer a wget one-liner instead of curl
    timeout: int = 600             # serve: seconds to wait for the target to call back
    infile: Path | None = None     # file: collector output to read


def run_privesc(cfg: PrivescConfig, log: Logger) -> PrivescResult:
    text = _collect(cfg, log)
    try:
        facts = parse(text)
    except CollectorError as exc:
        raise PrivescError(str(exc)) from None
    cfg.name = cfg.name or facts.hostname or "target"
    address = cfg.host.rpartition("@")[2] or (cfg.name if _is_ip(cfg.name) else "TARGET_IP")
    result = analyze(facts, address)
    _report(cfg, result, log)
    return result


MAX_RESULT = 20 * 1024 * 1024  # bytes accepted from the target


class PrivescError(RuntimeError):
    """A problem collecting or parsing facts (not a crash)."""


# --------------------------------------------------------------------------- collect

def _collect(cfg: PrivescConfig, log: Logger) -> str:
    if cfg.mode == "file":
        assert cfg.infile is not None
        log.info(f"Reading collector output from {cfg.infile}")
        return cfg.infile.read_text(encoding="utf-8", errors="replace")
    if cfg.mode == "ssh":
        return _collect_ssh(cfg, log)
    return _collect_serve(cfg, log)


def _collect_ssh(cfg: PrivescConfig, log: Logger) -> str:
    runner.require("ssh", "Install OpenSSH (e.g. `sudo pacman -S openssh`).")
    log.info(f"Running the collector over SSH on {cfg.host} (read-only)...")
    # Feed the script on stdin so nothing is written to the target's disk.
    # ssh asks for a password on the terminal itself, so that still works.
    options = [arg for opt in cfg.ssh_options for arg in ("-o", opt)]
    res = runner.run(["ssh", *options, "--", cfg.host, "sh -s"], timeout=cfg.timeout, stdin=collector.script_text())
    if res.timed_out:
        raise PrivescError(f"the collector didn't finish within {cfg.timeout}s (raise it with --wait)")
    if "##SOUL-PRIVESC" not in res.stdout:
        msg = (res.stderr.strip().splitlines() or ["ssh failed"])[-1]
        if "no matching host key type" in res.stderr:
            msg += "\n    This is an old SSH server. Add: --ssh-option HostKeyAlgorithms=+ssh-rsa"
        elif "no matching key exchange method" in res.stderr:
            msg += "\n    This is an old SSH server. Add: --ssh-option KexAlgorithms=+diffie-hellman-group14-sha1"
        raise PrivescError(f"SSH collection failed: {msg}")
    return res.stdout


def _collect_serve(cfg: PrivescConfig, log: Logger) -> str:
    ip = cfg.bind_ip or collector.local_ip()
    script = collector.script_text()
    received: dict[str, str] = {}
    done = threading.Event()

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):  # silence the default stderr logging
            pass

        def do_GET(self):
            if self.path.rstrip("/") in ("/c", ""):
                body = script.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/x-shellscript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                log.ok(f"Collector sent to {self.client_address[0]}")
            else:
                self.send_error(404)

        def do_POST(self):
            length = self.headers.get("Content-Length", "")
            size = int(length) if length.isdigit() else 0
            text = self.rfile.read(min(size, MAX_RESULT)).decode("utf-8", errors="replace")
            if "##SOUL-PRIVESC" not in text:  # a port scanner, or the script never ran: keep waiting
                self.send_error(400)
                log.warn(f"Ignored a reply from {self.client_address[0]} that isn't collector output")
                return
            received["text"], received["from"] = text, self.client_address[0]
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            log.ok(f"Results received from {self.client_address[0]} ({size} bytes)")
            done.set()

    try:
        server = http.server.ThreadingHTTPServer(("0.0.0.0", cfg.port), Handler)
    except OSError as exc:
        raise PrivescError(f"can't listen on port {cfg.port}: {exc.strerror or exc}. "
                           "Pick another with --port.") from None

    oneliner = collector.oneliner(ip, cfg.port, wget=cfg.wget)
    if log.quiet:  # still needed to use the command at all
        print(oneliner, file=sys.stderr, flush=True)
    log.info("Paste this in your shell on the target (it changes nothing on the box):")
    log.line("")
    log.line(f"    {oneliner}")
    log.line("")
    log.info(f"Waiting up to {cfg.timeout}s for the target to call back "
             f"(listening on 0.0.0.0:{cfg.port})... Ctrl-C to stop.")

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        if not done.wait(timeout=cfg.timeout):
            raise PrivescError(f"no results after {cfg.timeout}s. Is the one-liner reachable from the "
                               f"target? Check the IP ({ip}) and that nothing blocks port {cfg.port}.")
    finally:
        server.shutdown()
        server.server_close()
    cfg.name = cfg.name or received["from"]  # same folder recon uses: results/<ip>/
    cfg.host = received["from"]
    return received["text"]


# --------------------------------------------------------------------------- report

def _report(cfg: PrivescConfig, result: PrivescResult, log: Logger) -> None:
    outdir = cfg.output / _safe(cfg.name)
    new_base = not cfg.output.exists()
    md, js = write_reports(result, outdir)
    hand_back(sudo_owner(), outdir, cfg.output if new_base else None)

    f = result.facts
    log.ok(f"Collected from {f.user}@{f.hostname or 'target'} "
           f"({f.os or 'unknown OS'}, kernel {f.kernel or '?'})")
    high = sum(1 for x in result.findings if x.severity in ("high", "medium"))
    log.ok(f"{len(result.findings)} finding(s), {high} medium/high")
    _print_where_to_start(result, log)
    for item in result.not_checked:
        log.warn(f"Could not check {item}")
    log.ok(f"Report: {md}  (+ privesc.html, {js.name})")
    log.ok(f"Saved in: {display_path(outdir)}/")
    log.line(f"    open the report: {open_command(md.with_suffix('.html'))}")


# Said out loud because the report is read on one machine and most commands belong on the other.
_NEXT = {"target": "on the target", "you": "on your machine", "read": "read"}


def _print_where_to_start(result: PrivescResult, log: Logger) -> None:
    top = result.leads[:WHERE_TO_START]
    if result.facts.is_root:
        log.ok("You're already root on this host - nothing to escalate.")
        return
    if log.quiet:  # -q: only the ranked leads, on stdout
        for i, lead in enumerate(top, 1):
            print(f"{i}. {lead.title}\n   {lead.command}")
        return
    if not top:
        log.warn("No obvious route found - read the findings and try LinPEAS/pspy.")
        return
    log.ok("Where to start:")
    for i, lead in enumerate(top, 1):
        log.line(f"    {i}. {lead.title}")
        log.line(f"       why:  {lead.why}")
        if lead.command:
            log.line(f"       {_NEXT[runs_on(lead)]}: {lead.command}")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


_SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _safe(name: str) -> str:
    cleaned = "".join(ch if ch in _SAFE else "_" for ch in name).strip("_.")
    return cleaned or "target"
