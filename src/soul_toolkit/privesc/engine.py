"""Privilege-escalation orchestration: collect facts -> analyze -> report.

Three ways to get the facts, all read-only on the target:
  serve  - host the collector over HTTP; you paste a one-liner in the target shell
  ssh    - pipe the collector over an existing SSH login and read the result back
  file   - analyze collector output you captured yourself

The analysis and the report are the same whichever way the facts arrive.
"""

from __future__ import annotations

import http.server
import threading
from dataclasses import dataclass
from pathlib import Path

from soul_toolkit.core import runner
from soul_toolkit.core.log import Logger
from soul_toolkit.privesc import collector
from soul_toolkit.privesc.analyze import PrivescResult, analyze
from soul_toolkit.privesc.parse import CollectorError, parse
from soul_toolkit.privesc.report import write_reports
from soul_toolkit.recon.engine import display_path, open_command
from soul_toolkit.recon.leads import WHERE_TO_START


@dataclass
class PrivescConfig:
    mode: str                      # "serve" | "ssh" | "file"
    output: Path = Path("results")
    name: str = "local"            # subfolder under results/ (target name or IP)
    host: str = ""                 # ssh: user@host or host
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
    result = analyze(facts)
    _report(cfg, result, log)
    return result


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
    res = runner.run(["ssh", "-o", "BatchMode=no", cfg.host, "sh -s"], timeout=cfg.timeout)
    if res.returncode != 0 and "##SOUL-PRIVESC" not in res.stdout:
        msg = (res.stderr.strip().splitlines() or ["ssh failed"])[-1]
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
            length = int(self.headers.get("Content-Length", 0))
            received["text"] = self.rfile.read(length).decode("utf-8", errors="replace")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok\n")
            log.ok(f"Results received from {self.client_address[0]} ({length} bytes)")
            done.set()

    try:
        server = http.server.ThreadingHTTPServer(("0.0.0.0", cfg.port), Handler)
    except OSError as exc:
        raise PrivescError(f"can't listen on port {cfg.port}: {exc.strerror or exc}. "
                           "Pick another with --port.") from None

    oneliner = collector.oneliner(ip, cfg.port, wget=cfg.wget)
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
    return received.get("text", "")


# --------------------------------------------------------------------------- report

def _report(cfg: PrivescConfig, result: PrivescResult, log: Logger) -> None:
    outdir = cfg.output / _safe(cfg.name)
    md, js = write_reports(result, outdir)

    f = result.facts
    log.ok(f"Collected from {f.user}@{f.hostname or 'target'} "
           f"({f.os or 'unknown OS'}, kernel {f.kernel or '?'})")
    high = sum(1 for x in result.findings if x.severity in ("high", "medium"))
    log.ok(f"{len(result.findings)} finding(s), {high} medium/high")
    _print_where_to_start(result, log)
    log.ok(f"Report: {md}  (JSON: {js.name})")
    log.ok(f"Saved in: {display_path(outdir)}/")
    log.line(f"    open the report: {open_command(md)}")


def _print_where_to_start(result: PrivescResult, log: Logger) -> None:
    top = result.leads[:WHERE_TO_START]
    if not top:
        log.warn("No obvious route found - read the findings and try LinPEAS/pspy.")
        return
    log.ok("Where to start:")
    for i, lead in enumerate(top, 1):
        log.line(f"    {i}. {lead.title}")
        if lead.command:
            log.line(f"       $ {lead.command}")


_SAFE = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _safe(name: str) -> str:
    cleaned = "".join(ch if ch in _SAFE else "_" for ch in name).strip("_.")
    return cleaned or "target"
