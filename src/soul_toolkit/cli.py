"""Command-line entry point: `toolkit <command> ...`."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from soul_toolkit import __version__, banner
from soul_toolkit.core.log import Logger
from soul_toolkit.core.runner import ToolMissing
from soul_toolkit.core.target import InvalidTarget, validate_target
from soul_toolkit.recon.settings import PROFILE_HELP

BANNER = f"soul-toolkit v{__version__} :: authorized targets only (see DISCLAIMER.md)"


# --------------------------------------------------------------------------- recon


def add_recon_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "recon",
        help="staged nmap scan + service-aware follow-ups + report",
        description="Port sweep -> service scan -> per-service modules -> Markdown/JSON report.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  sudo toolkit recon 10.10.42.17\n"
            "  toolkit recon 10.10.42.17 --quick --no-brute\n"
            "  toolkit recon cheese.thm --writeup    # + writeup.md for your notes vault\n"
            "  toolkit recon box.thm -p 80          # also fuzzes *.box.thm vhosts\n"
            "  toolkit recon target.thm -p 80,8080 -w /usr/share/seclists/Discovery/Web-Content/common.txt -x php,txt\n"
        ),
    )
    p.add_argument("target", nargs="?", help="IP address or hostname of a host you are authorized to test")

    scan = p.add_argument_group("scanning")
    scan.add_argument("-p", "--ports", help="skip the port sweep and use these ports (e.g. 22,80,8000-8010)")
    scan.add_argument("--profile", choices=["quick", "default", "thorough"],
                      help="bundle of sensible settings: " + "; ".join(f"{k} = {v}" for k, v in PROFILE_HELP.items())
                      + ". Explicit flags still win")
    scan.add_argument("--quick", action="store_true", default=None,
                      help="sweep the top 1000 ports instead of all 65535")
    scan.add_argument("--min-rate", type=int, metavar="N",
                      help="nmap --min-rate for the sweep (default 1000; 0 = nmap default)")
    scan.add_argument("--ping", action="store_true",
                      help="do host discovery (default is -Pn, since lab boxes often drop ping)")
    scan.add_argument("--no-scripts", dest="scripts", action="store_false", default=None,
                      help="skip nmap default scripts (-sC)")
    scan.add_argument("--resume", action="store_true",
                      help="reuse finished nmap results (XML) from an earlier run in the output dir")
    udp = scan.add_mutually_exclusive_group()
    udp.add_argument("--udp", dest="udp", action="store_true", default=None,
                     help="scan the top 100 UDP ports (needs root; on by default as root unless -p is given)")
    udp.add_argument("--no-udp", dest="udp", action="store_false", help="never scan UDP")

    mods = p.add_argument_group("modules")
    mods.add_argument("-m", "--modules", help="comma-separated modules to run (default: all)")
    mods.add_argument("--no-modules", action="store_true", help="nmap only, no follow-up modules")
    mods.add_argument("-j", "--jobs", type=int, metavar="N",
                      help="module runs in parallel (default 4; 1 = one at a time)")
    mods.add_argument("--list-modules", action="store_true", help="list available modules and exit")
    mods.add_argument("--no-brute", dest="brute", action="store_false", default=None,
                      help="skip content discovery and vhost fuzzing")
    mods.add_argument("--no-vhost", dest="vhosts", action="store_false", default=None,
                      help="skip vhost fuzzing only")
    mods.add_argument("--vhost-wordlist", metavar="FILE",
                      help="wordlist for vhost fuzzing (default: SecLists subdomains-top1million-5000.txt if found)")
    mods.add_argument("-w", "--wordlist", help="wordlist for gobuster (default: SecLists common.txt if found)")
    mods.add_argument("-x", "--extensions",
                      help="extensions for gobuster, e.g. php,txt,html (default: picked from the fingerprint)")
    mods.add_argument("--no-recurse", dest="recurse", action="store_false", default=None,
                      help="don't run gobuster again inside the directories it finds")
    mods.add_argument("-t", "--threads", type=int, help="gobuster/ffuf threads (default 30)")
    mods.add_argument("--brute-timeout", type=int, metavar="SEC",
                      help="max seconds of content discovery per web port, recursion included (default 600)")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", help="output directory (default: ./results)")
    out.add_argument("--writeup", action="store_true",
                     help="also write writeup.md: an Obsidian-friendly skeleton with the Recon section filled in")
    out.add_argument("--room", metavar="NAME", help="room/box name for the writeup (implies --writeup; "
                     "default: the target, minus .thm/.htb)")
    out.add_argument("--config", metavar="FILE",
                     help="settings file (default: ~/.config/soul-toolkit/config.ini, used if it exists)")
    out.add_argument("-v", "--verbose", action="store_true", help="show the commands being run")
    out.add_argument("-q", "--quiet", action="store_true", help="only print warnings and errors")
    out.add_argument("--no-banner", action="store_true",
                     help="don't print the S0UL banner (it only shows in an interactive terminal)")

    p.set_defaults(func=cmd_recon)


def cmd_recon(args: argparse.Namespace) -> int:
    # Imported lazily so `toolkit --help` stays fast and other commands don't pay for it.
    from soul_toolkit.recon import nmap
    from soul_toolkit.recon.engine import ReconConfig, run_recon
    from soul_toolkit.recon.modules import Options, all_modules, select_modules
    from soul_toolkit.recon.settings import DEFAULTS, ConfigError, default_config_path, load_config, resolve

    log = Logger(verbose=args.verbose, quiet=args.quiet)

    if args.list_modules:
        for m in all_modules():
            print(f"{m.name:<9} {m.description}")
        return 0

    if not args.target:
        log.error("a target is required (e.g. toolkit recon 10.10.42.17)")
        return 2

    try:
        target = validate_target(args.target)
        ports = nmap.parse_ports(args.ports) if args.ports else None
        if args.no_modules:
            modules = []
        else:
            modules = select_modules(args.modules.split(",") if args.modules else None)
        config_path = Path(args.config).expanduser() if args.config else default_config_path()
        if args.config and not config_path.is_file():
            raise ConfigError(f"config file not found: {config_path}")
        config, config_profile, warnings = load_config(config_path)
        for w in warnings:
            log.warn(w)
        profile = args.profile or config_profile or "default"
        s = resolve({k: getattr(args, k, None) for k in DEFAULTS}, profile, config)
    except (InvalidTarget, ValueError) as exc:
        log.error(str(exc))
        return 2

    cfg = ReconConfig(
        target=target,
        output=Path(s["output"]).expanduser(),
        ports=ports,
        full=not s["quick"],
        min_rate=s["min_rate"] or None,
        skip_ping=not args.ping,
        scripts=s["scripts"],
        udp=s["udp"],
        modules=modules,
        writeup=args.writeup or bool(args.room),
        room=args.room,
        jobs=max(1, s["jobs"]),
        resume=args.resume,
        options=Options(
            brute=s["brute"],
            wordlist=s["wordlist"],
            threads=max(1, s["threads"]),
            brute_timeout=max(10, s["brute_timeout"]),
            extensions=s["extensions"],
            recurse=s["recurse"],
            vhosts=s["vhosts"],
            vhost_wordlist=s["vhost_wordlist"],
        ),
    )

    if banner.should_show(quiet=args.quiet, disabled=args.no_banner):
        banner.show(log.colour)
    if not args.quiet:
        log.info(BANNER)
        log.info(f"Target: {target}" + (f"  (profile: {profile})" if profile != "default" else ""))
        if config:
            log.debug(f"Settings from {config_path}: {', '.join(sorted(config))}")
    try:
        run_recon(cfg, log)
    except ToolMissing as exc:
        log.error(str(exc))
        return 127
    except nmap.NmapError as exc:
        log.error(str(exc))
        return 1
    except OSError as exc:
        log.error(f"{exc.strerror or exc}: {exc.filename or ''}".rstrip(": "))
        return 1
    except KeyboardInterrupt:
        log.warn("Interrupted - the partial report above has everything that finished.")
        return 130
    return 0


# --------------------------------------------------------------------------- privesc


def add_privesc_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser(
        "privesc",
        help="rank likely Linux privilege-escalation routes from a shell on the target",
        description="Run a read-only collector on a box you already have a shell on, then rank the "
                    "most promising routes to root (sudo, SUID, capabilities, cron, writable files, "
                    "groups, creds). It runs no exploits and changes nothing on the target.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  toolkit privesc --serve                 # paste the one-liner in your target shell\n"
            "  toolkit privesc --ssh bob@10.10.42.17   # collect over an existing SSH login\n"
            "  toolkit privesc --file out.txt          # analyze collector output you captured\n"
            "  toolkit privesc --script > c.sh         # just print the collector to read/copy\n"
        ),
    )
    src = p.add_argument_group("how to collect (pick one)")
    mode = src.add_mutually_exclusive_group()
    mode.add_argument("--serve", action="store_true",
                      help="host the collector over HTTP and wait for the target to call back")
    mode.add_argument("--ssh", metavar="USER@HOST",
                      help="run the collector over an existing SSH login and read the result back")
    mode.add_argument("--file", metavar="FILE", help="analyze collector output already saved to a file")
    mode.add_argument("--script", action="store_true",
                      help="print the read-only collector script and exit (copy it to the target yourself)")

    src.add_argument("--ssh-option", action="append", default=[], metavar="OPT",
                     help="extra ssh -o option, repeatable (old boxes: --ssh-option HostKeyAlgorithms=+ssh-rsa)")

    serve = p.add_argument_group("serve options")
    serve.add_argument("--port", type=int, default=8000, metavar="N", help="port to listen on (default 8000)")
    serve.add_argument("--ip", metavar="ADDR", help="address to show in the one-liner (default: auto-detect)")
    serve.add_argument("--wget", action="store_true", help="give a wget one-liner instead of curl")
    serve.add_argument("--wait", type=int, default=600, metavar="SEC",
                       help="seconds to wait for the target's results, --ssh too (default 600)")

    out = p.add_argument_group("output")
    out.add_argument("-n", "--name", help="results subfolder (default: the target's IP; its hostname with --file)")
    out.add_argument("-o", "--output", help="output directory (default: the config file's, else ./results)")
    out.add_argument("-v", "--verbose", action="store_true", help="show the commands being run")
    out.add_argument("-q", "--quiet", action="store_true", help="print only the ranked leads")
    out.add_argument("--no-banner", action="store_true",
                     help="don't print the S0UL banner (it only shows in an interactive terminal)")
    p.set_defaults(func=cmd_privesc)


def cmd_privesc(args: argparse.Namespace) -> int:
    from soul_toolkit.privesc import collector
    from soul_toolkit.privesc.engine import PrivescConfig, PrivescError, run_privesc
    from soul_toolkit.recon.settings import ConfigError, default_config_path, load_config

    log = Logger(verbose=args.verbose, quiet=args.quiet)

    if args.script:
        print(collector.script_text(), end="")
        return 0
    try:   # one results folder for both commands
        config, _, _ = load_config(default_config_path())
    except ConfigError as exc:
        log.error(str(exc))
        return 2

    if args.ssh:
        mode, host, name = "ssh", args.ssh, args.name or args.ssh.rpartition("@")[2]
    elif args.file:
        infile = Path(args.file).expanduser()
        if not infile.is_file():
            log.error(f"file not found: {infile}")
            return 2
        mode, host, name = "file", "", args.name or ""
    elif args.serve:
        mode, host, name = "serve", "", args.name or ""
    else:
        log.error("pick how to collect: --serve, --ssh USER@HOST, --file FILE, or --script")
        return 2

    cfg = PrivescConfig(
        mode=mode,
        output=Path(args.output or config.get("output") or "results").expanduser(),
        name=name,
        host=host,
        ssh_options=args.ssh_option,
        port=args.port,
        bind_ip=args.ip or "",
        wget=args.wget,
        timeout=max(5, args.wait),
        infile=Path(args.file).expanduser() if args.file else None,
    )

    if banner.should_show(quiet=args.quiet, disabled=args.no_banner):
        banner.show(log.colour)
    if not args.quiet:
        log.info(BANNER)

    try:
        run_privesc(cfg, log)
    except ToolMissing as exc:
        log.error(str(exc))
        return 127
    except PrivescError as exc:
        log.error(str(exc))
        return 1
    except OSError as exc:
        log.error(f"{exc.strerror or exc}: {exc.filename or ''}".rstrip(": "))
        return 1
    except KeyboardInterrupt:
        log.warn("Interrupted.")
        return 130
    return 0


# --------------------------------------------------------------------------- doctor


def add_doctor_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("doctor", help="check which external tools are installed and how to install the rest",
                       description="Check every external tool the toolkit uses, what each enables, and print the "
                                   "install commands for Arch, Debian/Kali and macOS.")
    p.add_argument("--all", action="store_true", help="print install commands for every tool, not just missing ones")
    p.set_defaults(func=cmd_doctor)


def cmd_doctor(args: argparse.Namespace) -> int:
    from soul_toolkit.doctor import run_doctor

    return run_doctor(show_all=args.all)


# --------------------------------------------------------------------------- config


def add_config_parser(sub: argparse._SubParsersAction) -> None:
    p = sub.add_parser("config", help="show the settings file and the values recon will use",
                       description="Show where the settings file lives and the effective recon settings "
                                   "(defaults < profile < config file; flags still override at run time).")
    p.add_argument("--init", action="store_true", help="write a commented example config file if none exists")
    p.add_argument("--path", metavar="FILE", help="config file to use instead of the default location")
    p.set_defaults(func=cmd_config)


def cmd_config(args: argparse.Namespace) -> int:
    from soul_toolkit.recon.settings import (
        DEFAULTS,
        EXAMPLE_CONFIG,
        ConfigError,
        default_config_path,
        load_config,
        resolve,
    )

    path = Path(args.path).expanduser() if args.path else default_config_path()
    if args.init:
        if path.exists():
            print(f"{path} already exists - not touching it.")
            return 1
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
        print(f"Wrote an example config to {path}")
        return 0
    try:
        config, profile, warnings = load_config(path)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for w in warnings:
        print(f"warning: {w}", file=sys.stderr)
    state = "found" if path.is_file() else "not found - using defaults; create one with: toolkit config --init"
    print(f"Config file: {path} ({state})")
    print(f"Profile:     {profile or 'default'}")
    effective = resolve(dict.fromkeys(DEFAULTS), profile or "default", config)
    for key in DEFAULTS:
        source = "config" if key in config else ("profile" if effective[key] != DEFAULTS[key] else "default")
        value = effective[key]
        if value is None or value == "":
            value = {"udp": "auto (on as root unless -p is given)", "extensions": "auto (from the fingerprint)"}.get(
                key, "auto (SecLists if installed, else bundled)")
        print(f"  {key:<15} {value!s:<45} ({source})")
    return 0


# --------------------------------------------------------------------------- main


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="toolkit",
        description="soul-toolkit - a modular pentest toolkit for authorized labs and CTFs.",
    )
    parser.add_argument("--version", action="version", version=f"soul-toolkit {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="<command>")
    add_recon_parser(sub)
    add_privesc_parser(sub)
    add_doctor_parser(sub)
    add_config_parser(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
