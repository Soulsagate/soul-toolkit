"""Tests for the privesc command: parsing, analysis ranking, report, CLI."""

from __future__ import annotations

from pathlib import Path

import pytest

from soul_toolkit import cli
from soul_toolkit.privesc import collector, gtfobins
from soul_toolkit.privesc.analyze import SCORES, analyze, score_for
from soul_toolkit.privesc.parse import CollectorError, parse
from soul_toolkit.privesc.report import render_markdown, write_reports

FIXTURE = Path(__file__).parent / "fixtures" / "privesc-webbox.txt"


@pytest.fixture
def facts():
    return parse(FIXTURE.read_text())


@pytest.fixture
def result(facts):
    return analyze(facts)


# --------------------------------------------------------------------------- parse

def test_parse_rejects_non_collector_output():
    with pytest.raises(CollectorError):
        parse("hello\nthis is not collector output\n")


def test_parse_reads_meta_and_groups(facts):
    assert facts.user == "www-data"
    assert facts.hostname == "web01"
    assert facts.kernel == "5.13.0-30-generic"
    assert facts.groups == ["www-data", "docker"]
    assert facts.is_root is False


def test_parse_marked_paths(facts):
    marks = {m.path: m for m in facts.marked("critical")}
    assert marks["/etc/passwd"].readable and not marks["/etc/passwd"].writable
    assert marks["/etc/ld.so.conf"].present is False  # 'x'
    cron = {m.path: m for m in facts.marked("cron_scripts")}
    assert cron["/opt/scripts/cleanup.sh"].writable


def test_is_root_detected():
    facts = parse("##SOUL-PRIVESC v1\n##BEGIN meta\nid=uid=0(root) gid=0(root) groups=0(root)\n##END meta\n")
    assert facts.is_root is True


# --------------------------------------------------------------------------- gtfobins

def test_gtfobins_lookup_by_path():
    assert gtfobins.lookup("/usr/bin/find").sudo
    assert gtfobins.lookup("/usr/bin/nmap").suid
    assert gtfobins.lookup("/usr/bin/definitely-not-a-binary") is None


def test_common_suid_are_filtered():
    assert "sudo" in gtfobins.COMMON_SUID
    assert "passwd" in gtfobins.COMMON_SUID


# --------------------------------------------------------------------------- analyze

def test_every_lead_kind_has_a_score(result):
    for lead in result.leads:
        assert lead.kind in SCORES


def test_score_for_unknown_raises():
    with pytest.raises(ValueError):
        score_for("nope-not-real")


def test_top_lead_is_sudo_find(result):
    assert result.leads[0].kind == "sudo-gtfo"
    assert "find" in result.leads[0].command


def test_sudo_with_fixed_args_is_not_a_shell_escape(result):
    # systemctl is restricted to `restart apache2`, so it must not rank as a HIGH shell escape.
    systemctl = [x for x in result.findings if "systemctl" in x.title.lower()]
    assert systemctl and systemctl[0].severity == "medium"
    assert not any(ld.kind == "sudo-gtfo" and "systemctl" in ld.command for ld in result.leads)


def test_writable_cron_is_high(result):
    cron = [x for x in result.findings if "cleanup.sh" in x.title]
    assert cron and cron[0].severity == "high"


def test_docker_group_detected(result):
    assert any(ld.kind == "docker-group" for ld in result.leads)


def test_cap_setuid_detected(result):
    caps = [ld for ld in result.leads if ld.kind == "caps-setuid"]
    assert caps and "setuid(0)" in caps[0].command


def test_pkexec_flagged_as_pwnkit(result):
    assert any(ld.kind == "pwnkit" for ld in result.leads)


def test_no_root_squash_export(result):
    assert any(ld.kind == "nfs-norootsquash" for ld in result.leads)


def test_readable_shadow_only_when_readable():
    # In the fixture /etc/shadow is '-' (not readable), so no shadow-readable lead.
    r = analyze(parse(FIXTURE.read_text()))
    assert not any(ld.kind == "shadow-readable" for ld in r.leads)


def test_leads_sorted_by_score_descending(result):
    scores = [ld.score for ld in result.leads]
    assert scores == sorted(scores, reverse=True)


def test_root_user_gets_no_noise():
    text = ("##SOUL-PRIVESC v1\n##BEGIN meta\nuser=root\n"
            "id=uid=0(root) gid=0(root) groups=0(root)\n##END meta\n")
    r = analyze(parse(text))
    assert r.facts.is_root


# --------------------------------------------------------------------------- report

def test_report_renders_and_scrub_does_not_mangle_paths(result, tmp_path):
    md, js = write_reports(result, tmp_path)
    text = md.read_text()
    assert "# Privilege-escalation report" in text
    assert "/tmp/rootbash" in text  # the rootbash path must survive intact
    assert "/tmp~bash" not in text
    assert js.is_file()


def test_report_has_where_to_start_and_references(result, tmp_path):
    text = render_markdown(result)
    assert "## Where to start" in text
    assert "gtfobins.github.io" in text
    assert "## Checked, nothing found" in text or "## Findings" in text


# --------------------------------------------------------------------------- collector

def test_collector_script_is_posix_and_readonly():
    script = collector.script_text()
    assert script.startswith("#!/bin/sh")
    assert "##SOUL-PRIVESC" in script
    # read-only: it must not delete, write files, or run package managers
    for bad in ("rm -rf", "rm -f ", "apt-get install", "apt install", "> /etc/", "chmod +s", "mkfifo"):
        assert bad not in script


def test_oneliner_curl_and_wget():
    assert collector.oneliner("10.9.1.5", 8000).startswith("curl -s http://10.9.1.5:8000/c")
    assert "wget" in collector.oneliner("10.9.1.5", 8000, wget=True)


def test_local_ip_returns_a_string():
    assert isinstance(collector.local_ip(), str)


# --------------------------------------------------------------------------- CLI

def test_cli_script_mode_prints_collector(capsys):
    assert cli.main(["privesc", "--script"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("#!/bin/sh")


def test_cli_requires_a_mode(capsys):
    assert cli.main(["privesc"]) == 2
    assert "pick how to collect" in capsys.readouterr().err


def test_cli_file_mode_missing_file(capsys):
    assert cli.main(["privesc", "--file", "/no/such/file.txt"]) == 2


def test_cli_file_mode_end_to_end(tmp_path):
    out = tmp_path / "results"
    rc = cli.main(["privesc", "--file", str(FIXTURE), "-o", str(out), "-n", "web01", "-q"])
    assert rc == 0
    assert (out / "web01" / "privesc.md").is_file()


def test_cli_privesc_has_no_banner_in_piped_output(capsys, tmp_path):
    cli.main(["privesc", "--file", str(FIXTURE), "-o", str(tmp_path), "-q"])
    err = capsys.readouterr().err
    assert "____" not in err  # banner suppressed when stderr isn't a TTY


# --------------------------------------------------------------------------- regressions

def _facts(user_id="uid=1000(bob) gid=1000(bob) groups=1000(bob)", **sections):
    body = f"##SOUL-PRIVESC v1\n##BEGIN meta\nuser=bob\nid={user_id}\n##END meta\n"
    for name, text in sections.items():
        body += f"##BEGIN {name}\n{text}\n##END {name}\n"
    return parse(body)


def test_ssh_mode_sends_the_collector_on_stdin(monkeypatch, tmp_path):
    from soul_toolkit.core.log import Logger
    from soul_toolkit.privesc import engine

    calls = []

    def fake_run(cmd, timeout=None, stdin=None):
        calls.append((cmd, stdin))
        return engine.runner.CommandResult(cmd, 0, FIXTURE.read_text(), "", 0.1)

    monkeypatch.setattr(engine.runner, "require", lambda *a: "ssh")
    monkeypatch.setattr(engine.runner, "run", fake_run)
    cfg = engine.PrivescConfig("ssh", tmp_path, "box", host="bob@10.10.42.17", ssh_options=["Port=2222"])
    engine.run_privesc(cfg, Logger(quiet=True))
    cmd, stdin = calls[0]
    assert stdin == collector.script_text()
    assert cmd == ["ssh", "-o", "Port=2222", "--", "bob@10.10.42.17", "sh -s"]


def test_runner_feeds_stdin():
    from soul_toolkit.core import runner

    assert runner.run(["cat"], timeout=10, stdin="hello").stdout == "hello"


def test_sudo_needing_a_password_is_not_reported_as_clean():
    r = analyze(_facts(sudo="##password-required"))
    assert "sudo rights" not in r.checked_clean
    assert r.not_checked and r.leads[0].kind == "sudo-password"


def test_sudo_as_another_user_is_not_called_root():
    r = analyze(_facts(sudo="    (anna) NOPASSWD: /bin/bash"))
    assert [ld.kind for ld in r.leads] == ["sudo-user"]


def test_suid_file_reader_is_not_called_a_shell():
    r = analyze(_facts(suid="/usr/bin/base64"))
    assert r.leads[0].kind == "suid-file" and "read root's files" in r.leads[0].title


def test_root_gets_no_leads():
    r = analyze(_facts("uid=0(root) gid=0(root) groups=0(root)", suid="/usr/bin/find"))
    assert r.leads == [] and r.findings == []


def test_quiet_prints_only_the_leads(capsys, tmp_path):
    assert cli.main(["privesc", "--file", str(FIXTURE), "-o", str(tmp_path), "-q"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("1. ") and captured.err == ""


@pytest.mark.parametrize("version, vulnerable", [
    ("1.8.31", True), ("1.8.32", False), ("1.9.5p1", True), ("1.9.5p2", False), ("1.9.15p5", False),
])
def test_baron_samedit_version_range(version, vulnerable):
    facts = _facts()
    facts.meta["sudo_version"] = f"Sudo version {version}"
    assert any(ld.kind == "sudo-baron-samedit" for ld in analyze(facts).leads) is vulnerable


# --------------------------------------------------------------------------- HTML route map

def test_html_is_well_formed_and_makes_no_requests(result):
    import re

    from soul_toolkit.privesc.report_html import render_html
    from test_report_html import _Balance

    page = render_html(result)
    p = _Balance()
    p.feed(page)
    assert p.errors == [] and p.stack == []
    assert not re.search(r"<(?:script|img|link|iframe)[^>]+(?:src|href)=|@import|url\(", page)


def test_html_has_every_route_on_the_map_and_in_detail(result):
    from soul_toolkit.privesc.report_html import render_html

    page = render_html(result)
    for i in range(1, len(result.leads) + 1):
        assert f'href="#route-{i}"' in page and f'id="route-{i}"' in page


def test_html_says_which_machine_to_use(result):
    from soul_toolkit.privesc.report_html import render_html

    page = render_html(result)
    assert "Run on the target (web01), as www-data" in page
    assert "Run on your own machine" in page   # the NFS mount


def test_html_escapes_target_text():
    from soul_toolkit.privesc.report_html import render_html

    facts = _facts(suid="/opt/<script>alert(1)</script>")
    facts.meta["hostname"] = '"><img src=x>'
    page = render_html(analyze(facts))
    assert "<script>alert(1)" not in page and "<img" not in page


def test_html_without_routes_or_as_root():
    from soul_toolkit.privesc.report_html import render_html

    assert "No route found" in render_html(analyze(_facts()))
    assert "Already root" in render_html(analyze(_facts("uid=0(root) gid=0(root) groups=0(root)")))


def test_html_shows_a_check_that_was_blocked():
    from soul_toolkit.privesc.report_html import render_html

    assert "Could not check: " in render_html(analyze(_facts(sudo="##password-required")))


def test_reports_include_html(result, tmp_path):
    md, _ = write_reports(result, tmp_path)
    assert md.with_suffix(".html").is_file()


# --------------------------------------------------------------------------- old boxes

OLD_SUDO = """Matching Defaults entries for user on this host:
    env_reset, env_keep+=LD_PRELOAD, env_keep+=LD_LIBRARY_PATH

User user may run the following commands on this host:
""" + "\n".join(f"    (root) NOPASSWD: {p}" for p in (
    "/usr/sbin/iftop", "/usr/bin/find", "/usr/bin/nano", "/usr/bin/vim", "/usr/bin/man", "/usr/bin/awk",
    "/usr/bin/less", "/usr/bin/ftp", "/usr/bin/nmap", "/usr/sbin/apache2", "/bin/more"))


def test_many_sudo_entries_become_one_route():
    r = analyze(_facts(sudo=OLD_SUDO))
    assert [ld.kind for ld in r.leads] == ["sudo-gtfo", "sudo-preload", "sudo-file"]
    assert r.leads[0].title.startswith("sudo find, or 9 others")
    assert "apache2" in r.leads[2].title
    assert sum(x.title.endswith("no password") for x in r.findings) == 11   # each still has its own evidence


@pytest.mark.parametrize("name, known", [
    ("exim-4.84-3", True), ("exim-4.86.1", True), ("exim-4.86.2", False), ("exim-4.94", False), ("exim4", False),
])
def test_old_suid_exim_is_recognised(name, known):
    r = analyze(_facts(suid=f"/usr/sbin/{name}"))
    assert (r.leads[0].kind == "suid-known-bad") is known


@pytest.mark.parametrize("answer, code, expected", [
    ("usage: sudo -h | -K", 1, "    (root) NOPASSWD: /usr/bin/find"),    # sudo 1.7: -n and -l don't mix
    ("sudo: a password is required", 1, "##password-required"),
    ("Sorry, user bob may not run sudo on box.", 1, ""),
    ("    (root) /usr/bin/less", 0, "    (root) /usr/bin/less"),
])
def test_collector_reads_sudo_on_old_and_new_versions(tmp_path, answer, code, expected):
    import os
    import re
    import subprocess

    fake = tmp_path / "sudo"
    fake.write_text(f"""#!/bin/sh
if [ "$1" = -S ]; then echo '    (root) NOPASSWD: /usr/bin/find'; exit 0; fi
echo '{answer}'; exit {code}
""")
    fake.chmod(0o755)
    block = re.search(r"emit_begin sudo\n(.*?)emit_end sudo", collector.script_text(), re.S).group(1)
    out = subprocess.run(["sh", "-c", block], capture_output=True, text=True,
                         env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}"}).stdout
    assert out.rstrip("\n") == expected


def test_routes_carry_the_findings_they_rest_on():
    r = analyze(_facts(sudo=OLD_SUDO, suid="/opt/odd"))
    by_kind = {ld.kind: r.because(ld) for ld in r.leads}
    assert len(by_kind["sudo-gtfo"]) == 10
    assert [x.title for x in by_kind["sudo-preload"]] == ["sudo keeps LD_PRELOAD"]
    assert by_kind["suid-unknown"][0].data["lines"] == ["/opt/odd"]


def test_every_lead_kind_has_an_explanation():
    from soul_toolkit.core.models import Lead
    from soul_toolkit.privesc.report_html import _idea

    assert [k for k in SCORES if not _idea(Lead(k, 0, "t", "w"))] == []


def test_html_links_findings_to_their_route(result):
    from soul_toolkit.privesc.report_html import render_html

    assert 'data-goto="1"' in render_html(result)


# --------------------------------------------------------------------------- found on real boxes

def _kinds(**sections):
    return [ld.kind for ld in analyze(_facts(**sections)).leads]


def test_mysql_running_as_root_is_a_route():
    line = "root      2297 /usr/sbin/mysqld --basedir=/usr --user=root --port=3306"
    assert "mysql-root" in _kinds(procs=f"root 2172 /bin/sh /usr/bin/mysqld_safe\n{line}")
    assert "mysql-root" not in _kinds(procs="root 2172 /bin/sh /usr/bin/mysqld_safe")   # that wrapper always is


def test_cron_wildcard_only_counts_in_a_writable_folder():
    r = analyze(_facts(cron_wildcards="W /home/user|/usr/local/bin/compress.sh|tar czf /tmp/backup.tar.gz *"))
    assert r.leads[0].kind == "cron-wildcard" and "tar * in /home/user" in r.leads[0].title
    assert _kinds(cron_wildcards="- /etc|/usr/local/bin/compress.sh|tar czf /tmp/backup.tar.gz *") == []


def test_login_files_come_before_package_defaults():
    r = analyze(_facts(configs="/etc/mysql/my.cnf\n/etc/openvpn/auth.txt\n/home/user/.irssi/config"))
    assert r.leads[0].command == "cat /etc/openvpn/auth.txt"
    assert r.findings[0].data["lines"][-1] == "/etc/mysql/my.cnf"


def test_preload_route_explains_the_steps():
    lead = next(ld for ld in analyze(_facts(sudo=OLD_SUDO)).leads if ld.kind == "sudo-preload")
    assert "gcc" in lead.command and "sudo LD_PRELOAD=" in lead.command and "_init" in lead.why


def test_suid_owned_by_another_user_is_not_called_root():
    r = analyze(_facts(suid_other="anna /usr/local/bin/tool"))
    assert [ld.kind for ld in r.leads] == ["suid-owner"] and "anna" in r.leads[0].title


def test_same_sudo_program_with_and_without_arguments():
    rules = "    (root) /usr/bin/find /var/log\n    (root) /usr/bin/find"
    assert "sudo-gtfo" in _kinds(sudo=rules)


@pytest.mark.parametrize("line, kinds", [
    ("/usr/bin/newuidmap cap_setuid=ep", []),                      # ships that way
    ("/usr/bin/python3.8 cap_setuid+ep", ["caps-setuid"]),
    ("/opt/thing cap_setuid+ep", ["suid-unknown"]),                # may lead nowhere, so it isn't called root
    ("/opt/thing cap_setgid+ep", ["suid-unknown"]),
])
def test_capabilities(line, kinds):
    assert _kinds(caps=line) == kinds


@pytest.mark.parametrize("version, flagged", [
    ("pkexec version 0.105", True), ("pkexec version 126", False), ("", True),
])
def test_pwnkit_skips_fixed_polkit(version, flagged):
    facts = _facts(suid="/usr/bin/pkexec")
    facts.meta["pkexec_version"] = version
    assert any(ld.kind == "pwnkit" for ld in analyze(facts).leads) is flagged


@pytest.mark.parametrize("kernel, kind", [
    ("5.13.0-30-generic", "kernel-dirtypipe"), ("5.15.0-25-generic", "kernel-dirtypipe"), ("5.15.25", None),
    ("5.10.102", None), ("5.16.11", None), ("6.1.0", None), ("2.6.32-5-amd64", "kernel-dirtycow"),
    ("4.4.0-21-generic", "kernel-dirtycow"), ("4.4.26", None), ("4.9.0-6-amd64", None), ("", None),
])
def test_kernel_ranges(kernel, kind):
    facts = _facts()
    facts.meta["kernel"] = kernel
    assert [ld.kind for ld in analyze(facts).leads] == ([kind] if kind else [])


def test_escape_codes_and_carriage_returns_are_dropped():
    text = "##SOUL-PRIVESC v1\r\n##BEGIN meta\r\nuser=bob\x1b[31m\r\n##END meta\r\n"
    assert parse(text).user == "bob[31m"


def test_results_go_to_the_config_files_folder(tmp_path, monkeypatch):
    from soul_toolkit.recon import settings

    ini = tmp_path / "config.ini"
    ini.write_text(f"[recon]\noutput = {tmp_path / 'kept'}\n")
    monkeypatch.setattr(settings, "default_config_path", lambda: ini)
    assert cli.main(["privesc", "--file", str(FIXTURE), "-n", "10.10.42.17", "-q"]) == 0
    page = (tmp_path / "kept" / "10.10.42.17" / "privesc.md").read_text()
    assert "10.10.42.17:/srv/share" in page   # an IP given with -n is used in the commands


def test_old_ssh_servers_get_a_hint(monkeypatch, tmp_path):
    from soul_toolkit.core.log import Logger
    from soul_toolkit.privesc import engine

    err = "Unable to negotiate with 10.10.42.17 port 22: no matching host key type found. Their offer: ssh-rsa"
    monkeypatch.setattr(engine.runner, "require", lambda *a: "ssh")
    monkeypatch.setattr(engine.runner, "run", lambda cmd, **k: engine.runner.CommandResult(cmd, 255, "", err, 0.1))
    with pytest.raises(engine.PrivescError, match="ssh-option HostKeyAlgorithms"):
        engine.run_privesc(engine.PrivescConfig("ssh", tmp_path, host="u@10.10.42.17"), Logger(quiet=True))


def test_markdown_says_where_to_run_each_command(result):
    text = render_markdown(result)
    assert "On the target:" in text and "Method: https://gtfobins" in text
    assert "```bash\n   https://" not in text


def test_gtfobins_table_is_complete_and_well_formed():
    table = gtfobins.table()
    assert len(table) > 400
    effects = {e.sudo for e in table.values()} | {e.suid for e in table.values()}
    assert effects <= {"shell", "write", "read", "limited", ""}
    assert gtfobins.lookup("/usr/bin/python3.8").name == "python"
    assert gtfobins.lookup("/usr/bin/vim.basic").name == "vim"
    assert (gtfobins.lookup("/bin/less").sudo, gtfobins.lookup("/usr/sbin/apache2").sudo) == ("shell", "read")


def test_fixed_programs_in_sudo_are_still_only_a_maybe():
    assert _kinds(sudo="    (root) NOPASSWD: /usr/sbin/service ssh status") == ["sudo-other"]
