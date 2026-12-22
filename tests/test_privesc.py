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


def test_cli_privesc_has_no_banner_in_piped_output(capsys):
    cli.main(["privesc", "--file", str(FIXTURE), "-o", str(FIXTURE.parent / "_tmp"), "-q"])
    err = capsys.readouterr().err
    assert "____" not in err  # banner suppressed when stderr isn't a TTY
