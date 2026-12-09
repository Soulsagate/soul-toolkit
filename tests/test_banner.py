import io

from soul_toolkit import __version__, banner, cli


class FakeTTY(io.StringIO):
    def isatty(self):
        return True


def test_render_plain_has_art_version_and_rule():
    out = banner.render(colour=False)
    lines = out.splitlines()
    assert lines[0].startswith(" ____")
    assert f"v{__version__}" in out
    assert lines[-1] == "-" * (banner.WIDTH + 2)
    assert "\033[" not in out  # no colour codes when colour is off


def test_render_colour_wraps_each_art_line():
    out = banner.render(colour=True)
    assert out.count("\033[36m") == len(banner.ART.splitlines())
    assert "\033[" in out


def test_art_is_plain_ascii_and_narrow():
    assert banner.ART.isascii()
    assert banner.WIDTH <= 40  # fits any terminal


def test_should_show_only_on_a_terminal():
    assert banner.should_show(FakeTTY()) is True
    assert banner.should_show(io.StringIO()) is False          # piped / redirected / CI
    assert banner.should_show(FakeTTY(), quiet=True) is False   # -q
    assert banner.should_show(FakeTTY(), disabled=True) is False  # --no-banner


def test_should_show_survives_a_closed_stream():
    s = FakeTTY()
    s.close()

    class Broken(io.StringIO):
        def isatty(self):
            raise ValueError("closed")

    assert banner.should_show(Broken()) is False


def test_no_banner_flag_parses():
    args = cli.build_parser().parse_args(["recon", "10.10.42.17", "--no-banner"])
    assert args.no_banner is True
    assert cli.build_parser().parse_args(["recon", "10.10.42.17"]).no_banner is False


def test_recon_output_unchanged_when_not_a_terminal(capsys):
    # pytest's captured stderr isn't a TTY, like a pipe or CI: no banner.
    cli.main(["recon", "--list-modules"])
    cli.main(["recon", "a;id"])  # invalid target: exits before scanning
    err = capsys.readouterr().err
    assert "____" not in err
