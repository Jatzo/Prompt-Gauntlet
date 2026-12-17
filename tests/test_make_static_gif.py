import subprocess
from pathlib import Path

import pytest

# The script imports Playwright at load; CI installs only the dev and data extras.
pytest.importorskip("playwright")

import scripts.make_static_gif as gif  # noqa: E402


class _Page:
    def set_content(self, html):
        pass

    def evaluate(self, script):
        pass

    def screenshot(self, path):
        pass


class _Browser:
    def new_page(self, viewport):
        return _Page()

    def close(self):
        pass


class _Playwright:
    class chromium:
        @staticmethod
        def launch():
            return _Browser()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_ffmpeg(args, check):
    Path(args[-1]).write_bytes(b"GIF89a")


def test_an_output_outside_the_repo_is_written_and_printed_whole(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(gif, "sync_playwright", _Playwright)
    monkeypatch.setattr(gif.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(gif.subprocess, "run", _fake_ffmpeg)
    out = tmp_path / "static.gif"

    assert gif.main(gif.PAGE, out) == 0

    assert out.read_bytes() == b"GIF89a"
    assert capsys.readouterr().out.startswith(f"{out}: ")


def test_an_output_inside_the_repo_is_printed_repo_relative(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(gif, "sync_playwright", _Playwright)
    monkeypatch.setattr(gif.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(gif.subprocess, "run", _fake_ffmpeg)
    monkeypatch.setattr(gif, "ROOT", tmp_path)
    out = tmp_path / "docs" / "static.gif"
    out.parent.mkdir()

    assert gif.main(gif.PAGE, out) == 0

    assert capsys.readouterr().out.startswith(f"{Path('docs') / 'static.gif'}: ")


def _ffmpeg_failing_on_the_gif_pass(args, check):
    Path(args[-1]).write_bytes(b"GIF8")
    if "-lavfi" in args:
        raise subprocess.CalledProcessError(1, args)


def test_a_failed_gif_pass_leaves_the_existing_gif_untouched(monkeypatch, tmp_path):
    monkeypatch.setattr(gif, "sync_playwright", _Playwright)
    monkeypatch.setattr(gif.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(gif.subprocess, "run", _ffmpeg_failing_on_the_gif_pass)
    out = tmp_path / "static.gif"
    out.write_bytes(b"the committed gif")

    with pytest.raises(subprocess.CalledProcessError):
        gif.main(gif.PAGE, out)

    assert out.read_bytes() == b"the committed gif"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["static.gif"]


def test_a_missing_output_folder_is_created(monkeypatch, tmp_path):
    monkeypatch.setattr(gif, "sync_playwright", _Playwright)
    monkeypatch.setattr(gif.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    monkeypatch.setattr(gif.subprocess, "run", _fake_ffmpeg)
    out = tmp_path / "new" / "static.gif"

    assert gif.main(gif.PAGE, out) == 0

    assert out.read_bytes() == b"GIF89a"


@pytest.mark.parametrize("argv", [["only_one.html"], ["a.html", "b.gif", "c"]])
def test_a_wrong_argument_count_prints_usage_and_writes_nothing(monkeypatch, capsys, argv):
    calls = []
    monkeypatch.setattr(gif, "main", lambda *args: calls.append(args) or 0)

    assert gif.cli(argv) == 2

    assert calls == []
    assert capsys.readouterr().err.startswith("usage:")


def test_two_arguments_render_that_page_to_that_output(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(gif, "main", lambda *args: calls.append(args) or 0)
    monkeypatch.setattr(gif, "ROOT", tmp_path)

    assert gif.cli(["page.html", "out.gif"]) == 0

    assert calls == [(tmp_path / "page.html", tmp_path / "out.gif")]


def test_no_arguments_render_the_default_gif(monkeypatch):
    calls = []
    monkeypatch.setattr(gif, "main", lambda *args: calls.append(args) or 0)

    assert gif.cli([]) == 0

    assert calls == [()]
