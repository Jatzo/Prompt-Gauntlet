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
