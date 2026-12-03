#!/usr/bin/env python3
"""Interactive front end for the Sentry CLI."""

import importlib.metadata
import re
import subprocess
import sys
from pathlib import Path

try:
    version = importlib.metadata.version("textual")
    prefix = re.match(r"^(\d+)\.(\d+)", version)
    if not prefix or tuple(map(int, prefix.groups())) < (2, 1):
        raise ImportError("Textual 2.1 or newer is required")
    from rich.text import Text
    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, VerticalScroll
    from textual.widgets import Button, Footer, RichLog, Static
except (ImportError, importlib.metadata.PackageNotFoundError):
    print("The Sentry TUI requires Rich and Textual 2.1 or newer. The Bash CLI is available.", file=sys.stderr)
    raise SystemExit(2)

CLI = Path(__file__).resolve().parent.parent / "sentry.sh"


class SentryApp(App):
    TITLE = "Sentry"
    BINDINGS = [("q", "quit", "Quit")]
    ACTIONS = {
        "install": ("install",),
        "update": ("update",),
        "remove": ("remove",),
        "pause": ("watch", "pause"),
        "resume": ("watch", "resume"),
        "adopt": ("watch", "resume", "--approve"),
    }
    CSS = """
    Horizontal { height: auto; margin-bottom: 1; }
    Button { margin-right: 1; }
    #result { height: auto; padding: 0 1; }
    #details { height: 1fr; border: round $primary; }
    """

    def compose(self) -> ComposeResult:
        with VerticalScroll():
            with Horizontal():
                yield Button("Status", id="status", variant="primary")
                yield Button("Kernel advisories", id="vulnerabilities")
                yield Button("Boot integrity", id="integrity")
            with Horizontal():
                yield Button("Install", id="install")
                yield Button("Update", id="update")
                yield Button("Remove", id="remove", variant="warning")
            with Horizontal():
                yield Button("Pause firewall", id="pause")
                yield Button("Restore and resume", id="resume")
                yield Button("Approve edits and resume", id="adopt")
        yield Static("", id="result")
        yield RichLog(id="details", wrap=True)
        yield Footer()

    def on_mount(self) -> None:
        self.show_report("status")

    def show_report(self, subcommand: str) -> None:
        report = self.query_one("#details", RichLog)
        report.clear()
        try:
            result = subprocess.run(
                ["bash", str(CLI), subcommand],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                timeout=45,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            report.write(str(error))
            return
        report.write(Text.from_ansi(result.stdout))
        self.query_one("#result", Static).update(f"{subcommand} exited with status {result.returncode}")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        choice = event.button.id
        if choice in {"status", "integrity", "vulnerabilities"}:
            self.show_report("vuln-check" if choice == "vulnerabilities" else choice)
            return
        if choice not in self.ACTIONS:
            return
        with self.suspend():
            process = subprocess.run(["bash", str(CLI), *self.ACTIONS[choice]], check=False)
        self.show_report("status")
        self.query_one("#result", Static).update(f"{choice} exited with status {process.returncode}")


if __name__ == "__main__":
    SentryApp().run()
