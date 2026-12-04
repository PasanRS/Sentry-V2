#!/usr/bin/env python3
"""Sentry V2 Interactive TUI — Textual 2.1+ dashboard with built-in curses/ANSI fallback."""

from __future__ import annotations

import curses
import importlib.metadata
import json
import os
import re
import subprocess
import sys
from pathlib import Path

CLI = Path(__file__).resolve().parent.parent / "sentry.sh"
ALERT_LOG = Path("/var/log/sentry-alerts.log")
NFT_APPROVED = Path("/var/lib/sentry/firewall-approved.nft")
FW_PAUSED = Path("/run/sentry/firewall-paused")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def run_cli(*args: str, timeout: int = 45) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["bash", str(CLI), *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, f"Error running sentry {' '.join(args)}: {exc}\n"


def has_textual() -> bool:
    try:
        ver = importlib.metadata.version("textual")
        m = re.match(r"^(\d+)\.(\d+)", ver)
        if not m or tuple(map(int, m.groups())) < (2, 1):
            return False
        import rich  # noqa: F401
        import textual  # noqa: F401
        return True
    except (ImportError, importlib.metadata.PackageNotFoundError):
        return False


def format_cve_summary(refresh: bool = False) -> tuple[int, str]:
    cmd = ["vuln-check", "--json"]
    if refresh:
        cmd.append("--refresh")
    code, raw = run_cli(*cmd, timeout=60)
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return code, raw
    lines = [
        f"Running kernel: {data.get('running_kernel', 'unknown')}",
    ]
    pkg = data.get("package")
    if pkg:
        lines.append(f"Package:        {pkg['vendor']} {pkg['name']} {pkg['version']}")
    else:
        lines.append("Package:        unrecognized vendor package")
    lines.append("")
    lines.append(f"{'CVE':<17} {'SEV':<9} {'FAMILY':<22} {'VENDOR PATCH':<34} LOCAL MITIGATION")
    lines.append("─" * 116)
    for f in data.get("findings", []):
        lines.append(
            f"{f['cve']:<17} {f['severity']:<9} {f['family']:<22} {f['vendor_status']:<34} {f['mitigation_status']}"
        )
    if refresh:
        lines.append("")
        if data.get("live_error"):
            lines.append(f"Live feed error: {data['live_error']}")
        elif data.get("live_matches"):
            lines.append("Live unpatched advisories: " + ", ".join(data["live_matches"]))
        else:
            lines.append("Live feed: no unpatched matching advisories returned.")
    return code, "\n".join(lines)


def tail_alerts(limit: int = 80) -> str:
    if not ALERT_LOG.is_file():
        return f"No alerts logged yet ({ALERT_LOG})."
    try:
        lines = ALERT_LOG.read_text(errors="replace").splitlines()
        return "\n".join(lines[-limit:]) if lines else "Alert log is empty."
    except OSError as exc:
        return f"Unable to read {ALERT_LOG}: {exc}"


def show_firewall_policy() -> str:
    state = "PAUSED (edits allowed — run Approve to lock in)" if FW_PAUSED.exists() else "ENFORCING (auto-restoring unauthorized drift every 5s)"
    out = [f"Watchdog firewall state: {state}", ""]
    if NFT_APPROVED.is_file():
        try:
            out.append(f"=== Approved Baseline ({NFT_APPROVED}) ===")
            out.append(NFT_APPROVED.read_text(errors="replace"))
        except OSError as exc:
            out.append(f"Could not read approved ruleset: {exc}")
    else:
        out.append("No approved firewall baseline found yet. Run Install first.")
    return "\n".join(out)


def run_textual_tui() -> None:
    from rich.text import Text
    from textual.app import App, ComposeResult
    from textual.containers import Horizontal, Vertical
    from textual.widgets import Button, Footer, Header, RichLog, Static, TabbedContent, TabPane

    class SentryApp(App):
        TITLE = "SENTRY V2 — Linux Hardening & Watchdog Console"
        SUB_TITLE = "We don't just lock the door. We watch the lock."
        BINDINGS = [
            ("q", "quit", "Quit"),
            ("r", "refresh_status", "Refresh"),
        ]
        INTERACTIVE_ACTIONS = {
            "install": ("install",),
            "update": ("update",),
            "remove": ("remove",),
            "baseline": ("baseline",),
            "test": ("test",),
        }
        DIRECT_ACTIONS = {
            "pause": ("watch", "pause"),
            "resume": ("watch", "resume"),
            "adopt": ("watch", "resume", "--approve"),
            "bt_private": ("bluetooth", "private"),
            "bt_block": ("bluetooth", "block"),
            "bt_enable": ("bluetooth", "enable"),
        }
        CSS = """
        Screen { background: #030712; color: #e2e8f0; }
        Header { background: #0f172a; color: #00f5ff; }
        Horizontal { height: auto; margin-bottom: 1; }
        Button { margin-right: 1; }
        #banner_status { height: auto; padding: 0 1; color: #00f5ff; background: #0b1221; border: round #1e293b; margin-bottom: 1; }
        #details { height: 1fr; border: round #00f5ff; background: #050a14; padding: 0 1; }
        """

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with TabbedContent():
                with TabPane("Dashboard", id="tab_dash"):
                    with Horizontal():
                        yield Button("Status Report", id="status", variant="primary")
                        yield Button("Preflight", id="preflight")
                        yield Button("Update Hardening", id="update")
                        yield Button("Install", id="install", variant="success")
                        yield Button("Remove", id="remove", variant="error")
                with TabPane("Firewall Watchdog", id="tab_fw"):
                    with Horizontal():
                        yield Button("View Approved Rules", id="fw_view", variant="primary")
                        yield Button("Pause Enforcement", id="pause", variant="warning")
                        yield Button("Restore & Resume", id="resume")
                        yield Button("Approve Edits & Resume", id="adopt", variant="success")
                with TabPane("Proximity & Bluetooth", id="tab_prox"):
                    with Horizontal():
                        yield Button("Bluetooth Status", id="bt_status", variant="primary")
                        yield Button("BT Private (Stealth)", id="bt_private", variant="success")
                        yield Button("BT Full Block", id="bt_block", variant="warning")
                        yield Button("BT Enable", id="bt_enable")
                        yield Button("Hardened Services", id="svc_list")
                with TabPane("Kernel CVEs", id="tab_cve"):
                    with Horizontal():
                        yield Button("Offline CVE Audit", id="cve_offline", variant="primary")
                        yield Button("Live Vendor Refresh (--refresh)", id="cve_live", variant="success")
                with TabPane("Integrity & Alerts", id="tab_int"):
                    with Horizontal():
                        yield Button("Check Boot & Binary Integrity", id="integrity", variant="primary")
                        yield Button("View Alert Log", id="alerts")
                        yield Button("Re-Approve Baseline", id="baseline", variant="warning")
                        yield Button("Test Notifications", id="test")
            yield Static("Ready.", id="banner_status")
            yield RichLog(id="details", wrap=True, highlight=True)
            yield Footer()

        def on_mount(self) -> None:
            self.action_refresh_status()

        def write_panel(self, title: str, content: str, code: int = 0) -> None:
            log = self.query_one("#details", RichLog)
            log.clear()
            log.write(Text.from_ansi(content))
            self.query_one("#banner_status", Static).update(f"{title}  |  exit={code}")

        def action_refresh_status(self) -> None:
            code, out = run_cli("status")
            self.write_panel("Status Report", out, code)

        def on_button_pressed(self, event: Button.Pressed) -> None:
            bid = event.button.id or ""
            if bid == "status":
                self.action_refresh_status()
            elif bid == "preflight":
                code, out = run_cli("preflight")
                self.write_panel("Host Preflight", out, code)
            elif bid == "fw_view":
                self.write_panel("Approved Firewall Baseline", show_firewall_policy(), 0)
            elif bid == "bt_status":
                code, out = run_cli("bluetooth", "status")
                self.write_panel("Bluetooth Status", out, code)
            elif bid == "svc_list":
                code, out = run_cli("service", "list")
                self.write_panel("Hardened Services", out, code)
            elif bid == "cve_offline":
                code, out = format_cve_summary(refresh=False)
                self.write_panel("Kernel CVE Audit (Offline)", out, code)
            elif bid == "cve_live":
                code, out = format_cve_summary(refresh=True)
                self.write_panel("Kernel CVE Audit (Live Vendor Feed)", out, code)
            elif bid == "integrity":
                code, out = run_cli("integrity")
                self.write_panel("Boot & Binary Integrity", out, code)
            elif bid == "alerts":
                self.write_panel("Watchdog Alert Log", tail_alerts(), 0)
            elif bid in self.DIRECT_ACTIONS:
                code, out = run_cli(*self.DIRECT_ACTIONS[bid])
                self.write_panel(f"Action: {bid}", out, code)
            elif bid in self.INTERACTIVE_ACTIONS:
                with self.suspend():
                    proc = subprocess.run(["bash", str(CLI), *self.INTERACTIVE_ACTIONS[bid]], check=False)
                    input("\nPress Enter to return to Sentry TUI...")
                self.action_refresh_status()
                self.query_one("#banner_status", Static).update(f"{bid} completed  |  exit={proc.returncode}")

    SentryApp().run()


def run_curses_tui() -> None:
    """Zero-dependency interactive curses fallback TUI."""
    menu_items = [
        ("Status Report", "status"),
        ("Firewall Watchdog — View Approved Baseline", "fw_view"),
        ("Firewall Watchdog — Pause Enforcement", "fw_pause"),
        ("Firewall Watchdog — Restore & Resume", "fw_resume"),
        ("Firewall Watchdog — Approve Edits & Resume", "fw_approve"),
        ("Bluetooth — Status & Connected Devices", "bt_status"),
        ("Bluetooth — Private Mode (Stealth, Keep Connected)", "bt_private"),
        ("Bluetooth — Full Block Lockdown", "bt_block"),
        ("Bluetooth — Enable Radio & Service", "bt_enable"),
        ("Proximity Services — List Hardened Units", "svc_list"),
        ("Kernel CVE Scanner (Offline Old + 2026 Advisories)", "cve_offline"),
        ("Kernel CVE Scanner (Live Vendor Feed --refresh)", "cve_live"),
        ("Boot & Binary Integrity Check", "integrity"),
        ("View Live Watchdog Alert Log", "alerts"),
        ("Re-Apply Hardening (update)", "update"),
        ("Re-Approve Integrity Baseline", "baseline"),
        ("Test Notifications", "test"),
        ("Uninstall / Rollback (remove)", "remove"),
        ("Quit", "quit"),
    ]

    def draw(stdscr: curses.window) -> None:
        curses.curs_set(0)
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.init_pair(4, curses.COLOR_GREEN, -1)

        selected = 0
        scroll = 0
        panel_title = "Status Report"
        _, raw_out = run_cli("status")
        panel_lines = strip_ansi(raw_out).splitlines() or ["(no output)"]

        while True:
            stdscr.erase()
            h, w = stdscr.getmaxyx()
            left_w = min(52, max(32, w // 3))
            right_x = left_w + 2
            right_w = max(10, w - right_x - 1)

            header = " SENTRY V2 — Linux Hardening & Watchdog Console (Built-in Curses Mode) "
            stdscr.addnstr(0, 0, header.ljust(w - 1), w - 1, curses.color_pair(2) | curses.A_BOLD)

            # Menu pane
            stdscr.addnstr(2, 1, "ACTIONS (↑/↓ select, Enter run, PgUp/PgDn scroll, q quit)", w - 2, curses.color_pair(3))
            for idx, (label, _) in enumerate(menu_items):
                y = 4 + idx
                if y >= h - 2:
                    break
                attr = curses.color_pair(2) | curses.A_BOLD if idx == selected else curses.A_NORMAL
                stdscr.addnstr(y, 1, f" {label}".ljust(left_w - 1), left_w - 1, attr)

            # Vertical divider
            for y in range(3, h - 1):
                if left_w < w - 1:
                    stdscr.addch(y, left_w, "│", curses.color_pair(1))

            # Output pane
            stdscr.addnstr(3, right_x, f"── {panel_title} ──", right_w, curses.color_pair(1) | curses.A_BOLD)
            max_rows = max(1, h - 6)
            max_scroll = max(0, len(panel_lines) - max_rows)
            scroll = max(0, min(scroll, max_scroll))
            for i in range(max_rows):
                line_idx = scroll + i
                if line_idx >= len(panel_lines):
                    break
                stdscr.addnstr(4 + i, right_x, panel_lines[line_idx], right_w)

            footer = f" Line {scroll + 1}/{max(1, len(panel_lines))} | ↑↓ Move | Enter Run | j/k or PgUp/PgDn Scroll | q Quit "
            stdscr.addnstr(h - 1, 0, footer.ljust(w - 1), w - 1, curses.color_pair(1))
            stdscr.refresh()

            ch = stdscr.getch()
            if ch in (ord("q"), ord("Q")):
                break
            elif ch == curses.KEY_UP:
                selected = (selected - 1) % len(menu_items)
            elif ch == curses.KEY_DOWN:
                selected = (selected + 1) % len(menu_items)
            elif ch in (curses.KEY_NPAGE, ord("j")):
                scroll = min(max_scroll, scroll + 8)
            elif ch in (curses.KEY_PPAGE, ord("k")):
                scroll = max(0, scroll - 8)
            elif ch in (curses.KEY_ENTER, 10, 13):
                label, action = menu_items[selected]
                if action == "quit":
                    break
                scroll = 0
                panel_title = label
                if action in {"remove", "update", "baseline", "test"}:
                    curses.endwin()
                    subprocess.run(["bash", str(CLI), action], check=False)
                    input("\nPress Enter to return to Sentry TUI...")
                    stdscr.refresh()
                    _, out = run_cli("status")
                    panel_title = "Status Report"
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "fw_view":
                    panel_lines = show_firewall_policy().splitlines()
                elif action == "fw_pause":
                    _, out = run_cli("watch", "pause")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "fw_resume":
                    _, out = run_cli("watch", "resume")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "fw_approve":
                    _, out = run_cli("watch", "resume", "--approve")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "bt_status":
                    _, out = run_cli("bluetooth", "status")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "bt_private":
                    _, out = run_cli("bluetooth", "private")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "bt_block":
                    _, out = run_cli("bluetooth", "block")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "bt_enable":
                    _, out = run_cli("bluetooth", "enable")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "svc_list":
                    _, out = run_cli("service", "list")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "cve_offline":
                    _, out = format_cve_summary(refresh=False)
                    panel_lines = out.splitlines()
                elif action == "cve_live":
                    _, out = format_cve_summary(refresh=True)
                    panel_lines = out.splitlines()
                elif action == "integrity":
                    _, out = run_cli("integrity")
                    panel_lines = strip_ansi(out).splitlines()
                elif action == "alerts":
                    panel_lines = tail_alerts().splitlines()
                else:
                    _, out = run_cli(action)
                    panel_lines = strip_ansi(out).splitlines()
                if not panel_lines:
                    panel_lines = ["(completed with no output)"]

    curses.wrapper(draw)


def main() -> int:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        print("Sentry TUI requires an interactive terminal (TTY). Use 'sudo sentry status' for non-interactive output.", file=sys.stderr)
        return 2
    if has_textual():
        run_textual_tui()
    else:
        run_curses_tui()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
