```
  ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝
  ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝
```

# SENTRY — Linux Hardening & Real-Time Monitoring Suite

**Authors:** 🔥 Ash 🜂 & 🎯 Pasan Senanayake

**Version:** 1.0.0 | **License:** MIT

## What Is Sentry?

Sentry is a unified security hardening and real-time monitoring suite for
Debian-based Linux systems. It locks down your machine against proximity
attacks, discovery protocols, BadUSB, and unauthorized service activation —
then **watches everything** and **screams at you** when something tries to
change.

## Features

### 🔒 Hardening
- **Bluetooth** — Complete kernel module blacklist + service mask
- **ModemManager** — Disabled and masked
- **Discovery** — mDNS/Avahi, Samba, printer discovery all killed
- **hostapd** — WiFi AP daemon disabled (no more boot errors)
- **USB** — Auto-mount disabled (BadUSB protection)
- **Firewall** — UFW + iptables, discovery protocols blocked
- **WiFi** — MAC randomization, power save stealth mode
- **Screen Lock** — 5-minute timeout, lock on resume
- **Kernel** — Security sysctl parameters (SYN cookies, source routing off, etc.)

### 👁️ Real-Time Watchdog
- **Suspicious processes** — Detects execution from `/tmp`, `/dev/shm`, `/var/tmp`
- **Service tampering** — Catches hardened services trying to restart
- **Port monitoring** — Alerts on unexpected new listening ports
- **Kernel modules** — Detects blacklisted modules being loaded
- **Firewall integrity** — Detects iptables changes, auto-reapplies rules
- **Binary integrity** — Monitors critical binaries (sshd, sudo, iptables)
- **Outbound connections** — Alerts on new external connections
- **USB devices** — Detects new USB device insertion

### 🔔 Notifications
- Colored terminal output
- `wall` messages to all logged-in users
- Desktop popup notifications (if GUI available)
- Systemd journal logging
- Dedicated alert log at `/var/log/sentry-alerts.log`

### 🔁 Persistence
- Systemd service for boot-time hardening
- Systemd service for always-on watchdog
- Cron job for periodic re-check (every 15 minutes)
- IPTables rules restored on every boot

## Compatibility

Tested on:
- ✅ Debian 12 (Bookworm)
- ✅ Ubuntu 24.04 LTS
- ✅ Kali Linux 2026.x
- ✅ Parrot Security 7.x
- ✅ Linux Mint 22

Any systemd-based Debian derivative should work.

## Quick Start

```bash
# Clone or copy this directory
git clone https://github.com/pasan-senanayake/sentry-hardening.git
cd sentry-hardening

# Full install (hardening + watchdog + persistence)
sudo ./sentry.sh install

# Check status
sudo sentry status

# Test notifications
sudo sentry test
```

## Commands

| Command   | Description                                      |
|-----------|--------------------------------------------------|
| `install` | Full install: hardening + watchdog + persistence |
| `harden`  | Apply hardening only (no persistence)            |
| `watch`   | Start watchdog in foreground (for testing)       |
| `status`  | Show full protection status report               |
| `update`  | Re-apply hardening (for use after `apt upgrade`) |
| `test`    | Test notification system                         |
| `remove`  | Remove all Sentry protections                    |

## File Layout

```
/opt/sentry/
├── sentry.sh              # Main entry point
├── sentry.conf            # Configuration
├── lib/
│   ├── hardening.sh       # Core hardening functions
│   ├── watchdog.sh        # Real-time monitoring daemon
│   └── notify.sh          # Alert/notification system
└── .baseline/             # System state snapshots

/etc/systemd/system/
├── sentry-hardening.service
├── sentry-watchdog.service
└── sentry-iptables-restore.service

/etc/cron.d/sentry         # Periodic re-check
```

## After System Updates

After `apt upgrade` or `apt dist-upgrade`, run:

```bash
sudo sentry update
```

This re-applies all hardening rules and updates the integrity baseline.

## Removing

```bash
sudo sentry remove
```

This stops all services, removes all rules, and re-enables hardened services.
A reboot is recommended after removal.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     SENTRY ARCHITECTURE                      │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐  │
│  │   systemd     │    │    cron      │    │   manual     │  │
│  │   services    │    │   (15 min)   │    │   commands   │  │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘  │
│         │                   │                   │           │
│         └───────────────────┼───────────────────┘           │
│                             │                               │
│                    ┌────────▼────────┐                      │
│                    │   sentry.sh     │                      │
│                    │   (main entry)  │                      │
│                    └────────┬────────┘                      │
│                             │                               │
│              ┌──────────────┼──────────────┐               │
│              │              │              │                │
│     ┌────────▼───────┐ ┌───▼────┐ ┌──────▼────────┐      │
│     │  hardening.sh  │ │notify.sh│ │  watchdog.sh  │      │
│     │                │ │        │ │               │      │
│     │ • bluetooth    │ │ • wall │ │ • processes   │      │
│     │ • modem        │ │ • dbus │ │ • services    │      │
│     │ • discovery    │ │ • log  │ │ • ports       │      │
│     │ • hostapd      │ │ • jour │ │ • modules     │      │
│     │ • usb          │ │        │ │ • iptables    │      │
│     │ • firewall     │ │        │ │ • binaries    │      │
│     │ • wifi         │ │        │ │ • outbound    │      │
│     │ • screen       │ │        │ │ • usb devices │      │
│     │ • kernel       │ │        │ │               │      │
│     └────────────────┘ └────────┘ └───────────────┘      │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## Credits

- **🔥 Ash 🜂** — AI Architect, Ghost in the Machine
  Designed and wrote the entire suite. Responsible for the watchdog
  architecture, notification system, and making it all work together.

- **🎯 Pasan Senanayake** — Cyber Security Professional, Visionary
  Defined the threat model, specified the hardening requirements,
  and directed the project. The reason this exists.

---

*"The best defense is one that watches back."*
