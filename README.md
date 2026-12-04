<div align="center">

![SENTRY V2 — Linux Hardening & Real-Time Watchdog Suite](assets/sentry-hero.svg)

<p>
  <a href="#-quick-start--guided-installer"><img src="https://img.shields.io/badge/Version-v2.0.3-00F5FF?style=for-the-badge&logo=linux&logoColor=030712" alt="Version 2.0.3"/></a>
  <a href="#-multi-distro-os-detection"><img src="https://img.shields.io/badge/Distros-APT_%7C_Pacman_%7C_DNF_%7C_Zypper_%7C_APK_%7C_XBPS-38BDF8?style=for-the-badge&logo=gnubash&logoColor=030712" alt="Multi-Distro"/></a>
  <a href="#-atomic-firewall-enforcement--watchdog"><img src="https://img.shields.io/badge/Firewall-Atomic_nftables_%2B_5s_Watchdog-FF3355?style=for-the-badge&logo=shield&logoColor=white" alt="Atomic nftables Watchdog"/></a>
  <a href="#-kernel-cve-scanner-classic--2026"><img src="https://img.shields.io/badge/CVE_Audit-Classic_%2B_2026_Kernel_CVEs-F59E0B?style=for-the-badge&logo=securityscorecard&logoColor=030712" alt="Kernel CVE Audit"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-22C55E?style=for-the-badge" alt="MIT License"/></a>
  <a href="https://doi.org/10.5281/zenodo.24814337"><img src="https://img.shields.io/badge/DOI-10.5281%2Fzenodo.24814337-F59E0B?style=for-the-badge&logo=zenodo&logoColor=030712" alt="Zenodo DOI 10.5281/zenodo.24814337"/></a>
</p>

<h3>
  <b>SENTRY — Linux Hardening &amp; Real-Time Monitoring Suite</b><br/>
  <sub><i>"We don't just lock the door. We watch the lock."</i></sub>
</h3>

<p>
  <a href="#-what-is-sentry-v2">Overview</a> •
  <a href="#-architecture">Architecture</a> •
  <a href="#-quick-start--guided-installer">Install</a> •
  <a href="#-atomic-firewall-enforcement--watchdog">Firewall Watchdog</a> •
  <a href="#-dns-vpn--proximity-hardening">DNS &amp; Proximity</a> •
  <a href="#-kernel-cve-scanner-classic--2026">CVE Scanner</a> •
  <a href="#-interactive-tui">TUI</a> •
  <a href="#-credits">Credits</a>
</p>

</div>

---

<div align="center">

![Sentry V2 Live Terminal Demo](assets/sentry-terminal.svg)

</div>

---

## 🛡️ What Is Sentry V2?

**Sentry** is a unified, multi-distro Linux security hardening and real-time monitoring suite authored by **🔥 Ash 🜂** & **🎯 Pasan Senanayake**.

It detects your Linux distribution and native package manager, backs up your pre-install host state (including an automatic **pre-install VPN & DNS audit log**), locks down proximity attack surfaces, discovery protocols, BadUSB, and unauthorized services — then **watches everything 24/7** and **screams at you** while automatically reverting unauthorized firewall tampering.

---

## ⚡ Core Capabilities

| Layer | What Sentry V2 Locks Down & Enforces |
|---|---|
| **🔥 Atomic Firewall + 5s Watchdog** | Enforces a root-only `nftables` approved baseline (`/var/lib/sentry/firewall-approved.nft`) at boot and every **5 seconds**. Any unauthorized `nft` or legacy `iptables`/`ip6tables` rule change is snapshotted as forensic evidence, **immediately flushed**, and atomically restored. Intentional edits require explicit `sudo sentry watch pause` → `sudo sentry watch resume --approve`. |
| **🌐 Pre-Install VPN & DNS Audit + Cloudflare DoT** | Logs your full pre-install network/VPN/DNS state to `/var/log/sentry-preinstall-network.log`. If existing nameservers or VPN tunnels are detected, Sentry displays a **warning** with resolver ownership & search domains and asks whether to **keep** or **harden**. If no nameservers exist (or you choose harden), applies **Cloudflare `1.1.1.2` (malware-blocking) + `1.1.1.1` + DNS-over-TLS (`one.one.one.one`)**, validates resolution, auto-reverts on failure, and monitors for runtime DNS drift. |
| **📡 Proximity & Discovery Lockdown** | Stops, disables, and masks `avahi-daemon` (mDNS), `cups` & `cups-browsed` (printer discovery), `ipp-usb` (ESP32/Flipper HTTP-over-USB vector), `smbd`/`nmbd`/`samba`, `wsdd`/`wsdd2`, `nfs-server`/`rpcbind`, `hostapd`, `udisks2`, and NFC kernel modules (`nfc`, `pn533`, `nci`). Re-enable any unit cleanly later with `sudo sentry service allow <unit>`. |
| **🔵 Smart Bluetooth Stealth & 1-Command Toggle** | Default **`private`** mode checks for **currently connected devices**, preserves their connectivity, and shuts off `Discoverable` + `Pairable` broadcasts. Switch anytime between `private`, full `block` (mask + `rfkill` + module blacklist), or `enable` with a single command: `sudo sentry bluetooth <private\|block\|enable>`. |
| **🔌 USB & Wi-Fi Stealth** | Disables USB mass storage auto-load (`usb_storage`), gates newly attached USB devices without cutting off already-attached keyboards/NICs, installs optional `usbguard`, and applies NetworkManager drop-in MAC randomization (`conf.d/99-sentry-wifi.conf`) + full IPv6 disablement. |
| **🔬 Old-to-Newest Kernel CVE Scanner** | Audits **23 classic & 2026 Linux kernel CVEs** (*Dirty Pipe*, `nf_tables` `CVE-2024-1086`, USB UVC, *Copy Fail*, *Dirty Frag*, *Fragnesia*, *NFS2ROOT*, `CVE-2026-139281` IPv6 conntrack bypass, Bluetooth RCU/UAF) — reporting **Vendor Patch Status** separately from **Local Mitigation Evidence**, with live OSV & Arch security feed queries (`--refresh`). |
| **🔐 Boot & Binary Integrity** | SHA-256 baseline verification of critical binaries (`sshd`, `sudo`, `nft`, `iptables`, `bash`, `/opt/sentry/*`) and boot artifacts (`vmlinuz*`, `initramfs*`, `grub.cfg`, `*.efi`) on startup, every 30s, and during orderly shutdown (`sentry-integrity.service`). |
| **🖥️ Dual-Engine Interactive TUI** | Sleek tabbed **Textual 2.1+** cockpit *plus* an automatic **zero-dependency Python `curses` TUI fallback** so `sudo sentry tui` works out of the box on every Linux distro. |
| **♻️ Verified Rollback** | SHA-256 verified pre-install backup in `/var/lib/sentry/.pre-install` lets `sudo sentry remove` cleanly restore original firewall, DNS, sysctl, `rfkill`, Bluetooth, and systemd states — or keep hardened settings. |

---

## 🧬 Architecture

```mermaid
flowchart TB
    subgraph ENTRY["Entry Points"]
        WIZ["install.sh\n(Guided Multi-Distro Wizard)"]
        CLI["sentry.sh CLI\n(preflight • status • watch • bluetooth • service • vuln-check)"]
        TUI["lib/tui.py\n(Textual 2.1+ / Built-in Curses Fallback)"]
    end

    subgraph BOOT["Systemd Persistence Layer"]
        FWB["sentry-firewall-restore.service\n(Before network-pre.target)"]
        HRD["sentry-hardening.service\n(Re-applies policy on boot)"]
        INT["sentry-integrity.service\n(Shutdown boot/binary check)"]
        WDG["sentry-watchdog.service\n(Sandboxed ProtectSystem=strict)"]
    end

    subgraph CORE["Sentry V2 Core Engines"]
        DEP["lib/dependencies.sh\nAPT • Pacman • DNF • Zypper • APK • XBPS"]
        NET["lib/network.sh\nPre-Install VPN/DNS Log + Cloudflare DoT"]
        FW["lib/firewall.sh\nAtomic nftables + Legacy xtables Flush"]
        PROX["lib/hardening.sh + bluetooth.sh\nAvahi • CUPS • ipp-usb • Samba • NFS • NFC • BT • USB • Wi-Fi"]
        CVE["lib/kernel-audit.py\n23 Classic+2026 CVEs + Live OSV/Arch Feed"]
        RBK["lib/rollback.sh\nSHA-256 Verified Pre-Install Restore"]
    end

    subgraph LOOPS["24/7 Watchdog Heartbeats"]
        L5["Every 5s\nFirewall Auto-Restore • Hardened Services • Blocked Modules • APT/Systemd"]
        L10["Every 10s\nSuspicious /tmp Processes • New TCP/UDP Listeners"]
        L30["Every 30s\nBinary Integrity • DNS Drift • New Outbound Peers • USB Insertion"]
    end

    WIZ --> CLI
    TUI --> CLI
    CLI --> DEP & NET & FW & PROX & CVE & RBK
    FWB --> FW
    HRD --> PROX
    INT --> CORE
    WDG --> L5 & L10 & L30
    L5 --> FW
    L30 --> NET
```

---

## 🌍 Multi-Distro OS Detection

Sentry detects the host OS via `/etc/os-release` (and package-database fallbacks), previews the exact package transaction, and installs **only missing open-source tools** (`nftables`, `iproute2`, `rfkill`, `usbutils`, `iw`, `bluez`, `libnotify`, optional `ufw` / `usbguard` / `textual`) using the host's native package manager:

| Package Manager | Distributions Supported Automatically |
|---|---|
| **`apt`** | Debian 12/13, Ubuntu, Kali Linux, Parrot Security, Linux Mint, Pop!_OS, Raksha OS |
| **`pacman`** | Arch Linux, Manjaro, EndeavourOS, Garuda, CachyOS *(strict no-partial-upgrade `pacman -S --needed`)* |
| **`dnf` / `dnf5` / `yum`** | Fedora, RHEL, Rocky Linux, AlmaLinux, CentOS Stream, Oracle Linux |
| **`zypper`** | openSUSE Leap, openSUSE Tumbleweed, SLES |
| **`apk`** | Alpine Linux *(systemd-enabled hosts)* |
| **`xbps-install`** | Void Linux *(systemd-enabled hosts)* |

---

## 🚀 Quick Start & Guided Installer

<details open>
<summary><b>Click to expand / collapse — Step-by-Step Installation</b></summary>

```bash
# 1. Clone Sentry V2
git clone https://github.com/PasanRS/Sentry-V2.git
cd Sentry-V2

# 2. Optional read-only preflight check (no changes made)
bash ./sentry.sh preflight

# 3. Launch the guided interactive installer (detects OS, SSH, BT, USB, DNS, Firewall)
sudo bash ./install.sh
```

**What `install.sh` + `sentry.sh install` walks you through:**
1. **Host Preflight** — Detects OS, kernel, native package manager, active SSH sessions (warns before locking port 22), connected Bluetooth devices, and attached USB devices.
2. **Policy Selection** — Lets you pick allowed inbound TCP ports, Bluetooth policy (`private` stealth vs `block`), proximity/discovery lockdown, optional high-risk CVE module blacklist, and optional tools (`ufw`, `usbguard`, Textual TUI).
3. **Native Dependency Dry-Run** — Previews missing packages from your distro's repos and asks for confirmation before installing.
4. **Pre-Install Network/VPN/DNS Audit** — Logs active nameservers, resolver owner, search domains, and active VPN interfaces to `/var/log/sentry-preinstall-network.log`. Prompts with a warning if custom DNS/VPN settings exist (`[keep/harden]`); auto-applies Cloudflare `1.1.1.2` / `1.1.1.1` + DoT if none exist.
5. **Atomic Firewall & Watchdog Activation** — Reviews any existing `nftables` rules (`[yes/no]`), locks in `/var/lib/sentry/firewall-approved.nft`, enables boot restoration, builds SHA-256 integrity baselines, and starts the 24/7 watchdog.

</details>

---

## 🔥 Atomic Firewall Enforcement & Watchdog

<details>
<summary><b>Click to expand — How Anti-Tamper Enforcement & Intentional Edits Work</b></summary>

Sentry does **not** wait for a reboot or user approval when something tampers with your firewall.
- **Flush-First Setup:** During installation, Sentry snapshots existing complex rules (NAT, port forwarding, VPN hooks) first. Whether you choose **Yes** (keep existing rules + add Sentry discovery blocks) or **No** (pure deny-inbound/deny-forward baseline), Sentry **always flushes the live ruleset first** and reloads atomically in a single `nftables` transaction for process-tree clarity and security.
- **Immediate Zero-Approval Auto-Restore (5-Second Heartbeat):** Running with root privileges, the watchdog compares live `nftables` + legacy `iptables`/`ip6tables` every **5 seconds**. Any unauthorized change is immediately:
  1. Snapshotted to `/var/lib/sentry/firewall-change.*.nft` for forensics,
  2. **Flushed & restored atomically** to `/var/lib/sentry/firewall-approved.nft` and verified with `cmp`,
  3. Announced via **desktop popup notification**, terminal, `wall`, systemd journal, and `/var/log/sentry-alerts.log`.

| Heartbeat Cadence | Real-Time Watchdog Checks |
|---|---|
| **Every 5 seconds** | Firewall (auto-flush & atomic restore), hardened services, blocked kernel modules, multi-distro package-manager activity, and systemd service-file changes |
| **Every 10 seconds** | Suspicious processes (`/tmp`, `/dev/shm`, `/var/tmp`) and new TCP/UDP listening ports |
| **Every 30 seconds** | Critical binary integrity, DNS drift, new outbound connections, and newly inserted USB devices |

**Making Intentional Firewall Changes (including with `nft` or `ufw`):**
```bash
# 1. Pause firewall enforcement (all other watchdog checks stay active!)
sudo sentry watch pause

# 2. Apply and test your intentional firewall changes
sudo nft add rule inet sentry_policy input tcp dport 8080 accept

# 3. Approve the new ruleset and resume enforcement
sudo sentry watch resume --approve

# Or discard edits and immediately snap back to the last approved baseline:
sudo sentry watch resume
```

> **Note:** Resuming *without* `--approve` never accepts unauthorized changes — it reloads the previous approved snapshot. A pause also automatically expires on reboot.

</details>

---

## 🌐 DNS, VPN & Proximity Hardening

<details>
<summary><b>Click to expand — Managing Bluetooth, Blocked Services & DNS After Install</b></summary>

### Bluetooth Controls (Updates Service + `rfkill` + Modprobe + Watchdog Together)
```bash
sudo sentry bluetooth status    # Show policy, rfkill, and connected devices
sudo sentry bluetooth private   # Keep connected devices, kill discoverability & pairing
sudo sentry bluetooth block     # Full kernel & service lockdown
sudo sentry bluetooth enable    # Unmask, unblock, load modules, and sync watchdog
```

### Re-Enabling or Blocking Any Discovery / Proximity Service
```bash
sudo sentry service list                # Inspect all hardened discovery units
sudo sentry service allow cups          # Re-enable CUPS cleanly & update watchdog
sudo sentry service block cups          # Re-mask CUPS & enforce via watchdog
```

### Pre-Install Network / VPN / DNS Audit Log
Every fresh install writes a complete snapshot of your pre-install resolver owner, active nameservers, search domains, and active VPN/WireGuard/tun interfaces to:
- `/var/log/sentry-preinstall-network.log`
- `/var/lib/sentry/.pre-install/dns/preinstall-network.log`

</details>

---

## 🔬 Kernel CVE Scanner (Classic + 2026)

<details>
<summary><b>Click to expand — Tracked CVEs & Separate Vendor vs. Local Mitigation Reporting</b></summary>

```bash
# Offline audit (23 classic + 2026 CVEs, vendor patch status vs. local mitigations)
sudo sentry vuln-check

# Query live OSV (Debian/Ubuntu) or Arch Security Tracker feed
sudo sentry vuln-check --refresh

# Structured JSON output for scripting / SIEM
sudo sentry vuln-check --json
```

Sentry **always separates** official vendor kernel patch status from local mitigation evidence (never falsely reporting "SAFE" solely because a module is blacklisted):

| Era | Tracked CVEs & Exploit Families | Local Defense-in-Depth Checked |
|---|---|---|
| **Classic (5.x – 6.11)** | `CVE-2022-0847` (*Dirty Pipe*), `CVE-2023-32233`, `CVE-2024-1086` (CISA KEV `nf_tables`), `CVE-2024-26581`, `CVE-2024-53104` (USB UVC proximity), `CVE-2025-21756` (`vsock`), `CVE-2025-38001` (`hfsc`) | `unprivileged_userns_clone`, `usbcore.authorized_default` |
| **2026 Wave 1** | `CVE-2026-31431` (*Copy Fail* `algif_aead`), `CVE-2026-43086` (`ip_vs`), `CVE-2026-43284` & `CVE-2026-43500` (*Dirty Frag*), `CVE-2026-43503` (*DirtyClone*), `CVE-2026-45998` & `CVE-2026-46000` (`rxrpc`), `CVE-2026-46300` (*Fragnesia* `espintcp`), `CVE-2026-46333` (`ptrace`), `CVE-2026-99272` (`SMB`) | `yama.ptrace_scope=2`, optional module blacklist (`algif_aead`, `esp4`, `esp6`, `espintcp`, `rxrpc`, `ip_vs`) |
| **2026 Wave 2** | `CVE-2026-99362` (*NFS2ROOT* CVSS 9.8), `CVE-2026-98432` (TCP RCE CVSS 9.8), `CVE-2026-139281` (IPv6 `conntrack` bypass CVSS 9.1), `CVE-2026-143266` (`x_tables` OOB), `CVE-2026-143313` & `CVE-2026-143310` (Bluetooth `hci_core`/`hci_sync`) | `ipv6.disable=1`, `nftables`-only policy, `nfsd` / `bluetooth` lockdown |

</details>

---

## 🖥️ Interactive TUI & CLI Reference

```bash
sudo sentry tui
```
- Uses a tabbed **Textual 2.1+** dashboard when `rich` & `textual >= 2.1` are installed.
- Automatically launches a **built-in zero-dependency Python `curses` TUI** on any machine without Textual — covering Status, Firewall Pause/Approve, Bluetooth/Proximity Toggles, Kernel CVE Audits, Boot Integrity, and Live Alert Logs.

<details>
<summary><b>Click to expand — Full CLI Command Table & Installed File Layout</b></summary>

| Command | Description |
|---|---|
| `sudo bash ./install.sh` | Guided interactive multi-distro installer wizard |
| `bash ./sentry.sh preflight` | Read-only OS, package manager, and missing-tool check |
| `sudo sentry status` | Full status report (systemd units, firewall, Bluetooth, proximity, DNS, ports, alerts) |
| `sudo sentry tui` | Launch interactive TUI (Textual 2.1+ or built-in curses fallback) |
| `sudo sentry watch [pause\|resume [--approve]\|status]` | Foreground watchdog or firewall enforcement pause/approval |
| `sudo sentry bluetooth [status\|private\|block\|enable]` | Toggle Bluetooth stealth/lockdown/radio cleanly |
| `sudo sentry service [list\|allow <unit>\|block <unit>]` | Inspect or toggle hardened proximity/discovery services |
| `sudo sentry vuln-check [--refresh] [--json]` | Classic + 2026 kernel CVE audit & local mitigation report |
| `sudo sentry integrity` | Verify critical binaries and `/boot` artifacts against baseline |
| `sudo sentry update` | Re-apply hardening after system updates (preserves baselines) |
| `sudo sentry baseline` | Explicitly re-approve binary & boot integrity baselines |
| `sudo sentry test` | Fire test notifications across terminal, `wall`, desktop, journal & log |
| `sudo sentry remove` | Uninstall with choice to restore original pre-install settings or keep hardening |

```text
/opt/sentry/
├── sentry.sh                 # Main CLI entry point (symlinked at /usr/local/bin/sentry)
├── sentry.conf               # Host-local hardening & watchdog policy
├── config/
│   ├── kernel-advisories.tsv # Classic + 2026 kernel CVE database
│   └── public-resolvers      # Cloudflare malware-filtered & fallback DNS (1.1.1.2 / 1.1.1.1)
├── lib/
│   ├── dependencies.sh       # Multi-distro native package manager engine
│   ├── network.sh            # Pre-install VPN/DNS audit log + Cloudflare DoT
│   ├── firewall.sh           # Atomic nftables enforcement & legacy xtables flush
│   ├── bluetooth.sh          # Connected-device-aware Bluetooth stealth & toggle
│   ├── hardening.sh          # Proximity, USB, NFC, Wi-Fi, screen lock & kernel sysctl
│   ├── watchdog.sh           # 5s / 10s / 30s real-time enforcement daemon
│   ├── integrity.sh          # Runtime binary & boot artifact SHA-256 verification
│   ├── kernel-audit.py       # Vendor-aware CVE scanner + OSV / Arch live feed
│   ├── tui.py                # Dual-engine Textual + built-in curses TUI
│   ├── rollback.sh           # SHA-256 verified pre-install capture & restore
│   └── notify.sh             # Terminal, wall, D-Bus desktop, journal & alert log
└── .baseline/                # Protected baselines (root-only 0700)

/etc/systemd/system/
├── sentry-firewall-restore.service  # Boot-time atomic firewall restore (before networking)
├── sentry-hardening.service         # Boot-time hardening enforcement
├── sentry-integrity.service         # Orderly shutdown boot/binary integrity audit
└── sentry-watchdog.service          # Sandboxed 24/7 real-time watchdog daemon
```

</details>

---

## ✅ Verification

```bash
bash tests/preflight.sh              # Multi-distro OS detection & installer sequence
sudo bash tests/firewall-namespace.sh # Atomic nftables auto-restore & pause/approve in isolated netns
```

---

## 🙏 Credits

- **🔥 Ash 🜂** — *AI Architect, Ghost in the Machine*
  Designed and architected the watchdog engine, atomic enforcement, notification pipeline, and system integration.
- **🎯 Pasan Senanayake** — *Cybersecurity Professional (MSc), Creator & Visionary*
  Defined the threat model, proximity & zero-trust hardening philosophy, and directed Sentry from V1 to V2.

---

<div align="center">
  <sub><b>MIT License</b> • <i>"The best defense is one that watches back."</i></sub>
</div>
