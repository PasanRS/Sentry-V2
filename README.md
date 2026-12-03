# Sentry V2

Linux host hardening, firewall enforcement and integrity monitoring from Ash
and Pasan Senanayake. Sentry uses systemd and can install open-source
dependencies on APT and Pacman hosts. Other systemd hosts can preinstall the
required commands. Test the full profile on a disposable machine with a local
console before deploying it on a system you depend on.

## Install

```bash
git clone https://github.com/PasanRS/Sentry-V2.git
cd Sentry-V2
bash ./sentry.sh --help
sudo bash ./sentry.sh install
```

The installer inspects the OS, present tools and services, resolver ownership,
and live firewall. It saves original settings in the root-only
`/var/lib/sentry/.pre-install` directory. It previews the missing packages
before installing them through the host package manager. Optional UFW tooling
can be enabled with `INSTALL_UFW_TOOL`. Sentry uses nftables as the firewall
authority. Migrate active legacy xtables rules before installing; a ruleset
that cannot be imported by nftables must be migrated before it can be kept.

If upstream nameservers are present, Sentry shows them and defaults to keeping
them. If they are missing, it uses the malware-filtering public resolver and
unfiltered fallback from `config/public-resolvers`. Resolver addresses live
in installer data and host-local network configuration. NetworkManager is
changed through the active connection profile, and systemd-resolved through
its configuration. Other resolver owners are preserved when Sentry cannot
verify how they should be managed. The installer checks a public DNS lookup
and rolls back the DNS change on failure.

Select individual features in `config/sentry.conf` before a first install.
An existing supported install keeps `/opt/sentry/sentry.conf` and the original
pre-install backup. Discovery services are stopped, disabled and masked.
Bluetooth defaults to private mode. It keeps existing connections and turns
off BlueZ adapter discoverability. Use `BLUETOOTH_POLICY="block"` for complete
lockdown or `HARDEN_BLUETOOTH="no"` to leave Bluetooth policy alone.
Adapter discoverability and application-controlled Bluetooth LE advertisements
are separate. To re-enable an individual blocked service, list it in host-local
`ALLOWED_SERVICES`, restart the watchdog, and unmask and enable that service.
User-managed USB and Bluetooth setups should be verified after applying hardening.

## Firewall

The first install prompts when existing rules are present. Choose to carry
those rules forward, including any forwarding and NAT, or start with Sentry's
default deny-inbound and deny-forward profile. Sentry applies its discovery
blocks and loads the result as an atomic replacement. Its boot unit and
watchdog use the root-owned approved ruleset. Other known firewall boot
managers are disabled when Sentry takes ownership.

While active, the root watchdog records unexpected changes, restores and
verifies the approved ruleset, and raises an alert. For authorized changes:

```bash
sudo sentry watch pause
# Apply and inspect the intended firewall edits.
sudo sentry watch resume --approve
```

Use `sudo sentry watch resume` to discard edits and restore the old approved
rules. The pause affects firewall enforcement only and ends at reboot. During
enforcement, changes made by another tool are treated as drift. Desktop alerts
target active local Wayland or X11 sessions and also go to the journal and
Sentry's alert log.

## Integrity and kernel advisories

The watchdog uses separate workers with default intervals of 5 seconds for
firewall and core checks, 10 seconds for process and listener checks, and
30 seconds for critical binaries, outbound connections and USB devices.
`sudo sentry integrity` checks critical executables and boot artifacts. Sentry
checks boot files at watchdog startup and performs a final integrity check on
orderly shutdown or reboot before relevant filesystems are unmounted. It
writes evidence under `/var/lib/sentry/` and logs the result. Review package
and boot updates before running `sudo sentry baseline` to approve file changes.
This approval is separate from the approved firewall ruleset.

`sentry vuln-check` identifies the running kernel package, prints bundled
advisory checks and reports local mitigation evidence. `sentry vuln-check
--refresh` queries the public advisory feed for the identified package version
using OSV data for Debian or Ubuntu and the Arch security tracker for Arch.
Feed coverage and kernel package identification determine the results. A
blacklisted module is reported independently of the package fix status.

Set `INSTALL_TUI="yes"` to provision Rich and Textual 2.1 or newer where the
native package repositories provide them. `sudo sentry tui` uses the same
Bash commands and confirmation prompts as the CLI.

## Update and remove

`sudo sentry update` reapplies policy without approving new firewall or file
integrity state. `sudo sentry remove` offers three choices:

1. **Restore original settings.** Replay the saved pre-install settings,
   including the firewall and DNS that Sentry changed. A reboot can be needed
   for changes to the kernel command line. Use a local console.
2. **Keep hardened settings.** Remove Sentry monitoring and actions, and leave
   hardened settings and the standalone boot firewall loader in place.
3. **Cancel.** The default.

Sentry archives the original snapshot and preserves integrity evidence, logs,
and a record of installed dependencies. Newly installed general-purpose
tools stay available. An older installation without a genuine original
snapshot cannot use automatic restoration.

## Firewall regression test

Run `sudo tests/firewall-namespace.sh` on a development host with nftables and
network namespace support. The test verifies both first-install choices,
automatic recovery, authorized changes, and restoration of original rules
inside its own network namespace.

## License

MIT. Authored by Ash and Pasan Senanayake.
