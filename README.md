# Sentry V2

Sentry hardens a Linux host, enforces its approved firewall, and monitors
changes to services, kernel modules, executables, and boot files. It runs
as a systemd service and offers a Bash CLI and an optional terminal UI.

## Install

```bash
git clone https://github.com/PasanRS/Sentry-V2.git
cd Sentry-V2
bash ./sentry.sh preflight
sudo bash ./sentry.sh install
```

`preflight` reports the host OS, kernel, package manager, and missing tools
without applying hardening. The installer checks for a running systemd
manager, then saves the original settings in the root-only
`/var/lib/sentry/.pre-install` directory. It reads the live firewall for
that backup before changing any rules.

Sentry installs missing dependencies through **APT, Pacman, DNF/Yum, or
Zypper** when the host uses one of those managers. Linux hosts using another
package manager can proceed with the required tools already installed. If
downloads need DNS and no nameservers are configured, Sentry brings up the
DNS fallback first. Firewall setup starts after the required commands are
available and verified. Enable `INSTALL_UFW_TOOL` if you also want the UFW
utility installed. Sentry's firewall backend is nftables.

Set your policy in [config/sentry.conf](config/sentry.conf) before a first
install. Later runs retain `/opt/sentry/sentry.conf` and the original
backup. For a first deployment, use a disposable machine with console
access so you can test your firewall, network, and device policy.

## Firewall enforcement

If the machine already has nftables rules, the installer shows them and
asks whether to keep them. **Yes** carries forward the existing configuration,
including forwarding and NAT, and adds Sentry's discovery restrictions.
**No** starts with Sentry's default deny-inbound and deny-forward policy,
plus any TCP ports in `ALLOWED_PORTS`. The flush and load run in one
nftables transaction. Migrate active legacy xtables rules or nftables rules
that fail the import check before proceeding.

The root watchdog checks the live rules against the approved ruleset,
records unexpected changes, restores the approved rules automatically, and
verifies the result. It logs the event and attempts a pop-up in the active
local desktop session. The firewall boot service uses the same approved ruleset.

For intentional firewall edits:

```bash
sudo sentry watch pause
# Apply and inspect your firewall changes.
sudo sentry watch resume --approve
```

Run `sudo sentry watch resume` without `--approve` to reload the previous
approved rules. Other watchdog checks continue during a firewall pause.
The pause ends at reboot. Tools such as Docker or VPN clients that rewrite
the live firewall can trigger enforcement.

## DNS, proximity, and screen locking

- **DNS.** When existing nameservers are present, Sentry shows them and
  defaults to keeping them. If no upstream servers are configured, it uses
  the public resolver defaults in [config/public-resolvers](config/public-resolvers).
  Changes go through the selected NetworkManager profile, systemd-resolved,
  or an unmanaged resolver file as applicable. Sentry checks a DNS lookup
  and restores the previous configuration if the lookup fails.
- **Proximity.** The default policy stops, disables, and masks network and
  printer discovery services such as Avahi, `cups-browsed`, and `ipp-usb`.
  USB storage and automount restrictions remain part of the USB profile.
  To re-enable a blocked service, add it to `ALLOWED_SERVICES` in the
  installed config, restart the watchdog, then unmask and enable the unit.
- **Bluetooth.** Private mode turns off BlueZ adapter discoverability and
  preserves existing connections. Application-controlled Bluetooth LE
  advertising follows separate rules. Use `BLUETOOTH_POLICY="block"` for
  full lockdown or `HARDEN_BLUETOOTH="no"` to leave Bluetooth policy alone.
- **Screen locking.** On supported desktops, Sentry sets KDE system defaults
  for a five-minute inactivity timeout and lock on resume, and uses dconf
  to apply the GNOME inactivity lock policy.

## Watchdog and kernel integrity

| Default interval | Checks |
| --- | --- |
| 5 seconds | Firewall, hardened services, blocked modules, APT activity where present, and systemd files |
| 10 seconds | Suspicious process locations and new TCP or UDP listeners |
| 30 seconds | Critical executables, new outbound connections, and USB devices |

`sudo sentry integrity` compares critical executables and boot files against
the approved integrity baseline. Sentry checks boot files on watchdog startup
and again during orderly reboot or shutdown, while the filesystems are still
available. Evidence is saved under `/var/lib/sentry/` for review after boot.
Review authorized changes before running `sudo sentry baseline`. That command
approves integrity changes separately from firewall policy.

`sentry vuln-check` identifies the running kernel package, checks the bundled
advisories, and reports local mitigation evidence. Add `--refresh` to query
OSV for Debian or Ubuntu packages or the Arch security tracker for Arch
packages. The result depends on identifying the booted package and finding
matching advisory data.

## Operate, update, and remove

| Command | Purpose |
| --- | --- |
| `sudo sentry status` | Show running services, firewall status, and recent alerts |
| `sudo sentry tui` | Open the optional Textual interface |
| `sudo sentry update` | Reapply policy and preserve the original backup and approved baselines |
| `sudo sentry remove` | Restore the original settings, keep the hardened settings, or cancel |

To provision the TUI, set `INSTALL_TUI="yes"` where the native repositories
provide Rich and Textual 2.1 or newer. The TUI uses the same CLI actions and
confirmation prompts.

**Restore original settings** replays the pre-install backup, including the
firewall and any DNS settings Sentry changed. Use a local console because
the restore can interrupt the network. A reboot can be needed to revert
boot-time changes. **Keep hardened settings** removes Sentry's watchdog and
commands and retains the hardened policy and its standalone firewall boot
loader. Removal archives the backup and preserves logs and integrity
evidence. General-purpose packages installed for Sentry stay available.
Older installations without an original backup can use the keep-settings
path, but Sentry cannot reconstruct their old settings.

## Verification

Run `bash tests/preflight.sh` for OS detection and installer ordering.
Run `sudo tests/firewall-namespace.sh` for the firewall test in a separate
network namespace. The Debian VM smoke test covered install, update,
automatic firewall recovery, pause and approval, a real reboot with a
shutdown integrity alert, and both removal choices. Other native package
manager paths have not had the same VM coverage.

## License

[MIT](LICENSE). Authored by Ash and Pasan Senanayake.
