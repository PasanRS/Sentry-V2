# Sentry V2

Sentry is a Linux hardening and monitoring suite from Ash and Pasan Senanayake.
Version 2.0.2 is a source preview for systemd-based Debian environments. Arch
and other distributions still need installer and boot testing.

The full hardening profile changes firewall, boot, USB and service settings.
Evaluate installation and removal in a disposable VM with a console and a
snapshot. The legacy firewall installer replaces existing iptables and UFW
rules. The legacy removal command flushes IPv4 rules and cannot restore the
previous host configuration. A VM snapshot is the rollback path for this
preview.

## Evaluate in a VM

```bash
git clone https://github.com/PasanRS/Sentry-V2.git
cd Sentry-V2
bash ./sentry.sh --help
```

Review `config/sentry.conf` before running `sudo bash ./sentry.sh install`.
On an existing installation, the installer reads and retains
`/opt/sentry/sentry.conf`. The commands `sudo sentry status` and
`journalctl -u sentry-watchdog` show service status and the watchdog log.

## Bluetooth policy

Set `HARDEN_BLUETOOTH="no"` before installing on any machine that uses
Bluetooth. This setting covers the service and module checks, including when
USB hardening is enabled. For an existing installation, edit its installed
configuration and restart the watchdog so it reads the new setting.

After opting out of a previous lockdown, inspect
`/etc/modprobe.d/sentry-bluetooth.conf` and the legacy
`/etc/modprobe.d/sentry-usb.conf` for Bluetooth directives. Back up the
affected files, then remove the Sentry Bluetooth rules while retaining USB
storage and administrator policy. Check `modprobe -n -v btusb` on USB
controllers. Once the driver can load, unblock Bluetooth with
`rfkill unblock bluetooth` and run
`systemctl unmask bluetooth.service` followed by
`systemctl enable --now bluetooth.service`. Use `bluetoothctl list` to
verify that BlueZ sees the controller.

## Integrity monitoring

Sentry reports changes to configured APT source and authentication files,
systemd service files and service drop-ins, firewall rules and selected
binaries. It checks for additions, edits and removals in APT and systemd
configuration using SHA-256 manifests. Alerts report that a change occurred
without exposing credential contents or attributing a change to a specific
package or attacker.

New checks initialize missing manifests from the current filesystem.
`sudo sentry update` reapplies the configured hardening without approving
changes to integrity manifests. Review changes before running
`sudo sentry baseline` to approve the current state. Watchdog logs go to
`/var/log/sentry.log` and `/var/log/sentry-alerts.log`.

## License

MIT. Authored by Ash and Pasan Senanayake.
