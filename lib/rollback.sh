#!/bin/bash
# Capture only settings managed by Sentry. Keep rollback state apart from its
# integrity baselines, so reinstalling or updating cannot approve a new origin.

SENTRY_UNITS=(sentry-watchdog.service sentry-integrity.service sentry-hardening.service sentry-firewall-restore.service sentry-iptables-restore.service)
MANAGED_UNITS=(NetworkManager.service ModemManager.service bluetooth.service
    avahi-daemon.service avahi-daemon.socket cups-browsed.service cups.service cups.socket
    ipp-usb.service smbd.service nmbd.service samba.service wsdd.service wsdd2.service
    nfs-server.service rpcbind.service rpcbind.socket hostapd.service udisks2.service
    ufw.service nftables.service firewalld.service netfilter-persistent.service)
MANAGED_FILES=(/etc/resolv.conf /etc/systemd/resolved.conf.d/90-sentry-dns.conf /etc/default/grub /etc/modules
    /etc/modprobe.d/sentry-bluetooth.conf /etc/modprobe.d/sentry-ipv6-blacklist.conf
    /etc/modprobe.d/sentry-usb.conf /etc/modprobe.d/sentry-nfc.conf
    /etc/modprobe.d/sentry-cve-mitigations.conf
    /etc/sysctl.d/99-sentry-ipv6-disable.conf /etc/sysctl.d/99-sentry-security.conf
    /etc/NetworkManager/NetworkManager.conf /etc/NetworkManager/NetworkManager.conf.sentry-backup
    /etc/NetworkManager/conf.d/99-sentry-wifi.conf
    /etc/NetworkManager/dispatcher.d/99-sentry-wifi
    /etc/xdg/kscreenlockerrc /etc/dconf/profile/user /etc/dconf/db/sentry-screen
    /etc/dconf/db/sentry-screen.d/00-lock /etc/dconf/db/sentry-screen.d/locks/00-lock)

maintenance_lock() {
    if [[ -L "$SENTRY_STATE" ]]; then
        err "Sentry state directory must be a local directory."
        return 1
    fi
    install -d -m 0700 -o 0 -g 0 "$SENTRY_STATE"
    exec {MAINTENANCE_FD}>"$SENTRY_STATE/maintenance.lock"
    flock -n "$MAINTENANCE_FD" || { err "Another Sentry maintenance command is running."; return 1; }
}

capture_original_state() {
    if [[ -f "$SENTRY_ORIGINAL/complete" ]]; then require_original_state; return; fi
    if [[ -e "$SENTRY_ORIGINAL" || -e "$SENTRY_DIR/sentry.sh" ||
          -e /etc/systemd/system/sentry-hardening.service ||
          -e /etc/systemd/system/sentry-watchdog.service ||
          -e /etc/systemd/system/sentry-firewall-restore.service ||
          -e /etc/modprobe.d/sentry-bluetooth.conf ||
          -e /etc/modprobe.d/sentry-usb.conf ||
          -e /etc/sysctl.d/99-sentry-security.conf ||
          -e /etc/sysctl.d/99-sentry-ipv6-disable.conf ||
          -e /etc/modprobe.d/sentry-ipv6-blacklist.conf ||
          -e /etc/cron.d/sentry ]]; then
        err "Existing Sentry settings found without a pre-install backup. Review the legacy installation before migrating."
        return 1
    fi

    local staging path unit enabled active value key iface
    staging=$(mktemp -d "$SENTRY_STATE/.capture.XXXXXXXX")
    mkdir "$staging/files"
    : > "$staging/paths"
    for path in "${MANAGED_FILES[@]}"; do
        # Symlink targets other than resolv.conf cannot be safely managed by the legacy writes.
        if [[ -L "$path" && "$path" != /etc/resolv.conf ]]; then
            err "Cannot snapshot symlinked settings file $path safely."
            return 1
        fi
        if [[ -e "$path" || -L "$path" ]]; then
            [[ -f "$path" || -L "$path" ]] || { err "Unsupported settings file: $path"; return 1; }
            cp -a --parents -- "$path" "$staging/files"
            printf 'present %s\n' "$path" >> "$staging/paths"
        else
            printf 'absent %s\n' "$path" >> "$staging/paths"
        fi
    done

    : > "$staging/units"
    for unit in "${MANAGED_UNITS[@]}"; do
        enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || true
        active=$(systemctl show --property=ActiveState --value "$unit") || return 1
        [[ -n "$active" ]] || return 1
        printf '%s %s %s\n' "$unit" "${enabled:-not-found}" "$active" >> "$staging/units"
    done

    : > "$staging/sysctl"
    while IFS= read -r key; do
        if value=$(sysctl -n "$key" 2>/dev/null); then
            printf '%s = %s\n' "$key" "$value" >> "$staging/sysctl"
        fi
    done < <(
        awk '/^[a-z][a-z0-9_.]+ = / {print $1}' "$SCRIPT_DIR/lib/hardening.sh"
        for path in /proc/sys/net/ipv6/conf/*/disable_ipv6; do
            [[ -e "$path" ]] || continue
            iface=${path%/*}
            iface=${iface##*/}
            case "$iface" in all|default) continue ;; esac
            printf 'net/ipv6/conf/%s/disable_ipv6\n' "$iface"
        done
    )

    : > "$staging/usb"
    for path in /sys/module/usbcore/parameters/{autosuspend,authorized_default}; do
        if [[ -r "$path" ]]; then printf '%s %s\n' "$path" "$(<"$path")" >> "$staging/usb"; fi
    done
    if command -v lsmod >/dev/null; then
        lsmod > "$staging/modules"
    else
        cat /proc/modules > "$staging/modules"
    fi
    if [[ -e /dev/rfkill ]] && command -v rfkill >/dev/null; then
        rfkill --noheadings --output TYPE,DEVICE,SOFT > "$staging/rfkill"
    fi

    bluetooth_capture_original > "$staging/bluetooth-discoverability"
    mkdir "$staging/dns"
    dns_capture_original "$staging/dns"
    sentry_package_inventory > "$staging/packages"
    if [[ "${HARDEN_FIREWALL:-yes}" == yes ]]; then
        firewall_check_legacy || return 1
        if command -v nft >/dev/null; then
            firewall_snapshot > "$staging/firewall.nft" || return 1
        else
            : > "$staging/firewall-tool-missing"
        fi
    fi
    (cd "$staging" &&
        find . -type f ! -path ./checksums.sha256 -print0 |
        LC_ALL=C sort -z | xargs -0 -r sha256sum -- > checksums.sha256)
    printf '%s\n' 'sentry-original-v2' > "$staging/complete"
    mv -T -- "$staging" "$SENTRY_ORIGINAL"
    log "Saved original settings to $SENTRY_ORIGINAL"
}

require_original_state() {
    if [[ ! -f "$SENTRY_ORIGINAL/complete" ||
          "$(<"$SENTRY_ORIGINAL/complete")" != sentry-original-v2 ]]; then
        err "No verified pre-install backup. Original settings cannot be restored."
        return 1
    fi
}

restore_unit_config() {
    local unit="$1" expected="$2" current
    current=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    [[ "${current:-not-found}" == "$expected" ]] && return 0
    case "$current" in
        masked) systemctl unmask "$unit" || return 1 ;;
        masked-runtime) systemctl unmask --runtime "$unit" || return 1 ;;
        enabled) systemctl disable "$unit" || return 1 ;;
        enabled-runtime) systemctl disable --runtime "$unit" || return 1 ;;
    esac
    case "$expected" in
        enabled) systemctl enable "$unit" || return 1 ;;
        enabled-runtime) systemctl enable --runtime "$unit" || return 1 ;;
        masked) systemctl mask "$unit" || return 1 ;;
        masked-runtime) systemctl mask --runtime "$unit" || return 1 ;;
    esac
    current=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    if [[ "${current:-not-found}" != "$expected" ]]; then
        err "Unable to restore $unit enablement to $expected."
        return 1
    fi
}

validate_restore() {
    require_original_state || return 1
    if ! (cd "$SENTRY_ORIGINAL" && sha256sum --quiet --check checksums.sha256); then
        err "Pre-install backup verification failed."
        return 1
    fi
    if [[ -f "$SENTRY_ORIGINAL/firewall.nft" ]]; then
        firewall_transaction check "$SENTRY_ORIGINAL/firewall.nft" || return 1
    fi
    return 0
}

regenerate_grub() {
    if command -v update-grub >/dev/null; then
        update-grub
    elif command -v grub-mkconfig >/dev/null && [[ -f /boot/grub/grub.cfg ]]; then
        grub-mkconfig -o /boot/grub/grub.cfg
    else
        return 1
    fi
}

restore_original_state() {
    local presence path unit enabled active value module id kind name soft saved_kind saved_name saved_soft temporary
    while read -r presence path; do
        if [[ "$path" == /etc/resolv.conf &&
              ( -L "$path" || -L "$SENTRY_ORIGINAL/files$path" ) ]]; then
            continue
        fi
        if [[ "$presence" == present ]]; then
            if [[ ! -f "$path" || -L "$path" ]] || ! cmp -s "$SENTRY_ORIGINAL/files$path" "$path"; then
                case "$path" in
                    /etc/default/grub) : > "$SENTRY_STATE/restore-grub-pending" ;;
                    /etc/NetworkManager/*) : > "$SENTRY_STATE/restore-network-pending" ;;
                esac
            fi
            mkdir -p -- "$(dirname -- "$path")" || return 1
            temporary=$(mktemp "${path}.sentry-restore.XXXXXXXX") || return 1
            if ! cp -a -- "$SENTRY_ORIGINAL/files$path" "$temporary" ||
               ! mv -Tf -- "$temporary" "$path"; then
                rm -f -- "$temporary"
                return 1
            fi
        else
            if [[ "$path" == /etc/NetworkManager/* && -e "$path" ]]; then
                : > "$SENTRY_STATE/restore-network-pending"
            fi
            rm -f -- "$path" || return 1
        fi
    done < "$SENTRY_ORIGINAL/paths"

    if [[ -f "$SENTRY_STATE/restore-grub-pending" ]]; then
        regenerate_grub || return 1
        rm -f -- "$SENTRY_STATE/restore-grub-pending" || return 1
    fi
    for module in bluetooth btusb bnep rfcomm hidp usb_storage; do
        if grep -q "^$module " "$SENTRY_ORIGINAL/modules"; then
            modprobe "$module" || return 1
        fi
    done
    while read -r path value; do
        if [[ -e "$path" && "$(<"$path")" != "$value" ]]; then
            printf '%s\n' "$value" > "$path" || return 1
        fi
    done < "$SENTRY_ORIGINAL/usb"
    if [[ -s "$SENTRY_ORIGINAL/sysctl" ]]; then
        sysctl --ignore -p "$SENTRY_ORIGINAL/sysctl" || return 1
    fi
    if [[ -f "$SENTRY_ORIGINAL/rfkill" ]]; then
        while read -r id kind name soft; do
            [[ "$kind" == bluetooth ]] || continue
            while read -r saved_kind saved_name saved_soft; do
                [[ "$saved_kind" == "$kind" && "$saved_name" == "$name" && "$saved_soft" != "$soft" ]] || continue
                case "$saved_soft" in
                    blocked) rfkill block "$id" || return 1 ;;
                    unblocked) rfkill unblock "$id" || return 1 ;;
                esac
            done < "$SENTRY_ORIGINAL/rfkill"
        done < <(rfkill --noheadings --output ID,TYPE,DEVICE,SOFT)
    fi
    systemctl daemon-reload || return 1
    while read -r unit enabled active; do
        restore_unit_config "$unit" "$enabled" || return 1
        case "$active" in
            active)
                if [[ "$unit" == NetworkManager.service && -f "$SENTRY_STATE/restore-network-pending" ]]; then
                    systemctl restart "$unit" || return 1
                    rm -f -- "$SENTRY_STATE/restore-network-pending" || return 1
                else
                    systemctl start "$unit" || return 1
                fi
                ;;
            inactive|failed)
                if systemctl is-active --quiet "$unit"; then systemctl stop "$unit" || return 1; fi
                ;;
        esac
    done < "$SENTRY_ORIGINAL/units"
    bluetooth_restore_discoverability || return 1
    dns_restore || return 1
    if [[ -f "$SENTRY_ORIGINAL/firewall.nft" ]]; then
        firewall_transaction load "$SENTRY_ORIGINAL/firewall.nft" || return 1
    elif [[ -f "$SENTRY_ORIGINAL/firewall-tool-missing" && -f "$SENTRY_FIREWALL_APPROVED" ]]; then
        firewall_transaction load /dev/null || return 1
    fi
}

stop_sentry_unit() {
    local unit="$1" load enabled active
    load=$(systemctl show --property=LoadState --value "$unit") || return 1
    [[ "$load" == not-found ]] && return 0
    active=$(systemctl show --property=ActiveState --value "$unit") || return 1
    if [[ "$active" != inactive ]]; then systemctl stop "$unit" || return 1; fi
    enabled=$(systemctl is-enabled "$unit" 2>/dev/null) || true
    case "$enabled" in
        enabled) systemctl disable "$unit" || return 1 ;;
        enabled-runtime) systemctl disable --runtime "$unit" || return 1 ;;
    esac
}
