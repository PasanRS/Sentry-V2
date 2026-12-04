#!/bin/bash
# Preserve existing connections. Adapter discoverability can be changed through
# BlueZ without powering off the controllers or restarting the service.

bluetooth_policy() {
    if [[ "${HARDEN_BLUETOOTH:-yes}" != yes ]]; then
        printf 'leave\n'
    else
        printf '%s\n' "${BLUETOOTH_POLICY:-private}"
    fi
}

bluetooth_adapters() {
    if systemctl is-active --quiet bluetooth.service; then
        timeout 3 busctl --system --no-pager --list tree org.bluez 2>/dev/null |
            awk '/^\/org\/bluez\/hci[0-9]+$/'
    fi
}

bluetooth_discoverability() {
    timeout 3 busctl --system get-property org.bluez "$1" org.bluez.Adapter1 Discoverable
}

bluetooth_capture_original() {
    local adapter discoverable address
    while IFS= read -r adapter; do
        discoverable=$(bluetooth_discoverability "$adapter") || continue
        address=$(timeout 3 busctl --system get-property org.bluez "$adapter" org.bluez.Adapter1 Address) || continue
        printf '%s %s\n' "${address//\"/}" "${discoverable#b }"
    done < <(bluetooth_adapters)
}

bluetooth_connected_devices() {
    if ! systemctl is-active --quiet bluetooth.service; then
        return 0
    fi
    if command -v bluetoothctl >/dev/null 2>&1; then
        timeout 3 bluetoothctl devices Connected 2>/dev/null | sed 's/^Device //' || true
        return 0
    fi
    local dev connected name
    while IFS= read -r dev; do
        connected=$(timeout 2 busctl --system get-property org.bluez "$dev" org.bluez.Device1 Connected 2>/dev/null) || continue
        if [[ "$connected" == 'b true' ]]; then
            name=$(timeout 2 busctl --system get-property org.bluez "$dev" org.bluez.Device1 Alias 2>/dev/null | sed 's/^s "//;s/"$//')
            printf '%s %s\n' "${dev##*/}" "${name:-unknown}"
        fi
    done < <(timeout 3 busctl --system --no-pager --list tree org.bluez 2>/dev/null | awk '/^\/org\/bluez\/hci[0-9]+\/dev_/')
}

bluetooth_keep_private() {
    local adapter discoverable pairable connected_list
    connected_list=$(bluetooth_connected_devices)
    if [[ -n "$connected_list" && "${1:-}" != quiet ]]; then
        log "Bluetooth private mode: preserving connected device(s):"
        while IFS= read -r line; do
            log "  • $line"
        done <<< "$connected_list"
    fi
    while IFS= read -r adapter; do
        discoverable=$(bluetooth_discoverability "$adapter") || continue
        if [[ "$discoverable" == 'b true' ]]; then
            if timeout 3 busctl --system set-property org.bluez "$adapter" org.bluez.Adapter1 Discoverable b false; then
                log "Disabled Bluetooth discoverability broadcast on $adapter."
            else
                warn "Could not disable Bluetooth discoverability on $adapter."
            fi
        fi
        pairable=$(timeout 3 busctl --system get-property org.bluez "$adapter" org.bluez.Adapter1 Pairable 2>/dev/null) || continue
        if [[ "$pairable" == 'b true' ]]; then
            if timeout 3 busctl --system set-property org.bluez "$adapter" org.bluez.Adapter1 Pairable b false; then
                log "Disabled Bluetooth unsolicited pairing on $adapter."
            fi
        fi
    done < <(bluetooth_adapters)
}

bluetooth_update_config() {
    local harden="$1" policy="$2" target="$SENTRY_CONFIG"
    if [[ ! -f "$target" && -f "${SCRIPT_DIR}/config/sentry.conf" ]]; then
        target="${SCRIPT_DIR}/config/sentry.conf"
    fi
    [[ -f "$target" ]] || return 1
    if grep -q '^HARDEN_BLUETOOTH=' "$target"; then
        sed -i "s/^HARDEN_BLUETOOTH=.*/HARDEN_BLUETOOTH=\"${harden}\"/" "$target"
    else
        printf 'HARDEN_BLUETOOTH="%s"\n' "$harden" >> "$target"
    fi
    if grep -q '^BLUETOOTH_POLICY=' "$target"; then
        sed -i "s/^BLUETOOTH_POLICY=.*/BLUETOOTH_POLICY=\"${policy}\"/" "$target"
    else
        printf 'BLUETOOTH_POLICY="%s"\n' "$policy" >> "$target"
    fi
}

bluetooth_set_policy() {
    local mode="${1:-status}"
    case "$mode" in
        status)
            log "Bluetooth policy: $(bluetooth_policy) (HARDEN_BLUETOOTH=${HARDEN_BLUETOOTH:-yes})"
            log "Service state:    $(systemctl is-active bluetooth.service 2>/dev/null || echo inactive) ($(systemctl is-enabled bluetooth.service 2>/dev/null || echo unknown))"
            if command -v rfkill >/dev/null 2>&1; then
                rfkill list bluetooth 2>/dev/null | sed 's/^/  /' || true
            fi
            local connected
            connected=$(bluetooth_connected_devices)
            if [[ -n "$connected" ]]; then
                log "Connected devices:"
                while IFS= read -r line; do log "  • $line"; done <<< "$connected"
            else
                log "Connected devices: none"
            fi
            return 0
            ;;
        block)
            bluetooth_update_config yes block || return 1
            HARDEN_BLUETOOTH=yes
            BLUETOOTH_POLICY=block
            harden_bluetooth
            if systemctl is-active --quiet sentry-watchdog.service 2>/dev/null; then
                systemctl restart sentry-watchdog.service
            fi
            log "Bluetooth policy switched to BLOCK (service masked, rfkill blocked, modules blacklisted, watchdog updated)."
            ;;
        private|enable)
            local new_harden=yes new_policy=private
            if [[ "$mode" == enable ]]; then
                new_harden=no
                new_policy=private
            fi
            bluetooth_update_config "$new_harden" "$new_policy" || return 1
            HARDEN_BLUETOOTH="$new_harden"
            BLUETOOTH_POLICY="$new_policy"
            rm -f -- /etc/modprobe.d/sentry-bluetooth.conf
            if command -v rfkill >/dev/null 2>&1; then
                rfkill unblock bluetooth 2>/dev/null || true
            fi
            for mod in bluetooth btusb; do
                modprobe "$mod" 2>/dev/null || true
            done
            systemctl unmask bluetooth.service 2>/dev/null || true
            systemctl enable --now bluetooth.service 2>/dev/null || true
            if [[ "$mode" == private ]]; then
                sleep 1
                bluetooth_keep_private
            fi
            if systemctl is-active --quiet sentry-watchdog.service 2>/dev/null; then
                systemctl restart sentry-watchdog.service
            fi
            if [[ "$mode" == private ]]; then
                log "Bluetooth policy switched to PRIVATE (active connections preserved, discoverability & unsolicited pairing disabled)."
            else
                log "Bluetooth ENABLED (service active, rfkill unblocked, modules un-blacklisted, watchdog updated)."
            fi
            ;;
        *)
            err "Usage: sentry bluetooth [status | private | block | enable]"
            return 2
            ;;
    esac
}

bluetooth_restore_discoverability() {
    local adapter address prefix original wanted
    while IFS= read -r adapter; do
        address=$(timeout 3 busctl --system get-property org.bluez "$adapter" org.bluez.Adapter1 Address) || continue
        while read -r prefix original wanted; do
            [[ "$prefix $original" == "${address//\"/}" ]] || continue
            timeout 3 busctl --system set-property org.bluez "$adapter" org.bluez.Adapter1 Discoverable b "$wanted" ||
                return 1
        done < "$SENTRY_ORIGINAL/bluetooth-discoverability"
    done < <(bluetooth_adapters)
}
