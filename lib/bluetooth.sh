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

bluetooth_keep_private() {
    local adapter discoverable
    while IFS= read -r adapter; do
        discoverable=$(bluetooth_discoverability "$adapter") || continue
        if [[ "$discoverable" == 'b true' ]]; then
            if timeout 3 busctl --system set-property org.bluez "$adapter" org.bluez.Adapter1 Discoverable b false; then
                log "Disabled Bluetooth discoverability on $adapter."
            else
                warn "Could not disable Bluetooth discoverability on $adapter."
            fi
        fi
    done < <(bluetooth_adapters)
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
