#!/bin/bash
# SENTRY — Real-Time Watchdog Library
# Monitors for: suspicious PIDs, new binds, service tampering,
#               kernel module loading, iptables changes, binary modification
#
# Designed to run as a systemd service (sentry-watchdog.service)
# or standalone: sudo sentry watch

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

# Suspicious execution paths (common malware staging areas)
readonly SUSPICIOUS_PATHS=(
    "/tmp"
    "/dev/shm"
    "/var/tmp"
    "/run/shm"
    "/var/run"
    "/boot"
)

# Services that should NEVER be running (hardened services)
readonly HARDENED_SERVICES=(
    "bluetooth"
    "ModemManager"
    "avahi-daemon"
    "cups-browsed"
    "smbd"
    "nmbd"
    "samba"
    "hostapd"
)

# Kernel modules that should NEVER load
readonly BLACKLISTED_MODULES=(
    "bluetooth"
    "btusb"
    "bnep"
    "rfcomm"
    "hidp"
    "usb_storage"
)

# Critical binaries to monitor for modification
readonly CRITICAL_BINS=(
    "/usr/sbin/sshd"
    "/usr/bin/sudo"
    "/sbin/iptables"
    "/usr/bin/passwd"
    "/usr/bin/su"
    "/bin/bash"
    "/usr/bin/ssh"
)

# Known-good outbound connection destinations (populate during baseline)
# Format: "IP:port" — anything NOT in this list triggers an alert
declare -A KNOWN_OUTBOUND=()

# Polling interval in seconds
readonly WATCHDOG_INTERVAL=5

# State files
readonly WATCHDOG_STATE="${SENTRY_BASELINE}/watchdog-state"
readonly WATCHDOG_PIDS="${SENTRY_BASELINE}/known_pids"
readonly WATCHDOG_PORTS="${SENTRY_BASELINE}/known_ports"
readonly WATCHDOG_MODULES="${SENTRY_BASELINE}/known_modules"
readonly WATCHDOG_IPTABLES="${SENTRY_BASELINE}/iptables_hash"
readonly WATCHDOG_BINS="${SENTRY_BASELINE}/bin_hashes"

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE — Snapshot current system state
# ═══════════════════════════════════════════════════════════════════════════

create_baseline() {
    log "Creating security baseline..."

    mkdir -p "$SENTRY_BASELINE"

    # Snapshot current PIDs
    ps -eo pid,comm,args 2>/dev/null > "$WATCHDOG_PIDS"

    # Snapshot listening ports
    ss -tlnp 2>/dev/null > "$WATCHDOG_PORTS"

    # Snapshot loaded kernel modules
    lsmod 2>/dev/null > "$WATCHDOG_MODULES"

    # Snapshot iptables rules hash
    iptables-save 2>/dev/null | md5sum > "$WATCHDOG_IPTABLES"

    # Snapshot critical binary hashes
    > "$WATCHDOG_BINS"
    for bin in "${CRITICAL_BINS[@]}"; do
        if [[ -f "$bin" ]]; then
            local hash
            hash=$(md5sum "$bin" 2>/dev/null)
            echo "${hash}" >> "$WATCHDOG_BINS"
        fi
    done

    # Snapshot current outbound connections
    ss -tnp 2>/dev/null | grep ESTAB | awk '{print $5}' | cut -d: -f1 | sort -u > "${SENTRY_BASELINE}/known_ips"

    # Snapshot systemd unit states
    systemctl list-units --type=service --all 2>/dev/null > "${SENTRY_BASELINE}/systemd_units"

    log "  ✓ Baseline created at ${SENTRY_BASELINE}"
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Suspicious process execution
# ═══════════════════════════════════════════════════════════════════════════

check_suspicious_processes() {
    for path in "${SUSPICIOUS_PATHS[@]}"; do
        if [[ -d "$path" ]]; then
            # Find processes with executable in suspicious paths
            local pids
            pids=$(lsof +D "$path" 2>/dev/null | grep -E "REG.*txt" | awk '{print $2}' | sort -u)

            if [[ -n "$pids" ]]; then
                for pid in $pids; do
                    local comm exe
                    comm=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")
                    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo "unknown")

                    # Skip known-safe processes
                    case "$comm" in
                        bash|sh|zsh|python*|perl|node|systemd|sshd|cron|bash)
                            continue ;;
                    esac

                    scream_alert "SUSPICIOUS PROCESS" \
                        "PID=${pid} COMM=${comm} EXE=${exe} PATH=${path}"
                done
            fi
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Hardened services trying to start
# ═══════════════════════════════════════════════════════════════════════════

check_hardened_services() {
    for svc in "${HARDENED_SERVICES[@]}"; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")

        if [[ "$status" == "active" || "$status" == "activating" ]]; then
            scream_alert "HARDENED SERVICE ACTIVE" \
                "Service '${svc}' is ${status}! Attempting to stop..."

            # Immediately stop and re-mask
            systemctl stop "$svc" 2>/dev/null || true
            systemctl mask "$svc" 2>/dev/null || true

            # Check if it was triggered by something
            local trigger
            trigger=$(journalctl -u "$svc" --since "1 minute ago" --no-pager 2>/dev/null | tail -5)
            notify_alert "Service '${svc}' was stopped. Recent journal:\n${trigger}"
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: New listening ports
# ═══════════════════════════════════════════════════════════════════════════

check_new_ports() {
    local current_ports
    current_ports=$(ss -tlnp 2>/dev/null | md5sum | awk '{print $1}')

    local baseline_ports
    baseline_ports=$(cat "$WATCHDOG_PORTS" 2>/dev/null | md5sum | awk '{print $1}')

    if [[ "$current_ports" != "$baseline_ports" ]]; then
        # Find what changed
        local new_ports
        new_ports=$(comm -13 <(ss -tlnp 2>/dev/null | sort) <(cat "$WATCHDOG_PORTS" 2>/dev/null | sort))

        if [[ -n "$new_ports" ]]; then
            # Filter out known-safe additions (skip sshd, cron, etc.)
            local suspicious
            suspicious=$(echo "$new_ports" | grep -vE "sshd|cron|systemd|NetworkManager|dbus" || true)

            if [[ -n "$suspicious" ]]; then
                scream_alert "NEW LISTENING PORT" \
                    "Unexpected port opened:\n${suspicious}"
            fi
        fi

        # Update baseline
        ss -tlnp 2>/dev/null > "$WATCHDOG_PORTS"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Blacklisted kernel modules loading
# ═══════════════════════════════════════════════════════════════════════════

check_kernel_modules() {
    for mod in "${BLACKLISTED_MODULES[@]}"; do
        if lsmod 2>/dev/null | grep -q "^${mod}"; then
            scream_alert "BLACKLISTED KERNEL MODULE" \
                "Module '${mod}' is loaded! Attempting to remove..."

            # Try to remove
            rmmod "$mod" 2>/dev/null || true

            # Re-blacklist if not already
            if [[ ! -f /etc/modprobe.d/sentry-bluetooth.conf ]] || \
               [[ ! -f /etc/modprobe.d/sentry-usb.conf ]]; then
                notify_alert "Kernel module blacklist may have been removed!"
            fi
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: IPTables rules modification
# ═══════════════════════════════════════════════════════════════════════════

check_iptables() {
    local current_hash
    current_hash=$(iptables-save 2>/dev/null | md5sum | awk '{print $1}')

    local baseline_hash
    baseline_hash=$(cat "$WATCHDOG_IPTABLES" 2>/dev/null | awk '{print $1}')

    if [[ -n "$baseline_hash" && "$current_hash" != "$baseline_hash" ]]; then
        scream_alert "IPTABLES RULES CHANGED" \
            "Firewall rules have been modified! Re-applying Sentry rules..."

        # Re-apply firewall hardening
        source "${SENTRY_LIB}/hardening.sh"
        harden_firewall

        # Update baseline
        iptables-save 2>/dev/null | md5sum > "$WATCHDOG_IPTABLES"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Critical binary modification
# ═══════════════════════════════════════════════════════════════════════════

check_binary_integrity() {
    local changed=0
    local changes=""

    for bin in "${CRITICAL_BINS[@]}"; do
        if [[ -f "$bin" ]]; then
            local current_hash
            current_hash=$(md5sum "$bin" 2>/dev/null)

            local baseline_hash
            baseline_hash=$(grep " ${bin}$" "$WATCHDOG_BINS" 2>/dev/null | awk '{print $1}')

            if [[ -n "$baseline_hash" ]]; then
                local new_hash
                new_hash=$(echo "$current_hash" | awk '{print $1}')
                if [[ "$new_hash" != "$baseline_hash" ]]; then
                    changes="${changes}  ${bin}: hash changed\n"
                    changed=1
                fi
            fi
        fi
    done

    if [[ "$changed" -eq 1 ]]; then
        # Check if this is a legitimate apt upgrade
        local recent_dpkg
        recent_dpkg=$(grep "status installed\|status upgraded" /var/log/dpkg.log 2>/dev/null | tail -5)

        if [[ -n "$recent_dpkg" ]]; then
            # Likely a system update — update baseline silently
            notify_warn "Critical binaries changed (likely system update). Updating baseline."
            create_baseline
        else
            scream_alert "BINARY TAMPERING DETECTED" \
                "Critical binaries modified outside of package manager:\n${changes}"
        fi
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: New outbound connections to unknown IPs
# ═══════════════════════════════════════════════════════════════════════════

check_outbound_connections() {
    local current_ips
    current_ips=$(ss -tnp 2>/dev/null | grep ESTAB | awk '{print $5}' | cut -d: -f1 | sort -u)

    local known_ips
    known_ips=$(cat "${SENTRY_BASELINE}/known_ips" 2>/dev/null)

    if [[ -z "$known_ips" ]]; then
        # First run — populate baseline
        echo "$current_ips" > "${SENTRY_BASELINE}/known_ips"
        return
    fi

    local new_ips
    new_ips=$(comm -13 <(echo "$known_ips" | sort) <(echo "$current_ips" | sort))

    if [[ -n "$new_ips" ]]; then
        # Filter out common safe destinations
        local suspicious
        suspicious=$(echo "$new_ips" | grep -vE "^(127\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)" | grep -vE "^$" || true)

        if [[ -n "$suspicious" ]]; then
            # Get process info for each new IP
            local details=""
            while IFS= read -r ip; do
                local proc_info
                proc_info=$(ss -tnp 2>/dev/null | grep "$ip" | head -3)
                details="${details}  ${ip}: ${proc_info}\n"
            done <<< "$suspicious"

            notify_alert "NEW OUTBOUND CONNECTION" \
                "New external connection(s):\n${details}"
        fi

        # Update known IPs (accumulative)
        sort -u <(echo "$known_ips") <(echo "$current_ips") > "${SENTRY_BASELINE}/known_ips"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: USB device insertion
# ═══════════════════════════════════════════════════════════════════════════

check_usb_devices() {
    local current_usb
    current_usb=$(lsusb 2>/dev/null | md5sum | awk '{print $1}')

    local baseline_usb
    baseline_usb=$(cat "${SENTRY_BASELINE}/usb_devices" 2>/dev/null | awk '{print $1}')

    if [[ -n "$baseline_usb" && "$current_usb" != "$baseline_usb" ]]; then
        local new_devices
        new_devices=$(comm -13 <(lsusb 2>/dev/null | sort) <(cat "${SENTRY_BASELINE}/usb_devices" 2>/dev/null | sort))

        if [[ -n "$new_devices" ]]; then
            scream_alert "USB DEVICE INSERTED" \
                "New USB device detected:\n${new_devices}"
        fi
    fi

    # Update baseline
    lsusb 2>/dev/null > "${SENTRY_BASELINE}/usb_devices"
}

# ═══════════════════════════════════════════════════════════════════════════
# WATCHDOG MAIN LOOP
# ═══════════════════════════════════════════════════════════════════════════

watchdog_loop() {
    # Initialize
    if [[ ! -d "$SENTRY_BASELINE" ]]; then
        log "No baseline found. Creating initial baseline..."
        create_baseline
    fi

    log "══════════════════════════════════════════════════════════════"
    log "  SENTRY WATCHDOG ACTIVE"
    log "  Polling interval: ${WATCHDOG_INTERVAL}s"
    log "  Press Ctrl+C to stop"
    log "══════════════════════════════════════════════════════════════"
    echo ""

    notify_info "Watchdog started — monitoring active"

    local cycle=0

    while true; do
        # Core checks (every cycle)
        check_hardened_services
        check_kernel_modules
        check_iptables

        # Medium-frequency checks (every 2 cycles)
        if (( cycle % 2 == 0 )); then
            check_suspicious_processes
            check_new_ports
        fi

        # Lower-frequency checks (every 6 cycles = ~30s)
        if (( cycle % 6 == 0 )); then
            check_binary_integrity
            check_outbound_connections
            check_usb_devices
        fi

        # Re-apply hardening periodically (every 720 cycles = ~1 hour)
        if (( cycle % 720 == 0 && cycle > 0 )); then
            notify_info "Periodic hardening re-check..."
            source "${SENTRY_LIB}/hardening.sh"
            apply_all_hardening
            create_baseline
            cycle=0
        fi

        sleep "$WATCHDOG_INTERVAL"
        (( cycle++ )) || true
    done
}
