#!/bin/bash
# SENTRY — Real-Time Watchdog Library v2.0
# Monitors: suspicious PIDs, new binds, service tampering,
#           kernel modules, iptables, binary integrity,
#           APT and systemd configuration, USB devices, outbound connections
#
# Throttling: prevents DoS from rapid trigger loops

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

SUSPICIOUS_PATHS=(
    "/tmp" "/dev/shm" "/var/tmp" "/run/shm" "/var/run" "/boot"
)

HARDENED_SERVICES=(
    "bluetooth" "avahi-daemon" "avahi-daemon.socket"
    "cups-browsed" "cups.service" "cups.socket"
    "smbd" "nmbd" "samba" "wsdd" "wsdd2"
    "nfs-server" "rpcbind.service" "rpcbind.socket"
    "hostapd" "ipp-usb" "udisks2"
)

BLACKLISTED_MODULES=(
    "bluetooth" "btusb" "bnep" "rfcomm" "hidp" "usb_storage"
    "nfc" "pn533" "nci"
    "algif_aead" "esp4" "esp6" "espintcp" "rxrpc" "ip_vs" "nfsd"
)

# Throttling: max alerts per trigger type per minute
# Prevents CPU exhaustion from rapid-fire loops
MAX_ALERTS_PER_MINUTE=10
ALERT_COOLDOWN_SECONDS=60

# Polling interval
WATCHDOG_INTERVAL=5

# State files
WATCHDOG_PIDS="${SENTRY_BASELINE}/known_pids"
WATCHDOG_PORTS="${SENTRY_BASELINE}/known_ports"
WATCHDOG_MODULES="${SENTRY_BASELINE}/known_modules"
WATCHDOG_READY="${SENTRY_BASELINE}/monitoring-initialized"

# ═══════════════════════════════════════════════════════════════════════════
# THROTTLING — Prevent alert/DoS loops
# ══════════════════════════════════════════════════════════════════════════=

declare -A ALERT_TIMESTAMPS

throttled_alert() {
    local alert_type="$1"
    local message="$2"
    local now
    now=$(date +%s)

    # Count this alert type and discard expired entries.
    local count=0 sequence=0 key
    for key in "${!ALERT_TIMESTAMPS[@]}"; do
        if (( now - ALERT_TIMESTAMPS[$key] >= ALERT_COOLDOWN_SECONDS )); then
            unset 'ALERT_TIMESTAMPS[$key]'
        elif [[ "$key" == "${alert_type}:"* ]]; then
            (( ++count ))
        fi
    done

    if (( count >= MAX_ALERTS_PER_MINUTE )); then
        return 0
    fi
    while [[ -v ALERT_TIMESTAMPS["${alert_type}:${now}:${sequence}"] ]]; do
        (( ++sequence ))
    done

    # Record and fire.
    ALERT_TIMESTAMPS["${alert_type}:${now}:${sequence}"]=$now
    scream_alert "$alert_type" "$message"
    return 0
}

# ═══════════════════════════════════════════════════════════════════════════
# BASELINE
# ═══════════════════════════════════════════════════════════════════════════

create_baseline() {
    log "Creating security baseline..."
    install -d -m 0700 "$SENTRY_BASELINE"

    ps -eo pid,comm,args 2>/dev/null > "$WATCHDOG_PIDS"
    listening_ports > "$WATCHDOG_PORTS"
    lsmod 2>/dev/null > "$WATCHDOG_MODULES"

    outbound_peers > "${SENTRY_BASELINE}/known_ips"
    systemctl list-units --type=service --all 2>/dev/null > "${SENTRY_BASELINE}/systemd_units"
    if [[ "${WATCH_USB:-yes}" == yes ]]; then usb_inventory > "${SENTRY_BASELINE}/usb_devices"; fi

    if [[ "${WATCH_APT:-yes}" == yes && -d /etc/apt ]]; then
        snapshot_integrity apt
    fi
    if [[ "${WATCH_SYSTEMD:-yes}" == yes ]]; then
        snapshot_integrity systemd
    fi

    : > "$WATCHDOG_READY"
    log "Monitoring baseline created."
}

ensure_baseline() {
    if [[ ! -f "$WATCHDOG_READY" ]]; then
        create_baseline
    fi
}

integrity_manifest() (
    set -o pipefail
    shopt -s nullglob
    local path
    case "$1" in
        apt)
            local apt_dir="${2:-/etc/apt}"
            for path in "$apt_dir/sources.list" "$apt_dir/auth.conf" \
                "$apt_dir"/sources.list.d/*.list "$apt_dir"/sources.list.d/*.sources \
                "$apt_dir"/auth.conf.d/*.conf; do
                [[ -f "$path" ]] || continue
                sha256sum -- "$path" || return 1
            done
            ;;
        systemd)
            shift
            if (( $# == 0 )); then
                set -- /etc/systemd/system /run/systemd/system /usr/lib/systemd/system
            fi
            local dirs=()
            for path in "$@"; do
                [[ -d "$path" ]] && dirs+=("$path")
            done
            (( ${#dirs[@]} > 0 )) || return 0
            find "${dirs[@]}" \( -type f -o -xtype f \) \
                \( -name '*.service' -o -path '*.service.d/*.conf' \) -print0 |
                LC_ALL=C sort -zu | xargs -0 -r sha256sum --
            ;;
        *) return 2 ;;
    esac
)

snapshot_integrity() {
    local kind="$1"
    local baseline="$SENTRY_BASELINE/${kind}_integrity"
    local temporary
    temporary=$(mktemp "$SENTRY_BASELINE/.${kind}.XXXXXX") || return 1
    if integrity_manifest "$@" > "$temporary"; then
        mv -f -- "$temporary" "$baseline"
    else
        rm -f -- "$temporary"
        return 1
    fi
}

check_integrity() {
    local kind="$1"
    local baseline="$SENTRY_BASELINE/${kind}_integrity"
    local current
    if [[ ! -f "$baseline" ]]; then
        if snapshot_integrity "$@"; then
            log "Initialized ${kind} integrity baseline from current files."
        else
            throttled_alert "INTEGRITY CHECK FAILED" "Could not record ${kind} files."
        fi
        return 0
    fi
    if ! current=$(integrity_manifest "$@"); then
        throttled_alert "INTEGRITY CHECK FAILED" "Could not read all ${kind} files."
        return 0
    fi
    if [[ "$current" != "$(cat -- "$baseline")" ]]; then
        throttled_alert "${kind^^} CONFIGURATION CHANGED" \
            "Files were added, removed or modified since the approved baseline."
    fi
}

# ═══════════════════════════════════════════════════════════════════════════

# CHECK: Suspicious process execution
# ═══════════════════════════════════════════════════════════════════════════

check_suspicious_processes() {
    for pid_dir in /proc/[0-9]*; do
        local pid
        pid=$(basename "$pid_dir" 2>/dev/null)
        [[ "$pid" =~ ^[0-9]+$ ]] || continue

        local exe
        exe=$(readlink "$pid_dir/exe" 2>/dev/null) || continue

        for path in "${SUSPICIOUS_PATHS[@]}"; do
            if [[ "$exe" == "$path/"* ]]; then
                local comm
                comm=$(ps -p "$pid" -o comm= 2>/dev/null || echo "unknown")

                case "$comm" in
                    bash|sh|zsh|python*|perl|node|systemd|sshd|cron|cat|grep|awk|sed) continue ;;
                esac

                throttled_alert "SUSPICIOUS PROCESS" \
                    "PID=${pid} COMM=${comm} EXE=${exe}"
            fi
        done
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Hardened services
# ═══════════════════════════════════════════════════════════════════════════

check_hardened_services() {
    local svc
    for svc in "${HARDENED_SERVICES[@]}"; do
        if sentry_service_allowed "$svc"; then continue; fi
        case "$svc" in
            bluetooth) [[ "$(bluetooth_policy)" == block ]] || continue ;;
            hostapd) [[ "${HARDEN_HOSTAPD:-yes}" == yes ]] || continue ;;
            udisks2) [[ "${HARDEN_USB:-yes}" == yes ]] || continue ;;
            ipp-usb) [[ "${HARDEN_USB:-yes}" == yes || "${HARDEN_DISCOVERY:-yes}" == yes ]] || continue ;;
            *) [[ "${HARDEN_DISCOVERY:-yes}" == yes ]] || continue ;;
        esac
        local status
        status=$(timeout 4 systemctl show --property=ActiveState --value "$svc" 2>/dev/null) || continue

        if [[ "$status" == "active" || "$status" == "activating" ]]; then
            throttled_alert "HARDENED SERVICE ACTIVE" \
                "Service '${svc}' is ${status}! Stopping..."

            timeout 4 systemctl stop "$svc" 2>/dev/null || true
            timeout 4 systemctl mask "$svc" 2>/dev/null || true
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: New listening ports
# ═══════════════════════════════════════════════════════════════════════════

listening_ports() {
    ss -H -tulnp | LC_ALL=C sort -u
}

check_new_ports() {
    local current new_ports
    current=$(listening_ports) || return 1
    new_ports=$(LC_ALL=C comm -13 "$WATCHDOG_PORTS" <(printf '%s\n' "$current" | sed '/^$/d')) || return 1
    if [[ -n "$new_ports" ]]; then
        throttled_alert "NEW LISTENING PORT" "$new_ports"
    fi
    printf '%s\n' "$current" | sed '/^$/d' > "$WATCHDOG_PORTS"
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Blacklisted kernel modules
# ═══════════════════════════════════════════════════════════════════════════

check_kernel_modules() {
    local mod
    for mod in "${BLACKLISTED_MODULES[@]}"; do
        case "$mod" in
            usb_storage) [[ "${HARDEN_USB:-yes}" == yes ]] || continue ;;
            nfc|pn533|nci) [[ "${HARDEN_NFC:-yes}" == yes ]] || continue ;;
            algif_aead|esp4|esp6|espintcp|rxrpc|ip_vs|nfsd) [[ "${HARDEN_CVE_MODULES:-no}" == yes ]] || continue ;;
            *) [[ "$(bluetooth_policy)" == block ]] || continue ;;
        esac
        if [[ -d "/sys/module/$mod" ]]; then
            throttled_alert "BLACKLISTED KERNEL MODULE" \
                "Module '${mod}' loaded! Removing..."
            rmmod "$mod" 2>/dev/null || true
        fi
    done
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: IPTables integrity
# ═══════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Binary integrity
# ═══════════════════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: Outbound connections
# ═══════════════════════════════════════════════════════════════════════════

outbound_peers() {
    ss -H -tnp | awk '$1 == "ESTAB" {print $5}' |
        python3 -c '
import ipaddress
import sys

peers = set()
for endpoint in sys.stdin:
    host = endpoint.strip().rsplit(":", 1)[0].strip("[]").split("%", 1)[0]
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        continue
    if address.is_global:
        peers.add(str(address))
print("\n".join(sorted(peers)), end="\n" if peers else "")
'
}

check_outbound_connections() {
    local baseline="${SENTRY_BASELINE}/known_ips"
    local current new_ips
    current=$(outbound_peers) || return 1
    new_ips=$(LC_ALL=C comm -13 "$baseline" <(printf '%s\n' "$current" | sed '/^$/d')) || return 1
    if [[ -n "$new_ips" ]]; then
        throttled_alert "NEW OUTBOUND CONNECTION" "$new_ips"
        LC_ALL=C sort -u "$baseline" <(printf '%s\n' "$current") > "$baseline.next" &&
            mv -Tf -- "$baseline.next" "$baseline"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# CHECK: USB devices
# ═══════════════════════════════════════════════════════════════════════════

usb_inventory() {
    if compgen -G '/sys/bus/usb/devices/*' >/dev/null; then
        lsusb | LC_ALL=C sort -u
    fi
}

check_usb_devices() {
    local baseline="${SENTRY_BASELINE}/usb_devices"
    local current devices
    current=$(usb_inventory) || return 1
    if [[ ! -f "$baseline" ]]; then : > "$baseline"; fi
    devices=$(LC_ALL=C comm -13 "$baseline" <(printf '%s\n' "$current" | sed '/^$/d')) || return 1
    if [[ -n "$devices" ]]; then throttled_alert "USB DEVICE INSERTED" "$devices"; fi
    printf '%s\n' "$current" | sed '/^$/d' > "$baseline"
}

# ═══════════════════════════════════════════════════════════════════════════
# WATCHDOG MAIN LOOP
# ═══════════════════════════════════════════════════════════════════════════

watchdog_core_checks() {
    if [[ "${WATCH_SERVICES:-yes}" == yes ]]; then check_hardened_services || true; fi
    if [[ "${WATCH_MODULES:-yes}" == yes ]]; then check_kernel_modules || true; fi
    if [[ "$(bluetooth_policy)" == private ]]; then bluetooth_keep_private quiet; fi
    if [[ "${WATCH_APT:-yes}" == yes ]]; then
        if [[ -d /etc/apt ]]; then
            check_integrity apt || true
        fi
        check_package_transaction || true
    fi
    if [[ "${WATCH_SYSTEMD:-yes}" == yes ]]; then check_integrity systemd || true; fi
}

check_package_transaction() {
    local processes previous=""
    processes=$(pgrep -x 'apt|apt-get|dpkg|unattended-upgr|pacman|dnf|dnf5|yum|zypper|apk|xbps-install' || true)
    if [[ -f "$SENTRY_BASELINE/pkg_active_pids" ]]; then
        previous=$(<"$SENTRY_BASELINE/pkg_active_pids")
    fi
    if [[ "$processes" != "$previous" ]]; then
        printf '%s\n' "$processes" > "$SENTRY_BASELINE/pkg_active_pids"
        if [[ -n "$processes" ]]; then
            notify_info "Package manager activity detected (PIDs: $(printf '%s' "$processes" | paste -sd ',' -))."
        fi
    fi
}

watchdog_medium_checks() {
    if [[ "${WATCH_PROCESSES:-yes}" == yes ]]; then check_suspicious_processes || true; fi
    if [[ "${WATCH_PORTS:-yes}" == yes ]]; then check_new_ports || true; fi
}

watchdog_slow_checks() {
    if [[ "${WATCH_BINS:-yes}" == yes ]]; then check_protected_files watch || true; fi
    if [[ "${WATCH_DNS:-yes}" == yes ]]; then dns_check_integrity || true; fi
    if [[ "${WATCH_OUTBOUND:-yes}" == yes ]]; then check_outbound_connections || true; fi
    if [[ "${WATCH_USB:-yes}" == yes ]]; then check_usb_devices || true; fi
}

watchdog_schedule() {
    local period="$1" check="$2" uptime next now
    read -r uptime _ < /proc/uptime
    next=${uptime%.*}
    while true; do
        "$check" || true
        read -r uptime _ < /proc/uptime
        now=${uptime%.*}
        (( next += period ))
        if (( next <= now )); then
            (( next += ((now - next) / period + 1) * period ))
        fi
        sleep "$(( next - now ))"
    done
}

watchdog_loop() {
    if ! [[ "$WATCHDOG_INTERVAL" =~ ^[1-9][0-9]{0,2}$ &&
          "$MAX_ALERTS_PER_MINUTE" =~ ^[1-9][0-9]{0,2}$ ]]; then
        warn "Watchdog interval and alert limit must be positive integers."
        return 1
    fi
    install -d -m 0700 "$SENTRY_BASELINE"
    local watch_lock
    exec {watch_lock}>"$SENTRY_BASELINE/watch.lock"
    if ! flock -n "$watch_lock"; then
        warn "A Sentry watchdog is already running."
        return 1
    fi
    ensure_baseline

    notify_info "Watchdog active. Intervals: ${WATCHDOG_INTERVAL}s, $((WATCHDOG_INTERVAL * 2))s and $((WATCHDOG_INTERVAL * 6))s."
    local -a workers=()
    watchdog_schedule "$WATCHDOG_INTERVAL" firewall_enforce & workers+=("$!")
    watchdog_schedule "$WATCHDOG_INTERVAL" watchdog_core_checks & workers+=("$!")
    watchdog_schedule "$((WATCHDOG_INTERVAL * 2))" watchdog_medium_checks & workers+=("$!")
    watchdog_schedule "$((WATCHDOG_INTERVAL * 6))" watchdog_slow_checks & workers+=("$!")
    if [[ "${WATCH_BINS:-yes}" == yes ]]; then
        (check_protected_manifest startup boot "$SENTRY_BOOT_MANIFEST" || true) &
    fi
    trap 'kill "${workers[@]}" 2>/dev/null || true; wait || true; exit 0' INT TERM
    wait -n "${workers[@]}" || true
    kill "${workers[@]}" 2>/dev/null || true
    wait || true
    err "A watchdog worker stopped unexpectedly."
    return 1
}
