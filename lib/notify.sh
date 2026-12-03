#!/bin/bash
# SENTRY — Notification Library
# Lightweight alerting: terminal, desktop, log file
# No external dependencies required

# ═══════════════════════════════════════════════════════════════════════════
# CORE NOTIFY
# ═══════════════════════════════════════════════════════════════════════════

notify() {
    local level="$1"   # INFO, WARN, ALERT, CRITICAL
    local message="$2"
    local timestamp
    timestamp=$(date '+%Y-%m-%d %H:%M:%S')

    local alert_line="[${timestamp}] [${level}] ${message}"

    # Always log
    echo "$alert_line" >> "$SENTRY_ALERT_LOG" 2>/dev/null || true

    # Terminal colors
    local color
    case "$level" in
        INFO)     color="\033[0;36m" ;;  # Cyan
        WARN)     color="\033[1;33m" ;;  # Yellow
        ALERT)    color="\033[0;31m" ;;  # Red
        CRITICAL) color="\033[1;31m" ;;  # Bold Red
        *)        color="\033[0m"    ;;
    esac

    # Print to stderr (so it shows even when stdout is redirected)
    echo -e "${color}[SENTRY ${level}]${NC} ${message}" >&2

    # Wall message for all logged-in users (except for INFO level)
    if [[ "${NOTIFY_WALL:-yes}" == yes && "$level" != "INFO" ]]; then
        echo "🛡️ SENTRY ${level}: ${message}" | timeout 3 wall -n 2>/dev/null || true
    fi

    if [[ "${NOTIFY_DESKTOP:-yes}" == yes ]]; then
        if [[ "$level" == INFO ]]; then
            notify_desktop normal "$level" "$message"
        else
            notify_desktop critical "$level" "$message"
        fi
    fi

    # Write to systemd journal
    local prio="warning"
    [[ "$level" == "CRITICAL" ]] && prio="crit"
    [[ "$level" == "INFO" ]] && prio="info"
    if [[ "${NOTIFY_JOURNAL:-yes}" == yes ]]; then
        logger -t "sentry" -p "daemon.${prio}" -- "$message" 2>/dev/null || true
    fi
}

notify_desktop() {
    command -v notify-send >/dev/null || return 0
    local urgency="$1" level="$2" message="$3" session uid name kind active
    local runtime
    if [[ -n "${DBUS_SESSION_BUS_ADDRESS:-}" ]]; then
        if timeout 3 notify-send -u "$urgency" -t 10000 "Sentry $level" "$message" 2>/dev/null; then return 0; fi
    fi
    local -A notified=()
    while read -r session uid name _; do
        [[ "$uid" =~ ^[0-9]+$ && "$uid" != 0 && ! -v notified[$uid] ]] || continue
        kind=$(loginctl show-session "$session" --property=Type --value 2>/dev/null) || continue
        active=$(loginctl show-session "$session" --property=Active --value 2>/dev/null) || continue
        [[ "$active" == yes && ( "$kind" == x11 || "$kind" == wayland ) ]] || continue
        runtime="/run/user/$uid"
        [[ -S "$runtime/bus" ]] || continue
        notified[$uid]=1
        timeout 3 runuser -u "$name" -- env XDG_RUNTIME_DIR="$runtime" \
            DBUS_SESSION_BUS_ADDRESS="unix:path=$runtime/bus" \
            notify-send -u "$urgency" -t 10000 "Sentry $level" "$message" 2>/dev/null || true
    done < <(loginctl list-sessions --no-legend 2>/dev/null)
}

# Convenience wrappers
notify_info()     { notify "INFO" "$1"; }
notify_warn()     { notify "WARN" "$1"; }
notify_alert()    { notify "ALERT" "$1"; }
notify_critical() { notify "CRITICAL" "$1"; }

# ═══════════════════════════════════════════════════════════════════════════
# SCREAMING ALERT — For critical events
# ═══════════════════════════════════════════════════════════════════════════

scream_alert() {
    local title="$1"
    local detail="$2"

    echo ""
    echo -e "\033[1;31m╔══════════════════════════════════════════════════════════════╗"
    echo -e "║                    🛡️  SENTRY ALERT  🛡️                     ║"
    echo -e "╠══════════════════════════════════════════════════════════════╣"
    echo -e "║  ${title}"
    echo -e "║  ${detail}"
    echo -e "╚══════════════════════════════════════════════════════════════╝\033[0m"
    echo ""

    notify_critical "${title} — ${detail}"

    # Also try to play a bell
    echo -ne '\a' 2>/dev/null || true
}

# ═══════════════════════════════════════════════════════════════════════════
# TEST NOTIFICATIONS
# ═══════════════════════════════════════════════════════════════════════════

notify_test() {
    echo ""
    echo "Sending test notifications..."
    echo ""

    notify_info "This is an INFO notification"
    sleep 1
    notify_warn "This is a WARN notification"
    sleep 1
    notify_alert "This is an ALERT notification"
    sleep 1
    scream_alert "TEST CRITICAL ALERT" "This is what a critical alert looks like"
    sleep 1

    echo ""
    echo "Test complete. Check:"
    echo "  - This terminal (you should see colored output above)"
    echo "  - Other terminals (wall message)"
    echo "  - Desktop notification popup (if GUI available)"
    echo "  - ${SENTRY_ALERT_LOG}"
    echo "  - journalctl -t sentry"
    echo ""
}
