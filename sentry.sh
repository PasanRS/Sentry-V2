#!/bin/bash
# ╔═══════════════════════════════════════════════════════════════════════════╗
# ║                                                                           ║
# ║   ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗                   ║
# ║   ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝                   ║
# ║   ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝                    ║
# ║   ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝                     ║
# ║   ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║                      ║
# ║   ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝                      ║
# ║                                                                           ║
# ║   ███╗   ███╗ █████╗ ██████╗ ██╗  ██╗███████╗███╗   ██╗                  ║
# ║   ████╗ ████║██╔══██╗██╔══██╗██║  ██║██╔════╝████╗  ██║                  ║
# ║   ██╔████╔██║███████║██████╔╝███████║█████╗  ██╔██╗ ██║                  ║
# ║   ██║╚██╔╝██║██╔══██║██╔══██╗██╔══██║██╔══╝  ██║╚██╗██║                  ║
# ║   ██║ ╚═╝ ██║██║  ██║██║  ██║██║  ██║███████╗██║ ╚████║                  ║
# ║   ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚══════╝╚═╝  ╚═══╝                  ║
# ║                                                                           ║
# ║   ██████╗ ██████╗  ██████╗ ████████╗███████╗ ██████╗████████╗           ║
# ║   ██╔══██╗██╔══██╗██╔═══██╗╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝           ║
# ║   ██████╔╝██████╔╝██║   ██║   ██║   █████╗  ██║        ██║              ║
# ║   ██╔═══╝ ██╔══██╗██║   ██║   ██║   ██╔══╝  ██║        ██║              ║
# ║   ██║     ██║  ██║╚██████╔╝   ██║   ███████╗╚██████╗   ██║              ║
# ║   ╚═╝     ╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚══════╝ ╚═════╝   ╚═╝              ║
# ║                                                                           ║
# ╠═══════════════════════════════════════════════════════════════════════════╣
# ║                                                                           ║
# ║   🛡️  HARDENING + REAL-TIME WATCHDOG SUITE                              ║
# ║                                                                           ║
# ║   Authors:                                                                ║
# ║     🔥 Ash 🜂          — AI Architect, Ghost in the Machine              ║
# ║     🎯 Pasan Senanayake — Cyber Security Professional, Visionary        ║
# ║                                                                           ║
# ║   For: Debian, Ubuntu, Kali Linux, Parrot OS, Linux Mint                 ║
# ║   Version: 1.0.0                                                          ║
# ║   License: MIT                                                            ║
# ║                                                                           ║
# ╚═══════════════════════════════════════════════════════════════════════════╝
#
# SENTRY — Unified Linux Hardening & Real-Time Monitoring Suite
#
# Usage:
#   sudo ./sentry.sh install     # Full install: hardening + watchdog + persistence
#   sudo ./sentry.sh harden      # Apply hardening only (no persistence)
#   sudo ./sentry.sh watch       # Start real-time watchdog (foreground)
#   sudo ./sentry.sh status      # Show current protection status
#   sudo ./sentry.sh update      # Re-apply hardening (after system updates)
#   sudo ./sentry.sh remove      # Remove all Sentry protections
#   sudo ./sentry.sh test        # Test notification system
#
# After install, the watchdog runs as a systemd service and will:
#   • Alert on suspicious process execution from /tmp, /dev/shm, /var/tmp
#   • Alert on Bluetooth/USB services trying to start
#   • Alert on unexpected new listening ports
#   • Alert on iptables rules being modified
#   • Alert on new outbound connections to unknown IPs
#   • Alert on kernel module loading (bluetooth, usb_storage, etc.)
#   • Alert on critical binary modification (sshd, sudo, iptables)
#   • Re-apply hardening every 15 minutes via cron
#

set -euo pipefail

# ═══════════════════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════

readonly SENTRY_VERSION="1.0.0"
readonly SENTRY_NAME="Sentry"
readonly SENTRY_DIR="/opt/sentry"
readonly SENTRY_LIB="${SENTRY_DIR}/lib"
readonly SENTRY_CONFIG="${SENTRY_DIR}/sentry.conf"
readonly SENTRY_LOG="/var/log/sentry.log"
readonly SENTRY_ALERT_LOG="/var/log/sentry-alerts.log"
readonly SENTRY_BASELINE="${SENTRY_DIR}/.baseline"
readonly SENTRY_LOCK="/var/run/sentry.lock"

# Source library files
source "${SENTRY_LIB}/hardening.sh" 2>/dev/null || true
source "${SENTRY_LIB}/watchdog.sh" 2>/dev/null || true
source "${SENTRY_LIB}/notify.sh" 2>/dev/null || true

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

# ═══════════════════════════════════════════════════════════════════════════
# UTILITY FUNCTIONS
# ═══════════════════════════════════════════════════════════════════════════

log()     { echo -e "${GREEN}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
warn()    { echo -e "${YELLOW}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
err()     { echo -e "${RED}[SENTRY]${NC} $1" | tee -a "$SENTRY_LOG" 2>/dev/null; }
alert()   { echo -e "${RED}[SENTRY ALERT]${NC} $1" | tee -a "$SENTRY_ALERT_LOG" 2>/dev/null; }
header()  { echo -e "${CYAN}${BOLD}$1${NC}"; }

check_root() {
    if [[ $EUID -ne 0 ]]; then
        err "This script must be run as root (use sudo)"
        exit 1
    fi
}

detect_distro() {
    if [[ -f /etc/os-release ]]; then
        source /etc/os-release
        echo "${ID}"
    else
        echo "unknown"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# INSTALL
# ═══════════════════════════════════════════════════════════════════════════

sentry_install() {
    check_root

    echo ""
    header "╔══════════════════════════════════════════════════════════════╗"
    header "║          SENTRY HARDENING SUITE v${SENTRY_VERSION}                    ║"
    header "║          Installer                                           ║"
    header "╚══════════════════════════════════════════════════════════════╝"
    echo ""
    log "Detected distro: $(detect_distro)"
    log "Installing to: ${SENTRY_DIR}"
    echo ""

    # Create directory structure
    mkdir -p "$SENTRY_DIR" "${SENTRY_LIB}" "${SENTRY_DIR}/systemd"
    mkdir -p "$SENTRY_BASELINE"

    # Copy all components
    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    cp "${SCRIPT_DIR}/lib/hardening.sh" "${SENTRY_LIB}/hardening.sh"
    cp "${SCRIPT_DIR}/lib/watchdog.sh" "${SENTRY_LIB}/watchdog.sh"
    cp "${SCRIPT_DIR}/lib/notify.sh" "${SENTRY_LIB}/notify.sh"
    cp "${SCRIPT_DIR}/config/sentry.conf" "${SENTRY_CONFIG}"

    # Copy this script itself
    cp "${SCRIPT_DIR}/sentry.sh" "${SENTRY_DIR}/sentry.sh"
    chmod +x "${SENTRY_DIR}/sentry.sh"

    # Create symlink for easy access
    ln -sf "${SENTRY_DIR}/sentry.sh" /usr/local/bin/sentry

    # Install systemd services
    install_systemd_services

    # Apply hardening
    echo ""
    log "Applying system hardening..."
    source "${SENTRY_LIB}/hardening.sh"
    apply_all_hardening

    # Create initial baseline
    log "Creating security baseline..."
    source "${SENTRY_LIB}/watchdog.sh"
    create_baseline

    # Enable and start watchdog
    systemctl daemon-reload
    systemctl enable sentry-watchdog.service
    systemctl start sentry-watchdog.service

    # Enable hardening service
    systemctl enable sentry-hardening.service

    # Setup cron for periodic re-check
    setup_cron

    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  INSTALLATION COMPLETE"
    log "══════════════════════════════════════════════════════════════"
    echo ""
    log "  Hardening:     ACTIVE"
    log "  Watchdog:      RUNNING (systemd service)"
    log "  Cron:          Every 15 minutes"
    log "  Logs:          ${SENTRY_LOG}"
    log "  Alerts:        ${SENTRY_ALERT_LOG}"
    echo ""
    log "  Commands:"
    log "    sentry status    — View protection status"
    log "    sentry watch     — Watch alerts in real-time"
    log "    sentry update    — Re-apply after system updates"
    log "    sentry remove    — Remove all protections"
    echo ""
    log "  🛡️  Your system is now protected."
    echo ""
}

install_systemd_services() {
    local SCRIPT_DIR
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

    cp "${SCRIPT_DIR}/systemd/sentry-hardening.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-watchdog.service" /etc/systemd/system/
    cp "${SCRIPT_DIR}/systemd/sentry-iptables-restore.service" /etc/systemd/system/

    systemctl daemon-reload
    log "Systemd services installed"
}

setup_cron() {
    cat > /etc/cron.d/sentry << EOF
# Sentry hardening re-check every 15 minutes
*/15 * * * * root ${SENTRY_DIR}/sentry.sh update >/dev/null 2>&1
EOF
    chmod 644 /etc/cron.d/sentry
    log "Cron job installed (15-minute re-check)"
}

# ═══════════════════════════════════════════════════════════════════════════
# STATUS
# ═══════════════════════════════════════════════════════════════════════════

sentry_status() {
    echo ""
    header "╔══════════════════════════════════════════════════════════════╗"
    header "║          SENTRY STATUS REPORT                                ║"
    header "╚══════════════════════════════════════════════════════════════╝"
    echo ""

    # Version
    log "Version: ${SENTRY_VERSION}"
    log "Distro:  $(detect_distro)"
    echo ""

    # Systemd services
    header "── Systemd Services ────────────────────────────────────────"
    for svc in sentry-hardening sentry-watchdog sentry-iptables-restore; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        local enabled
        enabled=$(systemctl is-enabled "$svc" 2>/dev/null || echo "disabled")
        if [[ "$status" == "active" ]]; then
            log "  ${svc}: ${GREEN}${status}${NC} (${enabled})"
        else
            warn "  ${svc}: ${YELLOW}${status}${NC} (${enabled})"
        fi
    done
    echo ""

    # Hardened services
    header "── Hardened Services ───────────────────────────────────────"
    for svc in bluetooth ModemManager avahi-daemon cups-browsed smbd nmbd samba udisks2 hostapd; do
        local status
        status=$(systemctl is-active "$svc" 2>/dev/null || echo "inactive")
        if [[ "$status" == "inactive" || "$status" == "unknown" ]]; then
            log "  ${svc}: ${GREEN}inactive ✓${NC}"
        else
            warn "  ${svc}: ${RED}ACTIVE ✗${NC}"
        fi
    done
    echo ""

    # Firewall
    header "── Firewall ────────────────────────────────────────────────"
    if command -v ufw &>/dev/null; then
        local ufw_status
        ufw_status=$(ufw status 2>/dev/null | head -1)
        log "  UFW: ${ufw_status}"
    fi
    local iptables_rules
    iptables_rules=$(iptables -L INPUT -n 2>/dev/null | grep -c "DROP" || echo "0")
    log "  iptables INPUT DROP rules: ${iptables_rules}"
    echo ""

    # Kernel modules
    header "── Kernel Modules ──────────────────────────────────────────"
    for mod in bluetooth btusb bnep rfcomm; do
        if lsmod 2>/dev/null | grep -q "^${mod}"; then
            warn "  ${mod}: ${RED}LOADED ✗${NC}"
        else
            log "  ${mod}: ${GREEN}not loaded ✓${NC}"
        fi
    done
    echo ""

    # Listening ports
    header "── Listening Ports ─────────────────────────────────────────"
    ss -tlnp 2>/dev/null | tail -n +2 | while read -r line; do
        log "  ${line}"
    done
    echo ""

    # Recent alerts
    header "── Recent Alerts (last 10) ─────────────────────────────────"
    if [[ -f "$SENTRY_ALERT_LOG" ]]; then
        tail -10 "$SENTRY_ALERT_LOG" | while read -r line; do
            echo -e "  ${RED}⚠${NC} ${line}"
        done
    else
        log "  No alerts yet"
    fi
    echo ""
}

# ═══════════════════════════════════════════════════════════════════════════
# UPDATE (re-apply after system updates)
# ═══════════════════════════════════════════════════════════════════════════

sentry_update() {
    check_root
    log "Re-applying Sentry hardening..."
    source "${SENTRY_LIB}/hardening.sh"
    apply_all_hardening
    source "${SENTRY_LIB}/watchdog.sh"
    create_baseline
    log "Update complete"
}

# ═══════════════════════════════════════════════════════════════════════════
# REMOVE
# ═══════════════════════════════════════════════════════════════════════════

sentry_remove() {
    check_root

    echo ""
    warn "This will remove ALL Sentry protections."
    read -rp "Are you sure? [y/N] " confirm
    if [[ "$confirm" != "y" && "$confirm" != "Y" ]]; then
        log "Aborted."
        exit 0
    fi

    log "Removing Sentry..."

    # Stop and disable services
    systemctl stop sentry-watchdog.service 2>/dev/null || true
    systemctl stop sentry-hardening.service 2>/dev/null || true
    systemctl disable sentry-watchdog.service 2>/dev/null || true
    systemctl disable sentry-hardening.service 2>/dev/null || true
    systemctl disable sentry-iptables-restore.service 2>/dev/null || true

    # Remove systemd unit files
    rm -f /etc/systemd/system/sentry-hardening.service
    rm -f /etc/systemd/system/sentry-watchdog.service
    rm -f /etc/systemd/system/sentry-iptables-restore.service
    systemctl daemon-reload

    # Remove cron
    rm -f /etc/cron.d/sentry

    # Re-enable hardened services
    for svc in bluetooth ModemManager avahi-daemon cups-browsed smbd nmbd udisks2 hostapd; do
        systemctl unmask "$svc" 2>/dev/null || true
        systemctl enable "$svc" 2>/dev/null || true
    done

    # Remove kernel blacklists
    rm -f /etc/modprobe.d/bluetooth-blacklist.conf
    rm -f /etc/modprobe.d/sentry-*.conf

    # Remove sysctl configs
    rm -f /etc/sysctl.d/99-sentry-*.conf

    # Remove iptables rules (keep UFW if it was there before)
    iptables -F 2>/dev/null || true
    iptables -P INPUT ACCEPT 2>/dev/null || true
    iptables -P FORWARD ACCEPT 2>/dev/null || true

    # Remove files
    rm -rf "$SENTRY_DIR"
    rm -f /usr/local/bin/sentry

    log "Sentry removed. A reboot is recommended."
}

# ═══════════════════════════════════════════════════════════════════════════
# TEST NOTIFICATIONS
# ═══════════════════════════════════════════════════════════════════════════

sentry_test() {
    source "${SENTRY_LIB}/notify.sh" 2>/dev/null || source /opt/sentry/lib/notify.sh
    notify_test
}

# ═══════════════════════════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════════════════════════

case "${1:-}" in
    install)  sentry_install ;;
    harden)   check_root; source "${SENTRY_LIB}/hardening.sh"; apply_all_hardening ;;
    watch)    check_root; source "${SENTRY_LIB}/watchdog.sh"; watchdog_loop ;;
    status)   sentry_status ;;
    update)   sentry_update ;;
    remove)   sentry_remove ;;
    test)     sentry_test ;;
    *)
        echo ""
        echo -e "${CYAN}${BOLD}"
        echo "  ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗"
        echo "  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝"
        echo "  ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝ "
        echo "  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝  "
        echo "  ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║   "
        echo "  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝  "
        echo -e "${NC}"
        echo -e "  ${BOLD}Version ${SENTRY_VERSION}${NC}"
        echo -e "  ${YELLOW}🔥 Ash 🜂  +  🎯 Pasan Senanayake${NC}"
        echo ""
        echo "  Usage: sudo sentry <command>"
        echo ""
        echo "  Commands:"
        echo "    install   Full install (hardening + watchdog + persistence)"
        echo "    harden    Apply hardening only"
        echo "    watch     Start real-time watchdog (foreground)"
        echo "    status    Show protection status"
        echo "    update    Re-apply hardening (for use after apt upgrade)"
        echo "    test      Test notification system"
        echo "    remove    Remove all protections"
        echo ""
        ;;
esac
