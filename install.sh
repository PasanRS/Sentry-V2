#!/bin/bash
# ╔═══════════════════════════════════════════════════════════════════════════╗
# ║  SENTRY V2 — Guided Interactive Installer                                ║
# ║  Detects OS/package manager, reviews DNS/Bluetooth/Proximity/USB/CVEs,   ║
# ║  writes host-local config, and invokes sentry.sh install.                ║
# ╚═══════════════════════════════════════════════════════════════════════════╝

set -euo pipefail

SCRIPT_DIR="$(dirname "$(readlink -f -- "${BASH_SOURCE[0]}")")"
CYAN='\033[0;36m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'

if [[ $EUID -ne 0 ]]; then
    echo -e "${RED}[SENTRY]${NC} Run the installer with root privileges: ${GREEN}sudo bash ./install.sh${NC}"
    exit 1
fi

# Source read-only helpers for host preflight
source "${SCRIPT_DIR}/lib/dependencies.sh"
source "${SCRIPT_DIR}/lib/bluetooth.sh"

clear 2>/dev/null || true
echo -e "${CYAN}${BOLD}"
cat << 'BANNER'
  ███████╗███████╗███╗   ██╗████████╗██████╗ ██╗   ██╗    ██╗   ██╗██████╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██╔══██╗╚██╗ ██╔╝    ██║   ██║╚════██╗
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██████╔╝ ╚████╔╝     ██║   ██║ █████╔╝
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██╔══██╗  ╚██╔╝      ╚██╗ ██╔╝██╔═══╝
  ███████║███████╗██║ ╚████║   ██║   ██║  ██║   ██║        ╚████╔╝ ███████╗
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝  ╚═╝   ╚═╝         ╚═══╝  ╚══════╝
BANNER
echo -e "${NC}${BOLD}  SENTRY V2 — Guided Interactive Installer${NC}"
echo -e "${DIM}  \"We don't just lock the door. We watch the lock.\"${NC}\n"

# 1. Host Detection Summary
echo -e "${CYAN}${BOLD}[1/6] Host Preflight${NC}"
sentry_report_host
if [[ "$(uname -s)" != Linux ]]; then
    echo -e "  ${RED}[SENTRY] Sentry requires a Linux kernel.${NC}"
    exit 1
fi
if ! command -v systemctl >/dev/null 2>&1 ||
   ! systemctl show --property=Version --value >/dev/null 2>&1; then
    echo -e "  ${RED}[SENTRY] No active systemd system manager detected (e.g., container, chroot, or non-systemd init).${NC}"
    echo -e "  ${YELLOW}Sentry's boot hardening, firewall restore, and 5s watchdog require a running systemd Linux host or VM.${NC}"
    echo -e "  ${DIM}Tip: To test preflight/firewall logic in a non-systemd container, run: bash tests/preflight.sh && sudo bash tests/firewall-namespace.sh${NC}"
    exit 1
fi
MISSING_NOW=$(sentry_missing_dependencies 2>/dev/null || true)
if [[ -n "$MISSING_NOW" ]]; then
    echo -e "  ${YELLOW}Missing required tools:${NC} ${MISSING_NOW//$'\n'/, } (will install via native package manager)"
else
    echo -e "  ${GREEN}Core tools:${NC} all present"
fi

# Check active SSH session so user doesn't lock themselves out
DEFAULT_PORTS=""
if [[ -n "${SSH_CONNECTION:-}" || -n "${SSH_CLIENT:-}" ]]; then
    echo -e "  ${YELLOW}⚠ Active SSH session detected!${NC} Recommending port 22 in ALLOWED_PORTS so you stay connected."
    DEFAULT_PORTS="22"
fi

# Check attached USB devices & Bluetooth connections
echo ""
echo -e "${CYAN}${BOLD}[2/6] Proximity & Peripheral Inventory${NC}"
BT_CONNECTED=$(bluetooth_connected_devices 2>/dev/null || true)
if [[ -n "$BT_CONNECTED" ]]; then
    echo -e "  ${GREEN}Connected Bluetooth devices (preserved in 'private' mode):${NC}"
    while IFS= read -r line; do echo "    • $line"; done <<< "$BT_CONNECTED"
else
    echo -e "  ${DIM}Connected Bluetooth devices: none${NC}"
fi
if command -v lsusb >/dev/null 2>&1; then
    USB_COUNT=$(lsusb 2>/dev/null | wc -l)
    echo -e "  ${DIM}Currently attached USB devices: ${USB_COUNT} (preserved; only newly plugged devices are gated)${NC}"
fi

# 2. Policy Prompts
echo ""
echo -e "${CYAN}${BOLD}[3/6] Configure Hardening Policy${NC}"

# Inbound firewall ports
read -r -p "  Inbound TCP ports to allow (comma-separated, empty = deny all) [${DEFAULT_PORTS:-none}]: " IN_PORTS
IN_PORTS="${IN_PORTS:-$DEFAULT_PORTS}"
if [[ "$IN_PORTS" == "none" ]]; then IN_PORTS=""; fi

# Bluetooth policy
echo ""
echo "  Bluetooth policy:"
echo "    1) private  — Keep connected devices working, disable discoverability & unsolicited pairing (recommended)"
echo "    2) block    — Full lockdown: mask bluetooth.service, rfkill block, blacklist kernel modules"
echo "    3) leave    — Do not modify Bluetooth"
read -r -p "  Choose Bluetooth policy [1/2/3, default 1]: " BT_CHOICE
case "${BT_CHOICE:-1}" in
    2) SET_HARDEN_BT="yes"; SET_BT_POLICY="block" ;;
    3) SET_HARDEN_BT="no";  SET_BT_POLICY="private" ;;
    *) SET_HARDEN_BT="yes"; SET_BT_POLICY="private" ;;
esac

# Discovery & Proximity services
echo ""
echo "  Proximity & Discovery lockdown (masks Avahi/mDNS, CUPS/cups-browsed, ipp-usb, Samba, wsdd, NFS/rpcbind, hostapd, NFC):"
echo -e "  ${DIM}(Any service can be re-enabled later with: sudo sentry service allow <unit>)${NC}"
read -r -p "  Enable full proximity & discovery lockdown? [Y/n]: " PROX_CHOICE
case "${PROX_CHOICE:-y}" in
    n|N|no|NO) SET_DISCOVERY="no"; SET_NFC="no" ;;
    *)         SET_DISCOVERY="yes"; SET_NFC="yes" ;;
esac

# CVE kernel module defense-in-depth blacklist
echo ""
echo "  High-risk optional kernel module blacklist (algif_aead, esp4, esp6, espintcp, rxrpc, ip_vs, nfsd):"
echo -e "  ${DIM}Mitigates Copy Fail / Dirty Frag / Fragnesia / NFS2ROOT if kernel is unpatched.${NC}"
echo -e "  ${YELLOW}Skip if this host uses IPsec VPNs or runs an NFS server.${NC}"
read -r -p "  Blacklist these optional kernel modules? [y/N]: " CVE_MOD_CHOICE
case "${CVE_MOD_CHOICE:-n}" in
    y|Y|yes|YES) SET_CVE_MODS="yes" ;;
    *)           SET_CVE_MODS="no" ;;
esac

# Optional open-source tools
echo ""
echo -e "${CYAN}${BOLD}[4/6] Optional Tools${NC}"
read -r -p "  Also install UFW utility? (Sentry enforces nftables atomically; pause watchdog before editing) [y/N]: " UFW_CHOICE
case "${UFW_CHOICE:-n}" in
    y|Y|yes|YES) SET_UFW="yes" ;;
    *)           SET_UFW="no" ;;
esac

read -r -p "  Also install USBGuard tool? (review attached devices before enabling usbguard.service) [y/N]: " USBG_CHOICE
case "${USBG_CHOICE:-n}" in
    y|Y|yes|YES) SET_USBGUARD="yes" ;;
    *)           SET_USBGUARD="no" ;;
esac

read -r -p "  Install Python Textual TUI packages via native repo? (built-in curses TUI always works) [y/N]: " TUI_CHOICE
case "${TUI_CHOICE:-n}" in
    y|Y|yes|YES) SET_TUI="yes" ;;
    *)           SET_TUI="no" ;;
esac

# 3. Persist chosen config before calling sentry.sh install
CONF_TARGET="${SCRIPT_DIR}/config/sentry.conf"
if [[ -f /opt/sentry/sentry.conf ]]; then
    echo ""
    read -r -p "  Existing /opt/sentry/sentry.conf detected. Update it with these selections? [y/N]: " OVERWRITE_CONF
    if [[ "${OVERWRITE_CONF:-n}" =~ ^(y|Y|yes|YES)$ ]]; then
        CONF_TARGET="/opt/sentry/sentry.conf"
    fi
fi

set_kv() {
    local file="$1" key="$2" val="$3"
    if grep -q "^${key}=" "$file"; then
        sed -i "s|^${key}=.*|${key}=\"${val}\"|" "$file"
    else
        printf '%s="%s"\n' "$key" "$val" >> "$file"
    fi
}

set_kv "$CONF_TARGET" ALLOWED_PORTS "$IN_PORTS"
set_kv "$CONF_TARGET" HARDEN_BLUETOOTH "$SET_HARDEN_BT"
set_kv "$CONF_TARGET" BLUETOOTH_POLICY "$SET_BT_POLICY"
set_kv "$CONF_TARGET" HARDEN_DISCOVERY "$SET_DISCOVERY"
set_kv "$CONF_TARGET" HARDEN_NFC "$SET_NFC"
set_kv "$CONF_TARGET" HARDEN_CVE_MODULES "$SET_CVE_MODS"
set_kv "$CONF_TARGET" INSTALL_UFW_TOOL "$SET_UFW"
set_kv "$CONF_TARGET" INSTALL_USBGUARD "$SET_USBGUARD"
set_kv "$CONF_TARGET" INSTALL_TUI "$SET_TUI"

# 4. Summary & confirmation
echo ""
echo -e "${CYAN}${BOLD}[5/6] Deployment Summary${NC}"
echo "  Config target:      $CONF_TARGET"
echo "  Allowed TCP ports:  ${IN_PORTS:-deny-all}"
echo "  Bluetooth policy:   ${SET_BT_POLICY} (harden=${SET_HARDEN_BT})"
echo "  Proximity lockdown: discovery=${SET_DISCOVERY}, nfc=${SET_NFC}, usb=yes"
echo "  CVE mod blacklist:  ${SET_CVE_MODS}"
# Read configured resolver defaults from config/public-resolvers (no hardcoded IPs in code)
RESOLVER_DISPLAY=$(awk 'NF' "${SCRIPT_DIR}/config/public-resolvers" 2>/dev/null | paste -sd ',' - | sed 's/,/ \/ /g')
RESOLVER_DISPLAY="${RESOLVER_DISPLAY:-configured public resolvers}"
echo "  DNS policy:         Warn on existing nameservers/VPN; default Cloudflare (${RESOLVER_DISPLAY}) + DoT"
echo "  Firewall watchdog:  nftables atomic baseline (auto-flush unauthorized rules every 5s)"
echo "  Optional tools:     ufw=${SET_UFW}, usbguard=${SET_USBGUARD}, textual-tui=${SET_TUI}"
echo ""
read -r -p "Proceed with Sentry V2 installation? [Y/n]: " GO
case "${GO:-y}" in
    n|N|no|NO) echo "Cancelled."; exit 0 ;;
esac

echo ""
echo -e "${CYAN}${BOLD}[6/6] Running Sentry V2 Installer...${NC}"
exec bash "${SCRIPT_DIR}/sentry.sh" install
