#!/bin/bash
# SENTRY — Core Hardening Library
# Functions to apply system-wide security hardening
# Designed for: Debian, Ubuntu, Kali, Parrot OS, Mint

# ═══════════════════════════════════════════════════════════════════════════
# BLUETOOTH — Complete lockdown
# ═══════════════════════════════════════════════════════════════════════════

harden_bluetooth() {
    log "[1/9] Hardening: Bluetooth..."

    # Stop, disable, and mask the service
    systemctl stop bluetooth 2>/dev/null || true
    systemctl disable bluetooth 2>/dev/null || true
    systemctl mask bluetooth 2>/dev/null || true

    # Block via rfkill
    rfkill block bluetooth 2>/dev/null || true

    # Blacklist ALL bluetooth-related kernel modules
    cat > /etc/modprobe.d/sentry-bluetooth.conf << 'EOF'
# Sentry: Bluetooth kernel module blacklist
blacklist bluetooth
blacklist btusb
blacklist btrtl
blacklist btmtk
blacklist btintel
blacklist btbcm
blacklist bnep
blacklist rfcomm
blacklist hidp
install bluetooth /bin/false
install btusb /bin/false
install bnep /bin/false
install rfcomm /bin/false
EOF

    # Remove from /etc/modules if present
    sed -i '/^bluetooth$/d' /etc/modules 2>/dev/null || true
    sed -i '/^btusb$/d' /etc/modules 2>/dev/null || true

    # Unload modules if currently loaded
    for mod in bnep rfcomm hidp btusb bluetooth; do
        rmmod "$mod" 2>/dev/null || true
    done

    log "  ✓ Bluetooth: service masked, kernel modules blacklisted"
}

# ═══════════════════════════════════════════════════════════════════════════
# MODEM — Disable cellular modem
# ═══════════════════════════════════════════════════════════════════════════

harden_modem() {
    log "[2/9] Hardening: ModemManager..."

    systemctl stop ModemManager 2>/dev/null || true
    systemctl disable ModemManager 2>/dev/null || true
    systemctl mask ModemManager 2>/dev/null || true

    log "  ✓ ModemManager: disabled and masked"
}

# ═══════════════════════════════════════════════════════════════════════════
# DISCOVERY SERVICES — mDNS, Samba, printer discovery
# ═══════════════════════════════════════════════════════════════════════════

harden_discovery() {
    log "[3/9] Hardening: Network discovery services..."

    # mDNS / Avahi
    systemctl stop avahi-daemon 2>/dev/null || true
    systemctl stop avahi-daemon.socket 2>/dev/null || true
    systemctl disable avahi-daemon 2>/dev/null || true
    systemctl disable avahi-daemon.socket 2>/dev/null || true
    systemctl mask avahi-daemon 2>/dev/null || true

    # Printer discovery
    systemctl stop cups-browsed 2>/dev/null || true
    systemctl disable cups-browsed 2>/dev/null || true
    systemctl mask cups-browsed 2>/dev/null || true

    # Samba / Windows file sharing
    systemctl stop smbd 2>/dev/null || true
    systemctl stop nmbd 2>/dev/null || true
    systemctl stop samba 2>/dev/null || true
    systemctl disable smbd 2>/dev/null || true
    systemctl disable nmbd 2>/dev/null || true
    systemctl disable samba 2>/dev/null || true
    systemctl mask smbd 2>/dev/null || true
    systemctl mask nmbd 2>/dev/null || true

    log "  ✓ Discovery: Avahi/mDNS, Samba, cups-browsed all disabled"
}

# ═══════════════════════════════════════════════════════════════════════════
# HOSTAPD — Disable access point daemon
# ═══════════════════════════════════════════════════════════════════════════

harden_hostapd() {
    log "[4/9] Hardening: hostapd..."

    systemctl stop hostapd 2>/dev/null || true
    systemctl disable hostapd 2>/dev/null || true
    systemctl mask hostapd 2>/dev/null || true

    log "  ✓ hostapd: disabled and masked"
}

# ═══════════════════════════════════════════════════════════════════════════
# USB — BadUSB protection
# ═══════════════════════════════════════════════════════════════════════════

harden_usb() {
    log "[5/9] Hardening: USB auto-mount (BadUSB protection)..."

    # Disable udisks2 auto-mount
    systemctl stop udisks2 2>/dev/null || true
    systemctl disable udisks2 2>/dev/null || true

    # Disable USB storage auto-loading (but keep module available for manual use)
    cat > /etc/modprobe.d/sentry-usb.conf << 'EOF'
# Sentry: USB storage hardening
# USB storage is available but requires manual modprobe to load
# To use USB storage: sudo modprobe usb_storage
install usb_storage /bin/true
EOF

    # Disable USB autosuspend (prevents some attacks)
    echo "-1" > /sys/module/usbcore/parameters/autosuspend 2>/dev/null || true

    log "  ✓ USB: auto-mount disabled, storage module restricted"
}

# ═══════════════════════════════════════════════════════════════════════════
# FIREWALL — UFW + iptables discovery blocking
# ═══════════════════════════════════════════════════════════════════════════

harden_firewall() {
    log "[6/9] Hardening: Firewall..."

    # Ensure iptables rules directory exists
    mkdir -p /etc/iptables

    # ── IPTables rules ──
    # Flush existing rules
    iptables -F 2>/dev/null || true
    iptables -X 2>/dev/null || true

    # Default policies
    iptables -P INPUT DROP
    iptables -P FORWARD DROP
    iptables -P OUTPUT ACCEPT

    # Allow established/related connections FIRST (prevents lockout)
    iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

    # Allow loopback
    iptables -A INPUT -i lo -j ACCEPT

    # Block multicast discovery
    iptables -A INPUT -d 224.0.0.0/4 -j DROP
    iptables -A INPUT -d 239.0.0.0/8 -j DROP

    # Block specific multicast addresses used for discovery
    iptables -A INPUT -d 239.255.102.18/32 -j DROP 2>/dev/null || true
    iptables -A INPUT -d 224.0.0.251/32 -j DROP 2>/dev/null || true
    iptables -A INPUT -d 224.0.0.106/32 -j DROP 2>/dev/null || true

    # Block discovery protocols
    iptables -A INPUT -p udp --dport 5353 -j DROP    # mDNS / Bonjour
    iptables -A INPUT -p udp --dport 5355 -j DROP    # LLMNR
    iptables -A INPUT -p udp --dport 137:139 -j DROP # NetBIOS
    iptables -A INPUT -p tcp --dport 139 -j DROP     # NetBIOS
    iptables -A INPUT -p tcp --dport 445 -j DROP     # SMB
    iptables -A INPUT -p udp --dport 1900 -j DROP    # SSDP / UPnP
    iptables -A INPUT -p tcp --dport 1900 -j DROP    # SSDP / UPnP

    # Block mDNS specifically to 224.0.0.251
    iptables -A INPUT -d 224.0.0.251/32 -p udp --dport 5353 -j DROP 2>/dev/null || true

    # Save rules
    iptables-save > /etc/iptables/rules.v4

    # ── UFW (if available) ──
    if command -v ufw &>/dev/null; then
        ufw --force reset 2>/dev/null || true
        ufw default deny incoming
        ufw default allow outgoing

        # Allow SSH if it's running (don't lock ourselves out)
        if systemctl is-active --quiet ssh 2>/dev/null || \
           systemctl is-active --quiet sshd 2>/dev/null; then
            ufw limit 22/tcp comment 'SSH rate-limited'
        fi

        ufw --force enable
        log "  ✓ UFW: enabled (deny incoming, allow outgoing, SSH rate-limited)"
    fi

    # ── IPv6 ──
    if command -v ip6tables &>/dev/null; then
        ip6tables -F 2>/dev/null || true
        ip6tables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        ip6tables -A INPUT -i lo -j ACCEPT
        ip6tables -P INPUT DROP
        ip6tables -P FORWARD DROP
        ip6tables -P OUTPUT ACCEPT
        ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
        log "  ✓ IPv6: iptables rules applied"
    fi

    log "  ✓ Firewall: discovery protocols blocked, rules saved"
}

# ═══════════════════════════════════════════════════════════════════════════
# WIFI — MAC randomization + stealth (only if NetworkManager is running)
# ═══════════════════════════════════════════════════════════════════════════

harden_wifi() {
    log "[7/9] Hardening: WiFi stealth..."

    local NM_CONF="/etc/NetworkManager/NetworkManager.conf"

    # Only configure NetworkManager if it's actually installed AND running
    # This prevents hangs on systems using USB tethering or static networking
    if [[ -f "$NM_CONF" ]] && systemctl is-active --quiet NetworkManager 2>/dev/null; then
        # Backup
        cp "$NM_CONF" "${NM_CONF}.sentry-backup" 2>/dev/null || true

        # Add MAC randomization if not already present
        if ! grep -q "wifi.scan-rand-mac-address" "$NM_CONF" 2>/dev/null; then
            cat >> "$NM_CONF" << 'EOF'

# Sentry: WiFi MAC randomization
[device]
wifi.scan-rand-mac-address=yes
wifi.cloned-mac-address=random

[connection]
wifi.powersave=2
EOF
        fi

        # Restart NetworkManager to apply
        systemctl restart NetworkManager 2>/dev/null || true
        log "  ✓ WiFi: MAC randomization enabled (NetworkManager restarted)"

        # WiFi power save dispatcher script
        mkdir -p /etc/NetworkManager/dispatcher.d
        cat > /etc/NetworkManager/dispatcher.d/99-sentry-wifi << 'EOF'
#!/bin/bash
# Sentry: WiFi security on interface up
if [ "$2" = "up" ]; then
    iw dev "$1" set power_save on 2>/dev/null || true
fi
EOF
        chmod +x /etc/NetworkManager/dispatcher.d/99-sentry-wifi
    else
        log "  ✓ WiFi: NetworkManager not running — skipping WiFi stealth config"
        log "    (This is normal for USB tethering, static IP, or headless setups)"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# SCREEN LOCK — Aggressive timeout
# ═══════════════════════════════════════════════════════════════════════════

harden_screen() {
    log "[8/9] Hardening: Screen lock..."

    # KDE / Plasma
    if command -v kwriteconfig5 &>/dev/null; then
        kwriteconfig5 --file kscreenlocker --group Daemon --key Autolock true 2>/dev/null || true
        kwriteconfig5 --file kscreenlocker --group Daemon --key LockInterval 5 2>/dev/null || true
        kwriteconfig5 --file kscreenlocker --group Daemon --key LockOnResume true 2>/dev/null || true
        kwriteconfig5 --file powerdevil --group AC --key AutoSuspendAction 1 2>/dev/null || true
        kwriteconfig5 --file powerdevil --group Battery --key AutoSuspendAction 1 2>/dev/null || true
        log "  ✓ KDE screen lock: 5-min timeout, lock on resume"
    fi

    # GNOME
    if command -v gsettings &>/dev/null; then
        gsettings set org.gnome.desktop.screensaver lock-enabled true 2>/dev/null || true
        gsettings set org.gnome.desktop.session idle-delay 300 2>/dev/null || true
        gsettings set org.gnome.desktop.screensaver lock-delay 0 2>/dev/null || true
        log "  ✓ GNOME screen lock: 5-min timeout"
    fi

    # XScreenSaver fallback
    if [[ -f ~/.xscreensaver ]]; then
        sed -i 's/mode:.*/mode:    blank/' ~/.xscreensaver 2>/dev/null || true
        log "  ✓ XScreenSaver: configured"
    fi
}

# ═══════════════════════════════════════════════════════════════════════════
# KERNEL — Security sysctl parameters
# ═══════════════════════════════════════════════════════════════════════════

harden_kernel() {
    log "[9/9] Hardening: Kernel parameters..."

    cat > /etc/sysctl.d/99-sentry-security.conf << 'EOF'
# Sentry: Kernel security hardening

# ── Network ──
# Prevent source routing
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0

# Don't accept ICMP redirects
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0

# Ignore ICMP echo broadcasts (smurf protection)
net.ipv4.icmp_echo_ignore_broadcasts = 1

# Ignore bogus ICMP errors
net.ipv4.icmp_ignore_bogus_error_responses = 1

# Log martian packets
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1

# TCP SYN flood protection
net.ipv4.tcp_max_syn_backlog = 2048
net.ipv4.tcp_syncookies = 1

# Disable IPv6 if not needed (uncomment if desired)
# net.ipv6.conf.all.disable_ipv6 = 1
# net.ipv6.conf.default.disable_ipv6 = 1

# ── USB ──
# Disable USB autosuspend (prevents some BadUSB attacks)
kernel.usbcore.autosuspend = -1

# ── Kernel ──
# Restrict dmesg access
kernel.dmesg_restrict = 1

# Restrict kernel pointer exposure
kernel.kptr_restrict = 2

# Restrict ptrace (prevents process snooping)
kernel.yama.ptrace_scope = 2
EOF

    # Apply
    sysctl --system 2>/dev/null || sysctl -p /etc/sysctl.d/99-sentry-security.conf 2>/dev/null || true

    log "  ✓ Kernel: security parameters applied"
}

# ═══════════════════════════════════════════════════════════════════════════
# APPLY ALL
# ═══════════════════════════════════════════════════════════════════════════

apply_all_hardening() {
    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  APPLYING SENTRY HARDENING"
    log "══════════════════════════════════════════════════════════════"
    echo ""

    harden_bluetooth
    harden_modem
    harden_discovery
    harden_hostapd
    harden_usb
    harden_firewall
    harden_wifi
    harden_screen
    harden_kernel

    echo ""
    log "══════════════════════════════════════════════════════════════"
    log "  ALL HARDENING APPLIED"
    log "══════════════════════════════════════════════════════════════"
    echo ""
}
