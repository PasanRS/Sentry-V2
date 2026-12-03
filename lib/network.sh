#!/bin/bash
# Query the resolver owner and persist only explicit, host-local DNS decisions.

dns_active_profile() {
    command -v nmcli >/dev/null && command -v ip >/dev/null || return 1
    local route connections device uuid
    route=$(ip -o -4 route show default | awk '$1 == "default" && !found {for(i=1;i<NF;i++) if($i=="dev") {print $(i+1); found=1; break}}') || return 1
    [[ -n "$route" ]] || return 1
    connections=$(nmcli --escape no -t -f UUID,DEVICE connection show --active 2>/dev/null) || return 1
    while IFS=: read -r uuid device; do
        if [[ "$device" == "$route" && "$uuid" =~ ^[[:xdigit:]-]{36}$ ]]; then
            printf '%s %s\n' "$uuid" "$device"
            return 0
        fi
    done <<< "$connections"
    return 1
}

dns_capture_original() {
    local destination="$1" active profile device
    if active=$(dns_active_profile); then
        read -r profile device <<< "$active"
        printf 'networkmanager\n%s\n%s\n' "$profile" "$device" > "$destination/owner"
        nmcli --get-values ipv4.dns connection show uuid "$profile" > "$destination/ipv4-dns"
        nmcli --get-values ipv4.ignore-auto-dns connection show uuid "$profile" > "$destination/ipv4-ignore"
        nmcli --get-values ipv6.dns connection show uuid "$profile" > "$destination/ipv6-dns"
        nmcli --get-values ipv6.ignore-auto-dns connection show uuid "$profile" > "$destination/ipv6-ignore"
    elif command -v resolvectl >/dev/null &&
         systemctl is-active --quiet systemd-resolved.service; then
        printf 'resolved\n' > "$destination/owner"
    elif [[ ! -L /etc/resolv.conf ]]; then
        printf 'file\n' > "$destination/owner"
    else
        printf 'external\n' > "$destination/owner"
    fi
}

dns_show_effective() {
    local recorded="$1" owner device
    local -a settings
    mapfile -t settings < "$recorded/owner"
    owner="${settings[0]}"
    case "$owner" in
        networkmanager)
            device="${settings[2]}"
            nmcli --get-values IP4.DNS,IP6.DNS device show "$device" 2>/dev/null || true
            cat "$recorded/ipv4-dns"
            ;;
        resolved)
            resolvectl dns 2>/dev/null | awk '{sub(/^[^:]*: */, ""); if (NF) print}' || true
            ;;
        file|external)
            if [[ -r /etc/resolv.conf ]]; then
                awk '$1 == "nameserver" {print $2}' /etc/resolv.conf
            fi
            ;;
    esac
}

dns_restore_file() {
    local path="$1"
    local original="$SENTRY_ORIGINAL/files$path"
    if [[ -f "$original" ]]; then
        cp -a --remove-destination -- "$original" "$path"
    else
        rm -f -- "$path"
    fi
}

dns_restore() {
    [[ -f "$SENTRY_STATE/dns-changed" ]] || return 0
    local recorded="$SENTRY_ORIGINAL/dns" profile device
    local -a settings
    mapfile -t settings < "$recorded/owner"
    case "${settings[0]}" in
        networkmanager)
            profile="${settings[1]}" device="${settings[2]}"
            nmcli connection modify uuid "$profile"                 ipv4.dns "$(<"$recorded/ipv4-dns")"                 ipv4.ignore-auto-dns "$(<"$recorded/ipv4-ignore")" \
                ipv6.dns "$(<"$recorded/ipv6-dns")" \
                ipv6.ignore-auto-dns "$(<"$recorded/ipv6-ignore")" || return 1
            if nmcli --get-values GENERAL.STATE device show "$device" | awk '/^100/ {found=1} END {exit !found}'; then
                nmcli device reapply "$device" || return 1
            fi
            ;;
        resolved)
            dns_restore_file /etc/systemd/resolved.conf.d/90-sentry-dns.conf || return 1
            systemctl try-restart systemd-resolved.service || return 1
            ;;
        file)
            [[ ! -L /etc/resolv.conf ]] || { err "Resolver ownership changed since installation."; return 1; }
            dns_restore_file /etc/resolv.conf || return 1
            ;;
    esac
    rm -f -- "$SENTRY_STATE/dns-changed"
}

dns_ipv4_valid() {
    local octet
    local -a parts
    [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    IFS=. read -ra parts <<< "$1"
    for octet in "${parts[@]}"; do
        (( 10#$octet <= 255 )) || return 1
    done
}

dns_configure_initial() {
    [[ "${HARDEN_DNS:-yes}" == yes && ! -f "$SENTRY_STATE/dns-decision" ]] || return 0
    local recorded="$SENTRY_ORIGINAL/dns" current choice profile device temporary
    local -a settings
    mapfile -t settings < "$recorded/owner"
    current=$(dns_show_effective "$recorded" | awk 'NF' | LC_ALL=C sort -u) || return 1
    if [[ -n "$current" ]]; then
        printf '\nNameservers currently in use or configured on the selected connection\n%s\n' "$current"
        if ! read -r -p 'Keep these nameservers or replace them with the Sentry public DNS defaults? [keep/replace]: ' choice; then choice=keep; fi
        case "$choice" in
            replace) ;;
            *) printf 'keep\n' > "$SENTRY_STATE/dns-decision"; return 0 ;;
        esac
    fi
    if [[ "${settings[0]}" == external ]]; then
        warn "The resolver is managed by an unrecognized service. Preserving its configuration."
        return 0
    fi
    local primary fallback
    { read -r primary; read -r fallback; } < "$SCRIPT_DIR/config/public-resolvers"
    if ! dns_ipv4_valid "$primary" || ! dns_ipv4_valid "$fallback"; then
        err "Invalid DNS addresses in the installer resolver data."
        return 1
    fi

    : > "$SENTRY_STATE/dns-changed"
    local applied=no
    case "${settings[0]}" in
        networkmanager)
            profile="${settings[1]}" device="${settings[2]}"
            if nmcli connection modify uuid "$profile" ipv4.dns "$primary,$fallback" ipv4.ignore-auto-dns yes \
               ipv6.dns "" ipv6.ignore-auto-dns yes &&
               nmcli device reapply "$device"; then applied=yes; fi
            ;;
        resolved)
            mkdir -p /etc/systemd/resolved.conf.d
            printf '[Resolve]\nDNS=%s %s\n' "$primary" "$fallback" > /etc/systemd/resolved.conf.d/90-sentry-dns.conf
            if systemctl restart systemd-resolved.service; then applied=yes; fi
            ;;
        file)
            temporary=$(mktemp /etc/.sentry-resolv.XXXXXXXX) || return 1
            if [[ -f /etc/resolv.conf ]]; then
                awk '$1 != "nameserver"' /etc/resolv.conf > "$temporary"
            fi
            printf 'nameserver %s\nnameserver %s\n' "$primary" "$fallback" >> "$temporary"
            chmod 0644 "$temporary"
            if mv -Tf -- "$temporary" /etc/resolv.conf; then applied=yes; fi
            ;;
    esac
    if [[ "$applied" != yes ]] || ! timeout 12 getent ahosts example.com >/dev/null; then
        dns_restore || { err "DNS change failed and could not be reversed."; return 1; }
        err "DNS lookup failed after applying the Sentry defaults. Original DNS restored."
        return 1
    fi
    printf 'replace\n' > "$SENTRY_STATE/dns-decision"
    log "Applied and checked the selected public DNS configuration."
}

dns_flush_cache() {
    if command -v resolvectl >/dev/null && systemctl is-active --quiet systemd-resolved.service; then
        resolvectl flush-caches || warn "Could not flush the systemd-resolved cache."
    fi
}
