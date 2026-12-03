#!/bin/bash
# The approved policy is root-owned nftables input. The watchdog never writes it
# in response to drift. Pre-install state lives in the independent rollback backup.

firewall_snapshot() {
    LC_ALL=C nft --numeric --stateless list ruleset
}

firewall_snapshot_approved() {
    printf 'flush ruleset\n'
    firewall_snapshot
}

firewall_load_approved() {
    nft --check --file "$SENTRY_FIREWALL_APPROVED" &&
        nft --file "$SENTRY_FIREWALL_APPROVED"
}

firewall_legacy_rules() {
    local family="$1" names=ip_tables_names
    if [[ "$family" == ip6tables ]]; then names=ip6_tables_names; fi
    if [[ -r "/proc/net/$names" && -n "$(<"/proc/net/$names")" ]]; then
        "${family}-legacy-save"
    fi
}

firewall_nonempty_legacy() {
    awk '/^-A / || (/^:/ && $2 != "ACCEPT") {found=1} END {exit !found}'
}

firewall_check_legacy() {
    local family rules
    for family in iptables ip6tables; do
        if ! rules=$(firewall_legacy_rules "$family"); then
            err "Unable to inspect loaded legacy $family tables."
            return 1
        fi
        if printf '%s\n' "$rules" | firewall_nonempty_legacy; then
            err "Active legacy $family rules must be migrated before Sentry is installed."
            return 1
        fi
    done
}

firewall_enforce_legacy() (
    local family rules evidence replacement
    for family in iptables ip6tables; do
        rules=$(firewall_legacy_rules "$family") || return 1
        if ! printf '%s\n' "$rules" | firewall_nonempty_legacy; then continue; fi
        evidence=$(mktemp "$SENTRY_STATE/firewall-legacy-change.XXXXXXXX") || return 1
        printf '%s\n' "$rules" > "$evidence" || return 1
        replacement=$(mktemp "$SENTRY_STATE/.firewall-legacy.XXXXXXXX") || return 1
        trap 'rm -f -- "$replacement"' EXIT
        printf '%s\n' "$rules" | awk '
            /^\*/ || /^COMMIT/ {print}
            /^:/ && $2 != "-" {print $1 " ACCEPT [0:0]"}
        ' > "$replacement" || return 1
        "${family}-legacy-restore" --wait 2 --test < "$replacement" &&
            "${family}-legacy-restore" --wait 2 < "$replacement" || return 1
        rules=$(firewall_legacy_rules "$family") || return 1
        if printf '%s\n' "$rules" | firewall_nonempty_legacy; then return 1; fi
        rm -f -- "$replacement"
        throttled_alert "LEGACY FIREWALL REMOVED" "Removed and verified unauthorized $family legacy rules. Snapshot: $evidence"
    done
)

firewall_transaction() (
    local action="$1" rules="$2" transaction
    transaction=$(mktemp "$SENTRY_STATE/.firewall-transaction.XXXXXXXX") || return 1
    trap 'rm -f -- "$transaction"' EXIT
    { printf 'flush ruleset\n'; cat -- "$rules"; } > "$transaction" || return 1
    case "$action" in
        check) nft --check --file "$transaction" ;;
        load) nft --check --file "$transaction" && nft --file "$transaction" ;;
        *) return 2 ;;
    esac
)

firewall_validate_ports() {
    local port
    local -a ports=()
    [[ -n "${ALLOWED_PORTS:-}" ]] || return 0
    IFS=, read -ra ports <<< "$ALLOWED_PORTS"
    for port in "${ports[@]}"; do
        port=${port//[[:space:]]/}
        if ! [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
            err "Invalid firewall port: $port"
            return 1
        fi
        printf '%s\n' "$port"
    done
}

firewall_disable_other_boot_managers() {
    local manager current
    for manager in ufw.service nftables.service firewalld.service netfilter-persistent.service; do
        current=$(systemctl is-enabled "$manager" 2>/dev/null) || true
        case "$current" in
            enabled) systemctl disable "$manager" || return 1 ;;
            enabled-runtime) systemctl disable --runtime "$manager" || return 1 ;;
        esac
    done
}

firewall_policy() {
    local preserve="$1" ports
    ports=$(firewall_validate_ports) || return 1
    if [[ "$preserve" == yes ]]; then
        cat "$SENTRY_ORIGINAL/firewall.nft" || return 1
    fi
    cat <<'RULES'
table inet sentry_policy {
    chain discovery_input {
        type filter hook input priority -10; policy accept;
        iifname "lo" accept
        udp dport { 137, 138, 1900, 3702, 5353, 5355 } drop
        tcp dport { 139, 445, 1900 } drop
    }
RULES
    if [[ "$preserve" != yes ]]; then
        cat <<'RULES'
    chain input {
        type filter hook input priority filter; policy drop;
        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop
        ip protocol icmp icmp type { destination-unreachable, time-exceeded, parameter-problem } accept
        meta l4proto ipv6-icmp accept
        udp sport 67 udp dport 68 accept
        udp sport 547 udp dport 546 accept
        meta pkttype { broadcast, multicast } drop
RULES
        if [[ -n "$ports" ]]; then
            while IFS= read -r port; do
                printf '        tcp dport %s accept\n' "$port"
            done <<< "$ports"
        fi
        cat <<'RULES'
    }

    chain forward {
        type filter hook forward priority filter; policy drop;
    }

    chain output {
        type filter hook output priority filter; policy accept;
    }
RULES
    fi
    printf '}\n'
}

firewall_install() (
    if [[ "${HARDEN_FIREWALL:-yes}" != yes ]]; then return 0; fi
    if [[ -f "$SENTRY_FIREWALL_APPROVED" ]]; then
        firewall_disable_other_boot_managers
        return
    fi
    firewall_check_legacy || return 1
    local preserve=no choice candidate approved descriptor
    local original="$SENTRY_ORIGINAL/firewall.nft"
    exec {descriptor}>"$SENTRY_FIREWALL_LOCK" || return 1
    flock -x "$descriptor" || return 1
    if [[ -f "$SENTRY_ORIGINAL/firewall-tool-missing" ]]; then
        local existing
        existing=$(firewall_snapshot) || return 1
        if [[ -n "$existing" ]]; then
            err "Firewall rules are present but nft was unavailable during backup. Review and capture the original rules before proceeding."
            return 1
        fi
        original=/dev/null
    elif [[ ! -f "$original" ]]; then
        err "Original firewall snapshot is missing."
        return 1
    fi
    if [[ -s "$original" ]]; then
        printf '\nExisting firewall rules (including any forwarding and NAT)\n'
        cat "$original"
        if ! read -r -p 'Keep these rules in the Sentry policy? [yes/no]: ' choice; then
            err "Firewall policy selection cancelled."
            return 1
        fi
        case "$choice" in
            yes|y|Y) preserve=yes ;;
            no|n|N) ;;
            *) err "Firewall policy selection cancelled."; return 1 ;;
        esac
    fi
    candidate=$(mktemp "$SENTRY_STATE/.firewall-candidate.XXXXXXXX") || return 1
    approved=$(mktemp "$SENTRY_STATE/.firewall-approved.XXXXXXXX") || return 1
    trap 'rm -f -- "$candidate" "$approved"' EXIT
    firewall_policy "$preserve" > "$candidate" || return 1
    firewall_transaction load "$candidate" || return 1
    # Save the kernel's canonical form. Changed counters are excluded.
    if ! firewall_snapshot_approved > "$approved" || ! nft --check --file "$approved" || ! mv -Tf -- "$approved" "$SENTRY_FIREWALL_APPROVED"; then
        firewall_transaction load "$original" || true
        err "Unable to record the approved firewall. Restored the original rules where possible."
        return 1
    fi
    firewall_disable_other_boot_managers || return 1
    log "Approved firewall installed and saved."
)

firewall_enforce() (
    local mode="${1:-watch}"
    [[ "${HARDEN_FIREWALL:-yes}" == yes ]] || return 0
    [[ "$mode" != watch || "${WATCH_IPTABLES:-yes}" == yes ]] || return 0
    if [[ ! -s "$SENTRY_FIREWALL_APPROVED" ]]; then
        if [[ "$mode" == watch ]]; then
            throttled_alert "FIREWALL BASELINE MISSING" "No approved firewall ruleset is available."
            return 0
        fi
        err "No approved firewall ruleset is available."
        return 1
    fi
    local descriptor current
    exec {descriptor}>"$SENTRY_FIREWALL_LOCK" || return 1
    flock -n "$descriptor" || return 0
    [[ ! -e "$SENTRY_FIREWALL_PAUSED" ]] || return 0
    if ! firewall_enforce_legacy; then
        throttled_alert "LEGACY FIREWALL RESTORE FAILED" "Legacy xtables could not be cleared. Check that the legacy firewall tools are available."
    fi
    current=$(mktemp "$SENTRY_STATE/.firewall-observed.XXXXXXXX") || return 1
    trap 'rm -f -- "$current"' EXIT
    firewall_snapshot_approved > "$current" || return 1
    cmp -s "$current" "$SENTRY_FIREWALL_APPROVED" && return 0

    if [[ "$mode" == watch ]]; then
        local evidence
        evidence=$(mktemp "$SENTRY_STATE/firewall-change.XXXXXXXX.nft") || return 1
        cat "$current" > "$evidence" || return 1
        log "Unexpected firewall rules saved to $evidence."
    fi
    if firewall_load_approved &&
       firewall_snapshot_approved > "$current" &&
       cmp -s "$current" "$SENTRY_FIREWALL_APPROVED"; then
        if [[ "$mode" == watch ]]; then
            throttled_alert "FIREWALL RESTORED" "Unauthorized firewall change detected. The approved rules were restored and verified."
        else
            log "Loaded and verified the approved firewall."
        fi
    else
        throttled_alert "FIREWALL RESTORE FAILED" "The approved firewall could not be restored and verified."
        return 1
    fi
)

firewall_pause() (
    local descriptor
    exec {descriptor}>"$SENTRY_FIREWALL_LOCK" || return 1
    flock -x "$descriptor" || return 1
    [[ -s "$SENTRY_FIREWALL_APPROVED" ]] || { err "No approved firewall to pause."; return 1; }
    install -d -m 0700 /run/sentry || return 1
    install -m 0600 /dev/null "$SENTRY_FIREWALL_PAUSED" || return 1
    log "Firewall enforcement paused. Other watchdog checks are active."
)

firewall_resume() (
    local descriptor approved
    exec {descriptor}>"$SENTRY_FIREWALL_LOCK" || return 1
    flock -x "$descriptor" || return 1
    [[ -e "$SENTRY_FIREWALL_PAUSED" ]] || { err "Firewall enforcement is already active."; return 1; }
    if [[ "${1:-}" == --approve ]]; then
        firewall_check_legacy || return 1
        approved=$(mktemp "$SENTRY_STATE/.firewall-approved.XXXXXXXX") || return 1
        trap 'rm -f -- "$approved"' EXIT
        firewall_snapshot_approved > "$approved" || return 1
        if ! grep -q "^table " "$approved" || ! nft --check --file "$approved"; then
            err "Cannot approve an empty or invalid firewall ruleset."
            return 1
        fi
        mv -Tf -- "$approved" "$SENTRY_FIREWALL_APPROVED" || return 1
        rm -f -- "$SENTRY_FIREWALL_PAUSED" || return 1
        log "Current firewall rules approved. Enforcement resumed."
    else
        rm -f -- "$SENTRY_FIREWALL_PAUSED" || return 1
        # Release the lock before the enforcement function reacquires it.
        flock -u "$descriptor"
        firewall_enforce boot
    fi
)
