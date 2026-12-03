#!/bin/bash
# The boot and executable baseline changes only on installation or an explicit
# sentry baseline command. The firewall has its independent approval workflow.

SENTRY_FILES_MANIFEST="${SENTRY_BASELINE}/protected-files.sha256"
SENTRY_BOOT_MANIFEST="${SENTRY_BASELINE}/boot-files.sha256"
SENTRY_FILE_PATHS=(
    /usr/sbin/sshd /usr/bin/sudo /usr/sbin/iptables /usr/sbin/nft
    /usr/bin/passwd /usr/bin/su /usr/bin/bash /usr/bin/ssh
    /usr/bin/dpkg /usr/bin/apt /usr/bin/apt-get /usr/bin/pacman
    /usr/bin/wget /usr/bin/curl /opt/sentry/sentry.sh
    /opt/sentry/lib/firewall.sh /opt/sentry/lib/integrity.sh /opt/sentry/lib/watchdog.sh
)

protected_file_paths() {
    local path
    local -a paths=("${SENTRY_FILE_PATHS[@]}")
    if [[ "$1" == boot ]]; then
        paths=(/etc/default/grub /etc/kernel/cmdline /etc/kernelstub/configuration)
    fi
    for path in "${paths[@]}"; do
        if [[ -f "$path" ]]; then printf '%s\0' "$path"; fi
    done

    [[ "$1" == boot ]] || return 0
    # Keep the scan bounded to boot artifacts. grubenv and other mutable
    # boot counters are intentionally excluded.
    local -a directories=()
    for path in /boot /efi; do
        if [[ -d "$path" ]]; then directories+=("$path"); fi
    done
    if (( ${#directories[@]} > 0 )); then
        find "${directories[@]}" -maxdepth 6 \( -type f -o -xtype f \) \
            \( -name 'vmlinuz*' -o -name 'initrd*' -o -name 'initramfs*' \
               -o -name 'grub.cfg' -o -iname '*.efi' -o -path '*/loader/entries/*.conf' \
               -o -path '*/loader/loader.conf' \) -print0
    fi
}

protected_files_snapshot() {
    protected_file_paths "$1" | LC_ALL=C sort -zu | xargs -0 -r sha256sum --
}

approve_protected_manifest() (
    local scope="$1" manifest="$2" temporary
    install -d -m 0700 "$SENTRY_BASELINE" || return 1
    temporary=$(mktemp "$SENTRY_BASELINE/.protected-files.XXXXXXXX") || return 1
    trap 'rm -f -- "$temporary"' EXIT
    protected_files_snapshot "$scope" > "$temporary" || return 1
    mv -Tf -- "$temporary" "$manifest"
)

approve_protected_files() {
    approve_protected_manifest runtime "$SENTRY_FILES_MANIFEST" &&
        approve_protected_manifest boot "$SENTRY_BOOT_MANIFEST"
}

check_protected_manifest() (
    local stage="$1" scope="$2" manifest="$3" temporary differences result
    if [[ ! -f "$manifest" ]]; then
        warn "No approved boot and binary integrity baseline."
        return 1
    fi
    temporary=$(mktemp "$SENTRY_BASELINE/.protected-observed.XXXXXXXX") || return 1
    trap 'rm -f -- "$temporary"' EXIT
    if ! protected_files_snapshot "$scope" > "$temporary"; then
        warn "Unable to complete boot and binary integrity scan ($stage)."
        return 1
    fi
    if cmp -s "$manifest" "$temporary"; then
        if [[ "$stage" != watch ]]; then log "$scope file integrity verified ($stage)."; fi
        return 0
    fi

    # Save the difference before attempting pop-ups. Paths and hashes stay local.
    differences=$(mktemp "$SENTRY_STATE/integrity-change.XXXXXXXX.diff") || return 1
    result=0
    diff -u --label approved --label observed "$manifest" "$temporary" > "$differences" || result=$?
    if (( result != 1 )); then return 1; fi
    notify_critical "Protected $scope files changed ($stage). Details: $differences"
    return 1
)


check_protected_files() {
    local stage="${1:-watch}" result=0
    check_protected_manifest "$stage" runtime "$SENTRY_FILES_MANIFEST" || result=1
    if [[ "$stage" != watch ]]; then
        check_protected_manifest "$stage" boot "$SENTRY_BOOT_MANIFEST" || result=1
    fi
    return "$result"
}
