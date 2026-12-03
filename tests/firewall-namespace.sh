#!/bin/bash
# Run with network-namespace privileges. No host firewall or service changes.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
if [[ "${1:-}" != --isolated ]]; then
    export SENTRY_TEST_PARENT_NETNS="$(readlink /proc/self/ns/net)"
    exec unshare --net -- bash "$0" --isolated
fi
if [[ -z "${SENTRY_TEST_PARENT_NETNS:-}" ||
      "$(readlink /proc/self/ns/net)" == "$SENTRY_TEST_PARENT_NETNS" ]]; then
    printf 'Firewall tests require a new network namespace.\n' >&2
    exit 1
fi

SENTRY_STATE=$(mktemp -d)
trap 'rm -rf -- "$SENTRY_STATE"' EXIT
SENTRY_ORIGINAL="$SENTRY_STATE/original"
SENTRY_FIREWALL_APPROVED="$SENTRY_STATE/approved.nft"
SENTRY_FIREWALL_LOCK="$SENTRY_STATE/lock"
SENTRY_FIREWALL_PAUSED="$SENTRY_STATE/paused"
mkdir "$SENTRY_ORIGINAL"
log() { printf '%s\n' "$*"; }
err() { printf '%s\n' "$*" >&2; }
throttled_alert() { printf '%s\n' "$*" >> "$SENTRY_STATE/alerts"; }
systemctl() { printf 'not-found\n'; return 1; }
source "$repo/lib/firewall.sh"

nft add table inet existing
nft 'add chain inet existing nat { type nat hook prerouting priority dstnat; }'
nft 'add rule inet existing nat tcp dport 8443 redirect to :443'
firewall_snapshot > "$SENTRY_ORIGINAL/firewall.nft"
firewall_install <<<yes
nft list ruleset | grep -F 'redirect to :443'
checkpoint=$(sha256sum "$SENTRY_FIREWALL_APPROVED")
nft 'add table inet unauthorized'
firewall_enforce watch
! nft list table inet unauthorized >/dev/null 2>&1
test "$checkpoint" = "$(sha256sum "$SENTRY_FIREWALL_APPROVED")"
grep -F 'FIREWALL RESTORED' "$SENTRY_STATE/alerts"
grep -F 'table inet unauthorized' "$SENTRY_STATE"/firewall-change.*.nft

touch "$SENTRY_FIREWALL_PAUSED"
nft 'add table inet intentional'
firewall_enforce watch
nft list table inet intentional >/dev/null
firewall_resume --approve
nft 'delete table inet intentional'
firewall_enforce watch
nft list table inet intentional >/dev/null

firewall_transaction load "$SENTRY_ORIGINAL/firewall.nft"
nft list ruleset | grep -F 'redirect to :443'
! nft list table inet sentry_policy >/dev/null 2>&1
rm -- "$SENTRY_FIREWALL_APPROVED"
firewall_install <<<no
! nft list table inet existing >/dev/null 2>&1
nft list chain inet sentry_policy input | grep -F 'policy drop'
echo 'Firewall namespace checks passed.'
