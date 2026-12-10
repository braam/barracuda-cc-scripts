
#!/usr/bin/env bash
set -Eeuo pipefail

# ============================================================
# Threat Intelligence Feed Aggregator
# Fast IPv4 / IPv6 processing with subnet overlap filtering
# ============================================================

# ----------------------------
# Configuration
# ----------------------------

OUTPUT_DIR="/opt/nginx/www"

OUTPUT_IPV4="${OUTPUT_DIR}/threat-feed-ipv4.json"
OUTPUT_IPV6="${OUTPUT_DIR}/threat-feed-ipv6.json"

FEED_URLS=(
    # "https://example.com/another-threat-feed.txt"
    # "https://example.com/ipv4-feed.txt"
)

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

RAW_FILE="${WORK_DIR}/raw.txt"

IPV4_FILTERED="${WORK_DIR}/ipv4-filtered.txt"
IPV6_FILTERED="${WORK_DIR}/ipv6-filtered.txt"

IPV4_JSON="${WORK_DIR}/ipv4.json"
IPV6_JSON="${WORK_DIR}/ipv6.json"

STATS_FILE="${WORK_DIR}/stats.txt"

# ----------------------------
# Logging
# ----------------------------

log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"
}

section() {
    echo
    echo "============================================================"
    echo " $*"
    echo "============================================================"
}

# ----------------------------
# Progress bar
# ----------------------------

progress_bar() {
    local label="$1"
    local current="$2"
    local total="$3"
    local width=35
    local percent filled empty

    (( total > 0 )) || total=1

    percent=$((current * 100 / total))
    (( percent > 100 )) && percent=100

    filled=$((percent * width / 100))
    empty=$((width - filled))

    printf '\r%-22s [' "$label" >&2
    printf '%*s' "$filled" '' | tr ' ' '#' >&2
    printf '%*s' "$empty" '' | tr ' ' '-' >&2
    printf '] %3d%% (%s/%s)' "$percent" "$current" "$total" >&2

    if (( current >= total )); then
        printf '\n' >&2
    fi
}

# ============================================================
# STEP 1 - INITIALIZATION
# ============================================================

section "STEP 1 - INITIALIZATION"

log "Checking required commands..."

for cmd in curl python3 jq sort wc tr date mkdir mv; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        log "ERROR: Required command not found: $cmd"
        exit 1
    fi
done

if [[ ${#FEED_URLS[@]} -eq 0 ]]; then
    log "ERROR: No feed URLs configured."
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

log "Output directory: $OUTPUT_DIR"
log "Configured feeds: ${#FEED_URLS[@]}"
log "Python version: $(python3 --version)"
log "JSON validator: $(jq --version)"
log "Temporary directory: $WORK_DIR"

# ============================================================
# STEP 2 - DOWNLOAD FEEDS
# ============================================================

section "STEP 2 - DOWNLOADING THREAT FEEDS"

FEED_SUCCESS=0
FEED_FAILED=0
FEED_NUMBER=0

: > "$RAW_FILE"

for url in "${FEED_URLS[@]}"; do
    FEED_NUMBER=$((FEED_NUMBER + 1))
    FEED_TEMP="${WORK_DIR}/feed-${FEED_NUMBER}.txt"

    log "Downloading feed ${FEED_NUMBER}/${#FEED_URLS[@]}"
    log "URL: $url"

    if curl \
        --fail \
        --silent \
        --show-error \
        --location \
        --progress-bar \
        --connect-timeout 15 \
        --max-time 300 \
        --output "$FEED_TEMP" \
        "$url"; then

        cat "$FEED_TEMP" >> "$RAW_FILE"
        printf '\n' >> "$RAW_FILE"

        FEED_SUCCESS=$((FEED_SUCCESS + 1))

        FEED_LINES=$(wc -l < "$FEED_TEMP" | tr -d ' ')
        FEED_SIZE=$(du -h "$FEED_TEMP" | cut -f1)

        log "SUCCESS: Downloaded $FEED_LINES lines ($FEED_SIZE)."
    else
        FEED_FAILED=$((FEED_FAILED + 1))
        log "WARNING: Failed to download feed: $url"
    fi
done

RAW_LINES=$(wc -l < "$RAW_FILE" | tr -d ' ')

log "Successful feeds: $FEED_SUCCESS"
log "Failed feeds:     $FEED_FAILED"
log "Downloaded lines: $RAW_LINES"

if [[ ! -s "$RAW_FILE" ]]; then
    log "ERROR: No feed data downloaded. Existing JSON files preserved."
    exit 1
fi

# ============================================================
# STEP 3 - FAST IP PARSING AND OVERLAP FILTERING
# ============================================================

section "STEP 3 - PARSING AND FILTERING IP NETWORKS"

log "Starting optimized Python IP processor..."
log "Host addresses will be processed separately from subnets."
log "Overlapping subnet detection uses sorted address ranges."

python3 - "$RAW_FILE" "$IPV4_FILTERED" "$IPV6_FILTERED" "$STATS_FILE" <<'PYTHON'
import sys
import ipaddress
import bisect
from collections import defaultdict

raw_file, ipv4_output, ipv6_output, stats_file = sys.argv[1:5]

BAR_WIDTH = 35

def progress(label, current, total):
    if total <= 0:
        total = 1

    percent = min(100, current * 100 // total)
    filled = percent * BAR_WIDTH // 100
    empty = BAR_WIDTH - filled

    bar = "#" * filled + "-" * empty

    sys.stderr.write(
        f"\r{label:<22} [{bar}] "
        f"{percent:3d}% ({current}/{total})"
    )
    sys.stderr.flush()

    if current >= total:
        sys.stderr.write("\n")


def parse_feeds():
    networks = {
        4: set(),
        6: set()
    }

    hosts = {
        4: set(),
        6: set()
    }

    invalid = 0

    with open(raw_file, "r", encoding="utf-8", errors="replace") as f:
        lines = f.readlines()

    total = len(lines)

    for index, raw_line in enumerate(lines, 1):
        if index % 1000 == 0 or index == total:
            progress("Parsing feeds", index, total)

        line = raw_line.split("#", 1)[0].strip()

        if not line:
            continue

        # Remove whitespace within entries.
        line = "".join(line.split())

        if "/" not in line:
            if ":" in line:
                line += "/128"
            else:
                line += "/32"

        try:
            network = ipaddress.ip_network(line, strict=False)
        except ValueError:
            invalid += 1
            continue

        version = network.version

        # Keep host entries separate from subnet entries.
        if network.prefixlen == network.max_prefixlen:
            hosts[version].add(network)
        else:
            networks[version].add(network)

    return networks, hosts, invalid, total


def filter_subnets(network_set, version):
    """
    Remove networks fully covered by an already accepted network.

    CIDR blocks are either disjoint or one contains the other.
    Sorting by network address and then shortest prefix first
    allows a single linear sweep.
    """

    ordered = sorted(
        network_set,
        key=lambda n: (int(n.network_address), n.prefixlen)
    )

    accepted = []
    last_end = -1

    total = len(ordered)

    for index, network in enumerate(ordered, 1):
        if index % 1000 == 0 or index == total:
            progress(f"IPv{version} subnets", index, total)

        start = int(network.network_address)
        end = int(network.broadcast_address)

        # The network is already covered by an earlier network.
        if start <= last_end:
            continue

        accepted.append(network)
        last_end = end

    return accepted, len(ordered) - len(accepted)


def filter_hosts(host_set, accepted_subnets, version):
    """
    Check host addresses against sorted subnet ranges.

    bisect finds the only possible containing subnet, avoiding
    a comparison against every subnet for every host.
    """

    if not host_set:
        return [], 0

    ranges = [
        (
            int(network.network_address),
            int(network.broadcast_address)
        )
        for network in accepted_subnets
    ]

    starts = [item[0] for item in ranges]

    ordered_hosts = sorted(
        host_set,
        key=lambda n: int(n.network_address)
    )

    kept = []
    removed = 0
    total = len(ordered_hosts)

    for index, host in enumerate(ordered_hosts, 1):
        if index % 1000 == 0 or index == total:
            progress(f"IPv{version} hosts", index, total)

        address = int(host.network_address)

        # Find the subnet with the nearest start address.
        position = bisect.bisect_right(starts, address) - 1

        if position >= 0 and address <= ranges[position][1]:
            removed += 1
        else:
            kept.append(host)

    return kept, removed


def process_family(network_set, host_set, version, output_file):
    print(
        f"\nProcessing IPv{version}: "
        f"{len(network_set)} subnets, {len(host_set)} host entries",
        file=sys.stderr
    )

    accepted_subnets, removed_subnets = filter_subnets(
        network_set, version
    )

    accepted_hosts, removed_hosts = filter_hosts(
        host_set, accepted_subnets, version
    )

    # The final output is sorted by address and prefix.
    result = sorted(
        accepted_subnets + accepted_hosts,
        key=lambda n: (int(n.network_address), n.prefixlen)
    )

    with open(output_file, "w", encoding="utf-8") as f:
        for network in result:
            f.write(network.with_prefixlen + "\n")

    return {
        "subnets_input": len(network_set),
        "hosts_input": len(host_set),
        "subnets_kept": len(accepted_subnets),
        "hosts_kept": len(accepted_hosts),
        "subnets_removed": removed_subnets,
        "hosts_removed": removed_hosts,
        "total": len(result)
    }


networks, hosts, invalid, total_lines = parse_feeds()

result4 = process_family(
    networks[4], hosts[4], 4, ipv4_output
)

result6 = process_family(
    networks[6], hosts[6], 6, ipv6_output
)

with open(stats_file, "w", encoding="utf-8") as f:
    f.write(f"total_lines={total_lines}\n")
    f.write(f"invalid={invalid}\n")

    for version, result in ((4, result4), (6, result6)):
        for key, value in result.items():
            f.write(f"ipv{version}_{key}={value}\n")

print("\nPython processing completed.", file=sys.stderr)
PYTHON

log "Python IP processing completed."

# ============================================================
# STEP 4 - READ PROCESSING STATISTICS
# ============================================================

section "STEP 4 - PROCESSING SUMMARY"

# Stats are generated by our own Python process.
source "$STATS_FILE"

VALID_IPV4=$((ipv4_subnets_input + ipv4_hosts_input))
VALID_IPV6=$((ipv6_subnets_input + ipv6_hosts_input))

IPV4_FINAL=$ipv4_total
IPV6_FINAL=$ipv6_total

TOTAL_FINAL=$((IPV4_FINAL + IPV6_FINAL))

log "Input lines:            $total_lines"
log "Valid IPv4 entries:     $VALID_IPV4"
log "Valid IPv6 entries:     $VALID_IPV6"
log "Invalid entries:        $invalid"

echo
log "IPv4 subnet entries:    $ipv4_subnets_input"
log "IPv4 host entries:      $ipv4_hosts_input"
log "IPv4 overlapping subnets removed: $ipv4_subnets_removed"
log "IPv4 covered hosts removed:       $ipv4_hosts_removed"
log "IPv4 final entries:     $IPV4_FINAL"

echo
log "IPv6 subnet entries:    $ipv6_subnets_input"
log "IPv6 host entries:      $ipv6_hosts_input"
log "IPv6 overlapping subnets removed: $ipv6_subnets_removed"
log "IPv6 covered hosts removed:       $ipv6_hosts_removed"
log "IPv6 final entries:     $IPV6_FINAL"

if (( TOTAL_FINAL == 0 )); then
    log "ERROR: No valid networks remain after filtering."
    log "Existing JSON files are preserved."
    exit 1
fi

# ============================================================
# STEP 5 - GENERATE JSON
# ============================================================

section "STEP 5 - GENERATING JSON OUTPUT"

UPDATE_TIMESTAMP="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

log "Update timestamp: $UPDATE_TIMESTAMP"

log "Generating IPv4 JSON..."

jq -Rn \
    --arg timestamp "$UPDATE_TIMESTAMP" \
    '[inputs | select(length > 0)] |
    {last_updated: $timestamp, entries: .}' \
    < "$IPV4_FILTERED" > "$IPV4_JSON"

log "Generating IPv6 JSON..."

jq -Rn \
    --arg timestamp "$UPDATE_TIMESTAMP" \
    '[inputs | select(length > 0)] |
    {last_updated: $timestamp, entries: .}' \
    < "$IPV6_FILTERED" > "$IPV6_JSON"

# ============================================================
# STEP 6 - VALIDATE JSON
# ============================================================

section "STEP 6 - VALIDATING JSON OUTPUT"

log "Validating IPv4 JSON..."

if ! jq -e --arg ts "$UPDATE_TIMESTAMP" '
    type == "object"
    and .last_updated == $ts
    and (.entries | type == "array")
    and all(.entries[];
        type == "string"
        and (contains(":") | not)
        and test("^[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,2}$")
    )
' "$IPV4_JSON" >/dev/null; then
    log "ERROR: IPv4 JSON validation failed."
    exit 1
fi

log "IPv4 JSON validation: PASSED"

log "Validating IPv6 JSON..."

if ! jq -e --arg ts "$UPDATE_TIMESTAMP" '
    type == "object"
    and .last_updated == $ts
    and (.entries | type == "array")
    and all(.entries[];
        type == "string"
        and contains(":")
        and test("^[0-9a-fA-F:]+/[0-9]{1,3}$")
    )
' "$IPV6_JSON" >/dev/null; then
    log "ERROR: IPv6 JSON validation failed."
    exit 1
fi

log "IPv6 JSON validation: PASSED"

# Verify entry counts.
VALIDATED_IPV4=$(jq '.entries | length' "$IPV4_JSON")
VALIDATED_IPV6=$(jq '.entries | length' "$IPV6_JSON")

if (( VALIDATED_IPV4 != IPV4_FINAL || VALIDATED_IPV6 != IPV6_FINAL )); then
    log "ERROR: JSON entry count mismatch."
    exit 1
fi

log "IPv4 entries validated: $VALIDATED_IPV4"
log "IPv6 entries validated: $VALIDATED_IPV6"

# ============================================================
# STEP 7 - PUBLISH OUTPUT
# ============================================================

section "STEP 7 - PUBLISHING JSON FILES"

# Stage both files in the destination directory.
# This ensures the final rename stays on the same filesystem.

STAGED_IPV4="${OUTPUT_IPV4}.tmp.$$"
STAGED_IPV6="${OUTPUT_IPV6}.tmp.$$"

cleanup_staged() {
    rm -f "$STAGED_IPV4" "$STAGED_IPV6"
}
trap 'cleanup_staged; rm -rf "$WORK_DIR"' EXIT

install -m 0644 "$IPV4_JSON" "$STAGED_IPV4"
install -m 0644 "$IPV6_JSON" "$STAGED_IPV6"

log "Publishing IPv4 JSON..."
mv -f "$STAGED_IPV4" "$OUTPUT_IPV4"

log "Publishing IPv6 JSON..."
mv -f "$STAGED_IPV6" "$OUTPUT_IPV6"

log "Both JSON files published successfully."

# ============================================================
# STEP 8 - FINAL SUMMARY
# ============================================================

section "STEP 8 - UPDATE SUMMARY"

echo
echo "FEED DOWNLOAD SUMMARY"
echo "---------------------"
echo "Configured feeds:      ${#FEED_URLS[@]}"
echo "Successfully fetched:  $FEED_SUCCESS"
echo "Failed downloads:      $FEED_FAILED"

echo
echo "IP PROCESSING SUMMARY"
echo "---------------------"
echo "Valid IPv4 entries:    $VALID_IPV4"
echo "Valid IPv6 entries:    $VALID_IPV6"
echo "Invalid entries:       $invalid"

echo
echo "OVERLAP FILTERING"
echo "-----------------"
echo "IPv4 subnets removed:  $ipv4_subnets_removed"
echo "IPv4 hosts removed:    $ipv4_hosts_removed"
echo "IPv6 subnets removed:  $ipv6_subnets_removed"
echo "IPv6 hosts removed:    $ipv6_hosts_removed"

echo
echo "FINAL FEED CONTENTS"
echo "-------------------"
echo "IPv4 networks:         $IPV4_FINAL"
echo "IPv6 networks:         $IPV6_FINAL"
echo "Total networks:        $TOTAL_FINAL"

echo
echo "JSON VALIDATION"
echo "---------------"
echo "IPv4 JSON:             PASSED"
echo "IPv6 JSON:             PASSED"

echo
echo "OUTPUT FILES"
echo "------------"
echo "IPv4: $OUTPUT_IPV4"
echo "IPv6: $OUTPUT_IPV6"

echo
echo "UPDATE TIMESTAMP (UTC)"
echo "----------------------"
echo "$UPDATE_TIMESTAMP"

echo
log "SUCCESS: Threat intelligence feeds updated successfully."
echo

