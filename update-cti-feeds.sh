#!/usr/bin/env bash
set -Eeuo pipefail

# This script is run on the webserver for creating and combing different CTI feeds into one for IPv4 and one for IPv6.
# Duplicates are filtered, smaller subnets will be removed and the bigger subnets will be kept.

# ============================================================
# Configuration
# ============================================================

OUTPUT_DIR="/var/www/html/feeds"

OUTPUT_IPV4="${OUTPUT_DIR}/threat-feed-ipv4.json"
OUTPUT_IPV6="${OUTPUT_DIR}/threat-feed-ipv6.json"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# Add or remove feed URLs here.
FEED_URLS=(
    # "https://example.com/another-threat-feed.txt"
    # "https://example.com/ipv4-feed.txt"
)

# ============================================================
# Dependencies
# ============================================================

for cmd in curl sort install mv wc tr cat grep date; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "ERROR: Required command not found: $cmd" >&2
        exit 1
    fi
done

if [[ ${#FEED_URLS[@]} -eq 0 ]]; then
    echo "ERROR: No feed URLs configured." >&2
    exit 1
fi

mkdir -p "$OUTPUT_DIR"

# ============================================================
# Temporary files
# ============================================================

RAW_FILE="${WORK_DIR}/raw.txt"
IPV4_FILE="${WORK_DIR}/ipv4.txt"
IPV6_FILE="${WORK_DIR}/ipv6.txt"
IPV4_SORTED="${WORK_DIR}/ipv4-sorted.txt"
IPV6_SORTED="${WORK_DIR}/ipv6-sorted.txt"
IPV4_FILTERED="${WORK_DIR}/ipv4-filtered.txt"
IPV6_FILTERED="${WORK_DIR}/ipv6-filtered.txt"

touch "$RAW_FILE" "$IPV4_FILE" "$IPV6_FILE"

# ============================================================
# Download feeds
# ============================================================

echo "Downloading threat feeds..."

for url in "${FEED_URLS[@]}"; do
    echo "Downloading: $url"

    if ! curl \
        --fail \
        --silent \
        --show-error \
        --location \
        --connect-timeout 15 \
        --max-time 120 \
        "$url" >> "$RAW_FILE"; then
        echo "WARNING: Failed to download $url" >&2
    fi
done

if [[ ! -s "$RAW_FILE" ]]; then
    echo "ERROR: No feed data downloaded." >&2
    exit 1
fi

# ============================================================
# IP validation and conversion helpers
# ============================================================

ipv4_to_binary() {
    local ip="$1"
    local octet
    local result=""
    local number

    IFS='.' read -r -a parts <<< "$ip"

    [[ ${#parts[@]} -eq 4 ]] || return 1

    for octet in "${parts[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1

        number=$((10#$octet))
        (( number >= 0 && number <= 255 )) || return 1

        result+=$(printf '%08d' "$(echo "obase=2; $number" | bc 2>/dev/null | wc -c)")
    done

    printf '%s\n' "$result"
}

ipv4_to_binary() {
    local ip="$1"
    local octet
    local result=""
    local number
    local bit

    IFS='.' read -r -a parts <<< "$ip"
    [[ ${#parts[@]} -eq 4 ]] || return 1

    for octet in "${parts[@]}"; do
        [[ "$octet" =~ ^[0-9]{1,3}$ ]] || return 1

        number=$((10#$octet))
        (( number >= 0 && number <= 255 )) || return 1

        bit=""
        for ((i=7; i>=0; i--)); do
            bit+=$(( (number >> i) & 1 ))
        done
        result+="$bit"
    done

    printf '%s\n' "$result"
}

ipv6_to_binary() {
    local ip="$1"
    local expanded
    local left right
    local -a groups
    local -a left_groups
    local -a right_groups
    local group
    local number
    local result=""

    # Remove surrounding whitespace.
    ip="${ip//[[:space:]]/}"

    # Reject IPv4-embedded IPv6 notation.
    [[ "$ip" != *.* ]] || return 1

    if [[ "$ip" == *::* ]]; then
        left="${ip%%::*}"
        right="${ip#*::}"

        if [[ -n "$left" ]]; then
            IFS=':' read -r -a left_groups <<< "$left"
        else
            left_groups=()
        fi

        if [[ -n "$right" ]]; then
            IFS=':' read -r -a right_groups <<< "$right"
        else
            right_groups=()
        fi

        (( ${#left_groups[@]} + ${#right_groups[@]} < 8 )) || return 1

        groups=("${left_groups[@]}")
        for ((i=${#left_groups[@]} + ${#right_groups[@]}; i<8; i++)); do
            groups+=("0")
        done
        groups+=("${right_groups[@]}")
    else
        IFS=':' read -r -a groups <<< "$ip"
        [[ ${#groups[@]} -eq 8 ]] || return 1
    fi

    [[ ${#groups[@]} -eq 8 ]] || return 1

    for group in "${groups[@]}"; do
        [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1

        number=$((16#$group))

        for ((i=15; i>=0; i--)); do
            result+=$(( (number >> i) & 1 ))
        done
    done

    printf '%s\n' "$result"
}

normalize_ipv4() {
    local ip="$1"
    local prefix="$2"
    local binary
    local network=""

    binary="$(ipv4_to_binary "$ip")" || return 1
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( prefix >= 0 && prefix <= 32 )) || return 1

    network="${binary:0:prefix}"
    network+=$(printf '%0.s0' $(seq 1 $((32-prefix))))

    local octets=()
    local i
    for ((i=0; i<32; i+=8)); do
        octets+=( "$((2#${network:i:8}))" )
    done

    printf '%s/%s\n' "$(IFS=.; echo "${octets[*]}")" "$prefix"
}

normalize_ipv6() {
    local ip="$1"
    local prefix="$2"
    local binary
    local network=""
    local group
    local groups=()

    binary="$(ipv6_to_binary "$ip")" || return 1
    [[ "$prefix" =~ ^[0-9]+$ ]] || return 1
    (( prefix >= 0 && prefix <= 128 )) || return 1

    network="${binary:0:prefix}"
    network+=$(printf '%0.s0' $(seq 1 $((128-prefix))))

    for ((i=0; i<128; i+=16)); do
        group="${network:i:16}"
        groups+=( "$(printf '%04x' "$((2#$group))")" )
    done

    printf '%s/%s\n' "$(IFS=:; echo "${groups[*]}")" "$prefix"
}

# ============================================================
# Parse input lines
# ============================================================

echo "Parsing feed data..."

while IFS= read -r line || [[ -n "$line" ]]; do
    # Remove comments and whitespace.
    line="${line%%#*}"
    line="$(echo "$line" | tr -d '[:space:]')"

    [[ -z "$line" ]] && continue

    # Ignore URLs and other non-IP content.
    [[ "$line" == */* ]] || line="${line}/32"

    ip="${line%/*}"
    prefix="${line##*/}"

    if [[ "$ip" == *:* ]]; then
        normalized="$(normalize_ipv6 "$ip" "$prefix" 2>/dev/null)" || continue
        echo "$normalized" >> "$IPV6_FILE"
    else
        normalized="$(normalize_ipv4 "$ip" "$prefix" 2>/dev/null)" || continue
        echo "$normalized" >> "$IPV4_FILE"
    fi
done < "$RAW_FILE"

# ============================================================
# Remove duplicates
# ============================================================

sort -u "$IPV4_FILE" > "$IPV4_SORTED"
sort -u "$IPV6_FILE" > "$IPV6_SORTED"

# ============================================================
# Filter overlapping networks
# ============================================================

filter_overlaps() {
    local input_file="$1"
    local output_file="$2"
    local family="$3"

    local -a networks=()
    local -a keys=()
    local -a prefixes=()

    local cidr
    local ip
    local prefix
    local binary
    local network
    local last_end=""
    local start
    local end
    local bits

    while IFS= read -r cidr; do
        [[ -n "$cidr" ]] || continue

        ip="${cidr%/*}"
        prefix="${cidr##*/}"

        if [[ "$family" == "4" ]]; then
            binary="$(ipv4_to_binary "$ip")" || continue
            bits=32
        else
            binary="$(ipv6_to_binary "$ip")" || continue
            bits=128
        fi

        network="${binary:0:prefix}"
        network+=$(printf '%0.s0' $(seq 1 $((bits-prefix))))

        networks+=("$cidr")
        keys+=("$network")
        prefixes+=("$prefix")
    done < "$input_file"

    # Sort by network address and then by prefix length.
    local count=${#networks[@]}
    local i j

    for ((i=0; i<count; i++)); do
        for ((j=i+1; j<count; j++)); do
            if [[ "${keys[j]}" < "${keys[i]}" ]] ||
               { [[ "${keys[j]}" == "${keys[i]}" ]] && (( prefixes[j] < prefixes[i] )); }; then
                tmp="${keys[i]}"
                keys[i]="${keys[j]}"
                keys[j]="$tmp"

                tmp="${networks[i]}"
                networks[i]="${networks[j]}"
                networks[j]="$tmp"

                tmp="${prefixes[i]}"
                prefixes[i]="${prefixes[j]}"
                prefixes[j]="$tmp"
            fi
        done
    done

    : > "$output_file"

    for ((i=0; i<count; i++)); do
        start="${keys[i]}"
        prefix="${prefixes[i]}"

        if [[ "$family" == "4" ]]; then
            bits=32
        else
            bits=128
        fi

        end="${start:0:prefix}"
        end+=$(printf '%0.s1' $(seq 1 $((bits-prefix))))

        if [[ -n "$last_end" && ! "$start" > "$last_end" ]]; then
            continue
        fi

        echo "${networks[i]}" >> "$output_file"
        last_end="$end"
    done
}

echo "Filtering overlapping networks..."

filter_overlaps "$IPV4_SORTED" "$IPV4_FILTERED" "4"
filter_overlaps "$IPV6_SORTED" "$IPV6_FILTERED" "6"

# ============================================================
# Generate JSON
# ============================================================

write_json() {
    local input_file="$1"
    local output_file="$2"
    local timestamp="$3"
    local temporary_file="${output_file}.tmp"

    {
        printf '{\n'
        printf '  "last_updated": "%s",\n' "$timestamp"
        printf '  "entries": [\n'

        local first=1
        local entry

        while IFS= read -r entry; do
            [[ -n "$entry" ]] || continue

            if (( first )); then
                first=0
            else
                printf ',\n'
            fi

            printf '    "%s"' "$entry"
        done < "$input_file"

        printf '\n  ]\n'
        printf '}\n'
    } > "$temporary_file"

    mv "$temporary_file" "$output_file"
}

IPV4_COUNT="$(wc -l < "$IPV4_FILTERED" | tr -d ' ')"
IPV6_COUNT="$(wc -l < "$IPV6_FILTERED" | tr -d ' ')"

TOTAL_COUNT=$((IPV4_COUNT + IPV6_COUNT))

if (( TOTAL_COUNT == 0 )); then
    echo "ERROR: No valid IP networks found. Existing output files are preserved." >&2
    exit 1
fi

# Use one timestamp for both output files.
UPDATE_TIMESTAMP="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"

echo "Writing JSON files..."

write_json "$IPV4_FILTERED" "$OUTPUT_IPV4" "$UPDATE_TIMESTAMP"
write_json "$IPV6_FILTERED" "$OUTPUT_IPV6" "$UPDATE_TIMESTAMP"

# ============================================================
# Summary
# ============================================================

echo
echo "Threat feed update completed."
echo "Last updated (UTC): $UPDATE_TIMESTAMP"
echo "IPv4 entries:       $IPV4_COUNT"
echo "IPv6 entries:       $IPV6_COUNT"
echo "Total entries:      $TOTAL_COUNT"
echo
echo "IPv4 JSON: $OUTPUT_IPV4"
echo "IPv6 JSON: $OUTPUT_IPV6"
