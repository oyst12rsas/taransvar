# Shared by install_traffic_archive.sh and install_statuslog_archive.sh. Source it; do not run it.
# Older archive scripts were copied onto machines before the repo had them. They
# named the archive server inside the script and refused short retention, so their
# configuration files have no ARCHIVE_TARGET and carry the old minimum as RETENTION_DAYS.

ARCHIVE_TARGET_PATTERN='^[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*$'

# conf_value FILE KEY: the last KEY=value in FILE, or nothing.
conf_value() {
    [[ -r $1 ]] || return 0
    sed -n "s/^$2=\([^[:space:]#]*\).*/\1/p" "$1" | tail -n 1
}

# set_conf_value FILE KEY VALUE: replace KEY's line, or append it.
set_conf_value() {
    local file=$1 key=$2 value=$3 tmp
    tmp=$(mktemp "$file.XXXXXX")
    if grep -q "^$key=" "$file"; then
        sed "s|^$key=.*|$key=$value|" "$file" > "$tmp"
    else
        cat "$file" > "$tmp"; printf '%s=%s\n' "$key" "$value" >> "$tmp"
    fi
    chmod 0600 "$tmp"; mv -f "$tmp" "$file"
}

# legacy_target SCRIPT: the user@host an old installed script uploaded to, if exactly one.
legacy_target() {
    [[ -r $1 ]] || return 0
    local found
    found=$(grep -oE '^[[:space:]]*[A-Za-z0-9_][A-Za-z0-9_.-]*@[A-Za-z0-9][A-Za-z0-9.-]*[[:space:]]*<<' "$1" \
        | sed -E 's/^[[:space:]]*//; s/[[:space:]]*<<$//' | sort -u)
    [[ $(printf '%s\n' "$found" | grep -c .) == 1 ]] && printf '%s\n' "$found"
    return 0
}

# lower_old_default CONF KEY OLD NEW MARKER: once per file, a KEY still at the old
# default OLD becomes NEW. MARKER (a comment line) records that it was done, so a
# value the owner sets later, OLD included, is kept.
lower_old_default() {
    local conf=$1 key=$2 old=$3 new=$4 marker="# $5"
    [[ -w $conf ]] || return 0
    grep -qxF "$marker" "$conf" && return 0
    if [[ $(conf_value "$conf" "$key") == "$old" ]]; then
        set_conf_value "$conf" "$key" "$new"
        echo "$key $old was the old default; now $new. Set it again in $conf to keep $old."
    fi
    printf '%s\n' "$marker" >> "$conf"
}

# adopt_archive_conf CONF INSTALLED_SCRIPT LEGACY_MINIMUM POLICY_DAYS [OTHER_CONF...]
# Fills ARCHIVE_TARGET from the old script (or another archive job) and, only when the
# installed script is an old one, lowers a RETENTION_DAYS that equals its forced minimum
# to the policy. Any other value is the owner's choice and is kept.
adopt_archive_conf() {
    local conf=$1 installed=$2 legacy_minimum=$3 policy_days=$4 target other
    shift 4
    target=$(conf_value "$conf" ARCHIVE_TARGET)
    if [[ ! $target =~ $ARCHIVE_TARGET_PATTERN ]]; then
        target=$(legacy_target "$installed")
        for other in "$@"; do
            [[ $target =~ $ARCHIVE_TARGET_PATTERN ]] && break
            target=$(conf_value "$other" ARCHIVE_TARGET)
        done
        if [[ $target =~ $ARCHIVE_TARGET_PATTERN ]]; then
            set_conf_value "$conf" ARCHIVE_TARGET "$target"
            echo "Archive server taken from the existing setup: $target"
        fi
    fi
    if [[ -r $installed ]] && ! grep -q 'ARCHIVE_TARGET' "$installed" \
            && [[ $(conf_value "$conf" RETENTION_DAYS) == "$legacy_minimum" ]]; then
        set_conf_value "$conf" RETENTION_DAYS "$policy_days"
        echo "RETENTION_DAYS $legacy_minimum was the old script's minimum; now the policy's $policy_days days."
    fi
}
