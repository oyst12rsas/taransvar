#!/usr/bin/env bash
# Register the TaraSec kernel module with DKMS. Does not load it or reboot.
#
# The DKMS version is derived from the module source, so every source change is
# a new DKMS version that the normal (daily) upgrade installs. The running module
# is never replaced: a new build takes effect when the module is next loaded,
# normally at the next governed reboot.
set -euo pipefail

repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
managed_upgrade=0
print_version=0
case "$#:${1:-}" in
    0:) ;;
    1:--managed-upgrade) managed_upgrade=1 ;;
    1:--print-version) print_version=1 ;;
    *) echo "Usage: $0 [--managed-upgrade | --print-version]" >&2; exit 2 ;;
esac
# Exit code for a missing prerequisite the owner must install (not a failure).
PREREQUISITE=3

# Build products are excluded, and so is dkms.conf's PACKAGE_VERSION line, which
# the installer rewrites in the registered copy. The same source therefore has
# the same version in the checkout and in /usr/src.
source_version() {
    local dir="$1"
    {
        (cd "$dir" && find . -type f ! -name '*.o' ! -name '*.ko' ! -name '*.mod' ! -name '*.mod.c' \
            ! -name Module.symvers ! -name modules.order ! -name '.*.cmd' ! -name dkms.conf -print0 \
            | LC_ALL=C sort -z | xargs -0 -r sha256sum)
        sed '/^PACKAGE_VERSION=/d' "$dir/dkms.conf" | sha256sum
    } | sha256sum | cut -c1-12 | sed 's/^/src-/'
}

version="$(source_version "$repo_root/tarakernel")"
if (( print_version )); then
    echo "$version"
    exit 0
fi

if (( EUID != 0 )); then
    echo "Run as root: sudo bash misc/install_tarakernel_dkms.sh" >&2
    exit 1
fi

kernel="$(uname -r)"
# /vmlinuz may still point at the running kernel while a newer one is pending.
next_kernel="$kernel"
installed_kernels=()
for image in /boot/vmlinuz-*; do
    [[ -f "$image" ]] || continue
    installed_kernels+=("${image##*/vmlinuz-}")
done
if (( ${#installed_kernels[@]} )); then
    newest="$(printf '%s\n' "${installed_kernels[@]}" | sort -V | tail -n 1)"
    if [[ "$(printf '%s\n%s\n' "$kernel" "$newest" | sort -V | tail -n 1)" == "$newest" ]]; then
        next_kernel="$newest"
    fi
fi
targets=("$kernel")
[[ "$next_kernel" == "$kernel" ]] || targets+=("$next_kernel")
source_dir="/usr/src/tarakernel-${version}"

command -v dkms >/dev/null || { echo "Install dkms first" >&2; exit "$PREREQUISITE"; }
command -v make >/dev/null || { echo "Install build-essential first" >&2; exit "$PREREQUISITE"; }
for target in "${targets[@]}"; do
    test -f "/lib/modules/${target}/build/Makefile" || {
        echo "Install matching headers for ${target} before continuing" >&2
        exit "$PREREQUISITE"
    }
done

registered="$(dkms status -m tarakernel -v "$version" 2>/dev/null || true)"
if test -e "$source_dir"; then
    if [[ "$(source_version "$source_dir")" != "$version" ]]; then
        echo "$source_dir does not contain source $version; refusing to replace it." >&2
        exit 1
    fi
else
    staging="$(mktemp -d /usr/src/.tarakernel-staging.XXXXXX)"
    trap 'rm -rf -- "$staging"' EXIT
    cp -a "$repo_root/tarakernel/." "$staging/"
    find "$staging" \( -name '*.o' -o -name '*.ko' -o -name '*.mod' -o -name '*.mod.c' \
        -o -name Module.symvers -o -name modules.order -o -name '.*.cmd' \) -type f -delete
    sed -i "s/^PACKAGE_VERSION=.*/PACKAGE_VERSION=\"${version}\"/" "$staging/dkms.conf"
    chmod 0755 "$staging"
    mv -T "$staging" "$source_dir"
    trap - EXIT
fi
if [[ ! "$registered" =~ ^tarakernel/${version}[,:] ]]; then
    dkms add -m tarakernel -v "$version"
fi

# Version of tarakernel installed for a kernel, if any ("tarakernel/V, K, arch: installed").
installed_version() {
    # No early-exit reader on a pipe (head, grep -q): with pipefail a SIGPIPE
    # would fail the caller under set -e, possibly after an uninstall.
    local out
    out="$(dkms status -m tarakernel -k "$1" 2>/dev/null || true)"
    sed -n 's|^tarakernel/\([^,]*\), [^:]*: installed.*|\1|p' <<<"$out" | sed -n 1p
}

backup_conflicting_module() {
    local target="$1" module_path backup_path
    module_path="$(modinfo -k "$target" -F filename tarakernel 2>/dev/null || true)"
    [[ "$module_path" == "/lib/modules/${target}/"* && -f "$module_path" ]] || {
        echo "Refusing to force-install over an unverified tarakernel path for $target" >&2
        return 1
    }
    backup_path="/var/lib/tarasec/upgrade/backups/dkms-$(date -u +%Y%m%dT%H%M%SZ)/${target}/${module_path#/lib/modules/${target}/}"
    install -D -o root -g root -m 0600 "$module_path" "$backup_path"
    echo "Backed up conflicting $target module to $backup_path."
}

install_version() {
    local target="$1" status install_output
    status="$(dkms status -m tarakernel -v "$version" -k "$target" 2>/dev/null || true)"
    if [[ "$status" == *": installed (Differences between built and installed modules)" ]]; then
        backup_conflicting_module "$target"
        dkms install --force -m tarakernel -v "$version" -k "$target"
        return
    fi
    [[ "$status" == *": installed"* ]] && return
    if [[ "$status" != *": built" ]]; then
        dkms build -m tarakernel -v "$version" -k "$target"
    fi
    if ! install_output="$(dkms install -m tarakernel -v "$version" -k "$target" 2>&1)"; then
        if [[ "$install_output" == *"already installed (unversioned module)"* ||
              "$install_output" == *"exactly matches what is already found"* ]]; then
            backup_conflicting_module "$target"
            dkms install --force -m tarakernel -v "$version" -k "$target"
        else
            printf '%s\n' "$install_output" >&2
            return 1
        fi
    fi
}

# Keep the new version, the one it replaced (for rollback, remembered across
# runs) and any version still installed for some kernel; remove the rest.
# Arguments: current version, then versions replaced in this run.
prune_old_versions() {
    local current="$1" previous_file="${TARAKERNEL_PREVIOUS_FILE:-/var/lib/tarasec/upgrade/tarakernel-dkms-previous}"
    shift
    local replaced=("$@") remembered keep other other_status listing
    if (( ${#replaced[@]} )); then
        install -d -m 0755 "${previous_file%/*}"
        printf '%s\n' "${replaced[0]}" > "$previous_file"
    fi
    remembered="$(cat "$previous_file" 2>/dev/null || true)"
    keep=" $current ${replaced[*]:-} $remembered "
    # Capture output first: with pipefail, a reader that stops early (grep -q,
    # head) makes dkms die of SIGPIPE and the test read as false.
    listing="$(dkms status -m tarakernel 2>/dev/null || true)"
    while read -r other; do
        [[ -n "$other" && "$keep" != *" $other "* ]] || continue
        other_status="$(dkms status -m tarakernel -v "$other" 2>/dev/null || true)"
        [[ "$other_status" == *": installed"* ]] && continue
        dkms remove -m tarakernel -v "$other" --all >/dev/null 2>&1 || continue
        [[ "$other" =~ ^[A-Za-z0-9._-]+$ ]] && rm -rf -- "/usr/src/tarakernel-${other}"
        echo "Removed old tarakernel DKMS version $other."
    done < <(sed -n 's|^tarakernel/\([^,:]*\).*|\1|p' <<<"$listing" | sort -u)
}

previous=()
for target in "${targets[@]}"; do
    old="$(installed_version "$target")"
    if [[ -n "$old" && "$old" != "$version" ]]; then
        previous+=("$old")
        # DKMS installs one version per kernel. The old version stays registered
        # and built, so a failed install is rolled back below.
        dkms uninstall -m tarakernel -v "$old" -k "$target"
    fi
    if ! install_version "$target"; then
        if [[ -n "$old" && "$old" != "$version" ]]; then
            echo "Installing tarakernel $version for $target failed; restoring $old." >&2
            dkms install -m tarakernel -v "$old" -k "$target" || true
            depmod -a "$target"
        fi
        exit 1
    fi
    depmod -a "$target"
    if [[ -n "$old" && "$old" != "$version" ]]; then
        echo "tarakernel $old replaced by $version for $target."
    else
        echo "tarakernel $version is installed for $target."
    fi
done

for target in "${targets[@]}"; do
    module_vermagic="$(modinfo -k "$target" -F vermagic tarakernel)"
    [[ "${module_vermagic%% *}" == "$target" ]] || {
        echo "Installed tarakernel does not match kernel $target" >&2
        exit 1
    }
    [[ "$(installed_version "$target")" == "$version" ]] || {
        echo "DKMS installation of $version for $target was not verified" >&2
        exit 1
    }
done

prune_old_versions "$version" ${previous[@]+"${previous[@]}"}

if (( ! managed_upgrade )); then
    # The check is diagnostic: a remote DB outage or schema mismatch cannot
    # prevent the kernel module and its reporting service from starting.
    if systemctl cat taralink.service >/dev/null 2>&1; then
        dropin=/etc/systemd/system/taralink.service.d
        install -d "$dropin"
        printf '[Service]\nExecStartPre=-/usr/bin/perl %s/misc/check_db_version.pl\n' "$repo_root" > "$dropin/20-db-version-check.conf"
        systemctl daemon-reload
    fi
    bash "$repo_root/misc/install_db_migrations.sh"
fi
echo "DKMS module $version verified for $kernel and selected next kernel $next_kernel."
loaded="$(cat /sys/module/tarakernel/srcversion 2>/dev/null || true)"
built="$(modinfo -k "$kernel" -F srcversion tarakernel 2>/dev/null || true)"
if [[ -n "$loaded" && "$loaded" != "$built" ]]; then
    echo "The running module was not replaced; the new build is used from the next reboot."
fi
