#!/usr/bin/env bash
# The integration tests that need simulated hardware, run in a VM (#977,
# #979).
#
#   scripts/sim-lane.sh [<test binary argument>...]    default: genl_sim
#
# mac80211_hwsim (nl80211, hwsim) and netdevsim (devlink) are in neither the
# privileged CI lane's kernel nor a cloud kernel, so the tests that need them
# skip there (CI_SKIPS.txt). This builds a kernel with both built in and runs
# those tests in a VM, as root, where a skip for either module is a failure.
# The arguments go to the test binary as they are: test name filters,
# `--exact`, `--nocapture`.
#
# It needs podman, and cargo for the test binary, which is built on the host
# with the privileged lane's features. A container (Debian 13) builds the
# kernel from Debian's linux-source-6.12 and boots it under qemu, with the
# container's root as the VM's, over 9p. The kernel is built once (about six
# minutes on six CPUs) and kept in $SIM_LANE_DIR, by default
# <cargo target dir>/sim-lane; delete its bzImage to rebuild. qemu uses KVM
# when /dev/kvm is writable, and TCG otherwise, where a run takes a minute
# more.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
target=${CARGO_TARGET_DIR:-$root/target}
lane=${SIM_LANE_DIR:-$target/sim-lane}
image=localhost/nlink-sim-lane:1
features=lab,sockdiag,namespace_watcher,process,serde,replay,tuntap
args=("$@")
[ ${#args[@]} -gt 0 ] || args=(genl_sim)
mkdir -p "$lane"
target=$(realpath "$target")
lane=$(realpath "$lane")

say() { printf 'sim-lane: %s\n' "$*" >&2; }

# The image: the kernel's build tools, qemu, and the tools the tests compare
# nlink with (`iw`, `devlink` from iproute2).
if ! podman image exists "$image"; then
    say "building $image"
    podman build -q -t "$image" -f - "$lane" <<'EOF'
FROM docker.io/library/debian:13-slim
ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      build-essential flex bison bc libelf-dev libssl-dev cpio kmod xz-utils \
      qemu-system-x86 iproute2 iw ca-certificates \
    && rm -rf /var/lib/apt/lists/*
EOF
fi

# The kernel: x86_64's defconfig, plus the namespaces, the 9p root and the
# devices the tests need, all built in, with no debug info.
if [ ! -s "$lane/bzImage" ]; then
    say "building the kernel in $lane"
    podman run --rm -v "$lane:/lane" -w /lane "$image" bash -euc '
        apt-get update -qq
        (cd /tmp && apt-get download -qq linux-source-6.12)
        dpkg-deb --fsys-tarfile /tmp/linux-source-6.12_*.deb \
            | tar -xO ./usr/src/linux-source-6.12.tar.xz | tar -xJ
        cd linux-source-6.12
        make -s defconfig
        ./scripts/config \
            -e NAMESPACES -e NET_NS -e PID_NS -e UTS_NS -e IPC_NS -e USER_NS \
            -e VIRTIO -e VIRTIO_PCI -e NET_9P -e NET_9P_VIRTIO -e 9P_FS \
            -e TMPFS -e DEVTMPFS -e DEVTMPFS_MOUNT -e DEBUG_FS \
            -e VETH -e DUMMY -e IPV6 -e ETHTOOL_NETLINK \
            -e NET_DEVLINK -e NETDEVSIM \
            -e RFKILL -e CFG80211 -e MAC80211 -e MAC80211_HWSIM \
            -d DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT -d DEBUG_INFO_DWARF4 \
            -d DEBUG_INFO_DWARF5 -e DEBUG_INFO_NONE \
            -d DRM -d SOUND -d USB_SUPPORT
        make -s olddefconfig
        for option in NETDEVSIM MAC80211_HWSIM NET_9P_VIRTIO 9P_FS; do
            grep -qx "CONFIG_$option=y" .config || { echo "CONFIG_$option is not built in"; exit 1; }
        done
        make -s -j"$(nproc)" bzImage
        cp arch/x86/boot/bzImage modules.builtin /lane/
        cd /lane
        rm -rf linux-source-6.12'
fi

say "building the test binary"
bin=$(cd "$root" && cargo test -q -p nlink --test integration --features "$features" \
    --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("reason") == "compiler-artifact" and m["target"]["name"] == "integration" \
            and m.get("executable"):
        print(m["executable"])')
[ -n "$bin" ] || { say "no test binary"; exit 1; }

# The VM's init: what a booted system mounts, the kernel's modules.builtin
# where has_module looks, then the tests. Its exit status comes back through
# the shared filesystem.
rm -f "$lane/status"
{
    echo '#!/bin/sh'
    echo 'export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root'
    echo 'export NLINK_TEST_STRICT_MODULES=mac80211_hwsim,netdevsim'
    echo 'mount -t proc proc /proc'
    echo 'mount -t sysfs sysfs /sys'
    echo 'mount -t devtmpfs devtmpfs /dev 2>/dev/null'
    echo 'mount -t debugfs debugfs /sys/kernel/debug'
    echo 'mount -t tmpfs tmpfs /run'
    echo 'mount -t tmpfs tmpfs /tmp'
    echo 'mkdir -p /run/netns "/lib/modules/$(uname -r)"'
    printf 'cp %q "/lib/modules/$(uname -r)/"\n' "$lane/modules.builtin"
    echo 'ip link set lo up'
    echo 'echo "sim-lane: kernel $(uname -r)"'
    printf 'cd %q\n' "$root/crates/nlink"
    printf '%q --test-threads=1' "$bin"
    printf ' %q' "${args[@]}"
    echo
    printf 'echo $? > %q\n' "$lane/status"
    echo 'echo o > /proc/sysrq-trigger'
    # Init must outlive the power-off: the 9p root goes first, a `sleep`
    # then fails to start, and an init that exits panics the kernel.
    echo 'while :; do sleep 1 2>/dev/null || :; done'
} > "$lane/init"
chmod +x "$lane/init"

accel=tcg,thread=multi
kvm=()
if [ -w /dev/kvm ]; then
    accel=kvm
    kvm=(--device /dev/kvm)
fi
cpus=$(nproc)
[ "$cpus" -le 4 ] || cpus=4
say "booting ($accel, $cpus CPUs)"
podman run --rm "${kvm[@]}" \
    -v "$root:$root:ro" -v "$target:$target" -v "$lane:$lane" \
    "$image" timeout 30m qemu-system-x86_64 \
    -accel "$accel" -m 2048 -smp "$cpus" -nographic -no-reboot \
    -kernel "$lane/bzImage" \
    -fsdev local,id=root,path=/,security_model=none,multidevs=remap \
    -device virtio-9p-pci,fsdev=root,mount_tag=/dev/root \
    -append "root=/dev/root rootfstype=9p rootflags=trans=virtio,version=9p2000.L,msize=262144 rw console=ttyS0 panic=-1 quiet init=$lane/init mac80211_hwsim.radios=0" \
    | tee "$lane/console.log" \
    | sed -n 's/.*\(sim-lane: kernel\)/\1/; /^sim-lane: kernel/,$p' \
    || true

if [ ! -f "$lane/status" ]; then
    # No status: the VM never reached the tests, or they never ended. The
    # console says why: a panic, a root that did not mount, a test binary
    # the container's glibc cannot load.
    say "no test status; the end of the console ($lane/console.log):"
    tail -n 30 "$lane/console.log" >&2
    exit 1
fi
status=$(cat "$lane/status")
say "test status: $status"
[ "$status" = 0 ]
