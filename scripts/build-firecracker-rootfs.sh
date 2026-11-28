#!/usr/bin/env bash
set -euo pipefail

# Builds a minimal ext4 rootfs image for Firecracker microVM sessions with
# fusebox-fused, proxy-bash, fusebox-guest-agent, /dev/fuse, and a guest init preinstalled.
#
# Usage:
#   sudo ./scripts/build-firecracker-rootfs.sh ./dist ./dist/fusebox-rootfs.ext4

BIN_DIR="${1:-./dist}"
OUT_IMAGE="${2:-./dist/fusebox-rootfs.ext4}"
SIZE_MB="${SIZE_MB:-512}"

for bin in fusebox-fused proxy-bash fusebox-guest-agent; do
  if [[ ! -x "${BIN_DIR}/${bin}" ]]; then
    echo "error: missing executable ${BIN_DIR}/${bin}; build Linux binaries first" >&2
    exit 1
  fi
done

WORK_DIR="$(mktemp -d)"
MNT_DIR="$(mktemp -d)"
cleanup() {
  umount "${MNT_DIR}" 2>/dev/null || true
  rm -rf "${WORK_DIR}" "${MNT_DIR}"
}
trap cleanup EXIT

mkdir -p "$(dirname "${OUT_IMAGE}")"
truncate -s "${SIZE_MB}M" "${OUT_IMAGE}"
mkfs.ext4 -F "${OUT_IMAGE}" >/dev/null
mount -o loop "${OUT_IMAGE}" "${MNT_DIR}"

mkdir -p "${MNT_DIR}"/{bin,sbin,usr/bin,etc,proc,sys,dev,tmp,mnt/scratch,workspace,opt/fusebox/shims,opt/fusebox/run,opt/fusebox/vproc,home/sandbox}
chmod 1777 "${MNT_DIR}/tmp"

install -m 0755 "${BIN_DIR}/fusebox-fused" "${MNT_DIR}/usr/bin/fusebox-fused"
install -m 0755 "${BIN_DIR}/proxy-bash" "${MNT_DIR}/opt/fusebox/shims/proxy-bash"
install -m 0755 "${BIN_DIR}/fusebox-guest-agent" "${MNT_DIR}/usr/bin/fusebox-guest-agent"

for shim in bash sh git rg dotnet npm pnpm yarn prettier eslint clang-format openocd xsdb uname ps kill df free nproc hostname whoami id date top htop; do
  ln -sf proxy-bash "${MNT_DIR}/opt/fusebox/shims/${shim}"
done

cat > "${MNT_DIR}/sbin/fusebox-guest-init" <<'EOF'
#!/bin/sh
set -eu
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev || true

# Rootfs (/dev/vda) is attached read-only. Mount writable scratch (/dev/vdb or tmpfs)
# over tmp/home/workspace/run/vproc so guest writes cannot persist on the base image.
if [ -b /dev/vdb ]; then
  mount -o rw /dev/vdb /mnt/scratch || (mkfs.ext4 -F /dev/vdb >/dev/null 2>&1 && mount -o rw /dev/vdb /mnt/scratch) || mount -t tmpfs -o size=256M tmpfs /mnt/scratch
else
  mount -t tmpfs -o size=256M tmpfs /mnt/scratch
fi
mkdir -p /mnt/scratch/tmp /mnt/scratch/home/sandbox /mnt/scratch/workspace /mnt/scratch/run /mnt/scratch/vproc
chmod 1777 /mnt/scratch/tmp
mount --bind /mnt/scratch/tmp /tmp
mount --bind /mnt/scratch/home /home
mount --bind /mnt/scratch/workspace /workspace
mount --bind /mnt/scratch/run /opt/fusebox/run
mount --bind /mnt/scratch/vproc /opt/fusebox/vproc

export HOME="/home/sandbox"
export TMPDIR="/tmp"
export PATH="/opt/fusebox/shims:/usr/local/bin:/usr/bin:/bin"
export FUSEBOX_WORKSPACE="/workspace"
export FUSEBOX_CONTROL_SOCK="/opt/fusebox/run/ctrl.sock"

/usr/bin/fusebox-guest-agent &

/usr/bin/fusebox-fused \
  --mount /workspace \
  --control-sock "${FUSEBOX_CONTROL_SOCK}" \
  --vproc-dir /opt/fusebox/vproc &

exec /bin/sh
EOF
chmod 0755 "${MNT_DIR}/sbin/fusebox-guest-init"

echo "Built Firecracker rootfs image at ${OUT_IMAGE} (${SIZE_MB} MiB)"
