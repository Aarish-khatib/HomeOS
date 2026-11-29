#!/usr/bin/env bash
set -Eeuo pipefail

if [[ $# -ne 1 || ! "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~][-A-Za-z0-9.]+)?$ ]]; then
  echo "usage: $0 VERSION" >&2
  exit 2
fi

version="$1"
script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(cd -- "$script_dir/.." && pwd)"
stage_dir="$(mktemp -d)"
trap 'rm -rf -- "$stage_dir"' EXIT

for architecture in amd64 arm64; do
  package="$project_dir/dist/homeos_${version}_${architecture}.deb"
  checksum="$package.sha256"
  if [[ ! -f "$package" || -L "$package" || ! -f "$checksum" || -L "$checksum" ]]; then
    echo "The $architecture package or checksum is missing or unsafe." >&2
    exit 1
  fi
  (
    cd -- "$(dirname -- "$package")"
    sha256sum -c "$(basename -- "$checksum")"
  ) >/dev/null
  [[ "$(dpkg-deb -f "$package" Package)" == homeos ]] || { echo "Unexpected package name for $architecture." >&2; exit 1; }
  [[ "$(dpkg-deb -f "$package" Version)" == "$version" ]] || { echo "Unexpected package version for $architecture." >&2; exit 1; }
  [[ "$(dpkg-deb -f "$package" Architecture)" == "$architecture" ]] || { echo "Unexpected package architecture for $architecture." >&2; exit 1; }

  root="$stage_dir/$architecture"
  control="$stage_dir/control-$architecture"
  mkdir -p "$root" "$control"
  dpkg-deb -x "$package" "$root"
  dpkg-deb -e "$package" "$control"
  while IFS='|' read -r source relative; do
    [[ -n "$source" && -n "$relative" ]] || continue
    packaged_document="$root/usr/share/doc/homeos/$relative"
    if [[ ! -f "$packaged_document" || -L "$packaged_document" ]] || ! cmp -s "$project_dir/$source" "$packaged_document"; then
      echo "Packaged document $relative does not match current source for $architecture." >&2
      exit 1
    fi
  done <<'DOCUMENTS'
api/openapi.yaml|openapi.yaml
docs/OPERATIONS.md|OPERATIONS.md
docs/RECOVERY.md|RECOVERY.md
docs/CATALOG.md|CATALOG.md
docs/MINECRAFT.md|MINECRAFT.md
docs/ASSISTANT.md|ASSISTANT.md
minecraft/client-engine/RELEASE-CHECKLIST.md|MINECRAFT-CLIENT-RELEASE-CHECKLIST.md
docs/APP-BACKUP.md|APP-BACKUP.md
docs/APP-UPDATES.md|APP-UPDATES.md
docs/SECURITY.md|SECURITY.md
docs/ATLAS-EVIDENCE.md|ATLAS-EVIDENCE.md
docs/WORKERS.md|WORKERS.md
docs/WORKER-AGENT.md|WORKER-AGENT.md
docs/DATA-GOVERNANCE.md|DATA-GOVERNANCE.md
docs/DATA-EXPORT.md|DATA-EXPORT.md
docs/SUPPORT-BUNDLE.md|SUPPORT-BUNDLE.md
docs/DATA-MAP.md|DATA-MAP.md
docs/backup-schedule.example.json|backup-schedule.example.json
DOCUMENTS
  grep -Fxq /etc/homeos/homeos-minecraft-runner.env "$control/conffiles" || {
    echo "The runner profile config is not registered as a conffile for $architecture." >&2
    exit 1
  }
  systemd_dir="$root/usr/lib/systemd/system"
  mkdir -p "$systemd_dir"
  for target in basic.target sysinit.target network-online.target shutdown.target; do
    if [[ ! -e "$systemd_dir/$target" ]]; then
      cat > "$systemd_dir/$target" <<EOF
[Unit]
Description=Temporary dependency stub for isolated unit validation ($target)
EOF
    fi
  done
  runner="$root/usr/lib/homeos/homeos-minecraft-runner"
  transfer_keygen="$root/usr/lib/homeos/homeos-minecraft-transfer-keygen"
  transfer_age_keygen="$root/usr/lib/homeos/homeos-minecraft-transfer-age-keygen"
  profile_config="$root/etc/homeos/homeos-minecraft-runner.env"
  service="$root/usr/lib/systemd/system/homeos-minecraft-runner.service"
  stage_service="$root/usr/lib/systemd/system/homeos-minecraft-stage-target@.service"
  [[ -x "$runner" && -f "$service" && ! -L "$service" && -f "$stage_service" && ! -L "$stage_service" ]] || { echo "Runner binary or service unit is missing from $architecture." >&2; exit 1; }
  [[ -x "$transfer_keygen" && ! -L "$transfer_keygen" ]] || { echo "Transfer signing-key provisioner is missing or unsafe for $architecture." >&2; exit 1; }
  [[ -x "$transfer_age_keygen" && ! -L "$transfer_age_keygen" ]] || { echo "Transfer age-key provisioner is missing or unsafe for $architecture." >&2; exit 1; }
  [[ -f "$profile_config" && ! -L "$profile_config" && "$(stat -c %u "$profile_config")" == 0 && "$(stat -c %g "$profile_config")" == 0 && "$(stat -c %a "$profile_config")" == 600 ]] || {
    echo "Runner profile config has an unsafe packaged owner or mode for $architecture." >&2
    exit 1
  }
  grep -Fxq 'HOMEOS_MINECRAFT_PROFILE_ID=' "$profile_config" || { echo "Runner profile config is malformed for $architecture." >&2; exit 1; }
  sh -n "$control/preinst"
  sh -n "$control/postinst"
  machine="$(readelf -h "$runner" | awk -F: '/Machine:/ {sub(/^[[:space:]]+/, "", $2); print $2}')"
  case "$architecture:$machine" in
    amd64:*X86-64*) ;;
    arm64:*AArch64*) ;;
    *) echo "The $architecture runner ELF machine is unexpected: $machine" >&2; exit 1 ;;
  esac
  keygen_machine="$(readelf -h "$transfer_keygen" | awk -F: '/Machine:/ {sub(/^[[:space:]]+/, "", $2); print $2}')"
  case "$architecture:$keygen_machine" in
    amd64:*X86-64*) ;;
    arm64:*AArch64*) ;;
    *) echo "The $architecture transfer-keygen ELF machine is unexpected: $keygen_machine" >&2; exit 1 ;;
  esac
  transfer_age_keygen_machine="$(readelf -h "$transfer_age_keygen" | awk -F: '/Machine:/ {sub(/^[[:space:]]+/, "", $2); print $2}')"
  case "$architecture:$transfer_age_keygen_machine" in
    amd64:*X86-64*) ;;
    arm64:*AArch64*) ;;
    *) echo "The $architecture transfer-age-keygen ELF machine is unexpected: $transfer_age_keygen_machine" >&2; exit 1 ;;
  esac
  systemd-analyze --root="$root" verify /usr/lib/systemd/system/homeos-minecraft-runner.service
  systemd-analyze --root="$root" verify /usr/lib/systemd/system/homeos-minecraft-stage-target@.service
  printf 'Verified %s (%s, runner %s, transfer-keygen %s, transfer-age-keygen %s).\n' "$(basename -- "$package")" "$architecture" "$machine" "$keygen_machine" "$transfer_age_keygen_machine"
done
