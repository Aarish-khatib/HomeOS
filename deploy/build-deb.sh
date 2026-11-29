#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
  echo "usage: $0 VERSION [amd64|arm64]" >&2
  exit 2
fi

version="$1"
architecture="${2:-$(dpkg --print-architecture)}"
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.+~][-A-Za-z0-9.]+)?$ ]]; then
  echo "version must be a Debian-safe numeric semantic version" >&2
  exit 2
fi
case "$architecture" in
  amd64) go_arch=amd64 ;;
  arm64) go_arch=arm64 ;;
  *) echo "unsupported architecture: $architecture" >&2; exit 2 ;;
esac

script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(cd -- "$script_dir/.." && pwd)"
output_dir="$project_dir/dist"
stage_dir="$(mktemp -d)"
trap 'rm -rf -- "$stage_dir"' EXIT
root="$stage_dir/root"
mkdir -p "$root/DEBIAN" "$root/usr/lib/homeos" "$root/usr/lib/systemd/system" \
  "$root/usr/lib/systemd/system/docker.service.d" \
  "$root/usr/share/doc/homeos" "$root/etc/homeos/catalog-keys" \
  "$root/etc/homeos/docker-cli" \
  "$root/var/lib/homeos-projects" \
  "$root/var/lib/homeos-app-secrets" \
  "$root/usr/lib/homeos/modules/minecraft"
chmod 0700 "$root/var/lib/homeos-app-secrets"
printf 'HOMEOS_MINECRAFT_PROFILE_ID=\n' > "$root/etc/homeos/homeos-minecraft-runner.env"
chmod 0600 "$root/etc/homeos/homeos-minecraft-runner.env"

for command_name in homeosd homeos-host homeos-catalog-index homeos-catalog-import \
  homeos-catalog-keygen homeos-catalog-pack homeos-session-keygen homeos-db-backup homeos-mrpack-inspect \
  homeos-app-backup homeos-app-backup-scheduler homeos-app-update homeos-owner-recovery homeos-worker homeos-backup-signing-keygen homeos-minecraft-placement-keygen homeos-minecraft-transfer-keygen homeos-minecraft-transfer-age-keygen \
  homeos-data-export homeos-support homeos-minecraft-runner; do
  if [[ "$command_name" == homeos-minecraft-runner ]]; then
    (cd "$project_dir" && GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 \
      go build -trimpath -buildvcs=false -ldflags "-X homeos/internal/minecraft/runnernode.runnerBuildVersion=$version" \
      -o "$root/usr/lib/homeos/$command_name" "./cmd/$command_name")
  else
    (cd "$project_dir" && GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 \
      go build -trimpath -buildvcs=false -o "$root/usr/lib/homeos/$command_name" "./cmd/$command_name")
  fi
done
(cd "$project_dir" && GOOS=linux GOARCH="$go_arch" CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -o "$root/usr/lib/homeos/homeos-app-egress" ./cmd/homeos-app-egress)
for catalog_key in "$script_dir"/catalog-keys/*.pub; do
  [[ -f "$catalog_key" && ! -L "$catalog_key" ]] || continue
  install -m 0644 "$catalog_key" "$root/etc/homeos/catalog-keys/$(basename -- "$catalog_key")"
done
install -m 0644 "$script_dir/systemd/homeos.service" "$root/usr/lib/systemd/system/homeos.service"
install -m 0644 "$script_dir/systemd/homeos-host.service" "$root/usr/lib/systemd/system/homeos-host.service"
install -m 0644 "$script_dir/systemd/homeos-app-backup-scheduled.service" "$root/usr/lib/systemd/system/homeos-app-backup-scheduled.service"
install -m 0644 "$script_dir/systemd/homeos-app-backup.timer" "$root/usr/lib/systemd/system/homeos-app-backup.timer"
install -m 0644 "$script_dir/systemd/homeos-worker.service" "$root/usr/lib/systemd/system/homeos-worker.service"
install -m 0644 "$script_dir/systemd/homeos-minecraft-runner.service" "$root/usr/lib/systemd/system/homeos-minecraft-runner.service"
install -m 0644 "$script_dir/systemd/homeos-minecraft-stage-target@.service" "$root/usr/lib/systemd/system/homeos-minecraft-stage-target@.service"
install -m 0644 "$script_dir/systemd/homeos-app-egress.service" "$root/usr/lib/systemd/system/homeos-app-egress.service"
install -m 0644 "$script_dir/systemd/docker.service.d/homeos-app-egress.conf" "$root/usr/lib/systemd/system/docker.service.d/homeos-app-egress.conf"
install -m 0644 "$project_dir/api/openapi.yaml" "$root/usr/share/doc/homeos/openapi.yaml"
install -m 0644 "$project_dir/docs/OPERATIONS.md" "$root/usr/share/doc/homeos/OPERATIONS.md"
install -m 0644 "$project_dir/docs/RECOVERY.md" "$root/usr/share/doc/homeos/RECOVERY.md"
install -m 0644 "$project_dir/docs/CATALOG.md" "$root/usr/share/doc/homeos/CATALOG.md"
install -m 0644 "$project_dir/docs/MINECRAFT.md" "$root/usr/share/doc/homeos/MINECRAFT.md"
install -m 0644 "$project_dir/docs/ASSISTANT.md" "$root/usr/share/doc/homeos/ASSISTANT.md"
install -m 0644 "$project_dir/minecraft/client-engine/RELEASE-CHECKLIST.md" "$root/usr/share/doc/homeos/MINECRAFT-CLIENT-RELEASE-CHECKLIST.md"
install -m 0644 "$project_dir/docs/APP-BACKUP.md" "$root/usr/share/doc/homeos/APP-BACKUP.md"
install -m 0644 "$project_dir/docs/APP-UPDATES.md" "$root/usr/share/doc/homeos/APP-UPDATES.md"
install -m 0644 "$project_dir/docs/SECURITY.md" "$root/usr/share/doc/homeos/SECURITY.md"
install -m 0644 "$project_dir/docs/ATLAS-EVIDENCE.md" "$root/usr/share/doc/homeos/ATLAS-EVIDENCE.md"
install -m 0644 "$project_dir/docs/WORKERS.md" "$root/usr/share/doc/homeos/WORKERS.md"
install -m 0644 "$project_dir/docs/WORKER-AGENT.md" "$root/usr/share/doc/homeos/WORKER-AGENT.md"
install -m 0644 "$project_dir/docs/DATA-GOVERNANCE.md" "$root/usr/share/doc/homeos/DATA-GOVERNANCE.md"
install -m 0644 "$project_dir/docs/DATA-EXPORT.md" "$root/usr/share/doc/homeos/DATA-EXPORT.md"
install -m 0644 "$project_dir/docs/SUPPORT-BUNDLE.md" "$root/usr/share/doc/homeos/SUPPORT-BUNDLE.md"
install -m 0644 "$project_dir/docs/DATA-MAP.md" "$root/usr/share/doc/homeos/DATA-MAP.md"
install -m 0644 "$project_dir/docs/backup-schedule.example.json" "$root/usr/share/doc/homeos/backup-schedule.example.json"
install -m 0644 "$project_dir/../Minecraft server/homeos_adapter/status.py" "$root/usr/lib/homeos/modules/minecraft/status.py"
install -m 0644 "$project_dir/../Minecraft server/homeos_adapter/process_evidence.py" "$root/usr/lib/homeos/modules/minecraft/process_evidence.py"
install -m 0644 "$project_dir/../Minecraft server/homeos_adapter/status.schema.json" "$root/usr/lib/homeos/modules/minecraft/status.schema.json"

cat > "$root/DEBIAN/control" <<EOF
Package: homeos
Version: $version
Section: admin
Priority: optional
Architecture: $architecture
Depends: adduser, nftables, python3-minimal, systemd, docker.io | docker-ce, docker-compose-v2 | docker-compose-plugin
Maintainer: HomeOS Project <maintainers@homeos.invalid>
Description: HomeOS household server control plane and restricted host helper
 A loopback-only Go control service, an opt-in signed worker heartbeat client,
 a fixed-operation privileged helper,
 signed offline catalog tools, systemd units, and operational documentation.
EOF

cat > "$root/DEBIAN/conffiles" <<'EOF'
/usr/lib/systemd/system/homeos.service
/usr/lib/systemd/system/homeos-host.service
/usr/lib/systemd/system/homeos-worker.service
/usr/lib/systemd/system/homeos-minecraft-runner.service
/usr/lib/systemd/system/homeos-minecraft-stage-target@.service
/usr/lib/systemd/system/homeos-app-egress.service
/usr/lib/systemd/system/docker.service.d/homeos-app-egress.conf
/etc/homeos/homeos-minecraft-runner.env
/etc/homeos/catalog-keys/homeos-default.pub
EOF

# Do not install Docker's egress startup guard unless every existing HomeOS
# network is represented by the durable policy registry. Keep this check in
# preinst because dpkg has not unpacked the migration binary yet.
cat > "$root/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -eu
registry=/var/lib/homeos-app-egress/registry.json
if ! command -v systemctl >/dev/null 2>&1 || ! systemctl is-active --quiet docker.service; then
  echo "HomeOS egress install requires Docker to be running so existing networks can be checked safely." >&2
  exit 1
fi
if ! command -v docker >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
  echo "HomeOS egress install cannot inspect Docker networks or validate the registry." >&2
  exit 1
fi
python3 - "$registry" <<'PY'
EOF
cat "$script_dir/egress_preflight.py" >> "$root/DEBIAN/preinst"
cat >> "$root/DEBIAN/preinst" <<'EOF'
PY
exit 0
EOF
chmod 0755 "$root/DEBIAN/preinst"

cat > "$root/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
# BEGIN runner-transfers-dir helper
ensure_runner_transfers_dir() {
  runner_parent=$1
  runner_owner=$2
  runner_group=$3
  runner_transfers="$runner_parent/transfers"
  if [ -L "$runner_transfers" ]; then
    echo "Refusing a symlinked Minecraft runner transfers directory: $runner_transfers" >&2
    return 1
  elif [ ! -e "$runner_transfers" ]; then
    install -d -o "$runner_owner" -g "$runner_group" -m 0700 "$runner_transfers"
  elif [ ! -d "$runner_transfers" ] || [ "$(stat -c %u "$runner_transfers")" != "$runner_owner" ] ||
    [ "$(stat -c %g "$runner_transfers")" != "$runner_group" ] || [ "$(stat -c %a "$runner_transfers")" != 700 ]; then
    echo "Refusing an unexpected Minecraft runner transfers directory owner or mode: $runner_transfers" >&2
    return 1
  fi
}
# END runner-transfers-dir helper
if ! getent group homeos >/dev/null; then
  addgroup --system homeos
fi
if ! getent group homeos-backup-read >/dev/null; then
  addgroup --system homeos-backup-read
fi
if ! getent group homeos-minecraft-control >/dev/null; then
  addgroup --system homeos-minecraft-control
fi
if ! getent group homeos-mc-place-sign >/dev/null; then
  addgroup --system homeos-mc-place-sign
fi
if ! getent group homeos-app-egress-control >/dev/null; then
  addgroup --system homeos-app-egress-control
fi
if ! getent group homeos-minecraft-runner >/dev/null; then
  addgroup --system homeos-minecraft-runner
fi
backup_members=$(getent group homeos-backup-read | cut -d: -f4)
if [ -n "$backup_members" ]; then
  echo "The homeos-backup-read group must not contain ordinary account members" >&2
  exit 1
fi
minecraft_members=$(getent group homeos-minecraft-control | cut -d: -f4)
if [ -n "$minecraft_members" ]; then
  echo "The homeos-minecraft-control group must not contain ordinary account members" >&2
  exit 1
fi
placement_signing_members=$(getent group homeos-mc-place-sign | cut -d: -f4)
if [ -n "$placement_signing_members" ]; then
  echo "The homeos-mc-place-sign group must not contain ordinary account members" >&2
  exit 1
fi
egress_members=$(getent group homeos-app-egress-control | cut -d: -f4)
if [ -n "$egress_members" ]; then
  echo "The homeos-app-egress-control group must not contain ordinary account members" >&2
  exit 1
fi
runner_members=$(getent group homeos-minecraft-runner | cut -d: -f4)
if [ -n "$runner_members" ]; then
  echo "The homeos-minecraft-runner group must not contain supplementary members" >&2
  exit 1
fi
if ! getent passwd homeos >/dev/null; then
  adduser --system --ingroup homeos --no-create-home --home /nonexistent \
    --shell /usr/sbin/nologin --disabled-login homeos
fi
if ! getent group homeos-worker >/dev/null; then
  addgroup --system homeos-worker
fi
if ! getent passwd homeos-worker >/dev/null; then
  adduser --system --ingroup homeos-worker --no-create-home --home /nonexistent \
    --shell /usr/sbin/nologin --disabled-login homeos-worker
fi
if ! getent passwd homeos-minecraft-runner >/dev/null; then
  adduser --system --ingroup homeos-minecraft-runner --no-create-home --home /nonexistent \
    --shell /usr/sbin/nologin --disabled-login homeos-minecraft-runner
fi
runner_state_dir=/var/lib/homeos-minecraft-runner
if [ -L "$runner_state_dir" ]; then
  echo "Refusing a symlinked Minecraft runner state directory: $runner_state_dir" >&2
  exit 1
elif [ ! -e "$runner_state_dir" ]; then
  install -d -o root -g homeos-minecraft-runner -m 0750 "$runner_state_dir"
elif [ ! -d "$runner_state_dir" ] || [ "$(stat -c %u "$runner_state_dir")" != 0 ] || [ "$(stat -c %g "$runner_state_dir")" != "$(getent group homeos-minecraft-runner | cut -d: -f3)" ] || [ "$(stat -c %a "$runner_state_dir")" != 750 ]; then
  echo "Refusing an unexpected Minecraft runner state directory owner or mode: $runner_state_dir" >&2
  exit 1
fi
runner_uid=$(id -u homeos-minecraft-runner)
runner_gid=$(getent group homeos-minecraft-runner | cut -d: -f3)
runner_transfers_dir="$runner_state_dir/transfers"
for runner_state_file in "$runner_state_dir"/* "$runner_state_dir"/.[!.]* "$runner_state_dir"/..?*; do
  [ -e "$runner_state_file" ] || [ -L "$runner_state_file" ] || continue
  case "${runner_state_file##*/}" in
    identity.json)
      if [ -L "$runner_state_file" ] || [ ! -f "$runner_state_file" ] ||
        [ "$(stat -c %u "$runner_state_file")" != 0 ] ||
        [ "$(stat -c %g "$runner_state_file")" != "$runner_gid" ] ||
        [ "$(stat -c %a "$runner_state_file")" != 640 ]; then
        echo "Refusing an unexpected Minecraft runner identity file or state object" >&2
        exit 1
      fi
      ;;
    transfers)
      if [ -L "$runner_state_file" ] || [ ! -d "$runner_state_file" ]; then
        echo "Refusing an unsafe Minecraft runner transfers path: $runner_transfers_dir" >&2
        exit 1
      fi
      ;;
    *)
      echo "Refusing an unexpected Minecraft runner identity file or state object" >&2
      exit 1
      ;;
  esac
done
ensure_runner_transfers_dir "$runner_state_dir" "$runner_uid" "$runner_gid"
worker_state_dir=/var/lib/homeos-worker
if [ -L "$worker_state_dir" ]; then
  echo "Refusing a symlinked worker state directory: $worker_state_dir" >&2
  exit 1
elif [ ! -e "$worker_state_dir" ]; then
  install -d -o homeos-worker -g homeos-worker -m 0700 "$worker_state_dir"
elif [ ! -d "$worker_state_dir" ] || [ "$(stat -c %u "$worker_state_dir")" != "$(id -u homeos-worker)" ] || [ "$(stat -c %g "$worker_state_dir")" != "$(getent group homeos-worker | cut -d: -f3)" ] || [ "$(stat -c %a "$worker_state_dir")" != 700 ]; then
  echo "Refusing an unexpected worker state directory owner or mode: $worker_state_dir" >&2
  exit 1
fi
install -d -o root -g homeos -m 0750 /etc/homeos /etc/homeos/catalog-keys
runner_env_file=/etc/homeos/homeos-minecraft-runner.env
if [ -L "$runner_env_file" ]; then
  echo "Refusing a symlinked Minecraft runner environment file: $runner_env_file" >&2
  exit 1
elif [ ! -e "$runner_env_file" ]; then
  runner_env_temp="$runner_env_file.new.$$"
  (umask 077; printf 'HOMEOS_MINECRAFT_PROFILE_ID=\n' > "$runner_env_temp")
  chown root:root "$runner_env_temp"
  chmod 0600 "$runner_env_temp"
  if [ ! -e "$runner_env_file" ] && [ ! -L "$runner_env_file" ]; then
    mv -- "$runner_env_temp" "$runner_env_file"
  else
    rm -f -- "$runner_env_temp"
  fi
fi
if [ -L "$runner_env_file" ] || [ ! -f "$runner_env_file" ] ||
  [ "$(stat -c %u "$runner_env_file")" != 0 ] || [ "$(stat -c %g "$runner_env_file")" != 0 ] ||
  [ "$(stat -c %a "$runner_env_file")" != 600 ]; then
  echo "Refusing an unexpected Minecraft runner environment file owner or mode: $runner_env_file" >&2
  exit 1
fi
backup_trust_dir=/etc/homeos/backup-signing-keys
if [ -L "$backup_trust_dir" ]; then
  echo "Refusing a symlinked backup signing trust directory: $backup_trust_dir" >&2
  exit 1
elif [ ! -e "$backup_trust_dir" ]; then
  install -d -o root -g homeos -m 0750 "$backup_trust_dir"
elif [ ! -d "$backup_trust_dir" ] || [ "$(stat -c %u "$backup_trust_dir")" != 0 ] || [ "$(stat -c %g "$backup_trust_dir")" != "$(getent group homeos | cut -d: -f3)" ] || [ "$(stat -c %a "$backup_trust_dir")" != 750 ]; then
  echo "Refusing an unexpected backup signing trust directory owner or mode: $backup_trust_dir" >&2
  exit 1
fi
install -d -o root -g root -m 0700 /etc/homeos/docker-cli
install -d -o root -g root -m 0700 /var/lib/homeos-app-updates
install -d -o root -g root -m 0700 /var/lib/homeos-app-egress
app_secret_dir=/var/lib/homeos-app-secrets
if [ -L "$app_secret_dir" ]; then
  echo "Refusing a symlinked app secret directory: $app_secret_dir" >&2
  exit 1
elif [ ! -e "$app_secret_dir" ]; then
  install -d -o root -g root -m 0700 "$app_secret_dir"
elif [ ! -d "$app_secret_dir" ] || [ "$(stat -c %u "$app_secret_dir")" != 0 ] || [ "$(stat -c %g "$app_secret_dir")" != 0 ] || [ "$(stat -c %a "$app_secret_dir")" != 700 ]; then
  echo "Refusing an unexpected app secret directory owner or mode: $app_secret_dir" >&2
  exit 1
fi
install -d -o root -g root -m 0700 /var/lib/homeos-app-backup
install -d -o root -g root -m 0700 /var/lib/homeos-app-backup/api-requests
install -d -o root -g homeos -m 0750 /var/lib/homeos-projects
if [ ! -e /etc/homeos/homeos-host.env ]; then
  printf 'HOMEOS_CLIENT_UID=%s\n' "$(id -u homeos)" > /etc/homeos/homeos-host.env
  chown root:root /etc/homeos/homeos-host.env
  chmod 0600 /etc/homeos/homeos-host.env
fi
if command -v systemctl >/dev/null 2>&1; then
  was_homeos_active=0
  was_helper_active=0
  if systemctl is-active --quiet homeos.service; then
    was_homeos_active=1
  fi
  if systemctl is-active --quiet homeos-host.service; then
    was_helper_active=1
  fi
  if [ "$was_homeos_active" -eq 1 ]; then
      systemctl stop homeos.service
  fi
  if [ "$was_helper_active" -eq 1 ]; then
    systemctl stop homeos-host.service
  fi
  state_dir=/var/lib/homeos
  homeos_uid=$(id -u homeos)
  homeos_gid=$(getent group homeos | cut -d: -f3)
  backup_gid=$(getent group homeos-backup-read | cut -d: -f3)
  if [ -L "$state_dir" ]; then
    echo "Refusing to migrate symlinked HomeOS state directory: $state_dir" >&2
    exit 1
  fi
  if [ ! -e "$state_dir" ]; then
    install -d -o homeos -g homeos-backup-read -m 02750 "$state_dir"
  else
    if [ ! -d "$state_dir" ] || [ "$(stat -c %u "$state_dir")" != "$homeos_uid" ]; then
      echo "Refusing to migrate unexpected HomeOS state directory owner or type" >&2
      exit 1
    fi
    state_gid=$(stat -c %g "$state_dir")
    state_mode=$(stat -c %a "$state_dir")
    if { [ "$state_gid" != "$homeos_gid" ] && [ "$state_gid" != "$backup_gid" ]; } || { [ "$state_mode" != 700 ] && [ "$state_mode" != 2750 ]; }; then
      echo "Refusing to migrate unexpected HomeOS state directory group or mode" >&2
      exit 1
    fi
    for path in "$state_dir/homeos.db" "$state_dir/homeos.db-wal" "$state_dir/homeos.db-shm"; do
      if [ -L "$path" ]; then
        echo "Refusing to migrate symlinked HomeOS database object: $path" >&2
        exit 1
      fi
      if [ -e "$path" ]; then
        if [ ! -f "$path" ] || [ "$(stat -c %u "$path")" != "$homeos_uid" ]; then
          echo "Refusing to migrate unexpected HomeOS database owner or type: $path" >&2
          exit 1
        fi
        file_gid=$(stat -c %g "$path")
        file_mode=$(stat -c %a "$path")
        if { [ "$file_gid" != "$homeos_gid" ] && [ "$file_gid" != "$backup_gid" ]; } || { [ "$file_mode" != 600 ] && [ "$file_mode" != 640 ]; }; then
          echo "Refusing to migrate unexpected HomeOS database group or mode: $path" >&2
          exit 1
        fi
        chgrp homeos-backup-read "$path"
        chmod 0640 "$path"
      fi
    done
    for path in "$state_dir"/* "$state_dir"/.[!.]* "$state_dir"/..?*; do
      [ -e "$path" ] || [ -L "$path" ] || continue
      case "${path##*/}" in
        homeos.db|homeos.db-wal|homeos.db-shm) ;;
        catalog)
          directory_mode=$(stat -c %a "$path" 2>/dev/null || true)
          if [ -L "$path" ] || [ ! -d "$path" ] || [ "$(stat -c %u "$path")" != "$homeos_uid" ] || [ "$(stat -c %g "$path")" != "$homeos_gid" ] || { [ "$directory_mode" != 700 ] && [ "$directory_mode" != 2700 ]; }; then
            echo "Refusing to migrate unexpected HomeOS catalog directory" >&2
            exit 1
          fi
          chmod g-s "$path"
          chmod 0700 "$path"
          ;;
        minecraft)
          directory_mode=$(stat -c %a "$path" 2>/dev/null || true)
          if [ -L "$path" ] || [ ! -d "$path" ] || [ "$(stat -c %u "$path")" != "$homeos_uid" ] || [ "$(stat -c %g "$path")" != "$homeos_gid" ] || { [ "$directory_mode" != 700 ] && [ "$directory_mode" != 2700 ]; }; then
            echo "Refusing to migrate unexpected HomeOS Minecraft directory" >&2
            exit 1
          fi
          chmod g-s "$path"
          chmod 0700 "$path"
          ;;
        *)
          echo "Refusing to migrate unexpected top-level HomeOS state object: ${path##*/}" >&2
          exit 1
          ;;
      esac
    done
    chown homeos:homeos-backup-read "$state_dir"
    chmod 02750 "$state_dir"
  fi
  install -d -o homeos -g homeos -m 0700 /var/lib/homeos/catalog
  chmod g-s /var/lib/homeos/catalog
  chmod 0700 /var/lib/homeos/catalog
  minecraft_state_dir="$state_dir/minecraft"
  if [ -L "$minecraft_state_dir" ]; then
    echo "Refusing a symlinked HomeOS Minecraft state directory: $minecraft_state_dir" >&2
    exit 1
  elif [ ! -e "$minecraft_state_dir" ]; then
    install -d -o homeos -g homeos -m 0700 "$minecraft_state_dir"
  elif [ ! -d "$minecraft_state_dir" ] || [ "$(stat -c %u "$minecraft_state_dir")" != "$homeos_uid" ] || [ "$(stat -c %g "$minecraft_state_dir")" != "$homeos_gid" ] || [ "$(stat -c %a "$minecraft_state_dir")" != 700 ]; then
    echo "Refusing an unexpected HomeOS Minecraft state directory" >&2
    exit 1
  fi
  chmod g-s "$minecraft_state_dir"
  chmod 0700 "$minecraft_state_dir"
  if [ "$was_homeos_active" -eq 1 ] || [ "$was_helper_active" -eq 1 ]; then
    systemctl daemon-reload
  else
    systemctl daemon-reload || true
  fi
  if [ "$was_helper_active" -eq 1 ]; then
    systemctl start homeos-host.service
  fi
  if [ "$was_homeos_active" -eq 1 ]; then
    systemctl start homeos.service
  fi
fi
echo "HomeOS is installed but not enabled. Configure /etc/homeos/homeos.env, create the session key with /usr/lib/homeos/homeos-session-keygen, install catalog trust keys, then review and enable the units."
exit 0
EOF
chmod 0755 "$root/DEBIAN/postinst"

cat > "$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  case "${1:-}" in
    upgrade)
      if systemctl is-active --quiet 'homeos-minecraft-stage-target@*.service'; then
        echo "A Minecraft target candidate import is running. Wait for it to finish before upgrading HomeOS." >&2
        exit 1
      fi
      ;;
    remove|deconfigure)
      systemctl stop homeos.service homeos-host.service homeos-worker.service homeos-minecraft-runner.service 'homeos-minecraft-stage-target@*.service' homeos-app-egress.service 2>/dev/null || true
      ;;
  esac
fi
exit 0
EOF
chmod 0755 "$root/DEBIAN/prerm"

cat > "$root/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload || true
fi
exit 0
EOF
chmod 0755 "$root/DEBIAN/postrm"

mkdir -p "$output_dir"
dpkg-deb --build --root-owner-group "$root" "$output_dir/homeos_${version}_${architecture}.deb" >/dev/null
sha256sum "$output_dir/homeos_${version}_${architecture}.deb" > "$output_dir/homeos_${version}_${architecture}.deb.sha256"
echo "Built $output_dir/homeos_${version}_${architecture}.deb and its SHA-256 checksum"
