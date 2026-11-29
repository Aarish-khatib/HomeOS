#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 3 ]]; then
  echo "usage: $0 PRIVATE_KEY GENERATION OUTPUT_DIRECTORY" >&2
  exit 2
fi

private_key="$1"
generation="$2"
output_directory="$3"
if [[ ! "$generation" =~ ^[1-9][0-9]*$ ]]; then
  echo "generation must be a positive integer" >&2
  exit 2
fi
if [[ "$output_directory" != /* || "$output_directory" == / || "$output_directory" == */.. || "$output_directory" == */. ]]; then
  echo "output directory must be an absolute non-root path" >&2
  exit 2
fi
if [[ ! -f "$private_key" || -L "$private_key" || "$(stat -c %a -- "$private_key")" != 600 ]]; then
  echo "private key must be a regular, non-symlink file with mode 0600" >&2
  exit 2
fi
if [[ -e "$output_directory" || -L "$output_directory" ]]; then
  echo "output directory already exists" >&2
  exit 2
fi

script_directory="$(cd -- "$(dirname -- "$0")" && pwd)"
project_directory="$(cd -- "$script_directory/.." && pwd)"
manifest_directory="$project_directory/catalog/starter/manifests"
stage_parent="$(dirname -- "$output_directory")"
mkdir -p -- "$stage_parent"
stage_directory="$(mktemp -d "$stage_parent/.homeos-starter-catalog.XXXXXX")"
trap 'rm -rf -- "$stage_directory"' EXIT
mkdir -m 0700 -- "$stage_directory/packages" "$stage_directory/work" "$stage_directory/bin"

(cd "$project_directory" && go build -trimpath -buildvcs=false -o "$stage_directory/bin/homeos-catalog-pack" ./cmd/homeos-catalog-pack)
(cd "$project_directory" && go build -trimpath -buildvcs=false -o "$stage_directory/bin/homeos-catalog-index" ./cmd/homeos-catalog-index)
(cd "$project_directory" && go build -trimpath -buildvcs=false -o "$stage_directory/bin/homeos-catalog-verify" ./cmd/homeos-catalog-verify)

for app_id in actual-budget memos syncthing syncthing-files jellyfin kavita navidrome audiobookshelf homebox uptime-kuma mealie freshrss paperless-ngx calendar; do
  "$stage_directory/bin/homeos-catalog-pack" \
    --manifest "$manifest_directory/$app_id.json" \
    --source-id homeos-default \
    --signing-key "$private_key" \
    --ttl 720h \
    --output "$stage_directory/work/$app_id.hospkg"
done

"$stage_directory/bin/homeos-catalog-index" \
  --source-id homeos-default \
  --generation "$generation" \
  --signing-key "$private_key" \
  --ttl 720h \
  --package "$stage_directory/work/actual-budget.hospkg" \
  --package "$stage_directory/work/memos.hospkg" \
  --package "$stage_directory/work/syncthing.hospkg" \
  --package "$stage_directory/work/syncthing-files.hospkg" \
  --package "$stage_directory/work/jellyfin.hospkg" \
  --package "$stage_directory/work/kavita.hospkg" \
  --package "$stage_directory/work/navidrome.hospkg" \
  --package "$stage_directory/work/audiobookshelf.hospkg" \
  --package "$stage_directory/work/homebox.hospkg" \
  --package "$stage_directory/work/uptime-kuma.hospkg" \
  --package "$stage_directory/work/mealie.hospkg" \
  --package "$stage_directory/work/freshrss.hospkg" \
  --package "$stage_directory/work/paperless-ngx.hospkg" \
  --package "$stage_directory/work/calendar.hospkg" \
  --output "$stage_directory/index.json"

for package in "$stage_directory"/work/*.hospkg; do
  digest="$(sha256sum -- "$package" | cut -d ' ' -f 1)"
  install -m 0644 -- "$package" "$stage_directory/packages/$digest.hospkg"
done
"$stage_directory/bin/homeos-catalog-verify" \
  --bundle "$stage_directory" \
  --source-id homeos-default \
  --signing-key "$private_key"
rm -rf -- "$stage_directory/work" "$stage_directory/bin"
chmod 0644 "$stage_directory/index.json"

if ! mv -T -n -- "$stage_directory" "$output_directory" || [[ -e "$stage_directory" ]]; then
  echo "could not publish bundle without replacing existing output" >&2
  exit 1
fi
trap - EXIT
echo "Built signed HomeOS starter catalog bundle at $output_directory"
