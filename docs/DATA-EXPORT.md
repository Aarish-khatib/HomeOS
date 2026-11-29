# HomeOS native data export

`homeos-data-export` creates a portable JSON snapshot of selected HomeOS metadata and normalized Argos Atlas evidence. It encrypts the file to one or more age recipients. It does not modify the database or stop HomeOS. For user files held by managed apps, `homeos-app-backup --export` can export one exact signed-manifest-declared volume subpath as an encrypted tar file; see [APP-BACKUP.md](APP-BACKUP.md#export-one-portable-user-data-folder).

## Prepare an age recipient

Generate an age identity on the machine that will read the export, then keep its private identity file private. Give HomeOS only the public recipient string. Store one recipient per line in a root-owned file that is not group- or world-writable; do not put private identity strings in this file.

Create a root-only destination directory before exporting, for example:

```sh
sudo install -d -o root -g root -m 0700 /root/homeos-exports
```

## Create an export

```sh
sudo /usr/lib/homeos/homeos-data-export \
  --database /var/lib/homeos/homeos.db \
  --recipient-file /etc/homeos/export-recipients.txt \
  --output /root/homeos-exports/household-2026-11-19.json.age \
  --datasets household,apps,activity,workers,atlas
```

All four flags are required. Dataset names are case-sensitive. The command rejects empty, duplicate, and unknown names. It requires an absolute new `.json.age` output path inside an existing root-owned directory with mode `0700`. Existing files are never overwritten. The encrypted output is mode `0600`; plaintext is held only in bounded process memory. The command prints the output basename, selected record counts, and encrypted size, but never prints records or private paths.

The command reads from a single read-only SQLite snapshot. It caps each dataset at 100,000 records and the complete plaintext document at 64 MiB. If the database fails validation, a limit is exceeded, encryption fails, or publication cannot be completed safely, the command fails without changing HomeOS records.

## Read an export

Install the age command-line tool on the authorized reader and decrypt directly into a private destination. The identity file is the private file generated on the reader machine:

```sh
umask 077
age --decrypt --identity "$HOME/.config/age/homeos-export.txt" \
  --output "$HOME/homeos-export.json" \
  /path/to/household-2026-11-19.json.age
```

The decrypted JSON uses format `homeos-native-export`, schema version `1`. Dataset entries are sorted by name, include a row count and SHA-256 digest of the exact `records` JSON array, and contain only fixed typed fields. Consumers should validate the format, schema version, row counts and digests before importing or transforming the data. This command does not provide an import operation.

## Included data and limits

- `household`: account subjects, display names, disabled state, roles, and grant timestamps.
- `apps`: app ID, publisher, catalog/source reference, version, digest, lifecycle state, and timestamps.
- `activity`: notification, app-event, app-job, worker-job, and audit metadata. It omits notification text, job request bodies, worker input/result content, and error text.
- `workers`: worker IDs, owner subjects, labels, platform, declared capability names, state, and timestamps. Public keys and proof material are omitted.
- `atlas`: normalized USGS, ADSB.lol, NASA FIRMS, and GDACS observations. The normal source citations and data limitations remain part of those records.

This metadata export does not include secrets or credential hashes (including DAV secret, idempotency, and request hashes), sessions, private keys, raw app manifests, logs, arbitrary app-volume content, Home Assistant histories, Minecraft client profiles, provider-held copies, or media. The separate portable app export includes only a named signed-manifest-declared subtree; it does not include arbitrary app-volume content or transform service databases. Encrypted database recovery backups retain HomeOS credential records for recovery; they are not included in this portable export. Together these commands still do not provide complete household-data portability, unified retention/deletion enforcement, or general migration support.
