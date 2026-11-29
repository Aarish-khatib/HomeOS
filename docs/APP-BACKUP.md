# Manual app-volume backup and restore

HomeOS provides Linux-only, manual backup and restore commands for the persistent Docker volumes of one app. The command never starts or stops app services. It requires root and requires both `homeos.service` and `homeos-host.service` to be inactive while it reads or changes app data.

## Export one portable user-data folder

An installed signed app manifest may declare named `volumeExports`. A portable export copies only one exact declared subfolder; it does not include the rest of that volume, app configuration, service secrets, or sibling folders. The app and every declared Compose service must already be stopped. Both HomeOS services must also be inactive. HomeOS does not stop services on the owner's behalf.

Create a protected output directory on a separate filesystem and provision an age recipient file as described below. Then export the logical name from the installed manifest:

```sh
sudo install -d -o root -g root -m 0700 /mnt/homeos-portable-exports
sudo /usr/lib/homeos/homeos-app-backup \
  --export media \
  --output /mnt/homeos-portable-exports/home-files.tar.age \
  --recipient-file /etc/homeos/backup-recipients.txt \
  syncthing-files
```

The command requires a new absolute `.tar.age` destination and never offers plaintext export. It verifies the installed manifest digest, exact declared volume and subpath, HomeOS volume labels, local Docker Unix-socket context, stopped Compose state, and absence of running volume attachments before and after archiving. The output is bounded, encrypted directly while archiving, mode `0600`, and atomically published without overwrite. The first decrypted tar entry, `homeos-export.json`, records the format/schema, app ID/version/digest, export name, logical volume/subpath, and creation time. Remaining archive paths start at the selected export root. Escaping symlink targets and special files are rejected. These checks cannot eliminate writes by direct host processes; keep external volume writers quiescent while exporting.

On the machine holding the matching private age identity, inspect the archive before extracting it:

```sh
age --decrypt --identity "$HOME/.config/age/homeos-export.txt" \
  /mnt/homeos-portable-exports/home-files.tar.age | tar -tvf -
```

This is a file-content export, not an application-specific database conversion or HomeOS recovery backup. Its portability depends on the selected publisher-declared subtree containing user data in a format the destination software understands. It does not export undeclared files.

## Import one portable user-data folder

Import accepts only a portable export for the exact same installed app version and manifest digest. It does not perform an app upgrade or merge. The exact signed export declaration must still exist, both HomeOS services and all app services must already be stopped, and the declared target directory must already exist and be empty. Make a separate encrypted backup before importing if the target has data you may need.

Place the matching private age identity in its protected root-only file, then run:

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-app-backup \
  --import media \
  --input /mnt/homeos-portable-exports/home-files.tar.age \
  --identity-file /root/homeos-backup-identity.txt \
  syncthing-files
```

HomeOS verifies the age-authenticated archive, strict metadata, app digest/version, export name, volume and subpath before changing data. It rejects non-empty targets, unsafe archive members, escaping archive symlinks, symlinks in the destination path, running attachments, unfinished restore/import transactions, and any target that is not the app's verified managed Docker volume. Data is fully staged on volatile `/run` and a private root-only Docker transaction directory before an atomic directory exchange. The source archive is retained and the app remains stopped. Start the app yourself only after checking the imported data. This initial importer supports exact-build round trips; cross-version migration, merges, and service-specific database imports remain unsupported.

An interrupted import leaves a journaled `.homeos-appimport-*` transaction in Docker's protected `volumes` directory. Keep both HomeOS services inactive, then run the separate root-only recovery command:

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-app-backup --recover-import
```

Before a durable commit, recovery rolls back to the original empty subtree. After a durable commit, it keeps the imported files and finishes removing the old empty directory. Recovery verifies the exact installed app build, signed export declaration, managed volume, stopped services, and recorded directory identities; it never starts the app. If an identity or path is ambiguous, recovery preserves the transaction and reports it for inspection. Old unjournaled `.homeos-import-*` staging paths from earlier releases cannot be recovered automatically and remain blocked for manual inspection.

## Encrypted HomeOS metadata backups

HomeOS can also create a separate encrypted and signed backup of its SQLite metadata database. Provision the root-only signing key once with `homeos-backup-signing-keygen`, install only age public recipients on the server, and keep the corresponding age identity offline. Create an existing root-owned mode-`0700` destination on storage you selected for backup:

```sh
sudo install -d -o root -g root -m 0700 /mnt/homeos-metadata-backups
sudo /usr/lib/homeos/homeos-db-backup --mode create --output-dir /mnt/homeos-metadata-backups --recipient-file /etc/homeos/backup-recipients.txt
sudo /usr/lib/homeos/homeos-db-backup --mode verify --verify /mnt/homeos-metadata-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt
sudo /usr/lib/homeos/homeos-db-backup --mode restore --verify /mnt/homeos-metadata-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt --output /root/homeos-restored.db
```

Each bundle contains only `manifest.json`, `metadata.db.age`, and `backup.sig`. The Ed25519 signature authenticates the exact manifest and ciphertext digest; age authenticates encrypted content; verification also runs SQLite's integrity check. Bundle publication is atomic and never overwrites an existing directory. Plaintext snapshots use a private mode-`0700` directory on `/run` tmpfs, so creation fails if `/run` is not volatile tmpfs; the selected backup filesystem receives only ciphertext and signed metadata. Verification and restore require the offline identity temporarily available in a root-owned protected file. Remove it from the server after use.

The `--mode restore` command publishes a verified mode-`0600` database to a new staging path. It refuses to write directly to `/var/lib/homeos/homeos.db`, does not stop services, and does not replace the live database. The root-only `restore-live` operation below is a separate guarded path. The older default `--mode snapshot --database PATH --output FILE` behavior is retained for HomeOS's internal app-volume backup path; that transient plaintext snapshot is not an archival backup. Optional scheduler-created metadata bundles use separate `metadataRetain` retention and are never included in app-volume retention.

## Guarded live metadata restore

The live restore command is root-only and targets exactly `/var/lib/homeos/homeos.db`. It requires both HomeOS services already inactive, rejects SQLite WAL/SHM sidecars, verifies the signed encrypted bundle and SQLite integrity before exchange, retains the previous DB, and uses a durable journal for recovery. It never stops or starts services. Use this sequence only during a maintenance window:

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo systemctl is-active homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-db-backup --mode verify --verify /mnt/homeos-metadata-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt
sudo /usr/lib/homeos/homeos-db-backup --mode restore-live --verify /mnt/homeos-metadata-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt --confirm-live-database
sudo systemctl start homeos.service
sudo systemctl status homeos.service homeos-host.service
```

The `homeos-host.service` `ExecStartPre` recovery gate runs first and reconciles an interrupted transaction before the host helper opens state; the API service has a second idempotent gate before `homeosd` opens SQLite. Review startup logs and application behavior, then stop both services and confirm both report `inactive`. Choose exactly one action:

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo systemctl is-active homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-db-backup --mode accept-live --confirm-live-database
```

Or, to restore the retained prior database instead:

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo systemctl is-active homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-db-backup --mode rollback-live --confirm-live-database
```

Neither command starts services. `accept-live` checks SQLite integrity and removes the rollback copy, so run it only after you have verified the live service and retained any independent backup you need.

If restore/recovery reports a conflicting identity, keep both services stopped and preserve the journal and files for manual inspection; do not delete sidecars or transaction files by hand. This feature has disposable-fixture and package coverage, but native power-loss recovery, target-host filesystem behavior, and a real operator restore rehearsal remain unqualified.

## Create and verify a backup

The app must be marked `stopped` in the configured HomeOS SQLite database. Every declared Compose service must be completely stopped. The active Docker context must resolve to a local Unix socket; `DOCKER_HOST`, remote TCP, and SSH contexts are rejected. Each volume must be a local Docker volume with exact HomeOS ownership labels, no driver options, its canonical Docker path, and no running container attachment. Missing, partial, mixed, unknown, or inconsistent state aborts the operation.

Prepare the destination yourself. It must already exist, be owned by root with mode `0700`, and reside on a filesystem separate from `/`. Encrypted backups use age X25519 recipients; the root-owned recipient file may be readable but must not be writable by group or other users. New schema-4 backups are also signed with a root-only Ed25519 creator key. Before the first backup, provision both keys:

```sh
sudo install -d -o root -g root -m 0700 /mnt/encrypted-homeos-backups
sudo install -o root -g root -m 0644 recipients.txt /etc/homeos/backup-recipients.txt
sudo /usr/lib/homeos/homeos-backup-signing-keygen
sudo /usr/lib/homeos/homeos-app-backup --recipient-file /etc/homeos/backup-recipients.txt --output-dir /mnt/encrypted-homeos-backups my-app
sudo /usr/lib/homeos/homeos-app-backup --verify /mnt/encrypted-homeos-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt
```

Generate an identity on a trusted machine with the age utility (`age-keygen`) and install only its `age1...` public recipient on HomeOS. Keep the `AGE-SECRET-KEY-...` identity in an offline password vault or encrypted removable backup, not on the server. Additional recipients can be added for a second recovery custodian; future backups use the recipient list present at creation time. Rotation does not re-encrypt existing backups.

The signing-key command creates `/etc/homeos/backup-signing.key` as root:root mode `0600` and `/etc/homeos/backup-signing-keys/<key-id>.pub` as root:homeos mode `0640`. Keep the private key on the HomeOS host only for automatic backup signing; export the public key through a trusted channel with the off-host backups. It can identify backups from this signing authority and detect changed manifests/archive digests, but a root compromise can read or replace the private key. The public trust directory accepts multiple keys for rotation. To rotate, preserve the old public key, move the old private key to a protected location, generate a replacement with `--private-key /etc/homeos/backup-signing.key`, export its public key, and keep both public keys until backups signed by the old key have expired or been retired.

Creation writes one bounded tar stream per declared volume directly through age encryption, plus a manifest containing the app ID, version, exact app manifest digest, volume names and mount paths, entry and byte counts, and SHA-256 archive digests. The exact manifest bytes are signed with Ed25519 and a domain-separated HomeOS backup signature; the `backup.sig` envelope names the signing key ID. Schema-4 archives preserve numeric UID/GID and volume-root ownership/mode while stripping set-ID bits. Symlinks are recorded without following them; special files, unsafe paths, and exceeded limits abort. Publication uses a new randomly suffixed directory and does not overwrite an existing backup. Encrypted mode writes no plaintext archive to the backup destination.

`--verify` requires `--identity-file` for encrypted backups and verifies the creator signature against `/etc/homeos/backup-signing-keys`. It decrypts and authenticates every file, checks the signature, archive digests, tar paths and types, exact directory members, and recorded counts without extracting data. A valid schema-4 verification reports the signing key ID. Schema-1 through schema-3 archives remain verifiable but have no creator authentication. Schema-1 backups cannot be restored because they did not retain original ownership metadata. The explicit `--plaintext` option creates a plaintext schema-4 backup that remains signed but is not confidential:

```sh
sudo /usr/lib/homeos/homeos-app-backup --plaintext --output-dir /mnt/encrypted-homeos-backups my-app
```

The command rechecks Compose state and volume attachments after archiving and before publishing. These checks cannot eliminate a concurrent start by another Docker administrator or writes from arbitrary host processes. Quiesce external Docker access and direct volume writers for the full backup interval.

## Request backups through the HomeOS API

An enrolled device with `Manage` access can list API-created backups with `GET /api/v1/apps/{appID}/backups` and queue a backup with `POST` to the same route. Creation requires an empty request body, a signed device request, CSRF proof, and an `Idempotency-Key`. The app must be marked stopped. HomeOS returns a durable lifecycle job; poll its `Location` until it completes. The inventory contains only bounded metadata for backups created through this API and does not expose archive paths, recipients, private identities, or backup contents.

The root helper uses the root-managed age recipient and signing-key configuration. It rechecks the exact installed manifest digest, every Compose service, managed volume identity, free space, and running attachments. API backup creation, scheduled backups, and app runtime mutations share a protected host lock. A root-owned durable journal binds the job ID to the app and digest before publication. If the API loses the helper response, an administrator may request `reconcile-app-backup`; HomeOS adds the backup to inventory only if the helper journal confirms a complete, healthy archive. Incomplete or conflicting outcomes stay held for manual recovery.

The API does not restore or delete app backups and never accepts an age identity. Restore remains an offline root operation using the `--identity-file` procedure below. Keep that private identity off the HomeOS server and retain the matching key in an offline recovery location.

## Restore a backup

Restore accepts signed schema-4 backups whose creator key is trusted and whose exact app manifest digest is already installed and stopped. Encrypted schema-4 restore also requires the offline identity file. Unsigned schema-2/3 migration backups require the explicit `--allow-unsigned-legacy` flag; schema-1 remains non-restorable. If the app has been updated or removed, reinstall the exact app version before restoring its data. Every volume in the backup must exactly match the current app manifest and its HomeOS-managed local Docker volume. Restore refuses to start while another HomeOS restore/recovery operation holds the volume lock.

```sh
sudo systemctl stop homeos.service homeos-host.service
sudo /usr/lib/homeos/homeos-app-backup --verify /mnt/encrypted-homeos-backups/BACKUP_DIRECTORY --identity-file /root/homeos-backup-identity.txt
sudo /usr/lib/homeos/homeos-app-backup --restore /mnt/encrypted-homeos-backups/BACKUP_DIRECTORY --confirm my-app --identity-file /root/homeos-backup-identity.txt
```

For an old unsigned schema-2/3 migration backup, add `--allow-unsigned-legacy` to the restore command only after confirming its origin and contents independently. The override does not bypass manifest, archive, app-digest, Docker-volume, or path checks.

Before changing a volume, the command verifies the complete backup, checks that both HomeOS services are inactive, confirms that the Compose project is fully stopped or has no containers and that no container is attached to the volumes, checks the exact app digest and Docker volume identity, and checks available space. It extracts each archive into a private same-filesystem staging directory using descriptor-relative no-follow operations. It rejects traversal paths, duplicate entries, hardlinks, special files, missing directory parents, and ownership or mode values outside the supported range.

The restore journal records each original and staged directory identity. Original volume trees remain in the transaction directory until the all-volume commit has been synced. Before commit, a failure triggers rollback. After commit, cleanup removes the retained originals. The app remains stopped after success; start it only after checking the restored data and service logs.

## Recover an interrupted restore

After a power loss, process termination, or an error saying recovery is required, leave both HomeOS services inactive and do not start containers or manually move paths below Docker's `volumes` directory. Run:

```sh
sudo /usr/lib/homeos/homeos-app-backup --recover-restore
```

Recovery validates each private transaction journal, app digest, volume identity, and recorded directory inode. For an uncommitted transaction it restores the original trees and removes only staged trees whose identities match the journal. For a committed transaction it keeps the restored trees and finishes deleting retained originals. Unknown, missing, or conflicting identities are preserved for manual inspection; recovery stops with an error instead of guessing. A successful recovery leaves the app stopped.

New schema-4 backups authenticate the creator with a trusted Ed25519 signature over the manifest, which binds every volume archive digest. Encrypted backups also protect data at rest and authenticate ciphertext against modification. Legacy schemas 1–3 have no creator authentication; schema 1 cannot be restored. A successful file-level restore does not prove application-level consistency. Scheduled backups are available through a disabled-by-default weekly systemd timer. They cover only apps that are already marked stopped and have stopped Compose services; the scheduler never stops app containers. During the run, HomeOS's API and host helper are briefly paused, then restored to their prior active state. A durable recovery marker and systemd post-stop hook retry service restoration if the scheduler exits unexpectedly. Retention keeps 2–52 scheduler-created backups per configured app and removes only root-recorded directories whose device and inode still match. Manual backups are not included in scheduler retention. An isolated Ubuntu 24.04 WSL Docker run verified encrypted two-volume backup, verification, deliberate data changes, and restoration of both volumes while leaving the app stopped. Post-restore health checks and native Ubuntu/Docker multi-volume, timer, power-loss, and crash-recovery drills remain release work. Do not rely on restore for production data until those disposable-host drills pass.

## Schedule weekly backups

The scheduler is opt-in. Configure an age recipient file, mount a separate backup filesystem at `/mnt/homeos-backups`, and copy the packaged example schedule to `/etc/homeos/backup-schedule.json`. The schedule file must be root-owned mode `0600`; the recipient file must be root-owned and not writable by group or other users. The recipient file contains only public `age1...` recipients; keep the matching private identity offline.

```sh
sudo install -o root -g root -m 0644 recipients.txt /etc/homeos/backup-recipients.txt
sudo install -o root -g root -m 0600 /usr/share/doc/homeos/backup-schedule.example.json /etc/homeos/backup-schedule.json
sudo systemctl enable --now homeos-app-backup.timer
```

Edit `appIds` to select installed apps and `retainPerApp` to choose 2–52 recent scheduler-created backups for each app. To also back up HomeOS's metadata database during each run, add `"metadataRetain": 12` (or another value from 2 through 52) to the root-owned schedule file. Omit it to keep metadata scheduling disabled. Metadata bundles use the same age recipients and root signing key, are retained independently from app backups, and appear as separate root-owned directories in the configured backup filesystem. If a metadata backup fails, the run still attempts the configured app backups, restores the HomeOS services to their previous states, and reports a failed service result.

The default timer runs every Sunday at 02:00 local time and performs one catch-up after downtime. It does not stop an app that is running: such an app's backup fails, the scheduler continues with the other selected apps, restores HomeOS services to their prior state, and reports the failure to the systemd journal. Review the service result with `systemctl status homeos-app-backup-scheduled.service` and `journalctl -u homeos-app-backup-scheduled.service`. Disable future runs with `sudo systemctl disable --now homeos-app-backup.timer`.

The scheduler briefly pauses both HomeOS services because the backup utility requires them inactive. It records which services were active before the pause and retries restoration through its systemd post-stop hook. A protected lock serializes runs and recovery. The recovery marker includes the current boot ID: same-boot recovery restores the recorded active services, while a marker left by a prior boot is cleared without changing current service choices. The persisted state is `/var/lib/homeos-app-backup/schedule-state.json`. If a recovery marker remains after repeated service-start failures, inspect the unit journal and restore the previously active HomeOS services before another scheduled run. Retention applies only to directories recorded by this scheduler; it never prunes manual backups or untracked directories. Metadata backup creation is opt-in with `metadataRetain` (2–52) and uses independent, inode-checked retention. Metadata failure is reported after the scheduler continues selected app backups and attempts service recovery. On Ubuntu 24.04 WSL with Docker, three actual systemd-managed runs of package `.47` created encrypted app archives, retained exactly the configured two, verified both with the offline age identity, and preserved a volume marker; HomeOS services stayed inactive. The scheduled unit receives only the supplementary `homeos-backup-read` group and keeps its empty capability set. The state directory is owned by `homeos`, group `homeos-backup-read`, mode `02750`; the database and any WAL/SHM sidecars are owned by `homeos:homeos-backup-read`, mode `0640`. The `homeos` systemd service remains in its existing `homeos` group, and the host helper does not receive the database-read group. Package upgrade checks and changes only the known database objects after stopping HomeOS services; unexpected owners, modes, symlinks, and unknown top-level state files make the upgrade fail closed. The timer remains disabled by default. Native Ubuntu timer scheduling and crash/power-loss recovery remain release gates.

If the systemd post-stop recovery hook itself could not run, restore the recorded service state from a trusted root session with:

```sh
sudo /usr/lib/homeos/homeos-app-backup-scheduler --recover-services
```
