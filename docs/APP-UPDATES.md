# Safe app updates

HomeOS app updates use the signed offline catalog and require root-local maintenance. Both `homeos.service` and `homeos-host.service` must be inactive for the entire command. The app must be completely stopped, have a signed age-encrypted schema-4 volume backup on a protected filesystem separate from `/`, and have no pending lifecycle or catalog-install work. Provision `/etc/homeos/backup-signing.key` and its trusted public key first. Prepare needs a protected recipient list and its matching offline identity; apply and rollback need the identity and trusted signing key again to verify or restore the snapshot.

Keep the private identity on offline recovery media with a second independently stored copy. The recipient file is public key material, but must be root-owned and must not be group/other writable. The identity file must be root-owned, mode `0600` or stricter, and outside the backup destination. The updater records the backup digest and path, not private key material. Unsigned schema-2/3 snapshots are rejected unless an operator explicitly passes `--allow-unsigned-legacy` while applying or rolling back a transaction created before schema-4 signing.

## Prepare and review

Import and accept the signed catalog bundle first with `homeos-catalog-import`. Then choose an existing protected backup directory and prepare an exact app version:

```sh
sudo /usr/lib/homeos/homeos-app-update \
  --prepare --source homeos-default --app example-app --version 2.1.0 \
  --backup-dir /mnt/homeos-backups \
  --recipient-file /etc/homeos/backup-recipients.txt \
  --identity-file /root/homeos-backup-identity.txt
```

Preparation verifies the accepted signed index and package, requires a strictly newer version from the same publisher and source, and rejects changes to the app's Compose service names or persistent volume names and mount paths. It creates and verifies a full stopped-volume snapshot before reserving the app. Review the printed transaction ID, versions, and snapshot path before applying.

## Apply

Apply the reviewed transaction explicitly:

```sh
sudo /usr/lib/homeos/homeos-app-update --apply TRANSACTION_ID \
  --identity-file /root/homeos-backup-identity.txt
```

The command rechecks the exact catalog artifacts and snapshot, confirms the current service set is stopped and each managed volume is detached, stages the target Compose project separately, starts and health-checks the target, stops it, and only then atomically switches the installed manifest and digest. A successful update leaves the app stopped. Start it later through normal HomeOS operations.

## Interrupted or failed updates

The updater never replays Compose commands automatically at boot. An interrupted update remains reserved and is marked for local reconciliation. List held transactions with:

```sh
sudo /usr/lib/homeos/homeos-app-update --reconciliations
```

If HomeOS exits after SQLite records the update as committed but before the journal reaches `committed`, the next root-only `homeos-app-update` invocation repairs only that exact matching `committing` journal after confirming both HomeOS units are inactive. Missing, mismatched, or other journal phases are left untouched and reported for local inspection. This repair does not start, stop, or replay app services.

Inspect the transaction journal, app status, and snapshot before choosing explicit rollback:

```sh
sudo /usr/lib/homeos/homeos-app-update --rollback TRANSACTION_ID \
  --identity-file /root/homeos-backup-identity.txt
```

For a held transaction prepared before schema-4 backup signing was introduced, append `--allow-unsigned-legacy` only after confirming the snapshot origin and contents independently. New transactions are always signed and do not need this override.

Rollback requires both HomeOS units inactive, verifies the original snapshot again, confirms the updated Compose service set is fully stopped, restores data, starts the old version for readiness verification, stops it, then records the rollback and failure audit atomically. If any state is partial, unknown, or cannot be verified, the transaction remains held and the backup is preserved. Resolve that condition locally before retrying; do not remove the transaction directory or snapshot while the app is reserved.

Update journals live in root-only `/var/lib/homeos-app-updates`. Backup retention remains operator-managed; no updater cleanup removes a verified snapshot. Docker changes made outside HomeOS can race these checks, so keep other Docker administrators and automation quiescent during update maintenance.
