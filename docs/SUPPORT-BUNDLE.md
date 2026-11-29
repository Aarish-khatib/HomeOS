# Local HomeOS support bundle

`homeos-support` creates a local, age-encrypted diagnostic bundle after showing the complete redacted report in an interactive terminal. It does not send data anywhere. The owner decides whether to share the resulting encrypted file.

## Prepare an age recipient

Create a recipient file containing one or more age X25519 public recipients, one per line. Store the file as `root:root` mode `0600`. Keep the matching private identity offline or with the person who will decrypt a deliberately shared support bundle.

## Create a reviewed bundle

Create a new root-owned directory with mode `0700` and run:

```sh
sudo install -d -o root -g root -m 0700 /root/homeos-support
sudo /usr/lib/homeos/homeos-support \
  --recipient-file /etc/homeos/support-recipients.txt \
  --output /root/homeos-support/homeos-20261119.json.age
```

The command requires a local terminal for both stdin and stdout. It displays the complete redacted JSON report and a fresh confirmation phrase. Review the report, then type the exact phrase to encrypt and save the same in-memory bytes. Any other response cancels without creating an output file. The output must be a new absolute `.json.age` file in a root-owned mode-0700 directory; existing files are never overwritten.

## Included data

The schema-1 JSON includes only selected `/etc/os-release` fields, kernel version, architecture, HomeOS package version, active/enabled state for five fixed HomeOS units, Docker/Compose versions, bounded state for HomeOS-labeled containers, and up to 500 journal records from the same fixed HomeOS units covering the last 24 hours. Container records contain only HomeOS app ID, service name, state and health. Journal messages pass through the existing credential redactor and additional email, IP, MAC, hostname and absolute-path replacement.

Limits are 1 MiB and 500 records for journal data, 256 container records, 16 KiB per journal message and 8 MiB for the complete plaintext report. Collector failures appear as fixed unavailable markers; raw stderr is not included.

The command never reads the HomeOS database, application volumes, app configuration, secrets, user home directories, arbitrary host files, application logs, or full host package inventory. It does not include hostnames, network addresses, disk serials, Docker image names, environment variables, command arguments, or data from external providers. Redaction remains best-effort; inspect the full preview before confirming. The export stays encrypted locally, and sharing it is a separate owner action.
