# HomeOS worker agent

The worker agent enrolls one device, sends signed liveness heartbeats, and requests one fixed `text.word-count`, `text.csv-summary`, `text.json-summary`, `text.log-summary`, or `text.markdown-heading-summary` job at a time. Linux and Windows agents run these operations in process and return deterministic results with a one-use lease token. The agent never launches a subprocess and has no shell, Docker, HomeOS host-helper, filesystem-task, file-transfer, or inbound-listener access. Worker capability labels are not used by the coordinator as permissions. Minecraft worker jobs remain Linux-only. The running agent lowers its CPU scheduling priority (nice 10 on Linux, below-normal on Windows); the packaged Linux service also has reduced CPU and I/O weights. This lets ordinary device work take CPU first, while it does not detect which app the owner is using or preempt an already running job.

## Pair a worker

Create a worker pairing from an authenticated HomeOS owner device. On the Linux worker, run the pair command as the dedicated account; enter the one-time pairing code at the hidden prompt:

```sh
sudo -u homeos-worker /usr/lib/homeos/homeos-worker pair \
  --coordinator https://homeos.example.net \
  --worker-id office-linux-1 \
  --label "Office Linux"
```

HTTPS is required. Plain HTTP is allowed only for a literal loopback address during local development. The client does not follow redirects or use environment proxies. The pairing code is read from stdin, never saved, and is not echoed when stdin is a terminal. The Ed25519 private key and coordinator/worker ID are stored in `/var/lib/homeos-worker` as files owned by `homeos-worker`, mode `0600`; the directory is mode `0700`. Pairing refuses to overwrite existing enrollment files. If the command exits after the server enrolled the worker but before the response arrived, run the worker service and check the owner inventory before attempting a replacement.

After pairing, start the service when you intend this device to appear online:

```sh
sudo systemctl enable --now homeos-worker.service
```

The service sends a heartbeat immediately, then once per minute; it polls for jobs every 15 seconds and polls again immediately after a completed job. Network errors are logged without request bodies, text, lease tokens, or credentials and retried on a later interval. Pausing or revoking the worker in HomeOS stops successful heartbeats and job claims/completions; a currently leased job is returned to the queue on pause and cancelled on revocation. To stop reporting, disable the service on the worker or pause it from HomeOS. Package installation creates the service account and unit but never enables the service.

Before every job claim, the agent checks local Linux load average and available memory using the default or stricter local policy. If battery telemetry exists, it pauses below the configured minimum while discharging; if thermal zones are readable, it pauses at the configured temperature. Windows uses the corresponding configured CPU, memory and battery limits. These readings and the policy stay on the worker and are not sent to HomeOS. Missing required CPU/memory data or unreadable sensors that are present pause new work; absent battery/thermal sensors are normal. A job already claimed is not interrupted. A paused worker continues its heartbeat and retries admission on the normal poll interval.

### Local resource limits

Each worker reads an optional UTF-8-without-BOM `resource-limits.json` from its private state directory before every job claim. On Linux the default directory is `/var/lib/homeos-worker`; on Windows it is `%LOCALAPPDATA%\HomeOS\worker`, or the directory supplied with `--state-dir`. On Linux, install the file as the worker account with mode `0600`; for example, create a temporary JSON file and run `sudo install -o homeos-worker -g homeos-worker -m 0600 ./resource-limits.json /var/lib/homeos-worker/resource-limits.json`. On Windows, write the JSON file in the current user's worker directory, then protect it with `icacls "$env:LOCALAPPDATA\HomeOS\worker\resource-limits.json" /inheritance:r /grant:r "$($env:USERDOMAIN)\$($env:USERNAME):(F)"`; the worker validates the resulting current-user-only ACL before using it. The agent reloads the file on each 15-second poll.

```json
{
  "maxCpuPressurePercent": 60,
  "minAvailableMemoryMiB": 1024,
  "minBatteryPercent": 50,
  "maxTemperatureC": 75
}
```

All fields are optional. Defaults remain 70 percent CPU pressure, 512 MiB available memory, 30 percent battery while discharging, and 80°C temperature where Linux thermal readings exist. Allowed values can only tighten those defaults: CPU `1..70`, memory `512..65536` MiB, battery `30..100` percent, and temperature `1..80`°C. CPU and temperature pause at the configured value; memory and discharging battery allow work at the configured minimum. Windows currently has no thermal measurement, so `maxTemperatureC` has no effect there. An absent file uses defaults. An empty, malformed, duplicate-key, unknown-key, trailing-data, out-of-range, oversized, or improperly protected file pauses new claims while heartbeats continue. The worker sends neither this file nor resource readings to HomeOS.


## Windows per-user worker

Windows supports the same five fixed text jobs. Download and extract the Windows amd64 archive from the HomeOS release folder. Open PowerShell as the same signed-in Windows account that will run the worker, then pair with the one-time code:

```powershell
.\homeos-worker.exe pair `
  --coordinator https://homeos.example.net `
  --worker-id office-windows-1 `
  --label "Office Windows"
```

Run it in the foreground with that account:

```powershell
.\homeos-worker.exe run
```

The private Ed25519 key is protected by Windows DPAPI for the current user and stored with a protected ACL under `%LOCALAPPDATA%\HomeOS\worker`. Do not copy that directory to another account or machine. Pairing must be repeated for a replacement account or device. Ctrl+C stops the worker. This release does not install a Windows service, set autostart, or elevate privileges.

Before each claim, Windows samples system CPU use for 250 ms and reads available physical memory and battery state. It pauses at 70% CPU pressure or below 512 MiB memory, and below 30% battery while discharging. Failed required readings and unreadable present battery status pause new claims. Windows thermal status and foreground-app usage are not checked. These readings stay on the worker and are not sent to HomeOS.

## Limits

The Linux client supports amd64 and arm64. The Windows client supports amd64 and is per-user/foreground. Both use bounded two-minute leases, at most three attempts, and fixed operations with no external side effects. Linux checks readable thermal zones; Windows does not currently have thermal protection. Foreground-app detection, active-job preemption, other job types, macOS/Android agents, pairing-code rotation/recovery, automated agent updates, sleep/reconnect qualification, and target-device threshold tuning remain open. Do not run an agent on an untrusted host: possession of its private key identifies the enrolled worker until the owner pauses or revokes it.
