# BLACKSIGNAL endpoint collectors

These collectors are opt-in tools for systems you own or are explicitly authorized to monitor. They send only the selected authentication events to the configured BLACKSIGNAL API. They do not execute response actions on monitored systems.

## Configure the ingestion key

An administrator can create a collector key for an organization in BLACKSIGNAL Settings. The key is shown only once; configure it in the collector process environment as `BLACKSIGNAL_COLLECTOR_API_KEY`. The legacy project-level `BLACKSIGNAL_COLLECTOR_API_KEY` is also accepted, but is scoped only to the `default` organization. Keep keys out of scripts, source control, screenshots, and logs.

For a collector running on the same Windows computer as the API, open PowerShell in the repository root and set the process-scoped values without printing the key:

```powershell
$env:BLACKSIGNAL_API_BASE_URL = 'http://localhost:8000'
$keyLine = Get-Content -LiteralPath '.env' | Where-Object { $_ -like 'BLACKSIGNAL_COLLECTOR_API_KEY=*' } | Select-Object -First 1
$env:BLACKSIGNAL_COLLECTOR_API_KEY = $keyLine.Substring('BLACKSIGNAL_COLLECTOR_API_KEY='.Length)
```

For a remote collector, set `BLACKSIGNAL_API_BASE_URL` to the API's HTTPS URL and provide the key through the machine's secret store or service environment. The shared client rejects non-HTTPS remote URLs.

To rotate an organization key, use **Rotate** beside the credential in Settings, update the collector's secret environment to the newly displayed key, and restart the collector within one hour. The old key remains valid during that overlap so the collector can be updated safely, then expires automatically. Use **Revoke** to disable a credential immediately; this also invalidates any rotation-overlap key.

## Linux authentication log collector

The collector watches new OpenSSH authentication lines in `/var/log/auth.log`. On systems that use `/var/log/secure`, point `BLACKSIGNAL_AUTH_LOG_PATH` at that file. By default, its first run starts at the current end of the file to avoid silently backfilling older records. Use `--from-beginning` only when you intend to ingest existing history.

From the repository root, test one read cycle:

```bash
python3 -m collectors.linux.auth_log_collector --once
```

To poll continuously every 15 seconds (the default):

```bash
python3 -m collectors.linux.auth_log_collector
```

If the account running the collector cannot read the log, grant it the narrowest required read access or run the collector under an approved service account. The checkpoint file is stored below `~/.local/state/blacksignal/`; pass `--state` to select a different location.

## Windows Security log collector

The PowerShell Security collector reads event IDs 4624/4625 (logons), 4728/4732/4756 (security-group membership), 4719 (audit policy changes), and 1102 (Security log cleared). It uses a local checkpoint under `%LOCALAPPDATA%\BLACKSIGNAL` to avoid resending records. Reading the Security log may require an elevated PowerShell window or membership in the appropriate local event-log reader group.

From an elevated PowerShell window in the repository root:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\collectors\windows\collect_security_events.ps1 -Once
```

Run continuously with:

```powershell
.\collectors\windows\collect_security_events.ps1
```

Use `-PollSeconds 60` to poll once per minute. The collector stores no API key in its checkpoint file.

### Sysmon

If Sysmon is installed and its Operational channel is enabled, the optional collector reads event IDs 1, 3, 11, 12, 13, and 14 (process creation, network connection, file creation, and registry changes). Configure the same API URL and key above, then run:

```powershell
.\collectors\windows\collect_sysmon_events.ps1 -Once
```

For continuous collection, omit `-Once`. This collector does not execute response actions or infer that a process is malicious. Process command-line fields can contain sensitive data; review your collection policy before enabling Sysmon telemetry.

## Data and transport behavior

- Each event contains a stable collector event ID so retries can be deduplicated by the API.
- The source event is retained in `raw_event`; event batches are limited to 100 and raw evidence to 128 KiB per event.
- The API key is sent in the `X-Collector-Key` header over HTTPS for remote collection.
- Retries are bounded. The source offset advances only after successful delivery, so a failed send can be retried.
- Console output reports counts and error classes only; it does not print the API key or raw event content.
- Sample and demo records must be labelled simulated; collector records are sent with `simulated: false`.
