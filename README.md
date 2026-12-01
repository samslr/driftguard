# DriftGuard

## Intelligent Software Configuration Drift Detection and Automated Remediation Platform

DriftGuard monitors three local JSON configuration files against versioned, approved baselines. Its intelligence is **rule-based policy evaluation**. Each detected setting gets a severity, a policy and a human-readable reason. The Python standard-library web server, SQLite database and bundled samples run locally on Windows.

## Start the judging build on Windows

Install Python 3.10 or newer with the Windows Python launcher. Clone this repository or extract its ZIP, open the folder containing `app.py` in VS Code, and open three PowerShell terminals in that folder. Python's standard library supplies all dependencies.

For a new judging session, use a **new folder** for the database, live JSON files and fault control. The examples use `judging-demo`. If that name already exists, choose a new name in all three terminals. If ports 8001 and 8002 are in use, stop the old rehearsal servers with **Ctrl+C** in their own terminals before starting this pair.

**Terminal 1 · DriftGuard.** Wait for the dashboard address to print. Startup seeds three services in sync, each with baseline v1.

~~~powershell
New-Item -ItemType Directory -Path .\judging-demo -ErrorAction Stop
py app.py --port 8001 --database .\judging-demo\driftguard.db --managed .\judging-demo\managed
~~~

**Terminal 2 · API Gateway.** Start the gateway against the file DriftGuard just created. The gateway reads it on each request. A missing or empty fault file gives normal health responses. A file containing `INFO` makes `/health` return HTTP 503 when the gateway loads that level.

~~~powershell
py gateway_demo.py --port 8002 --config .\judging-demo\managed\gateway.json --health-fault-file .\judging-demo\health-fault.txt
~~~

**Terminal 3 · Evidence.** Paste the following once. Run `Show-Gateway` after each outcome to compare the running process with the exact bytes on disk. The first call should show `healthy`, `INFO`, `30`, `INFO` and `True`.

~~~powershell
$gatewayFile = '.\judging-demo\managed\gateway.json'
$faultFile = '.\judging-demo\health-fault.txt'
function Show-Gateway {
    $health = Invoke-RestMethod 'http://127.0.0.1:8002/health'
    $demo = Invoke-RestMethod 'http://127.0.0.1:8002/demo'
    $disk = Get-Content -Raw -LiteralPath $gatewayFile | ConvertFrom-Json
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $gatewayFile).Hash.ToLowerInvariant()
    [pscustomobject]@{
        Health = $health.status
        Logging = $health.logging_level
        TimeoutOnDisk = $disk.service.timeout_seconds
        Messages = ($demo.emitted_messages.level -join ', ')
        LoadedMatchesDisk = ($health.loaded_config_sha256 -eq $hash)
    }
}
Show-Gateway
~~~

Open the overview and the gateway's live JSON in VS Code before the presentation. To resume this session later, repeat the two `py` commands using the same paths. [Dashboard](http://127.0.0.1:8001/) · [Live gateway output](http://127.0.0.1:8002/demo) · [Gateway health and loaded hash](http://127.0.0.1:8002/health)

## Two-minute faculty demo

Start with the fresh `judging-demo` session above. The API Gateway service page shows the full path to the live configuration file to open in VS Code.

| Time | Action | Evidence to show |
| --- | --- | --- |
| 0:00 | Show the three services in sync. Under **Automation controls**, choose **Enable health verification** and **Enable auto-remediation**. Leave the scheduler off while editing. | Gateway v1 approves `INFO` and a 30-second timeout. |
| 0:15 | In `judging-demo\managed\gateway.json` set `logging.level` to `"DEBUG"` and `service.timeout_seconds` to `90`. Save once with **Ctrl+S**, run `Show-Gateway`, then click **Start scheduler**. | The running gateway immediately emits both INFO and DEBUG. The next scheduled scan is due in 15 seconds. |
| 0:35 | Open or refresh **API Gateway**. Show the automatic operation and audit entry, then run `Show-Gateway`. Click **Stop scheduler** on the overview before the next edit. | **Verified**. Gateway health is `healthy`, it emits only INFO and `LoadedMatchesDisk` is `True`. The timeout is still `90`. Its single open incident says **Approval required**. |
| 0:55 | Change only the live logging level to `"DEBUG"` and save. In terminal 3 run the three lines under **Arm the controlled failure** below. Click **Start scheduler**. | The gateway is healthy at DEBUG. The fault is armed for the next write to INFO. |
| 1:20 | After the next scan, refresh **API Gateway**, show its latest operation in **Remediation history**, and run both lines under **Check recovery**. | **Rollback recovered**. The proposed INFO file failed its health check. The gateway is healthy again at DEBUG, `LoadedMatchesDisk` is `True`, and the restored bytes match the pre-fix hash. Timeout still reads `90` and requires approval. |
| 1:45 | Refresh after another scheduled scan. Show **Scheduled repair paused**, the latest scan and the operation history. Then **Stop scheduler**. | DriftGuard records the new scan and holds the failed repair while its inputs stay the same. The audit timeline retains both outcomes. |

**Arm the controlled failure** in terminal 3 after saving DEBUG with the scheduler off.

~~~powershell
$preFixHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $gatewayFile).Hash
Set-Content -LiteralPath $faultFile -Value 'INFO' -Encoding ascii -NoNewline
Show-Gateway
~~~

**Check recovery** after **Rollback recovered** appears. The second command should return `True`.

~~~powershell
Show-Gateway
(Get-FileHash -Algorithm SHA256 -LiteralPath $gatewayFile).Hash -eq $preFixHash
~~~

To reset the fault, run `Clear-Content -LiteralPath $faultFile`. With health verification and automatic remediation still enabled, choose **API Gateway → Run service scan** to explicitly retry. Expect **Verified** and the same pending timeout. Then disable auto-remediation. A **Recovery failed** entry means DriftGuard could not verify recovery. Its detail identifies the failure.

## Standalone dashboard

For the original single-process demo, run `py app.py` in the project folder and open the local dashboard on port 8000. This command uses `driftguard.db` and `managed` in that folder. Its startup inventory scans the three services. The scheduler and automatic remediation start off. To see live gateway health and loaded-file verification, use the two-service judging setup above. [Standalone dashboard](http://127.0.0.1:8000/)

## Render deployment

The repository includes a Render Blueprint in `render.yaml`. In Render, create a new Blueprint and connect `samslr/driftguard`; the Blueprint builds and starts the dashboard with a persistent disk for its database and managed files. It uses Render's smallest paid web-service plan because free web services do not provide persistent disks.

The deployed dashboard is intentionally open: anyone with its URL can view and operate it, including editing live configuration and baselines and triggering scans or remediation. Use a protected deployment instead if those controls should not be public.

## Sample scenarios

- **Original four-change demo.** Open API Gateway, choose **Load demo drift**, then **Run service scan**. With the bundled active baseline and rules, the scan finds an added experimental flag, a missing maintenance flag, a changed log level and a changed timeout. Preview the changes, approve the fix and roll it back to show the four differences again.
- **Report only.** With the bundled gateway baseline, change `logging.enabled` to `false` alongside the two faculty-demo changes. A scan shows three different policies. Enable automatic remediation and run a scan. Then preview and apply the remaining eligible change. The report-only setting stays `false`.
- **Approve a baseline.** On a service page expand **Configuration files & baselines**. Edit the approved JSON and choose **Approve new baseline**. The active version advances and the version history remains visible after restart. Editing the live file alone leaves the approved version unchanged.
- **Stale preview.** Preview a timeout fix, change and save the live file in VS Code, then choose **Approve and apply**. DriftGuard rejects the stale plan. Run a new scan and review a fresh preview. Changes to the approved baseline or policy file also invalidate a pending plan.
- **Missing or invalid file.** With automation off, temporarily rename `worker.json` or introduce a trailing comma. Run a scan and inspect the service status and scan details. Restore the file or correct the JSON, save and scan again.
- **Configure a policy.** Edit the appropriate entry in the installation's `managed\rules.json`, then scan. Each entry defines a service, JSON Pointer path, severity, policy and reason. Unmatched settings receive a report-only decision. The service table explains the rule used for each difference.

## How incidents, repairs and rollback work

The scanner compares nested JSON object keys and reports added, missing and modified settings. Arrays are compared as ordered values. Paths use JSON Pointer escaping, so `~1` stands for a slash inside a key and `~0` for a literal tilde. Repeated successful scans of the same unresolved setting update its open incident. A later matching scan resolves it. Unreadable inputs produce a scan error and keep the previous incident evidence available.

Manual previews show exactly which settings will change. Automatic remediation requires an enabled switch and an Auto-remediate rule. Report-only settings stay untouched. The engine captures the pre-fix bytes in SQLite, validates proposed JSON, checks that its inputs still match the plan, atomically replaces the live file and rereads the result before recording a verified outcome.

API Gateway checks the complete candidate configuration before baseline approval and before a manual or automatic fix. `logging.level` must be `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`. `service.timeout_seconds` must be a positive JSON integer. The dashboard and audit log identify each field that fails. A rejection preserves the live file and the active baseline.

Rollback restores a complete recorded pre-fix snapshot and verifies it on disk. A changed live file can make a snapshot ineligible so that an unrelated edit is preserved. The engine records failed or partial attempts separately from verified operations. At startup it checks unfinished operations against the file on disk. An external editor can still write at the instant between a final check and replacement or after verification. This local demonstration assumes ordinary files and a single server per installation.

## Existing databases and backups

To upgrade an existing installation, stop the original server and make a backup copy of its database. Start this version with `--database` pointing to the original database or a copy. For example, make and run a copy from PowerShell in the new project folder.

```powershell
New-Item -ItemType Directory -Path .\legacy-demo
Copy-Item -LiteralPath 'C:\path\to\old\driftguard.db' -Destination .\legacy-demo\driftguard.db
py app.py --database .\legacy-demo\driftguard.db --port 8001
```

Replace the example source path with the actual file. Migration imports the old baseline and live configuration into API Gateway and preserves the existing audit entries and available rollback snapshot. Worker and cache use their bundled defaults. An imported gateway can already have drift. On future launches use the same database and managed directory. To back up this version, stop it and copy **both** together. File rollback in the dashboard affects a service's live configuration, while restoring a full installation backup also restores its records and approved versions.

## Verification

Run the full local suite from the project folder. Tests use isolated configuration files and SQLite databases.

~~~powershell
py -m unittest discover -s tests -v
~~~

### Repeat the five timed trials and rollback check

Use a fresh benchmark folder separate from the presentation folder. For a rerun, choose a new folder name and output path throughout. Stop any previous servers using these ports and start each PowerShell terminal in the project folder shown above.

**Terminal 1**

~~~powershell
New-Item -ItemType Directory -Path .\judging-benchmark-01 -ErrorAction Stop
py app.py --port 8001 --database .\judging-benchmark-01\driftguard.db --managed .\judging-benchmark-01\managed
~~~

**Terminal 2**, once DriftGuard has printed its address

~~~powershell
py gateway_demo.py --port 8002 --config .\judging-benchmark-01\managed\gateway.json --health-fault-file .\judging-benchmark-01\health-fault.txt
~~~

**Terminal 3**, once both servers are listening

~~~powershell
py tests\judging_rehearsal.py --data .\judging-benchmark-01 --output .\judging-benchmark-01-results.md
~~~

Leave the terminals running for all five scheduled repairs and the controlled failure. The results table reports milliseconds from each external save to the scheduled drift detection and from detection to the verified remediation audit entry. Each trial checks the running gateway's loaded SHA-256 against the file and confirms the timeout still requires approval. The recovery check compares the restored bytes with the pre-fix snapshot and checks the running gateway again. [Recorded judging results](JUDGING_RESULTS.md)
