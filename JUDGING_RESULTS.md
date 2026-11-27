# DriftGuard judging rehearsal

The dashboard and gateway ran continuously on local ports 8001 and 8002 with a fresh rehearsal database and managed configuration files.

## Scheduled automatic remediation

| Run | External save (UTC) | Save to detection (ms) | Detection to verified fix (ms) | Scan / operation / audit IDs |
|---:|---|---:|---:|---|
| 1 | 2026-11-27T07:13:59.993431250Z | 14949.518 | 176.995 | 5 / 1 / 12 |
| 2 | 2026-11-27T07:14:18.222568650Z | 12011.619 | 300.818 | 9 / 2 / 17 |
| 3 | 2026-11-27T07:14:36.724160050Z | 9175.589 | 530.386 | 13 / 3 / 22 |
| 4 | 2026-11-27T07:14:55.845708000Z | 5983.957 | 270.258 | 17 / 4 / 27 |
| 5 | 2026-11-27T07:15:14.263547400Z | 2957.348 | 270.551 | 21 / 5 / 32 |

All five scheduled fixes passed. The gateway emitted INFO and DEBUG before each fix and only INFO afterward. For every fix, the complete expected JSON and the exact proposed bytes matched the live file. Independent requests to /health and /demo confirmed that the process loaded those bytes.

Verified INFO file SHA-256: `4bea1c62101c5ea4a365ff106e5b8d97256ceaf003d9872d92e9234450924a3d`.

Save time is the midpoint of two local UTC clock reads bracketing the atomic external file replacement (widest bracket 1.038 ms). Detection is the scheduled gateway scan's recorded evaluation time. Verification is the completion audit timestamp after disk and running-gateway checks. Both come from the rehearsal SQLite database on the same machine. The scheduler interval was 15 seconds. Edits were staggered by 0, 3, 6, 9 and 12 seconds after enabling the scheduler or observing the previous verified result.

## Controlled health failure

**Passed.** Scheduled scan #25 detected DEBUG. Operation #6 recorded **Rollback recovered** (audit #39).

> Post-write verification failed. Gateway health verification failed: /health returned HTTP 503 Restored pre-fix snapshot. Gateway healthy and loaded_config_sha256 verified: 30b5a0b1d73242450e452eeef2b27382edf3206df668eaae6bd422b4ed1e545e.

The gateway loaded the restored pre-fix bytes, was healthy and emitted both INFO and DEBUG. Restored SHA-256: `30b5a0b1d73242450e452eeef2b27382edf3206df668eaae6bd422b4ed1e545e`.

Scheduled scan #29 held the identical fix without creating another operation. After the fault was disarmed, an explicit service scan retried the eligible fix. Operation #7 verified INFO (audit #48).

Timeout incident #1 stayed open under **Approval required**, with expected 30 and actual 90. The scheduler, automatic remediation and gateway health verification finished off.
