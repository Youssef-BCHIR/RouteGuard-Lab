# RPKI service handoff (Member 1 → Member 2)

> **Status: NOT YET VERIFIED.** Fill each field from real output in `rpki/evidence/<timestamp>/` after
> `./rpki/service/rpki-service.sh up && ./rpki/service/verify-chain.sh --full` passes. Do not copy planned values as facts.
> Member 2 must not start before the project lead accepts this file.

## Endpoint
| Field | Planned | Verified value |
|---|---|---|
| RTR | `172.20.20.15:323/tcp` | |
| Service / container | `rpki-routinator` | |
| Docker network | `clab` (same as lab mgmt network) | |
| Reachable from T-V / T-A / T-C | gate G5 | |
| Fallback (unchanged) | StayRTR `172.20.20.13:8282` via `attacks/attack.sh rtr-start` | |

## Versions and files
| | Value |
|---|---|
| Krill image digest / version | |
| Routinator image digest / version | |
| Deployment | `rpki/service/rpki-service.sh`, `lib.sh`, `krill.conf.tmpl`, `routinator.conf.tmpl`, `versions.lock` |
| Volumes | `rpki-krill-data`, `rpki-routinator-cache` |
| `allow-dubious-hosts` | off / on (if on: log line proving it was required) |

## Trust chain
Testbed TA/TAL: `rpki/service/state/tals/krill-testbed.tal`, sha256 `______` (evidence `13-testbed.tal.sha256`).
Routinator tal-dir holds only this TAL. TLS: lab CA (`state/pki/ca.crt`), verification on. Proof of validation: `30-routinator-status.txt`, `31-routinator-vrps.json`, `32-baseline-vs-routinator.txt`.

## VRP contract
Baseline: `(198.51.100.0/24, maxLength 24, AS65010)`; observer `(203.0.113.0/24, 24, AS65040)` retained because the existing StayRTR baseline contains it.
Expected classifications per scenario: `rpki/service/README.md` and `rpki/service/vectors.json`.

## Operations
`rpki-service.sh up|down|status|logs|refresh|tal|wipe` · `scenario.sh apply <name>|restore|current|list` · `verify-chain.sh [--full]`
Refresh delay (measured): ____ s (`state/scenario-log.tsv`, evidence `80-scenario-*.log`). Baseline restore: `scenario.sh restore`.

## Persistence and rollback
Restart test: gate G7. Backup: see README cheat-sheet. Rollback to fixture: `attacks/attack.sh rtr-start`, then `frr-rtr-switch.sh stayrtr` (or redeploy the lab).

## Acceptance (project lead)
- [ ] Endpoint identified independently · [ ] baseline VRP seen in Routinator · [ ] RTR reachable from the lab network · [ ] one scenario change + restore reproduced
