# RPKI service handoff (RPKI service → FRR/ROV integration)

> **Status: VERIFIED on 2026-11-26 23:55 (Africa/Tunis).** `./rpki/service/rpki-service.sh up && ./rpki/service/verify-chain.sh --full`
> passed gates G1–G8. Evidence: `rpki/evidence/20261126-235516/` (git-ignored; keep a copy outside the repo).
> The FRR/ROV integration must not start before the project lead accepts this file.

**Method:** full cryptographic chain Krill (testbed TA/CA) → Routinator (validator) → RTR → FRR. This is *not* the static StayRTR fixture.

## Endpoint
| Field | Value |
|---|---|
| RTR | `172.20.20.15:323/tcp` (RTR protocol v1) |
| Service / container | `rpki-routinator` |
| Docker network | `clab` (same as the lab management network) |
| Reachable from T-V / T-A / T-C | Yes, `open` from each router's namespace (`50-reach-T-*.txt`); each RTR session served exactly the baseline VRPs (`51-rtr-vrps-T-*.json`, `52-rtr-check-T-*.txt`) |
| Binding | Listens on `172.20.20.15:323` only (not 0.0.0.0); HTTP API on `127.0.0.1:9556` inside the container; no port published to the host (`40-routinator-listeners.txt`, `41-published-ports.txt`) |
| Fallback (unchanged) | StayRTR `172.20.20.13:8282` via `attacks/attack.sh rtr-start` |

## Versions and files
| | Value |
|---|---|
| Krill | 0.16.2, `nlnetlabs/krill@sha256:758a34fa6117f192797078c60bd22192950d4c694dca9a02cbdbadeb4ee47f04` |
| Routinator | 0.16.2, `nlnetlabs/routinator@sha256:425f5a6fce8e57960b89d28b7a8387b0677f789823922687686042f7ae369961` |
| Deployment | `rpki/service/rpki-service.sh`, `lib.sh`, `krill.conf.tmpl`, `routinator.conf.tmpl`, `versions.lock` |
| Volumes | `rpki-krill-data`, `rpki-routinator-cache` |
| `allow-dubious-hosts` | **ON** (required, see below) |

### Why `allow-dubious-hosts` is ON
With it OFF, Routinator found and accepted the trust anchor (`Found valid trust anchor https://krill.lab.test:3000/ta/ta.cer`) but then fetched nothing: **0 ROAs verified, no error**, for every validation run.
With it ON (`rpki/service/env`: `ALLOW_DUBIOUS_HOSTS=true`), the same setup validates 2 ROAs / 2 VRPs (`30-routinator-status.txt`: `valid-roas: 2`, `krill-testbed=2`, RRDP `status=200`).
The host `krill.lab.test` is a private lab name, which Routinator treats as "dubious". TLS verification stays ON (only the lab CA is trusted via `rrdp-root-certs`).

### Deviations from the original templates (needed by Krill/Routinator 0.16.2)
- `routinator.conf.tmpl`: `tal-dir` no longer exists; replaced by `no-rir-tals = true` and `extra-tals-dir = "/etc/routinator/tals"` so that **only** the Krill testbed TAL is trusted (the public RIR TALs are disabled).
- `scenario.sh`, `verify-chain.sh`: `krillc --format json roas list ...` (the `--format` option is global, before the subcommand).

## Trust chain
Testbed TA/TAL: `rpki/service/state/tals/krill-testbed.tal`, sha256 `b0b9005e9d9b0fea938fe7bf39ec7c5720b638adb54ef23c6eb2273f16ee4725` (evidence `13-testbed.tal.sha256`).
Routinator trusts only this TAL (`krill-testbed`); objects are fetched over RRDP/HTTPS (rsync disabled).
Proof of validation: `30-routinator-status.txt`, `31-routinator-vrps.json`, `32-baseline-vs-routinator.txt`.

## VRP contract (active data per scenario)
| Scenario | Active VRPs (prefix-maxLength => ASN) |
|---|---|
| `baseline` | `198.51.100.0/24-24 => AS65010`, `203.0.113.0/24-24 => AS65040` |
| `maxlen25` | `198.51.100.0/24-25 => AS65010`, `203.0.113.0/24-24 => AS65040` |
| `noroa` | victim ROA withdrawn; only `203.0.113.0/24-24 => AS65040` remains |
| `wrongasn` | `198.51.100.0/24-24 => AS65099`, `203.0.113.0/24-24 => AS65040` |

Expected classifications per scenario: `rpki/service/README.md` and `rpki/service/vectors.json`. Each scenario was applied and checked through RTR (`80-scenario-*.log`, `82-check-*.txt`: all PASS).

## Operations
- Services: `rpki-service.sh up|down|status|logs|refresh|tal|wipe`
- Datasets: `scenario.sh apply <baseline|maxlen25|noroa|wrongasn>`, `scenario.sh restore`, `scenario.sh current`, `scenario.sh list`
- Verification: `verify-chain.sh [--full]`
- **Refresh delay (measured): 22–23 s** from a Krill ROA change to the new VRPs in Routinator (Routinator `refresh = 20` s); log in `state/scenario-log.tsv` and `80-scenario-*.log`. Always restore the baseline between protected tests and wait for the VRPs before testing.

## Persistence and rollback
Restart test (G7): after `docker restart rpki-krill rpki-routinator`, Krill kept its CA/ROAs and Routinator re-served the baseline VRPs with the same TA.
Rollback to the fixture: `attacks/attack.sh rtr-start`, then `rpki/service/frr-rtr-switch.sh stayrtr` (or redeploy the lab; repo configs still point to StayRTR).

## For the FRR/ROV integration
- The repo FRR configs still point to StayRTR `172.20.20.13:8282` (gate G6). Switch live with `rpki/service/frr-rtr-switch.sh routinator` (unsaved vtysh change; refused until `verify-chain.sh --full` has passed), or edit the configs to `172.20.20.15 323`.
- The RTR session returns serial 0, refresh 19 s, retry 30 s, expire 7200 s.
- Check that the FRR image supports RPKI (frr-rpki-rtrlib and `-M rpki`) before relying on the config.

## Acceptance (project lead)
- [ ] Endpoint identified independently · [ ] baseline VRP seen in Routinator · [ ] RTR reachable from the lab network · [ ] one scenario change + restore reproduced
