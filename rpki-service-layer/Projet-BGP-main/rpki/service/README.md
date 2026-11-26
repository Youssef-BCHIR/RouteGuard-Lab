# RPKI service layer: Krill → Routinator → RTR

Implements the report's chain (**Krill testbed TA/CA → Routinator → RTR → FRR**) next to the existing lab,
without modifying it.

## Compatibility contract (what this does NOT touch)

| Existing asset | Status |
|---|---|
| `topology/lab.clab.yml`, `configs/*` (incl. `rpki cache tcp 172.20.20.13 8282`) | untouched |
| `attacks/*` (`rtr-start` StayRTR fallback, `rov-ovs.sh`, `verify-rov.sh`, `run-scenarios.sh`) | untouched, still work |
| `gui/*` and `gui/lab_profile.yaml` | untouched. The GUI only globs `rpki/*.json` and `results/roa-variants/*.json`; new data lives in `rpki/service/scenarios/` so it is not picked up |
| `rpki/roas.json`, `results/roa-variants/*`, `rpki/routinator.conf.example` | untouched |
| `results/*.txt` (wiped by `run-scenarios.sh`) | not used; evidence goes to `rpki/evidence/` |

New containers follow the existing convention (`docker run --network clab --ip …`, names `rpki-*`):

| Service | Container | Address | Persistent volume |
|---|---|---|---|
| Krill (testbed TA/CA + repository, RRDP/HTTPS) | `rpki-krill` | `172.20.20.14:3000` (alias `krill.lab.test`) | `rpki-krill-data` |
| Routinator (validator + RTR) | `rpki-routinator` | **`172.20.20.15:323/tcp`** | `rpki-routinator-cache` |
| StayRTR fixture (fallback, unchanged) | `rpki-rtr` | `172.20.20.13:8282/tcp` | – |

No port is published to the host. Routinator's RTR binds to its lab IP only, its HTTP API to loopback inside its container
(read through `docker exec`). Krill's API is reachable only on the lab network.

## Run order

```bash
containerlab deploy -t topology/lab.clab.yml && ./attacks/setup-hosts.sh     # the lab must exist first
./rpki/service/rpki-service.sh up              # PKI → Krill → baseline ROAs → TAL → Routinator → wait for VRPs
./rpki/service/verify-chain.sh --full          # gates G1–G8 + evidence in rpki/evidence/<ts>/
# pin the versions it printed:  cp rpki/service/versions.lock.example rpki/service/versions.lock  (paste digests from state/versions.resolved)
# fill rpki/HANDOFF.md from the evidence → project lead accepts → Member 2 starts
```

Scenario switching (changes **signed ROAs in Krill**, then waits for Routinator to publish them):

```bash
./rpki/service/scenario.sh apply noroa      # baseline | maxlen25 | noroa | wrongasn
./rpki/service/scenario.sh restore          # back to baseline (always do this between protected tests)
```

After acceptance only (Member 2): `./rpki/service/frr-rtr-switch.sh routinator` (live vtysh, unsaved, refuses to run until
`verify-chain.sh --full` passed); rollback: `./attacks/attack.sh rtr-start && ./rpki/service/frr-rtr-switch.sh stayrtr`,
or `containerlab destroy/deploy` (repo configs still point to StayRTR).

## Scenario contract

Scenario files hold the same VRPs as the existing StayRTR fixtures (a unit test enforces equality).
Classifications are RFC 6811 and cross-checked against `gui/backend/rpki.py::validate_origin`.

| Scenario | ROA state in Krill | Vector → expected |
|---|---|---|
| `baseline` | `198.51.100.0/24` max 24 AS65010 + observer `203.0.113.0/24` max 24 AS65040 | /24 AS65010 **Valid**; /24 AS65030 **Invalid**; /25 AS65010 **Invalid** (too long); /25 AS65030 **Invalid** (main attack); `100.64.0.0/24` **NotFound** |
| `maxlen25` | victim max 25 | /25 **AS65010** **Valid** (the control; one variable changed); /25 AS65030 still **Invalid** |
| `noroa` | victim ROA withdrawn | victim /24 and attacker /25 → **NotFound** |
| `wrongasn` | victim authorizes AS65099 | owner's /24 AS65010 → **Invalid** (≠ attacker test) |

The observer ROA is kept in every scenario because the existing fixtures contain it; removing it would make the Krill chain
differ from the StayRTR baseline the router tests were measured with.

## Things that MUST be checked against the pinned versions

This was written without Docker or internet access, so Krill/Routinator syntax could not be executed. Everything below is
isolated in one place so a fix is a one-line change.

| Item | Where | If it fails |
|---|---|---|
| Image versions | `lib.sh` defaults to `:latest` for the **first** run only; `up` records exact digests in `state/versions.resolved` | copy them into `versions.lock` and commit |
| Krill config keys (`[testbed]`, `https_mode`, `admin_token`) | `krill.conf.tmpl` | the Krill startup log names the rejected key |
| Testbed CA handle `testbed` and its auto-initialisation | `lib.sh` (`KRILL_CA`), `wait_testbed_ca` | follow the Krill testbed docs for the pinned version, then rerun `up` |
| `krillc roas list --format json`, `roas update --delta` | `scenario.sh` | check `krillc roas --help`; parsing is tolerant to JSON/text layouts |
| `krillc` trusting the lab CA via `KRILL_HTTPS_ROOT_CERTS` | `lib.sh::krillc` | see `krillc --help` / docs for the TLS option of that version |
| TAL URL `/ta/ta.tal` | `rpki-service.sh::fetch_tal` | check where the pinned Krill serves the testbed TAL |
| Routinator keys (`rrdp-root-certs`, `disable-rsync`, `refresh`, `retry`) and `server` flags | `routinator.conf.tmpl`, `start_routinator` | `routinator server --help`, the log names unknown keys |
| SIGUSR1 = immediate validation run | `scenario.sh` | harmless if unsupported: the 20 s `refresh` still converges |
| `wget` and `netstat` inside the Routinator image | `lib.sh::rtr_http`, `verify-chain.sh` | use `routinator vrps -n --format json` / probe via `nc` |
| `python3` inside the FRR image (used to run the RTR client from T-V/T-A/T-C) | `verify-chain.sh::rtr_from` | automatic fallback to a `python:3-alpine` container on the `clab` network (`DIAG_IMAGE`) |

### Step 6: "dubious hosts"

Routinator refuses RRDP hosts that look local (IP literals, `localhost`, possibly private resolution). `up` runs with TLS verification
**on** and `allow-dubious-hosts` **off**. If the Routinator log then rejects `krill.lab.test`, that is the documented, tested requirement:
set `ALLOW_DUBIOUS_HOSTS=true` in `rpki/service/env`, rerun `up`, and write that fact (with the log line) into `HANDOFF.md`.
Never disable certificate checks instead.

## Tests that run without Docker

```bash
python3 rpki/service/tests/test_tools.py     # 11 tests: RTR client vs mock server (v1, v0 fallback, no-data retry),
                                             # delta logic, scenario == repo fixtures, vectors, == GUI validator
```
Already executed here: all pass. `rpki-service.sh pki` (openssl chain/SAN) and `scenario.sh` (with a simulated Krill/Routinator)
were also exercised. **Not** executed here: anything needing Krill, Routinator, Docker or FRR. Those are what `verify-chain.sh` proves.

## Operations cheat-sheet

```bash
./rpki/service/rpki-service.sh status|logs krill|logs routinator|refresh|tal|down
./rpki/service/rpki-service.sh wipe --yes     # destroys the trust anchor; a new `up` creates a NEW TAL
docker run --rm -v rpki-krill-data:/d -v "$PWD":/b alpine tar czf /b/krill-data-backup.tgz -C /d .   # backup
```
Restart behaviour: `docker restart rpki-krill rpki-routinator` keeps CA, keys, ROAs and cache (volumes); `verify-chain.sh --full` tests it.
If `containerlab destroy` complains the `clab` network is in use, that is the same behaviour as the existing `rpki-rtr`: run `rpki-service.sh down` first.
