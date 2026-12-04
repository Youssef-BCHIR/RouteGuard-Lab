# Projet-BGP — BGP prefix hijacking, RPKI & Route Origin Validation (ROV)

A reproducible multi-AS lab that reproduces a **BGP prefix hijack** and shows how
**RPKI** + **Route Origin Validation (ROV)** detect and mitigate it. It implements
the full design of the conception report (`Rapport_de_conception_BGP_RPKI_ROV.pdf`):
four autonomous systems, a local RPKI trust anchor, the two ROV filtering modes,
the T0–T4 scenarios, the C1–C4 classification tests, a Python orchestration /
measurement layer and an animated web GUI.

## Topology (report §3.2)

```
  AS65010 victim        AS65020 transit (ISP)            AS65030 attacker
  H-V ── V-R ──────────── T-V ─────────── T-A ──────────── A-R ── H-A
  198.51.100.10/24          \            /                        198.51.100.10 (fake server)
  owns 198.51.100.0/24       \          /
                               T-C
                                │
                               C-R ── H-C      AS65040 client
                                      203.0.113.10
```

- **V-R** (AS65010) originates the victim prefix `198.51.100.0/24`; the real server is **H-V**.
- **A-R** (AS65030) is the attacker; **H-A** impersonates the server at the same IP.
- **T-V, T-A, T-C** form the transit AS65020 (OSPF + iBGP full mesh). Validation is
  placed at the entry closest to each external neighbour (report §3.2).
- **H-C** (AS65040 client) asks the one question the lab answers: when it sends traffic
  to `198.51.100.10`, does it reach the **victim** or the **attacker**?

## Requirements

Linux or **WSL 2** with **Docker**, **Containerlab**, `jq` and `python3`
(Streamlit is pulled into `gui/.venv` on first GUI start). The RPKI images
`nlnetlabs/krill` and `nlnetlabs/routinator` are pulled on first use.

## Quick start — the guided demo

```bash
./lab.sh deploy     # 1. BGP topology, no protection       -> SAFE
./lab.sh attack     # 2. sub-prefix hijack                  -> HIJACKED
./lab.sh secure     # 3. RPKI + ROV (mode A)
./lab.sh attack     # 4. same attack again                  -> SAFE
./lab.sh check      # best route per router + who gets the client's traffic
```

Or open the GUI and click the same steps (plus everything below):

```bash
./gui/run.sh        # then open http://localhost:8501   (run inside WSL/Linux)
```

## What the lab does (report coverage)

### RPKI chain of trust (report §4.2)
`Krill` runs a local test trust anchor and signs the ROAs of `rpki/roas.json`
(`198.51.100.0/24 → AS65010, maxLength 24`). `Routinator` validates them and
serves the resulting **VRPs** to T-V/T-A/T-C over **RTR** (`172.20.20.15:323`).
`./rpki/rpki.sh status` shows the containers and the VRPs served.

### Two ROV filtering modes (report §4.3.1)
Switch at run time with `./lab.sh rov-mode <mode>`:

| Mode | Report | What happens |
|---|---|---|
| `disabled` | T1 | no filtering; `./lab.sh unsecure` (GUI "Aucune") also turns origin validation off (RTR session closed, every route NotFound) |
| `ingress_reject` | **mode A** | T-A drops the RPKI-Invalid route at the eBGP entry |
| `ovs_downstream` | **mode B** | T-A keeps the route, tags it with the RFC 8097 Origin Validation State extended community, sends it over iBGP; T-V/T-C reject it on the received OVS before it reaches the client |

The route-map library (`ROV-IN`, `ROV-OVS`, `OVS-IN`) lives in
`configs/<router>/secure.conf`; `controller/policy.py` attaches the right maps per mode.
In mode B, T-V also applies `OVS-IN` on iBGP: otherwise T-V would install the Invalid
/25 in its FIB and the client's packets, which cross T-V, would still be diverted.

### Import / export filtering (report §4.1 and §4.5)
Always on, independent of RPKI (`configs/T-*/frr.conf`):

| Session | Import | Export (positive list) |
|---|---|---|
| T-V ↔ V-R | `SANE-IN` (bogons, default, private) | `203.0.113.0/24` (client, return path) |
| T-A ↔ A-R | `SANE-IN` | `203.0.113.0/24` (client, return path) |
| T-C ↔ C-R | `SANE-IN` | `198.51.100.0/24 le 32` (victim space) |

`SANE-IN` accepts public space down to /32 on purpose: the RPKI maxLength, not a
prefix list, is what must make the /25 hijack Invalid.

### Attacks (report §1.1 and “Limits”)
`./lab.sh attacks` lists them; `./lab.sh attack <type>`:

| Type | A-R announces | RPKI at T-A | Stopped by ROV? |
|---|---|---|---|
| `subprefix` | `198.51.100.0/25` | Invalid (origin + length) | ✅ yes (main scenario) |
| `exact` | `198.51.100.0/24` as AS65030 | Invalid (wrong origin) | ✅ yes |
| `subprefix-spoof` | `/25`, forged path `65030 65010` | Invalid (maxLength) | ✅ yes — maxLength still bites |
| `origin-spoof` | `/24`, forged path `65030 65010` | **Valid** | ❌ **no — ROV's blind spot** |

`origin-spoof` demonstrates the documented limit of ROV: a forged origin passes as
Valid; stopping it needs AS_PATH security (BGPsec / ASPA).

### Scenarios T0–T4 (report §5.2)
`./lab.sh scenario <T0|T1|T2|T3|T4>` — every run follows the report's protocol:

1. withdraw any residual attack and wait until it is gone (§4.5);
2. apply the ROV policy and read it back;
3. **preconditions** (§5.1): containers, eBGP/iBGP/OSPF, synchronised clocks, legit /24
   at the client, client→victim reachable *before* the attack, and for protected runs
   RTR connected, expected VRP present, legit /24 Valid. **If one fails, the run stops
   and is recorded as `INCONCLUSIVE`** — never scored, never in the statistics;
4. start the **PCAP captures** (attacker link, iBGP, client link, RTR) and the
   **CPU/RAM sampling** before the attack (the capture start is itself a precondition);
5. inject / withdraw the attack and time detection, filtering, mitigation, convergence;
6. evidence (§5.4): FRR's own RPKI state at T-A, the **OVS extended community received at
   T-C** (T3 is `INCONCLUSIVE` if it is missing), whether the /25 reached T-C over iBGP (T2),
   best route per router, **ping + traceroute + HTTP** from the client;
7. export `results/<run_id>.json`, `-probes.csv`, `-resources.csv` and
   `captures/<run_id>-*.pcap`, with the configuration revision (git commit + config hash).

`./lab.sh repeat T2 -n 5` runs one warm-up then 5 runs and writes
`results/series-T2-<ts>.json/.csv` with **n, mean, median, stdev, min, max** of each
metric (§5.5). `./lab.sh campaign -n 3` does it for every scenario.

| | Scenario | Expected |
|---|---|---|
| T0 | reference, no attack | legit /24 Valid, victim reachable |
| T1 | hijack, no protection | /25 propagates, client reaches the attacker |
| T2 | ROV mode A (ingress reject) | T-A drops the /25, client stays on the victim |
| T3 | ROV mode B (OVS downstream) | T-C drops on the OVS, client stays on the victim |
| T4 | withdraw & recovery | tables stabilise, victim reachable again |

### Classification tests C1–C4 (report §5.2.1)
`./lab.sh classify` checks each VRP condition (origin and maxLength) separately. Each
route is **really announced** (C2–C4 from A-R, C1 is V-R's legitimate route) and the
state is the one **FRR** assigned from its RTR-fed VRP table, cross-checked with the
reference algorithm (`--ref`: algorithm only, no announcement):

| Case | Route | Expected |
|---|---|---|
| C1 | `198.51.100.0/24` origin AS65010 | Valid |
| C2 | `198.51.100.0/24` origin AS65030 | Invalid |
| C3 | `198.51.100.0/25` origin AS65010 | Invalid |
| C4 | `192.0.2.128/25` origin AS65030 (uncovered) | NotFound |

### Metrics (report §5.5)
Each scenario records: **detection delay** (time to the Invalid state at T-A),
**filtering delay** (time until the route is gone downstream), **mitigation delay**
(time until the client is back on the victim), **convergence**, **packet loss**,
**RTT**, **route-state counts** and **CPU/RAM** of T-V/T-A/T-C/Krill/Routinator
(`docker stats`, sampled in the background during the whole run).
Results land in `results/<run_id>.json` + `*.csv`, captures in `captures/`.

## The GUI

`./gui/run.sh` → `http://localhost:8501` (French interface). One banner answers the
lab's question in plain words — **SAFE** (green) or **HIJACKED** (red) — and five tabs:

- **Laboratoire** — start the lab, then three numbered steps: ① protection
  (None / mode A / mode B, RPKI starts automatically), ② attack (4 types, each
  explained), ③ check (5 pings + HTTP). Live animated topology; routes, RPKI state
  and VRPs are folded in "Détails techniques".
- **Expériences T0–T4** — pick a scenario (or all), a number of repetitions, run;
  verdict, delays and all evidence of each run (preconditions, OVS, traceroute,
  HTTP, CPU/RAM, PCAP/JSON/CSV downloads).
- **Classification C1–C4** — live announcements, FRR state vs. reference algorithm.
- **Résultats** — averages per scenario, repeated series statistics, every run.

A complete beginner-level explanation of the project and the GUI (in French) is in
[explication.md](explication.md).

## Command-line controller (report §4.4)

The GUI and `lab.sh` both call the Python controller, which you can use directly:

```bash
python3 -m controller state                 # compact live state
python3 -m controller preconditions --rpki   # PASS/FAIL readiness report
python3 -m controller rov-mode ovs_downstream
python3 -m controller attack origin-spoof
python3 -m controller route T-A 198.51.100.0/25
python3 -m controller scenario T2
python3 -m controller repeat T2 -n 5
python3 -m controller campaign -n 3
python3 -m controller classify
```

## Software organisation (report §4.4.2)

```
topology/     Containerlab topology (lab.clab.yml)
configs/      FRR config per router (frr.conf) + RPKI route-map library (secure.conf)
rpki/         Krill + Routinator, ROAs, RTR service (rpki.sh, roas.json, roas.py)
controller/   orchestration: model, ROV algorithm, lab access, policy modes, attacks,
              preconditions, controller + CLI (python3 -m controller)
measurement/  probes, resource sampling, timing metrics, PCAP capture
scenarios/    T0-T4 scenarios and C1-C4 classification
results/       generated CSV / JSON / PCAP per run (git-ignored)
tests/        unit tests for the pure logic  (python3 tests/test_rov.py)
gui/          Streamlit control panel (app.py) + animated topology (topology.html)
captures/     PCAPs: one set per run (<run_id>-attacker|ibgp|client|rtr.pcap) + samples
livrables/    course deliverables: deployment readme (Word), video scripts, pitch, paper
```

## Tests

```bash
python3 tests/test_rov.py     # pure-logic unit tests (any OS, no Docker)
./lab.sh test                 # same, via lab.sh
```

## Other commands

| Command | Does |
|---|---|
| `./lab.sh check` | best route per router + data-plane traffic test |
| `./lab.sh clear` / `withdraw` | stop the attack |
| `./lab.sh unsecure` | no protection: ROV filtering and RPKI validation off |
| `./lab.sh destroy` | remove the lab and the RPKI containers |
| `./rpki/rpki.sh status` | RPKI containers and the VRPs served |

## Limits (report §6)

ROV validates **who originates** a prefix, not the rest of the AS_PATH. The
`origin-spoof` attack (forged `65030 65010`) stays **Valid** and ROV does not stop
it — that needs BGPsec or ASPA. ROV reduces the propagation of announcements that
are incompatible with the available RPKI authorizations; it is not a complete BGP
security solution.
