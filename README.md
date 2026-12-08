<div align="center">

# 🛡️ BGP Hijack Lab — RPKI & Route Origin Validation

**A reproducible, fully containerised multi-AS lab that performs a real BGP prefix hijack,
then stops it with RPKI and Route Origin Validation (ROV), and measures how and how fast.**

[![FRRouting](https://img.shields.io/badge/FRRouting-10.2.1-1f6feb)](https://frrouting.org)
[![Containerlab](https://img.shields.io/badge/Containerlab-topology-0aa8a7)](https://containerlab.dev)
[![RPKI](https://img.shields.io/badge/RPKI-Krill%20%2B%20Routinator%200.16-2e8b57)](https://nlnetlabs.nl/projects/rpki/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?logo=python&logoColor=white)](https://www.python.org)
[![Streamlit](https://img.shields.io/badge/GUI-Streamlit-ff4b4b?logo=streamlit&logoColor=white)](https://streamlit.io)
[![Tests](https://img.shields.io/badge/unit%20tests-13%2F13%20passing-brightgreen)](tests/test_rov.py)
[![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)](LICENSE)

<img src="docs/media/demo-gui.gif" alt="Web GUI: the client is hijacked without protection, then safe with ROV mode A and mode B" width="100%">

<sub>Live web GUI. Packets follow the routers' real forwarding tables: without protection the client
reaches the attacker (red); with ROV mode A or mode B it reaches the real victim (green).</sub>

</div>

---

## Table of contents

- [Why this lab](#why-this-lab)
- [Topology](#topology)
- [Quick start](#quick-start)
- [How the protection works](#how-the-protection-works)
- [Attacks](#attacks)
- [Experiments and results](#experiments-and-results)
- [Packet-level evidence](#packet-level-evidence)
- [Web GUI](#web-gui)
- [Command reference](#command-reference)
- [Repository layout](#repository-layout)
- [Limitations](#limitations)
- [Documentation](#documentation)
- [Authors](#authors) · [License](#license)

## Why this lab

BGP has no built-in way to check that an AS is allowed to announce a prefix. An attacker who
announces a **more specific prefix** (a `/25` inside the victim's `/24`) wins longest-prefix
match everywhere and silently attracts the victim's traffic.

This project reproduces that attack end to end on real routing software and answers one
concrete question for every configuration:

> **When the client sends traffic to `198.51.100.10`, does it reach the victim or the attacker?**

It provides:

- 🧪 **A real attack, not a simulation** — 4 ASes, 6 FRRouting routers, 3 hosts, a local RPKI
  (Krill CA + Routinator validator) feeding the routers over RTR.
- 🔀 **Two ROV deployment models compared** — reject at the eBGP edge (**mode A**) or tag the
  route with the RFC 8097 Origin Validation State community and reject it downstream (**mode B**).
- 📏 **A measurement protocol** — blocking preconditions, inconclusive runs excluded,
  PCAP captures, CPU/RAM sampling, detection / filtering / mitigation / convergence delays,
  repeated series with statistics, JSON/CSV export.
- 🖥️ **Three interfaces** — a one-line CLI (`lab.sh`), a Python controller, and an animated web GUI.

## Topology

```mermaid
flowchart LR
    subgraph AS65010["AS65010 · victim"]
        HV["H-V<br/>198.51.100.10<br/>real server"] --- VR[V-R]
    end
    subgraph AS65020["AS65020 · transit ISP (OSPF + iBGP full mesh)"]
        TV[T-V] --- TA[T-A]
        TV --- TC[T-C]
        TA --- TC
    end
    subgraph AS65030["AS65030 · attacker"]
        AR[A-R] --- HA["H-A<br/>198.51.100.10<br/>fake server"]
    end
    subgraph AS65040["AS65040 · client"]
        CR[C-R] --- HC["H-C<br/>203.0.113.10"]
    end
    subgraph RPKI["Local RPKI (management network)"]
        K["Krill CA<br/>signs ROAs"] --> R["Routinator<br/>validator"]
    end
    VR -- eBGP --- TV
    TA -- eBGP --- AR
    TC -- eBGP --- CR
    R -.->|"RTR · VRPs"| TA
    R -.-> TV
    R -.-> TC

    classDef victim fill:#e7f6ec,stroke:#2e8b57,color:#1a7f37;
    classDef attacker fill:#fdecec,stroke:#d9534f,color:#b42318;
    classDef transit fill:#eef3fb,stroke:#1f3a5f,color:#1f3a5f;
    classDef rpki fill:#fff6e5,stroke:#c98a12,color:#7a5200;
    class HV,VR victim; class AR,HA attacker; class TV,TA,TC transit; class K,R rpki;
```

| Element | Role |
|---|---|
| **V-R / H-V** (AS65010) | The victim. V-R originates `198.51.100.0/24`; H-V is the real server. |
| **T-V, T-A, T-C** (AS65020) | Transit ISP. T-V faces the victim, **T-A faces the attacker**, T-C faces the client. |
| **A-R / H-A** (AS65030) | The attacker. H-A impersonates the server **with the same IP address**. |
| **C-R / H-C** (AS65040) | The client whose traffic is at stake. |
| **Krill / Routinator** | Local trust anchor and validator. ROA: `198.51.100.0/24 → AS65010, maxLength 24`. |

Prefixes are documentation blocks (RFC 5737); AS numbers are private-use (RFC 6996). Nothing leaves the host.

## Quick start

**Requirements:** Linux or **WSL 2** with Docker, [Containerlab](https://containerlab.dev/install/),
`jq` and Python 3.10+. The FRR, Alpine, Krill and Routinator images are pulled on first use.

```bash
git clone https://github.com/Youssef-BCHIR/Projet-BGP.git && cd Projet-BGP

./lab.sh deploy     # 1. build the topology (no protection)        -> SAFE
./lab.sh attack     # 2. the attacker announces 198.51.100.0/25     -> HIJACKED
./lab.sh secure     # 3. start RPKI, turn ROV on (mode A)
./lab.sh attack     # 4. same attack again                          -> SAFE
./lab.sh destroy    # tear everything down
```

<p align="center">
  <img src="docs/media/demo-cli.gif" alt="Terminal session: deploy, hijack, secure, hijack blocked" width="92%">
  <br><sub>Real <code>lab.sh</code> output, recorded on the lab (waiting time compressed).</sub>
</p>

Prefer clicking? Start the GUI inside WSL/Linux and open <http://localhost:8501>:

```bash
./gui/run.sh        # installs Streamlit in gui/.venv on first start
```

## How the protection works

The transit AS validates every route against the VRPs it receives over RTR and classifies it
**Valid**, **Invalid** or **NotFound** (RFC 6811). Where the Invalid route is dropped is the key
design choice the lab compares:

| | **Mode A — `ingress_reject`** | **Mode B — `ovs_downstream`** |
|---|---|---|
| Decision point | the border router T-A, on its eBGP session | the internal routers T-V and T-C, on iBGP |
| What T-A does | drops the Invalid route before it enters its RIB | accepts it, tags it with the **OVS extended community** (RFC 8097, type `0x43`, value `2` = invalid) and advertises it over iBGP |
| Route-maps | `ROV-IN` | `ROV-OVS` on T-A, `OVS-IN` on T-V and T-C |
| Invalid route in T-A's FIB | ❌ never | ⚠️ yes — T-A itself would forward to the attacker |
| Correctness condition | the edge router has the VRPs | **every router that can carry the traffic must filter on the OVS** |

> [!IMPORTANT]
> Mode B is only safe if *every* router on the data path applies `OVS-IN`. Removing it from
> T-V alone was enough to divert the client to the attacker in 3 out of 3 runs, while the
> client router's own table still showed the legitimate `/24`: the control plane looked
> healthy, the data plane was not.

Switch at run time with `./lab.sh rov-mode <disabled|ingress_reject|ovs_downstream>`.
The route-map library lives in [`configs/T-*/secure.conf`](configs/T-A/secure.conf) and
[`controller/policy.py`](controller/policy.py) attaches the right maps per mode.

Import/export filtering is always on, independent of RPKI: `SANE-IN` drops bogons, the default
route and private space on every eBGP session, and exports follow positive lists. `SANE-IN`
deliberately accepts public space down to `/32`, so that the **RPKI maxLength** — not a prefix
list — is what makes the `/25` hijack Invalid.

## Attacks

`./lab.sh attacks` lists them; `./lab.sh attack <type>` launches one.

| Type | A-R announces | AS_PATH seen by T-A | RPKI state at T-A | Stopped by ROV? |
|---|---|---|---|---|
| `subprefix` | `198.51.100.0/25` | `65030` | Invalid (origin + length) | ✅ yes — main scenario |
| `exact` | `198.51.100.0/24` | `65030` | Invalid (wrong origin) | ✅ yes |
| `subprefix-spoof` | `198.51.100.0/25` | `65030 65010` (forged) | Invalid (exceeds maxLength) | ✅ yes — maxLength still bites |
| `origin-spoof` | `198.51.100.0/24` | `65030 65010` (forged) | **Valid** | ❌ **no — ROV's blind spot** |

`origin-spoof` is accepted in both modes. It does not divert the client in this topology only
because its AS_PATH is longer than the legitimate one, so BGP best-path selection prefers the
victim. Stopping it requires path security (BGPsec, ASPA).

## Experiments and results

Every scenario follows the same protocol (`./lab.sh scenario <T0..T4>`):

1. withdraw any residual attack and wait until it is gone;
2. apply the ROV policy and **read it back** from the routers;
3. check **blocking preconditions** — containers, eBGP/iBGP/OSPF sessions, RTR connected,
   expected VRP present, legitimate `/24` Valid, client→victim reachable, PCAP capture running.
   **If one fails, the run is recorded as `INCONCLUSIVE` and never counted**;
4. start PCAP captures (attacker link, iBGP, client link, RTR) and CPU/RAM sampling;
5. inject or withdraw the attack and time the reaction;
6. collect evidence: FRR's RPKI state, the OVS community received by T-C, best route per
   router, ping + traceroute + HTTP from the client;
7. export `results/<run_id>.json`, `-probes.csv`, `-resources.csv` and `captures/<run_id>-*.pcap`,
   stamped with the configuration revision.

### Final campaign — 5 conclusive runs per scenario (warm-up excluded)

| Scenario | Setup | Outcome | Client traffic reached |
|---|---|---|---|
| **T0** | no attack | ✅ 5/5 SAFE | victim (H-V) |
| **T1** | `/25` hijack, no validation | 🚨 5/5 HIJACKED | **attacker (H-A)** |
| **T2** | `/25` hijack, mode A | ✅ 5/5 SAFE | victim (H-V) |
| **T3** | `/25` hijack, mode B | ✅ 5/5 SAFE | victim (H-V) |
| **T4** | attack withdrawn | ✅ 5/5 RECOVERED | victim (H-V) |

Median delays in seconds after the attacker's UPDATE:

| | Detection | Filtering | Mitigation | Convergence |
|---|---:|---:|---:|---:|
| **Mode A** (T2) | 0.343 | 0.428 | 0.510 | 0.589 |
| **Mode B** (T3) | 0.326 | 0.409 | 0.490 | 0.570 |
| No protection (T1) | — | — | — | 0.896 |

Medians are close, but mode B was more dispersed: two of its five runs detected the route
only after 0.98 s and 1.61 s. Delays are measured by polling the routers every 0.4 s, so they
are **upper bounds** that characterise this lab, not the Internet. Packet loss stayed at 0 %,
and the transit routers used 30–35 MiB of memory and under 2 % of one CPU core in every scenario.

### Validation tests C1–C4

`./lab.sh classify` really announces each route in the lab and compares FRR's own RPKI state
with a reference implementation of the RFC 6811 algorithm. They agree on all four cases.

| Case | Route | Condition tested | Expected |
|---|---|---|---|
| C1 | `198.51.100.0/24` from AS65010 | conforming | Valid |
| C2 | `198.51.100.0/24` from AS65030 | wrong origin only | Invalid |
| C3 | `198.51.100.0/25` from "AS65010" | length only (maxLength 24) | Invalid |
| C4 | `192.0.2.128/25` from AS65030 | no covering ROA | NotFound |

Repeated series: `./lab.sh repeat T2 -n 5` (one warm-up, then n runs with mean, median,
standard deviation, min and max). Whole campaign: `./lab.sh campaign -n 5`.

## Packet-level evidence

The captures make the difference between the two modes visible on the wire.
Reference samples are in [`captures/samples/`](captures/samples).

<table>
<tr>
<td width="50%" valign="top">

**The hijack.** A-R (`192.0.2.9`) sends T-A an UPDATE for `198.51.100.0/25` with
AS_PATH `65030`.

<img src="docs/media/wireshark-bgp-hijack.png" alt="Wireshark: BGP UPDATE announcing 198.51.100.0/25 from AS65030">

</td>
<td width="50%" valign="top">

**The RPKI feed.** Routinator serves the VRPs to a transit router over RTR:
`198.51.100.0/24`, maxLength 24, origin AS65010.

<img src="docs/media/wireshark-rtr-vrp.png" alt="Wireshark: RPKI-RTR IPv4 Prefix PDU for 198.51.100.0/24 maxLength 24 AS65010">

</td>
</tr>
</table>

**Mode B on the wire.** In mode B the `/25` does cross the iBGP link T-A → T-C, carrying the
Origin Validation State community `0x43 / 0x00 / 2` (*invalid*). T-C drops it with `OVS-IN`.
In mode A no `/25` UPDATE ever appears on that link.

<p align="center"><img src="docs/media/tshark-ovs-invalid.png" alt="tshark decode: iBGP UPDATE for 198.51.100.0/25 carrying the BGP Origin Validation state extended community, value 2 (invalid)" width="80%"></p>

## Web GUI

`./gui/run.sh` → <http://localhost:8501>. A banner always answers the lab's question
(**SAFE** / **HIJACKED**), and four tabs cover the whole workflow:

| Tab | What you do |
|---|---|
| 🎮 **Lab** | start the lab, then ① pick a protection, ② launch one of the 4 attacks, ③ test the client's traffic (5 pings + HTTP). Live animated topology; routes, RPKI state and VRPs under *Technical details*. |
| 🧪 **Experiments T0–T4** | run a scenario or all of them, once or as a series; verdict, delays and every piece of evidence, with JSON/CSV/PCAP downloads. |
| ✅ **Classification C1–C4** | live announcements, FRR state vs. reference algorithm, with the reason for each result. |
| 📊 **Results** | averages per scenario, repeated-series statistics, every recorded run. |

<table>
<tr>
<td width="50%"><img src="docs/media/gui-details.png" alt="Technical details: best route of each router, T-A's verdict on the attacker's route, VRPs"></td>
<td width="50%"><img src="docs/media/gui-classification.png" alt="Classification C1-C4: FRR state and reference algorithm agree"></td>
</tr>
<tr>
<td align="center"><sub>Technical details: per-router best route and T-A's RPKI verdict.</sub></td>
<td align="center"><sub>Classification C1–C4: FRR and the reference algorithm agree.</sub></td>
</tr>
</table>

<p align="center"><img src="docs/media/gui-experiment.png" alt="Experiment T2: verdict, delays and evidence" width="80%"><br>
<sub>A single T2 run launched from the GUI: verdict and measured delays (full evidence and downloads below it).</sub></p>

## Command reference

| Command | Does |
|---|---|
| `./lab.sh deploy` / `destroy` | build / remove the topology and the RPKI containers |
| `./lab.sh secure` / `unsecure` | start RPKI and turn ROV on (mode A) / turn validation and filtering off |
| `./lab.sh rov-mode <mode>` | `disabled`, `ingress_reject` (A) or `ovs_downstream` (B) |
| `./lab.sh attacks` / `attack [type]` / `clear` | list / launch / withdraw an attack |
| `./lab.sh check` | best route of every router + data-plane test: who gets the client's traffic? |
| `./lab.sh scenario <T0..T4>` | one fully instrumented run |
| `./lab.sh repeat <T> -n 5` / `campaign -n 5` | repeated series with statistics |
| `./lab.sh classify` | validation tests C1–C4 |
| `./lab.sh test` | unit tests |
| `./rpki/rpki.sh status` | RPKI containers and the VRPs served |

The same actions are available from Python:

```bash
python3 -m controller state                    # compact live state (JSON with --json)
python3 -m controller preconditions --rpki     # PASS/FAIL readiness report
python3 -m controller rov-mode ovs_downstream
python3 -m controller attack origin-spoof
python3 -m controller route T-A 198.51.100.0/25
python3 -m controller scenario T2
python3 -m controller campaign -n 5
```

## Repository layout

```
.
├── lab.sh                 one-stop CLI (deploy, attack, secure, scenarios, tests…)
├── topology/              Containerlab topology (lab.clab.yml)
├── configs/<router>/      FRR configs: frr.conf (BGP/OSPF/filters) + secure.conf (ROV route-maps)
├── rpki/                  Krill + Routinator orchestration, ROAs (roas.json), RTR service
├── controller/            Python controller: lab access, RFC 6811 algorithm, ROV modes,
│                          attacks, preconditions, CLI (python3 -m controller)
├── measurement/           probes, resource sampling, delay metrics, PCAP capture
├── scenarios/             scenarios T0–T4, repeated series, classification C1–C4
├── gui/                   Streamlit control panel + animated topology
├── tests/                 unit tests for the pure logic (no Docker needed)
├── captures/samples/      reference PCAPs (hijack UPDATE, RTR sync, mode B iBGP with OVS)
├── results/               generated per-run JSON / CSV (git-ignored)
└── docs/                  guide, design report, Wireshark analysis, README media
```

## Limitations

- **ROV checks the origin, not the path.** A forged AS_PATH ending in the legitimate origin is
  Valid (`origin-spoof`). Path security (BGPsec, ASPA) is out of scope.
- **Mode B moves the risk inside the AS.** The border router keeps the Invalid route in its FIB,
  and a single internal router without `OVS-IN` reopens the hijack.
- **Lab-scale measurements.** One host, no injected latency or loss, IPv4 only, one ROA set;
  delays are polling-bounded (0.4 s) and describe this lab's reactivity, not the Internet's.
- ROV reduces the spread of announcements that contradict published RPKI data; it is not a
  complete BGP security solution.

## Documentation

| Document | Contents |
|---|---|
| [`docs/GUIDE.md`](docs/GUIDE.md) | Beginner-friendly walkthrough of BGP, RPKI, ROV, the lab and every GUI tab |
| [`docs/wireshark-analysis.pdf`](docs/wireshark-analysis.pdf) | Annotated packet analysis of the hijack and the RTR exchange |
| [`docs/design-report-fr.pdf`](docs/design-report-fr.pdf) | Original design report (in French): requirements, architecture, test plan |

## Running the tests

```bash
python3 tests/test_rov.py     # RFC 6811 algorithm and model, any OS, no Docker
./lab.sh test                 # same, through lab.sh
```

## Authors

Developed at INSAT (Tunis), Networks & Telecommunications (RT3), by:
Bchir Youssef · Elarem Firas · Bedoui Azer · Miladi Karim · Riahi Youssef ·
Ben Slama Hakim · El behi Ahmed · Harzallah Mohamed Amine.

## License

Released under the [MIT License](LICENSE).

## References

- RFC 6480 — An Infrastructure to Support Secure Internet Routing (RPKI)
- RFC 6811 — BGP Prefix Origin Validation
- RFC 8097 — BGP Prefix Origin Validation State Extended Community
- RFC 8210 — The RPKI to Router Protocol, Version 1
- RFC 9319 — The Use of maxLength in the RPKI
- RFC 10102 — Guidance to Avoid Carrying RPKI Validation States in Transitive BGP Path Attributes
