# Attacks & measurements

Scripts to attack the lab, switch the defences on and off, and measure the impact. Run them from Linux/WSL, from the repo root,
once the lab is deployed. Every change is made live in `vtysh` and **never saved**: `destroy` + `deploy` always brings the lab back
to the configs in the repo.

| Script | Role |
|---|---|
| `setup-hosts.sh` | IPs for H-V / H-C, and an attacker LAN: A-R `eth2` = `198.51.100.1/25`, **H-A = `198.51.100.10` (impersonates the victim)**. Installs tcpdump + iperf3 on the hosts. |
| `attack.sh` | launches the attacks and toggles the defences (see below) |
| `measure.sh [ip] [asn]` | for each router: prefix and AS path used to reach `ip` (default `198.51.100.10`), then counts the **routers / ASes hijacked** (attacker AS present in the best path) |

## `attack.sh` commands

| Command | Effect |
|---|---|
| `clear` | A-R announces nothing malicious |
| `subprefix` | sub-prefix hijack: `198.51.100.0/25` |
| `exact` | exact-prefix hijack (MOAS): `198.51.100.0/24` |
| `forged` / `forged-sub` | `/24` or `/25` with a forged AS path `65030 65010` (fake origin = victim) |
| `flood [N]` | N bogus `/24`s (default 1000), for the max-prefix and CPU/RAM tests |
| `policy-off` / `policy-on` | removes / re-applies the inbound route-map (`RPKI-IN` or `CUST-IN`) on the eBGP sessions of T-V, T-A and T-C |
| `rtr-start [roas.json]` / `rtr-stop` | starts / stops the RTR cache (StayRTR, `172.20.20.13:8282`) and forces the routers to reconnect |
| `status` | RTR state on T-A + routes **received** vs **accepted** from A-R |

> `measure.sh` uses longest-prefix match: probe `198.51.100.10` for /25 attacks and `198.51.100.200` for /24-only attacks.

## Measured results (2026-11-25)

Routers hijacked out of 5 (V-R, T-V, T-A, T-C, C-R), ASes affected out of 3:

| Attack | Trusting BGP (`policy-off`) | Filters only (`Projet-BGP-main`, no RTR) | ROV (`configs` + `rtr-start`) |
|---|---|---|---|
| Sub-prefix `/25` | **5/5, 3/3 ASes**: H-C's pings answered by H-A, H-V gets 0 | 0/5 (`le 24`) | 0/5 (Invalid) |
| Exact prefix `/24` | 1/5 (T-A only, eBGP > iBGP, router-id tie-break on T-C) | **1/5: passes the filters** | 0/5 (Invalid) |
| Forged origin `/24` | – | rejected (AS-path filter `^65030(_65030)*$`) | **accepted as Valid**; only loses on AS-path length |
| Forged origin `/25` | – | – | 0/5 with ROA maxLength 24; **4/5 with maxLength 25** (bad ROA) |
| Flood | 1000 prefixes accepted (T-A RAM 28 → 31 MiB) | **session shut down** (`maximum-prefix 5`, `Idle (PfxCt)`) | – |

Filters + ROV together (`Projet-BGP-main` + `rtr-start`): the exact `/24` hijack is blocked too (0/5).

**Takeaways:** prefix filters stop the sub-prefix hijack and the flood but not the exact-prefix hijack. ROV stops both hijacks but
not a forged origin, and a too-loose `maxLength` gets around it. Combining them (`CUST-IN`) blocks every scenario tested.

## Measuring the indicators

```bash
mkdir -p results && ./attacks/measure.sh | tee results/<scenario>.txt # ASes / routers affected
docker exec clab-projet-bgp-H-C ping -c 20 198.51.100.10              # traffic captured:
docker exec clab-projet-bgp-H-A tcpdump -ni eth1 icmp                 #   who receives it, H-A or H-V?
./attacks/attack.sh status                                             # invalid routes rejected (received vs accepted)
docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}" | grep projet   # CPU / RAM
sudo ip netns exec clab-projet-bgp-T-A tcpdump -nni eth1 -w bgp.pcap tcp port 179   # pcap for Wireshark (eth0 + port 8282 for RTR)
```

After a `flood` with max-prefix, the session stays down: run `clear` then
`docker exec clab-projet-bgp-T-A vtysh -c "clear bgp ipv4 unicast 192.0.2.9"`.

## Still to do

- **Route leak**: A-R has only one neighbour. It needs an extra link, e.g. `A-R:eth3 ↔ C-R:eth3` as a peering, to leak transit routes to C-R.
- **IPv6** versions of the attacks once BGP IPv6 is configured.
- **Validator outage**: behaviour after `rtr-stop` (VRPs kept until expire = 7200 s, then fail-open).

## RPKI/ROV implementation additions

- `rov-ovs.sh enable|disable|status`: controlled downstream OVS/T3 experiment.
  This is separate from primary T-A ingress rejection. Always save mode-A
  evidence first and run `rov-ovs.sh disable` after T3.
- `verify-rov.sh [output-directory]`: collects RPKI cache/VRP state, BGP
  summaries, and received/accepted route views from T-A and T-C.
- `../rpki/IMPLEMENTATION.md`: architecture, existing-state audit, target VRPs,
  protection modes, service handoff requirements and validation limitations.

The default `attack.sh rtr-start` remains StayRTR with static JSON at
`172.20.20.13:8282`. This is retained as a fixture/fallback and must not be
reported as cryptographic RPKI validation. The Krill → Routinator service layer
requires a verified TA/TAL and lab-reachable RTR handoff before changing the
FRR cache endpoint.

## ROV modes: enable, disable, reproduce

Both modes are live vtysh changes (not saved). `containerlab destroy` + `deploy` restores the repo configs.

**Mode A: ingress rejection on T-A (primary protection)**

```bash
./attacks/rov-modeA.sh enable     # ROV-IN inbound on T-A for A-R (refuses to run without VRPs)
./attacks/rov-modeA.sh status     # RTR, VRPs, received vs accepted, route-map counters
./attacks/rov-modeA.sh disable    # CUST-IN re-attached, ROV-IN removed
```

**Mode B: OVS downstream (separate T3 experiment)**

```bash
./attacks/rov-ovs.sh enable       # T-A permits Invalid + sends OVS; T-C AND T-V reject Invalid OVS
./attacks/rov-ovs.sh status
./attacks/rov-ovs.sh disable
```

T-V needs the same filter as T-C: T-A advertises the Invalid /25 to every iBGP peer, so with T-C alone
T-V keeps it, forwards the client's traffic to the attacker and announces the /25 to V-R.

**Reproduce the tests** (lab deployed, `setup-hosts.sh` done, RPKI service up, routers on Routinator):

```bash
./attacks/rov-tests.sh                  # T0-T4 + C1-C4, then restores the repo policy
./attacks/rov-tests.sh T3               # only T3
./attacks/rov-tests.sh C1 C2 C3 C4      # classification cases (C4 switches the ROA to maxLength 25, then restores it)
REPS=3 ./attacks/rov-tests.sh           # repeat the series
PCAP=1 ./attacks/rov-tests.sh T2        # also save PCAPs (sudo + tcpdump)
```

| ID | Case | Expected state | ROV-IN |
|----|------|----------------|--------|
| C1 | /24 originated by AS65030 (wrong origin) | Invalid | rejected |
| C2 | /25 from AS65010, ROA maxLength 24 | Invalid | rejected |
| C3 | 100.64.0.0/24, no covering ROA | NotFound | accepted |
| C4 | /25 from AS65010, ROA maxLength 25 | Valid | accepted |

Evidence: `results/rov-tests/<timestamp>/run<N>/<ID>/` (checks.txt, metadata, route details, route-maps,
advertised-routes, FIB, measure.txt, cpu-ram.txt), plus `summary.csv` and `classification.csv`.
