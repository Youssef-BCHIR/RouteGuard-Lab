# Projet-BGP: securing inter-domain routing

A mini-Internet in Containerlab (FRRouting). We **hijack** a prefix on a "trusting" BGP network, then **secure** it with prefix
filters and **RPKI / ROV**, and measure the difference.

```
 AS65010 victim         AS65020 transit (OSPF + iBGP full mesh)          AS65030 attacker
 H-V ── V-R ──────────── T-V ─────── T-A ──────────────────────────────── A-R ── H-A
 198.51.100.0/24           \         /
                            \       /                                    AS65040 client
                              T-C ─────────────────────────────────────── C-R ── H-C
                                                                         203.0.113.0/24
```

| | |
|---|---|
| Victim prefix | `198.51.100.0/24`, AS65010 (V-R), service H-V `198.51.100.10` |
| Client prefix | `203.0.113.0/24`, AS65040 (C-R), H-C `203.0.113.10` |
| Transit loopbacks | T-V `10.0.0.1`, T-A `10.0.0.2`, T-C `10.0.0.3` |
| eBGP links (`/31`) | V-R/T-V `192.0.2.6/7`, A-R/T-A `192.0.2.9/8`, C-R/T-C `192.0.2.11/10` |
| ROAs (`rpki/roas.json`) | `198.51.100.0/24-24 → AS65010`, `203.0.113.0/24-24 → AS65040` |

## Repository layout

| Path | Content |
|---|---|
| `topology/lab.clab.yml` | 9 nodes, 9 links |
| `configs/` | FRR configs: OSPF, iBGP/eBGP, **ROV** (`RPKI-IN` route-map) |
| `Projet-BGP-main/` | variant with the **secured configs**: prefix-list + bogons + AS-path + max-prefix + ROV (`CUST-IN`) |
| `rpki/roas.json` | ROAs served to the routers over RTR |
| `attacks/` | attack, defence and measurement scripts ([details](attacks/README.md)) |

## Prerequisites

Linux or WSL 2 (Ubuntu) with **native** Docker and Containerlab (≥ 0.62, user in the `clab_admins` and `docker` groups).
Clone the repo **in the Linux filesystem** (`~/Projet-BGP`, not `/mnt/c/...`) with LF line endings.

```bash
docker pull quay.io/frrouting/frr:10.2.1 && docker pull alpine:3.20 && docker pull rpki/stayrtr
chmod +x attacks/*.sh
```

## Step by step

### 1. Build the topology
```bash
cd ~/Projet-BGP
containerlab deploy -t topology/lab.clab.yml --reconfigure
```

### 2. Check the routing (~40 s to converge)
```bash
docker exec clab-projet-bgp-T-V vtysh -c "show ip ospf neighbor"              # 2 FULL neighbours
docker exec clab-projet-bgp-T-A vtysh -c "show bgp ipv4 unicast summary"      # 3 sessions up
docker exec clab-projet-bgp-C-R vtysh -c "show bgp ipv4 unicast"              # victim + client prefixes
./attacks/setup-hosts.sh                                                       # host IPs + attacker LAN
docker exec clab-projet-bgp-H-C ping -c 3 198.51.100.10
```

### 3. Attack the trusting network
```bash
./attacks/attack.sh policy-off            # no inbound filtering at all
./attacks/attack.sh subprefix             # A-R announces 198.51.100.0/25
./attacks/measure.sh                      # → 5/5 routers, 3/3 ASes hijacked
docker exec clab-projet-bgp-H-C ping -c 3 198.51.100.10     # answered by the attacker (H-A)
./attacks/attack.sh exact && ./attacks/measure.sh 198.51.100.200   # exact /24 hijack → 1/5
```

### 4. Secure: RPKI / ROV
```bash
./attacks/attack.sh rtr-start             # RTR cache at 172.20.20.13:8282 with rpki/roas.json
./attacks/attack.sh policy-on             # re-apply RPKI-IN (drops Invalid routes)
./attacks/attack.sh subprefix && ./attacks/measure.sh      # → 0/5, the ping reaches the real victim
./attacks/attack.sh status                # routes received from A-R vs accepted (0)
```

### 5. Secure: filters + ROV (secured configs)
```bash
./attacks/attack.sh rtr-stop
containerlab destroy -t topology/lab.clab.yml --cleanup
containerlab deploy  -t Projet-BGP-main/topology/lab.clab.yml --reconfigure && sleep 40
./attacks/setup-hosts.sh
./attacks/attack.sh subprefix && ./attacks/measure.sh      # blocked by the prefix-list (le 24)
./attacks/attack.sh forged    && ./attacks/measure.sh 198.51.100.200   # blocked by the AS-path filter
./attacks/attack.sh flood 50                               # max-prefix 5 → session shut down
./attacks/attack.sh rtr-start                              # + ROV: exact /24 hijack blocked too
```

### 6. Compare
Results and indicators (ASes affected, traffic captured, routes rejected, CPU/RAM): see [attacks/README.md](attacks/README.md).

| Attack | Trusting | Filters | ROV | Filters + ROV |
|---|---|---|---|---|
| Sub-prefix `/25` | **5/5 hijacked** | blocked | blocked | blocked |
| Exact prefix `/24` | 1/5 hijacked | **1/5 hijacked** | blocked | blocked |
| Forged origin | – | blocked | **accepted (Valid)** | blocked |
| Flood | accepted | session shut down | – | session shut down |

### 7. Clean up
```bash
./attacks/attack.sh rtr-stop
containerlab destroy -t topology/lab.clab.yml --cleanup     # or Projet-BGP-main/topology/...
```

## Pitfalls

- **WSL**: closing every Ubuntu window stops WSL, and the containers come back **without their links**. Redeploy with `--reconfigure`.
- **No `write memory`** in vtysh: `/etc/frr` is bind-mounted onto `configs/`, so you would overwrite the repo configs.
- **CRLF**: files checked out on Windows break FRR. Clone under Linux or use `git config core.autocrlf false`.
- **RTR cache started after the routers**: FRR only retries after 600 s. `attack.sh rtr-start` forces a `rpki reset`.
