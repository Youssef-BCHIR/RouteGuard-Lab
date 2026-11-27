# Projet-BGP: BGP hijacking and RPKI / ROV

A small lab that shows a **BGP prefix hijack** working on a plain BGP network,
and then failing once the network uses **RPKI** and **Route Origin Validation (ROV)**.

## Topology

```
  AS65010 victim         AS65020 transit (ISP)           AS65030 attacker
  H-V ── V-R ──────────── T-V ─────────── T-A ──────────── A-R ── H-A
  198.51.100.10/24          \            /                         198.51.100.10/25 (fake server)
  owns 198.51.100.0/24       \          /
                                 T-C
                                  │
                                 C-R ── H-C      AS65040 client
                                        203.0.113.10
```

- **V-R** announces the victim's prefix `198.51.100.0/24`. The real server is **H-V** (`198.51.100.10`).
- **A-R** is the attacker. Its host **H-A** uses the same IP (`198.51.100.10`) to pretend to be the server.
- **T-V, T-A, T-C** form the transit AS (OSPF + iBGP).
- **H-C** is a client. The test asks one question: when H-C sends traffic to `198.51.100.10`, does it reach H-V or H-A?

## Requirements

Linux or WSL 2 with **Docker**, **Containerlab**, `jq` and `python3`.
The RPKI images (`nlnetlabs/krill`, `nlnetlabs/routinator`) are pulled on first use.

## The demo in 4 steps

```bash
./lab.sh deploy     # 1. BGP topology, no protection
./lab.sh attack     # 2. attack       -> RESULT: HIJACKED
./lab.sh secure     # 3. RPKI + ROV
./lab.sh attack     # 4. same attack  -> RESULT: SAFE
```

Every step ends with `./lab.sh check`. It prints the best route of each router to `198.51.100.10`,
then sends 5 pings from H-C and counts who receives them.

### 1. BGP topology (`./lab.sh deploy`)

Plain BGP, so every router accepts every route. The routers use `configs/<router>/frr.conf`.

```
RESULT: SAFE - the traffic reaches the real victim
```

### 2. Attack: works (`./lab.sh attack`)

A-R announces `198.51.100.0/25`. That is a more specific part of the victim's `/24`.
Routers always prefer the longest match, so every router sends `198.51.100.10` to the attacker.

```
  T-C    198.51.100.0/25    65030   <-- to the ATTACKER
RESULT: HIJACKED - the attacker receives the victim's traffic
```

### 3. Secure the network (`./lab.sh secure`)

1. **RPKI** (`rpki/`):
   - **Krill** acts as the RPKI authority. It signs a ROA saying that only **AS65010** may announce `198.51.100.0/24`, up to `/24` (`rpki/roas.json`).
   - **Routinator** checks the signature and sends the result (VRPs) to the routers over RTR at `172.20.20.15:323`.
2. **ROV + filters** on T-V, T-A and T-C (`configs/<router>/secure.conf`):
   - Drop every route that is **RPKI invalid**.
   - Accept only prefixes up to `/24`, with no private ranges.
   - Accept only the neighbour's own AS path.
   - Allow at most 5 prefixes per neighbour.

### 4. Attack again: fails (`./lab.sh attack`)

T-A still receives `198.51.100.0/25` from AS65030, but RPKI marks it **invalid**:
the origin is wrong (65030 ≠ 65010) and the prefix is too long (/25 > /24). T-A drops it, so the traffic stays with the victim.

```
  Route received from A-R (I = RPKI invalid, V = valid, N = not found):
    I   198.51.100.0/25   192.0.2.9   0   0 65030 i
    -> REJECTED by T-A (the ROA allows only AS65010, up to /24)
RESULT: SAFE - the traffic reaches the real victim
```

### Other commands

| Command | Does |
|---|---|
| `./lab.sh check` | route of each router + traffic test |
| `./lab.sh clear` | stop the attack |
| `./lab.sh unsecure` | turn ROV + filters off again |
| `./lab.sh destroy` | remove the lab and the RPKI containers |
| `./rpki/rpki.sh status` | RPKI containers and the VRPs they serve |

## GUI

The same 4 steps as buttons, with an animated topology:

- **Live traffic:** packets from H-C follow the path read from the routers' forwarding tables
  (`ip route get`, hop by hop), refreshed every 5 s. Blue means they reach the victim, red means they reach the attacker.
- **Each button has its own animation:** the BGP announcement spreading (deploy and attack),
  the update being dropped at T-A when ROV is on, the VRPs going from Routinator to the routers (secure), the withdraw (stop).

```bash
./gui/run.sh        # then open http://localhost:8501
```

Run it inside WSL or Linux. The first start installs Streamlit in `gui/.venv`.

## Files

```
lab.sh                     the 4 steps (deploy, attack, secure, check, ...)
topology/lab.clab.yml      Containerlab topology
configs/<router>/frr.conf  step 1: plain BGP configuration of each router
configs/T-*/secure.conf    step 3: RPKI + ROV + filters, added live by ./lab.sh secure
rpki/roas.json             the ROAs Krill signs
rpki/rpki.sh               starts Krill and Routinator
rpki/roas.py               small ROA helper used by rpki.sh
gui/app.py                 Streamlit GUI (buttons run lab.sh)
gui/topology.html          animated topology (SVG + JavaScript)
```

## Limits

ROV only checks **who originates** a prefix. It does not check the rest of the AS path.
An attacker that fakes the origin (path `65030 65010`) still passes as *valid*. BGPsec or ASPA would stop that.
