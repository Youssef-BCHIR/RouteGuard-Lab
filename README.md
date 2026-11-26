# Projet-BGP — Prefix Hijacking, RPKI and ROV


## Lab overview

- **AS65010:** victim (`V-R`, `H-V`)
- **AS65020:** transit (`T-V`, `T-A`, `T-C`)
- **AS65030:** attacker (`A-R`, `H-A`)
- **AS65040:** client/observer (`C-R`, `H-C`)

The existing topology, BGP sessions, OSPF underlay, host setup and attack scripts are retained. See `topology/lab.clab.yml` and `attacks/README.md`.

## Quick start

Run from Linux/WSL with Docker and Containerlab installed:

```bash
containerlab deploy -t topology/lab.clab.yml
./attacks/setup-hosts.sh
./attacks/attack.sh status
```

Examples:

```bash
./attacks/attack.sh subprefix
./attacks/measure.sh 198.51.100.10
./attacks/attack.sh clear
```

## RPKI / ROV

The checked-in baseline currently uses **StayRTR with static JSON VRPs** at `172.20.20.13:8282` as a reproducible fixture. It is not cryptographic RPKI validation.

The target architecture in the team implementation guide is **Krill testbed TA/CA → Routinator → RTR → FRR**. See `rpki/IMPLEMENTATION.md` for the repository audit, VRP contract, handoff requirements and verification limitations. Do not change the FRR cache endpoint until the Krill/Routinator chain and its RTR endpoint have been verified from the transit network.

Primary ingress protection (mode A) remains the existing T-A `CUST-IN` import policy. The separate downstream OVS/T3 experiment is controlled with:

```bash
./attacks/rov-ovs.sh enable
./attacks/verify-rov.sh
./attacks/rov-ovs.sh disable
```

Run T3 only in the isolated lab after saving mode-A evidence. The OVS mode temporarily permits Invalid routes into transit iBGP so T-C can demonstrate downstream rejection.

## Important

- Do not confuse prefix-list/AS-path filtering with ROV classification.
- Do not claim that an absent route proves ROV rejection; compare received and accepted routes at T-A.
- ROV validates prefix-origin authorization, not the complete AS_PATH.
- All live tests must be run in the actual lab. See `rpki/IMPLEMENTATION.md` for what has and has not been runtime-verified.
