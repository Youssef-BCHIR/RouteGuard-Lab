# RPKI / ROV implementation notes

## Scope and compatibility contract

This implementation extends the existing Containerlab project. It does not change
`topology/lab.clab.yml`, router addressing, ASNs, BGP peerings, OSPF, host setup,
or the existing `CUST-IN` filters. The existing StayRTR fixture and
`attacks/attack.sh rtr-start` workflow remain available for regression tests.

The supplied team guide defines the target chain as **Krill testbed TA/CA →
Routinator validator → RTR → FRR**. The repository snapshot instead starts
StayRTR with static JSON at `172.20.20.13:8282`. These are different assurance
levels: StayRTR JSON is a deterministic VRP fixture, not cryptographic RPKI
validation.

## Existing repository facts

- Containerlab: six FRR 10.2.1 routers and three Alpine hosts.
- T-V, T-A and T-C already enable `bgpd -M rpki` in their `daemons` files.
- Their current cache stanza points to `172.20.20.13:8282`.
- `rpki/roas.json` authorizes `198.51.100.0/24 → AS65010, maxLength 24` and
  `203.0.113.0/24 → AS65040, maxLength 24`.
- `results/roa-variants/` contains `maxlen25`, `noroa`, and `wrongasn` controls.
- `CUST-IN` rejects `match rpki invalid` before its existing prefix-list and
  AS-path checks. Keep those checks: they defend against attacks ROV does not
  cover, including forged-origin cases.

## Target VRP/classification contract

| Test | Announcement | Authorization | Expected |
|---|---|---|---|
| Valid | `198.51.100.0/24`, origin AS65010 | `/24`, AS65010, maxLength 24 | Valid |
| Wrong origin | `198.51.100.0/24`, origin AS65030 | `/24`, AS65010, maxLength 24 | Invalid |
| Too long | `198.51.100.0/25`, origin AS65010 | `/24`, AS65010, maxLength 24 | Invalid |
| Main attack | `198.51.100.0/25`, origin AS65030 | `/24`, AS65010, maxLength 24 | Invalid |
| NotFound | independent prefix, no covering VRP | none | NotFound |
| maxLength control | `/25`, origin AS65010 | `/24`, AS65010, maxLength 25 | Valid |

The `maxlen25` control must use origin AS65010 to isolate maxLength. A /25
originated by AS65030 remains Invalid because the origin is still wrong.

## Protection modes (never combine in one experiment)

### Mode A — primary protection

1. Routinator is verified and T-V/T-A have active RTR connections.
2. T-V classifies the legitimate victim /24 as Valid.
3. A-R announces the malicious /25.
4. T-A receives the route from A-R and classifies it Invalid.
5. Existing `CUST-IN` denies Invalid at T-A's A-R eBGP import. Valid and
   NotFound continue to the existing prefix-list/AS-path policy.
6. Prove receipt versus rejection with `received-routes` and accepted `routes`.

### Mode B / T3 — downstream OVS experiment

Run only after mode A evidence is saved. `attacks/rov-ovs.sh enable` inserts a
higher-priority temporary permit for Invalid routes on T-A, sends the RPKI OVS
extended community to T-C, and applies an inbound iBGP route-map on T-C that
rejects `match rpki-extcommunity invalid`. This deliberately allows the attack
route into transit iBGP for the experiment. Confirm that T-C actually receives
Invalid OVS before claiming T3 success. Run `attacks/rov-ovs.sh disable` to
remove the temporary policy and restore mode A.

Do not interpret T-A's local RPKI state as proof that T-C received OVS.

## Krill / Routinator service handoff still required

The source ZIP contains no Krill or Routinator service definitions, TAL, trust
anchor bootstrap, service network attachment, or verified service endpoint.
Do not invent an image tag, Krill config key, or endpoint. The next service-layer
work must:

1. Pin and record actual Krill and Routinator versions/images.
2. Initialize Krill in testbed TA mode with its embedded repository enabled.
3. Publish the victim ROA (and preserve observer ROA if required by the tests).
4. Export the Krill TAL and provide Routinator with the TAL plus the required
   trust for the testbed repository/TLS endpoint.
5. Confirm Routinator validates the signed objects and produces the exact VRPs.
6. Bind RTR only to the isolated lab network, preferably TCP/323 as specified.
7. Prove RTR reachability from the transit routers and verify the served VRPs.
8. Document persistent volumes, refresh/dataset-switch procedure, image versions,
   endpoint, port, logs and rollback.

`routinator.conf.example` records the Routinator-side configuration shape. It is
not a complete deployable service by itself: the TAL, Krill repository endpoint,
TLS trust, image/version and container network must be established and verified.

## Verification and evidence

- `./attacks/verify-rov.sh` captures current RTR status, VRP table, BGP summaries,
  T-A received/accepted routes, and T-C's view of T-A routes.
- Use `SCENARIO=T2 ROV_MODE=A ./attacks/verify-rov.sh` or
  `SCENARIO=T3 ROV_MODE=B ./attacks/verify-rov.sh` to label evidence.
- Capture route details, logs, packet captures, traffic probes and timestamps as
  required by the team guide. A missing route alone is not proof of ROV rejection.
- `./attacks/rov-ovs.sh disable` is the rollback to the original primary policy.
- Existing `attack.sh rtr-start` remains the static-fixture/fallback workflow.

## Validation limitation

The uploaded repository was inspected, but Docker and Containerlab are not
installed in the execution environment used to prepare these changes. Therefore
no live FRR command acceptance, RTR session, Krill publication, Routinator
cryptographic validation, OVS propagation, or traffic result is claimed here.
Run the verification checklist in the actual lab before accepting the handoff.
