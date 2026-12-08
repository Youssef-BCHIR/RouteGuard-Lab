# Beginner's guide: BGP prefix hijacking and RPKI / ROV protection

This guide explains the project to someone discovering it: the problem, the solution, what the lab contains and how to use the web interface. No prior knowledge is needed beyond the idea that the Internet is made of interconnected networks.

---

## 1. The problem in one picture

The Internet is not a single network. It is tens of thousands of independent networks called **autonomous systems** (AS): an ISP, a university, a hosting company… Each AS has a number (for example AS65010).

To learn how to reach an IP address, ASes exchange **announcements** with **BGP** (Border Gateway Protocol). An announcement essentially says:

> "To reach addresses 198.51.100.0 to 198.51.100.255 (the *prefix* 198.51.100.0/24), go through me."

BGP's historical flaw: **nobody checks that whoever announces a prefix is allowed to.** A malicious (or simply misconfigured) AS can announce someone else's prefix and attract its traffic. This is a **prefix hijack**.

The most effective variant is the **sub-prefix hijack**: the attacker announces a *more specific* piece of the victim's prefix (a /25 instead of a /24). Routers always prefer the most specific route, so all traffic for that piece goes to the attacker, even though the real route still exists. This is what made YouTube unreachable worldwide for about two hours in 2008.

## 2. The solution studied: RPKI and ROV

The idea is to add a **proof of authorisation** to BGP:

1. The holder of a prefix publishes a **ROA** (*Route Origin Authorization*), a signed object stating:
   "Prefix 198.51.100.0/24 may be originated **only by AS65010**, and **no more specific than /24**" (the *maxLength*).
2. A **validator** downloads the ROAs, checks their signatures and derives a simple list of **VRPs** (*Validated ROA Payloads*): (prefix, maxLength, authorised AS).
3. Routers receive these VRPs over the **RTR** protocol and classify every BGP announcement:

| State | Meaning |
|---|---|
| **Valid** | A VRP covers the prefix, the origin AS matches and the length is allowed. |
| **Invalid** | A VRP covers the prefix but the origin AS is wrong or the prefix is too specific. |
| **NotFound** | No VRP covers the prefix: nothing is known (this is **not** proof of legitimacy). |

4. **ROV** (*Route Origin Validation*) is the router policy that **rejects Invalid routes**.

The whole system of certificates, authorities and signatures is the **RPKI** (*Resource Public Key Infrastructure*).

**Important limit:** ROV only checks the **origin** (the last AS of the path). An attacker who forges the path so that the origin looks right is not detected. That requires other mechanisms (BGPsec, ASPA), outside the scope of this project.

## 3. The lab

Everything runs on one PC (Linux or WSL 2), in Docker containers orchestrated by **Containerlab**. The routers run **FRRouting** (FRR), a real routing suite used in production.

```
  AS65010 victim         AS65020 transit (ISP)              AS65030 attacker
  H-V ── V-R ──────────── T-V ─────────── T-A ──────────── A-R ── H-A
  198.51.100.10            \             /                        fake 198.51.100.10
                            \           /
                                 T-C
                                  │
                                 C-R ── H-C          AS65040 client
                                        203.0.113.10
```

| Element | Role |
|---|---|
| **V-R / H-V** (AS65010) | The victim. V-R announces 198.51.100.0/24; H-V is the real server 198.51.100.10. |
| **T-V, T-A, T-C** (AS65020) | The transit ISP: 3 routers connected by OSPF + iBGP. T-V faces the victim, T-A the attacker, T-C the client. |
| **A-R / H-A** (AS65030) | The attacker. H-A impersonates the server with **the same address** 198.51.100.10. |
| **C-R / H-C** (AS65040) | The client. H-C sends traffic to 198.51.100.10. |
| **Krill** | The local RPKI authority: it signs the victim's ROA. |
| **Routinator** | The validator: it checks the ROA and serves the VRPs to the transit routers. |

The whole experiment boils down to **one question**: *when client H-C contacts 198.51.100.10, does the real server (victim) or the fake one (attacker) answer?*

The prefixes (198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24) are documentation blocks (RFC 5737) and the AS numbers (65010–65040) come from the private-use range (RFC 6996): nothing leaves the PC.

## 4. Two ways to protect the transit (modes A and B)

| Mode | Where the invalid route is rejected | Principle |
|---|---|---|
| **None** | nowhere | No RPKI validation, no filtering: plain, vulnerable BGP. |
| **Mode A** – ingress reject | on **T-A**, on arrival | T-A classifies the attacker's route as Invalid and drops it immediately. The rest of the network never sees it. |
| **Mode B** – downstream reject | on **T-C** (and T-V) | T-A keeps the route but **tags** it "Invalid" with a standard BGP marker (the OVS extended community, RFC 8097) and passes it on. T-V and T-C read the tag and drop the route before it reaches the client. Useful when the entry router cannot filter itself. |

In mode B, **every router that can carry the client's traffic must filter on the tag**: the border router T-A still installs the Invalid route in its own forwarding table.

## 5. Available attacks

| Attack | What the attacker announces | RPKI state | Without protection | With mode A or B |
|---|---|---|---|---|
| **Sub-prefix /25** (main) | 198.51.100.0/25 from AS65030 | Invalid (wrong AS + too specific) | 🔴 hijacked | 🟢 blocked |
| **/25 with forged origin** | the /25 with forged path "65030 65010" | Invalid (too specific) | 🔴 hijacked | 🟢 blocked |
| **Same /24, wrong origin** | 198.51.100.0/24 from AS65030 | Invalid (wrong AS) | 🟢 usually no hijack for the client* | 🟢 blocked |
| **/24 with forged origin** | the /24 with forged path "65030 65010" | **Valid** | 🟢 no hijack for the client* | 🟢 accepted by ROV but not selected* |

\* When the attacker announces the *same* /24 as the victim, it is not more specific: BGP best-path selection (shortest path, preferences) decides, and in this topology it favours the victim. For the forged origin, ROV **accepts** the route (it is Valid): this is ROV's blind spot, visible in the technical details ("Valid, accepted").

**Note:** a launched attack stays active until you click "Stop attack". To test one attack on its own, stop the previous one first.

## 6. The web interface

Start it with `./gui/run.sh` (inside WSL / Linux) and open **http://localhost:8501** in a browser.

### Page header (always visible)

- **Status pills**: lab state, RPKI validation on the routers, selected protection and running attack.
- **The banner** answers the lab's question:
  - 🟢 **SAFE**: the client's traffic reaches the real victim;
  - 🔴 **HIJACKED**: it reaches the attacker;
  - ⚪ lab stopped or network still converging.

### "🎮 Lab" tab: hands-on

If the lab is stopped there is a single button: **▶ Start the lab** (2–3 minutes).

Then three numbered steps on the right:

1. **① Transit protection**: *None*, *Mode A* or *Mode B*. Choosing A or B automatically starts Krill and Routinator (1–2 minutes the first time) and turns validation on in the routers. *None* turns validation and filtering off.
2. **② Attack**: pick a type (each is explained under the list), then **Launch attack** or **Stop attack**.
3. **③ Check the client traffic**: the client sends 5 pings and one web request. The result says who answered ("VICTIM H-V" or "ATTACKER H-A").

On the left, the **animated topology**: packets follow the routers' real routing tables. You see the actual traffic path, the attacker's announcement and where it is rejected (✖ on T-A in mode A, on T-C in mode B).

Below, two collapsible panels:
- **🔎 Technical details**: each router's best route, what T-A thinks of the attacker's announcement (Valid / Invalid / NotFound, accepted or rejected) and the VRPs received.
- **⚙️ Advanced**: check preconditions, stop the lab.

**Suggested 5-minute tour:** Start → protection *None* → attack *Sub-prefix /25* → red banner → protection *Mode A* → green banner → *Mode B* → still green → stop the attack, launch */24 with forged origin*, open the technical details: the route is "Valid, accepted".

### "🧪 Experiments T0–T4" tab: prove and measure

The five scenarios of the design report, run automatically:

| Scenario | Situation | Expected outcome |
|---|---|---|
| **T0** | no attack | legitimate route Valid, victim reachable |
| **T1** | /25 attack, no validation, no filtering | the client is **hijacked** |
| **T2** | /25 attack, mode A | T-A rejects, client safe |
| **T3** | /25 attack, mode B | T-C rejects thanks to the OVS tag, client safe |
| **T4** | attack withdrawn | back to normal |

Pick a scenario (or "All"), a number of **repetitions**, then **▶ Run**. Every run follows the same protocol:

1. withdraw any leftover attack;
2. apply the policy and read the configuration back;
3. **preconditions**: BGP and OSPF sessions established, validator connected, VRP present, legitimate route Valid, client able to reach the victim, clocks synchronised, captures started. **If a single one fails, the run is "inconclusive"** and not counted (an outage is never mistaken for a protection success);
4. network captures (Wireshark) and CPU/memory sampling;
5. attack and timing;
6. evidence collection;
7. export of the files to `results/` and `captures/`.

The result shows in green (as expected), red (unexpected) or yellow (inconclusive), with the metrics:

| Metric | Meaning |
|---|---|
| **Detection** | time between the attack announcement and its Invalid classification at T-A |
| **Filtering** | time until the route disappears on the client side |
| **Mitigation** | time until the client is back on the victim |
| **Convergence** | time until routing tables stop changing |
| **Loss / RTT** | quality of the client's traffic during the test |

All metrics are measured by polling the routers every 0.4 s, so they are upper bounds.

"Detailed evidence" shows everything collected (preconditions, routes, OVS tag, ping, traceroute, web answer, CPU/RAM) and lets you **download** the JSON, CSV and PCAP files (open the PCAPs in Wireshark).

With more than one repetition, a "warm-up" run is made first (not counted), then you get the **mean, median, standard deviation, minimum and maximum** of each metric.

### "✅ Classification C1–C4" tab: test validation itself

The main attack is Invalid for **two reasons at once** (wrong AS *and* too specific). These four tests check each condition **separately**:

| Case | Route really announced in the lab | Expected |
|---|---|---|
| C1 | 198.51.100.0/24 by AS65010 (the real one) | Valid |
| C2 | 198.51.100.0/24 by AS65030 (wrong AS only) | Invalid |
| C3 | 198.51.100.0/25 by "AS65010" (too specific only) | Invalid |
| C4 | 192.0.2.128/25, covered by no ROA | NotFound |

The table compares the state computed **by the FRR router** with the one from the **reference algorithm** (RFC 6811); "Why?" explains each result.

### "📊 Results" tab: history

- averages per scenario (only conclusive, non-warm-up runs count);
- statistics of repeated series;
- every run, filterable, with its details and files.

## 7. Where things are

| Folder / file | Contents |
|---|---|
| `topology/lab.clab.yml` | the Containerlab topology |
| `configs/<router>/frr.conf` | each router's configuration (BGP, OSPF, import/export filters) |
| `configs/T-*/secure.conf` | the RPKI/ROV library of the transit routers (route-maps for modes A and B) |
| `rpki/` | Krill, Routinator, the ROA (`roas.json`) |
| `controller/` | the Python controller: lab access, ROV algorithm, policies, attacks, preconditions |
| `measurement/` | probes, captures, CPU/RAM, delay computation |
| `scenarios/` | scenarios T0–T4, repeated series, classification C1–C4 |
| `gui/` | the web interface |
| `results/` | per-run results (JSON, CSV) |
| `captures/` | per-run network captures (PCAP) and reference samples |
| `tests/` | unit tests of the algorithm |
| `lab.sh` | every command-line action |

## 8. Useful commands (no GUI)

```bash
./lab.sh deploy              # start the topology
./lab.sh secure              # start RPKI and turn protection on (mode A)
./lab.sh attack              # launch the /25 attack
./lab.sh check               # who receives the client's traffic?
./lab.sh clear               # stop the attack
./lab.sh unsecure            # remove all protection
./lab.sh rov-mode ovs_downstream   # switch to mode B
./lab.sh scenario T2         # one full scenario
./lab.sh repeat T2 -n 5      # 5 repetitions + statistics
./lab.sh campaign -n 5       # every scenario, 5 times each
./lab.sh classify            # tests C1–C4
./lab.sh destroy             # stop everything
./gui/run.sh                 # the web interface
```

## 9. Glossary

| Term | Plain definition |
|---|---|
| **AS** | Autonomous system: a network run by one organisation, with a number. |
| **BGP** | The protocol ASes use to announce to each other the addresses they can reach. |
| **eBGP / iBGP** | BGP between two different ASes / between routers of the same AS. |
| **OSPF** | The transit's internal routing protocol (lets the 3 routers reach each other). |
| **Prefix** | A block of addresses, e.g. 198.51.100.0/24 (256 addresses); a /25 is half of it. |
| **AS_PATH** | The list of ASes an announcement went through; the last one is the **origin**. |
| **Hijack** | Announcement of a prefix by someone not entitled to it. |
| **ROA** | Signed authorisation: which AS may originate which prefix, down to which length. |
| **maxLength** | The most specific length the ROA allows (here /24: a /25 is forbidden). |
| **VRP** | A validated ROA, sent to the routers. |
| **RTR** | Protocol carrying VRPs from the validator to the routers. |
| **ROV** | Router policy that rejects Invalid routes. |
| **OVS** | BGP tag carrying the Valid/Invalid/NotFound state between routers of one AS (mode B). |
| **Krill / Routinator** | Open-source NLnet Labs software: RPKI authority / validator. |
| **FRR** | FRRouting, the routing software of the lab's routers. |
| **Containerlab** | Tool that creates the container topology and its links. |
| **PCAP** | Network capture file, readable with Wireshark. |
| **Precondition** | Condition checked before a run (sessions up, validator reachable…). If one fails, the run is inconclusive. |
