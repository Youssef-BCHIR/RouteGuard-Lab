# Results (run of 2026-11-25, `attacks/run-scenarios.sh`)

Each `<scenario>.txt` holds the raw evidence: RPKI state, the path of every router to `198.51.100.10`, a traffic test
(10 pings from H-C: who receives them?), routes received vs accepted by T-A from the attacker, and CPU/RAM.
`summary.csv` = one line per scenario. `roa-variants/` = the deliberately wrong ROAs used in S6-05 to S6-07.

Hijacked = attacker AS in the best path, out of 5 routers (V-R, T-V, T-A, T-C, C-R) and 3 ASes.

| Scenario | Defence | Attack | Routers hijacked | ASes | Pings to attacker / victim | Accepted from A-R |
|---|---|---|---|---|---|---|
| S4-01 | none | – (baseline) | 0/5 | 0/3 | 0 / 10 | 0 of 2 |
| **S4-02** | none | sub-prefix `/25` | **5/5** | **3/3** | **10 / 0** | 1 of 3 |
| S4-03 | none | exact `/24` | 1/5 | 1/3 | 0 / 10 | 1 of 2 |
| S4-04 | none | forged origin `/24` | 0/5 (path too long) | 0/3 | 0 / 10 | 1 of 2 |
| S4-05 | none | flood 1000 | – | – | 0 / 10 | **1000 of 1002** |
| S5-01 | filters | sub-prefix | 0/5 | 0/3 | 0 / 10 | 0 of 3 |
| **S5-02** | filters | exact `/24` | **1/5** | 1/3 | 0 / 10 | **1 of 2 (gets past the filters)** |
| S5-03 | filters | forged origin | 0/5 | 0/3 | 0 / 10 | 0 of 2 |
| **S5-04** | filters | flood 50 | – | – | 0 / 10 | **session shut down (`Idle (PfxCt)`)** |
| S6-01 | ROV | sub-prefix | 0/5 | 0/3 | 0 / 10 | 0 of 3 |
| S6-02 | ROV | exact | 0/5 | 0/3 | 0 / 10 | 0 of 2 |
| **S6-03** | ROV | forged origin `/24` | 0/5 | 0/3 | 0 / 10 | **1 of 2 (Valid: ROV fooled)** |
| S6-04 | ROV | forged origin `/25` | 0/5 | 0/3 | 0 / 10 | 0 of 3 |
| **S6-05** | ROV, **ROA maxLength 25** | forged origin `/25` | **4/5** | **2/3** | **10 / 0** | 1 of 3 |
| **S6-06** | ROV, **no ROA** for the victim | sub-prefix | **5/5** | **3/3** | **10 / 0** | 1 of 3 |
| **S6-07** | ROV, **ROA with wrong ASN** | – | 0/5 | 0/3 | **0 / 0 (victim unreachable)** | 0 of 1 |
| S6-08 | ROV, **validator stopped** | sub-prefix | 0/5 | 0/3 | 0 / 10 | 0 of 3 |
| S6-09 | filters + ROV | sub-prefix | 0/5 | 0/3 | 0 / 10 | 0 of 3 |
| S6-10 | filters + ROV | exact | 0/5 | 0/3 | 0 / 10 | 0 of 2 |
| S6-11 | filters + ROV | forged origin `/25` | 0/5 | 0/3 | 0 / 10 | 0 of 3 |

## Takeaways

1. **No protection:** a sub-prefix hijack takes **100 %** of the network and all the traffic. An exact-prefix hijack only
   takes T-A (eBGP is preferred over iBGP there, and T-C picks the victim by the lowest-router-id tie-break).
2. **Filters** stop the sub-prefix hijack (`le 24`), the forged path (AS-path filter) and the flood (`max-prefix`),
   but **not the exact-prefix hijack**.
3. **ROV** stops both hijacks, but it **accepts a forged origin as Valid**. It is only as good as the ROAs: one that is too
   loose (S6-05) or missing (S6-06) lets the hijack through, and a wrong one **cuts off the victim itself** (S6-07).
4. **Validator outage (S6-08):** right after the RTR cache is stopped the routers **keep their VRPs** (until expire = 7200 s),
   so protection holds at first.
5. **Filters + ROV** block every scenario tested. CPU/RAM impact is negligible at this scale (T-A ≈ 29–31 MiB, < 0.5 % CPU).

> In stage 1 ("none"), the RTR cache may still show as connected: the inbound route-maps are removed, so it has no effect.
