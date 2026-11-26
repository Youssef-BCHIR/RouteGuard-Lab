# Projet-BGP Control GUI

A graphical control panel for the existing **Projet-BGP** Containerlab / FRR / RPKI lab.
It deploys the real topology, inspects the real routers, launches the project's own attack
scripts, controls the StayRTR cache, runs repeatable experiments and collects results —
**no simulation, no fake data**. Every status shown comes from a live check (`docker`,
`containerlab`, `vtysh`, the project's `attacks/*.sh`).

This folder (`gui/`) was added **alongside** the existing project. It does not move, rename
or overwrite any existing file. It finds `topology/lab.clab.yml`, `configs/`, `attacks/*.sh`,
`rpki/` and `results/` by itself.

## What it drives

| Project file (unchanged) | Used by |
|---|---|
| `topology/lab.clab.yml` | deploy / destroy, topology graph, container naming |
| `configs/<router>/frr.conf`, `daemons` | parsed for interfaces, BGP, route-maps, RPKI, consistency checks |
| `attacks/attack.sh` | attacks (`subprefix`, `exact`, `forged`, `forged-sub`, `flood`), `policy-off/on`, `rtr-start/stop` |
| `attacks/measure.sh` | hijack impact (routers / ASes affected) |
| `attacks/setup-hosts.sh` | host IPs + attacker LAN |
| `rpki/roas.json`, `results/roa-variants/*.json` | ROA datasets served over RTR |
| `results/` | pre-recorded evidence shown on the Results page |

## Requirements

Same as the lab itself: **Linux or WSL 2** with **Docker** and **Containerlab** (the GUI checks
these at startup and tells you what is missing). Plus Python 3.9+ and `jq` (used by `measure.sh`).
The GUI must run where `docker` and `containerlab` are on `PATH` — i.e. inside WSL/Linux, not from
Windows. The Dashboard refuses to deploy if a prerequisite is missing.

## Install & run

```bash
cd ~/Projet-BGP            # the project root (the folder containing this gui/)
./gui/run.sh              # creates gui/.venv on first run, installs deps, starts Streamlit
```

or manually:

```bash
cd ~/Projet-BGP
python3 -m venv gui/.venv && . gui/.venv/bin/activate
pip install -r gui/requirements.txt
streamlit run gui/app.py
```

Then open the URL Streamlit prints (default <http://localhost:8501>).

> If `python3 -m venv` fails with an *ensurepip* error, install `python3-venv`
> (`sudo apt install python3-venv`), or install the deps to your user site:
> `pip install --user -r gui/requirements.txt` then `python3 -m streamlit run gui/app.py`.

### Running against a different project location

The GUI uses the folder that contains `gui/` as the project root. To point it elsewhere
(e.g. a Linux-filesystem copy), set `BGPGUI_PROJECT_ROOT=/path/to/Projet-BGP`.
GUI-generated data (logs, experiment runs, backups) lives in `gui/data/` by default, or
`BGPGUI_DATA_DIR`.

## Pages

1. **Dashboard** — RUN / STOP / REDEPLOY / CHECK HEALTH, with real post-deploy verification.
2. **Network Topology** — graph built from the topology file; click a node for live details.
3. **BGP Monitoring** — summaries, tables, installed routes, per-neighbour received/accepted/advertised.
4. **Attack Scenarios** — launch the existing scripts; the result is graded at 5 levels
   (script ran / announced / accepted / propagated / impact) so a clean script run is never
   mistaken for a successful hijack.
5. **RPKI / ROV** — StayRTR cache control, ROA datasets (incl. the deliberately-wrong variants),
   live VRPs and per-route validation.
6. **Experiments** — the four workflows (baseline, hijack without ROV, hijack with ROV, recovery);
   missing prerequisites are **skipped**, not faked.
7. **Results & Reports** — the project's recorded `results/` plus the GUI's experiment runs; CSV/JSON/PDF export.
8. **Logs & System** — persistent log, container logs, dependency + profile-consistency checks, and an
   **opt-in** CRLF→LF fixer (see below).

## Safety

- The GUI never runs arbitrary shell. Every command is an argv list checked against an allowlist
  (`backend/runner.py`): only specific `docker`/`containerlab` subcommands, the project's own
  scripts, and a fixed set of **read-only** `vtysh show` commands (plus the documented
  `clear bgp … soft in` recovery). Anything else is refused and logged.
- A lab-wide lock prevents two conflicting operations (deploy, attack, RTR…) at once.
- Disruptive actions (stop, redeploy, launch, CRLF fix) require confirmation in the UI.
- Commands have timeouts; stdout/stderr are captured and logged. `docker system prune` and other
  destructive cleanups are **not** in the allowlist.
- The GUI does **not** modify your configs. The one exception is the explicit, confirmed CRLF fix,
  which backs every file up under `gui/data/backups/` first.

## Known limitations (honest)

- **CRLF**: FRR won't start its daemons if config files have Windows line endings (`bgpd is not
  running`, 0 BGP sessions). The supplied `configs/` currently have CRLF. The GUI detects this and
  offers an opt-in fix on **Logs & System** (with backup). Alternatively run
  `find configs -type f | xargs dos2unix` or clone with `core.autocrlf false`.
- **`Projet-BGP-main/`** (the "filters only" secured variant referenced by `run-scenarios.sh`) is
  **not present** in this folder. Experiments needing it are shown as *unavailable*, not faked.
- The `configs/` here implement the full **CUST-IN** policy (filters **and** ROV). `policy-off/on`
  therefore toggles *filters+ROV*, not ROV alone — reflected in the UI wording.
- Route-leak and IPv6 attacks are listed as "still to do" in the project and are not offered.
- Run the GUI as a normal user in the `docker`/`clab_admins` groups; root is not required.
