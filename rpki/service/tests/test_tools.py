import importlib.util, json, os, subprocess, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); SVC = os.path.dirname(HERE)
sys.path[:0] = [os.path.join(SVC, "tools"), HERE]
import rtr_client, scenario_delta, check_vrps
from vrp_lib import load_vrps, validate
from mock_rtr_server import MockRtr

BASE = [("198.51.100.0/24", 24, 65010), ("203.0.113.0/24", 24, 65040)]


def scen(n):
    return load_vrps(json.load(open(os.path.join(SVC, "scenarios", n + ".json"))))


class RtrClient(unittest.TestCase):
    def test_v1(self):
        m = MockRtr(BASE); out = rtr_client.fetch("127.0.0.1", m.port); m.close()
        self.assertEqual(load_vrps(out), scen("baseline")); self.assertEqual(out["rtr"]["serial"], 5)
        self.assertEqual(out["rtr"]["refresh"], 20)

    def test_falls_back_to_v0(self):
        m = MockRtr(BASE, max_version=0); out = rtr_client.fetch("127.0.0.1", m.port); m.close()
        self.assertEqual(load_vrps(out), scen("baseline")); self.assertEqual(out["rtr"]["server_version"], 0)

    def test_retries_on_no_data(self):
        m = MockRtr(BASE, no_data_first=True); out = rtr_client.fetch("127.0.0.1", m.port, wait=10); m.close()
        self.assertEqual(len(out["roas"]), 2)

    def test_refused(self):
        with self.assertRaises(Exception):
            rtr_client.fetch("127.0.0.1", 1, timeout=1)

    def test_cli_as_piped_into_container(self):
        m = MockRtr(BASE)
        src = open(os.path.join(SVC, "tools", "rtr_client.py")).read()
        r = subprocess.run([sys.executable, "-", "127.0.0.1", str(m.port)], input=src, capture_output=True, text=True)
        m.close(); self.assertEqual(r.returncode, 0, r.stderr); self.assertEqual(len(json.loads(r.stdout)["roas"]), 2)


class Delta(unittest.TestCase):
    def test_json_variants_and_text(self):
        j1 = json.dumps([{"asn": 65010, "prefix": "198.51.100.0/24", "max_length": 24}])
        j2 = json.dumps({"roas": [{"asn": "AS65010", "prefix": "198.51.100.0/24", "maxLength": 24}]})
        txt = "198.51.100.0/24-24 => AS65010\n"
        for s in (j1, j2, txt):
            self.assertEqual(scenario_delta.parse_current(s), {("198.51.100.0/24", 24, 65010)})

    def test_scenarios(self):
        cur = scen("baseline")
        self.assertEqual(scenario_delta.delta(cur, cur), [])
        self.assertEqual(scenario_delta.delta(cur, scen("noroa")), ["R: 198.51.100.0/24 => 65010"])
        self.assertEqual(scenario_delta.delta(cur, scen("maxlen25")),
                         ["R: 198.51.100.0/24 => 65010", "A: 198.51.100.0/24-25 => 65010"])
        self.assertEqual(scenario_delta.delta(set(), cur)[0], "A: 198.51.100.0/24 => 65010")


class Contract(unittest.TestCase):
    def test_scenarios_match_repo_fixtures(self):
        """Krill scenarios must carry exactly the VRPs of the existing StayRTR fixtures."""
        repo = os.path.dirname(os.path.dirname(SVC))
        pairs = {"baseline": "rpki/roas.json", "maxlen25": "results/roa-variants/maxlen25.json",
                 "noroa": "results/roa-variants/noroa.json", "wrongasn": "results/roa-variants/wrongasn.json"}
        for name, rel in pairs.items():
            self.assertEqual(scen(name), load_vrps(json.load(open(os.path.join(repo, rel)))), name)

    def test_all_vectors_pass_on_their_scenario(self):
        for name in scen_names():
            r = check_vrps.main(["--scenario", name, "--actual", os.path.join(SVC, "scenarios", name + ".json")])
            self.assertEqual(r, 0, name)

    def test_detects_wrong_vrps(self):
        r = check_vrps.main(["--scenario", "baseline", "--actual", os.path.join(SVC, "scenarios", "noroa.json")])
        self.assertEqual(r, 1)

    def test_matches_gui_validate_origin(self):
        """Cross-check against the project's own validator in gui/backend/rpki.py (loaded without its imports)."""
        repo = os.path.dirname(os.path.dirname(SVC)); src = open(os.path.join(repo, "gui/backend/rpki.py")).read()
        start = src.index("def validate_origin"); end = src.index("# ----", start)
        ns = {}; exec("import ipaddress\nfrom dataclasses import dataclass\n" +
                      "@dataclass\nclass Vrp:\n    prefix: str\n    max_length: int\n    asn: str\n"
                      "    @property\n    def asn_int(self):\n        return int(str(self.asn).upper().removeprefix('AS'))\n" +
                      src[start:end], ns)
        for name in scen_names():
            vr = [ns["Vrp"](p, m, "AS%d" % a) for p, m, a in scen(name)]
            for pfx in ("198.51.100.0/24", "198.51.100.0/25", "198.51.100.0/26", "203.0.113.0/24", "100.64.0.0/24"):
                for asn in (65010, 65030, 65040, 65099):
                    self.assertEqual(validate(scen(name), pfx, asn), ns["validate_origin"](vr, pfx, asn), (name, pfx, asn))


def scen_names():
    return sorted(f[:-5] for f in os.listdir(os.path.join(SVC, "scenarios")) if f.endswith(".json"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
