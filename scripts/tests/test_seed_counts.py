"""scripts/cluster-sim.sh and scripts/dst.sh fail unless every seed they asked for ran (#1960).

Both exited with their children's status alone, so a simulation that a filter or a rename
left out, or a harness that ran fewer seeds or runs than it was given, passed with the counts
printed. The cargo here is a stand-in that records that it was called and names stand-in
test binaries, which print what the real ones print for the seeds they are given, short of
some when MODE or FILTERED tells them to.
"""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
CARGO = f"""#!{sys.executable}
import json, os, sys
open(os.environ["BUILT"], "w").close()
for name in [sys.argv[i + 1] for i, arg in enumerate(sys.argv) if arg == "--test"]:
    print(json.dumps({{"reason": "compiler-artifact", "target": {{"name": name}},
                      "executable": os.path.join(os.environ["BINS"], name + "-0123abcd")}}))
print(json.dumps({{"reason": "build-finished", "success": True}}))
"""
SIMULATION = f"""#!{sys.executable}
import os, sys
name = os.path.basename(sys.argv[0]).rsplit("-", 1)[0]
start, end = map(int, os.environ["KRONIK_SIM_SEEDS"].split(".."))
if name in os.environ.get("FILTERED", "").split():
    print("\\nrunning 0 tests\\n\\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out\\n")
    sys.exit()
print(f"\\nrunning 1 test\\ntest {{name}}_keep_their_invariants ... ", end="")
for seed in range(start, end):
    print(f"seed {{seed}}: 41 acknowledged, 160 entries, 5 terms, 3 deaths")
print("ok\\n\\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out\\n")
"""
HARNESS = f"""#!{sys.executable}
import os, sys
args, mode = sys.argv[1:], os.environ.get("MODE")
start, end = map(int, args[args.index("--seeds") + 1].split(".."))
scenarios = ([args[args.index("--scenario") + 1]] if "--scenario" in args
             else ["counter", "effects", "wasi-http", "webhook", "connections"])
if mode == "no-scenario":
    scenarios = []
seeds = range(start, end - (mode == "short"))
failed = [3] if mode == "fail" and 3 in seeds else []
for seed in seeds:
    for scenario in scenarios:
        fails = seed in failed and scenario == "counter"
        if mode != "unlisted" or scenario != "webhook":
            print(f"{{scenario:<8}} seed {{seed:>5}} {{'FAIL' if fails else 'ok  '}} trace=47ea9517f89b950d "
                  "requests=60 turns=102 crashes=1 events=70 polls=963 virtual=0.4s wall=250ms")
        if fails:
            print("  violation: counter: an acknowledged increment is missing after a crash")
            print(f"  reproduce: cargo test -p kronik-sim --release --test dst -- --seed {{seed}} --scenario {{scenario}}")
quoted = ", ".join(f'"{{s}}"' for s in scenarios)
print(f"dst: {{len(seeds)}} seeds x [{{quoted}}], {{len(failed)}} failed {{failed}}")
sys.exit(1 if failed else 0)
"""


class SeedCounts(unittest.TestCase):
    def run_script(self, script, *args, **env):
        with tempfile.TemporaryDirectory() as directory:
            bins = Path(directory)
            for name, text in (("cargo", CARGO), ("dst-0123abcd", HARNESS), ("cluster-0123abcd", SIMULATION),
                               ("shards-0123abcd", SIMULATION), ("shard_connections-0123abcd", SIMULATION)):
                (bins / name).write_text(text)
                (bins / name).chmod(0o755)
            run = subprocess.run(["bash", str(ROOT / "scripts" / script), *args], capture_output=True, text=True,
                                 env={**os.environ, "PATH": f"{bins}:{os.environ['PATH']}", "TMPDIR": directory,
                                      "BINS": directory, "BUILT": str(bins / "built"), **env}, timeout=120)
            return run, (bins / "built").exists()

    def test_cluster_sim_passes_when_every_simulation_reported_every_seed(self):
        run, built = self.run_script("cluster-sim.sh", "0..45", "2")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertTrue(built)
        self.assertIn(": 135 seeds reported", run.stdout)

    def test_cluster_sim_fails_when_a_simulation_ran_no_seed(self):
        run, _ = self.run_script("cluster-sim.sh", "0..45", "2", FILTERED="shards")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("reported 90 seeds of 135", run.stderr)

    def test_dst_passes_when_every_shard_reported_its_seeds_and_runs(self):
        for args, runs in (((), 50), (("--scenario", "secret-outage", "--twice"), 10)):
            with self.subTest(args=args):
                run, built = self.run_script("dst.sh", "0..10", "3", *args)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertTrue(built)
                self.assertIn(f": {runs} runs, 0 failed seeds", run.stdout)

    def test_dst_fails_when_the_shards_ran_fewer_seeds_or_runs_than_asked(self):
        for mode, reported in (("short", "reported 7 seeds of 10 and 35 runs of 35"),
                               ("unlisted", "reported 10 seeds of 10 and 40 runs of 50"),
                               ("no-scenario", "reported 10 seeds of 10 and 0 runs of 0")):
            with self.subTest(mode=mode):
                run, _ = self.run_script("dst.sh", "0..10", "3", MODE=mode)
                self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn(reported, run.stderr)

    def test_dst_still_fails_on_a_failed_seed(self):
        run, _ = self.run_script("dst.sh", "0..10", "3", MODE="fail")
        self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(": 50 runs, 1 failed seeds", run.stdout)
        self.assertIn("--seed 3 --scenario counter", run.stdout)

    def test_an_empty_or_malformed_seed_range_is_refused_before_building(self):
        for script in ("cluster-sim.sh", "dst.sh"):
            for seeds in ("5..5", "7..3", "0..0", "0-200", "..10", "1..x", "010..20", "0..020"):
                with self.subTest(script=script, seeds=seeds):
                    run, built = self.run_script(script, seeds, "2")
                    self.assertNotEqual(run.returncode, 0, run.stdout + run.stderr)
                    self.assertFalse(built, f"{script} {seeds} built the tests")
                    self.assertIn(f"not {seeds}", run.stderr)


if __name__ == "__main__":
    unittest.main()
