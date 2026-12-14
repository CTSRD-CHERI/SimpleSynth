import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import simple_synth  # noqa: E402


class ToolSelectionTest(unittest.TestCase):
    def args(self, tools, yosys=None):
        return argparse.Namespace(tools=tools, yosys=yosys)

    def test_explicit_yosys_wins(self):
        self.assertEqual(simple_synth.resolve_yosys(self.args("managed", "/opt/yosys")), "/opt/yosys")

    def test_auto_prefers_path_then_managed(self):
        with mock.patch.object(simple_synth.shutil, "which", return_value="/usr/bin/yosys"), \
             mock.patch.object(simple_synth, "managed_yosys", return_value="/cache/yowasp-yosys"):
            self.assertEqual(simple_synth.resolve_yosys(self.args("auto")), "/usr/bin/yosys")
            self.assertEqual(simple_synth.resolve_yosys(self.args("managed")), "/cache/yowasp-yosys")
        with mock.patch.object(simple_synth.shutil, "which", return_value=None), \
             mock.patch.object(simple_synth, "managed_yosys", return_value="/cache/yowasp-yosys"):
            self.assertEqual(simple_synth.resolve_yosys(self.args("auto")), "/cache/yowasp-yosys")
            with self.assertRaises(ValueError):
                simple_synth.resolve_yosys(self.args("system"))

    def test_frontend_falls_back_to_sv2v_then_builtin(self):
        args = argparse.Namespace(frontend="auto", yosys="yosys", tools="auto", sv2v=None)
        no_slang = subprocess.CompletedProcess([], 1, "", "")
        with mock.patch.object(simple_synth.subprocess, "run", return_value=no_slang), \
             mock.patch.object(simple_synth, "resolve_sv2v", return_value="/usr/bin/sv2v"):
            self.assertEqual(simple_synth.frontend(args), ("sv2v", []))
        with mock.patch.object(simple_synth.subprocess, "run", return_value=no_slang), \
             mock.patch.object(simple_synth, "resolve_sv2v", return_value=None), \
             mock.patch.object(simple_synth, "note"):
            self.assertEqual(simple_synth.frontend(args), ("builtin", []))
        with mock.patch.object(simple_synth.subprocess, "run", return_value=no_slang), \
             mock.patch.object(simple_synth, "resolve_sv2v", side_effect=ValueError("offline")), \
             mock.patch.object(simple_synth, "note"):
            self.assertEqual(simple_synth.frontend(args), ("builtin", []))
        with mock.patch.object(simple_synth.subprocess, "run", return_value=no_slang), \
             mock.patch.object(simple_synth, "resolve_sv2v", return_value=None):
            args.frontend = "sv2v"
            with self.assertRaises(ValueError):
                simple_synth.frontend(args)

    def test_fetch_checks_the_hash(self):
        with tempfile.TemporaryDirectory() as work:
            source = Path(work) / "source"
            source.write_bytes(b"pinned")
            digest = hashlib.sha256(b"pinned").hexdigest()
            fetched = simple_synth.fetch(source.as_uri(), digest, Path(work) / "fetched")
            self.assertEqual(fetched.read_bytes(), b"pinned")
            with self.assertRaises(ValueError):
                simple_synth.fetch(source.as_uri(), "0" * 64, Path(work) / "wrong")
            self.assertEqual(sorted(p.name for p in Path(work).iterdir()), ["fetched", "source"])

    def test_liberty_names_and_paths(self):
        with tempfile.TemporaryDirectory() as work:
            named = Path(work) / "sky130hd_tt"
            named.write_text("library (local) {}\n")
            with mock.patch.object(simple_synth, "managed_liberty", return_value=Path("/cache/x.lib")):
                self.assertEqual(simple_synth.resolve_liberty("sky130hd_tt"), Path("/cache/x.lib"))
                cwd = os.getcwd()
                try:
                    os.chdir(work)  # a file of that name takes precedence
                    self.assertEqual(simple_synth.resolve_liberty("sky130hd_tt"), named.resolve())
                finally:
                    os.chdir(cwd)
                with self.assertRaises(ValueError):
                    simple_synth.resolve_liberty("no_such_library")

    def test_doctor_installs_nothing(self):
        with tempfile.TemporaryDirectory() as cache:
            result = subprocess.run(
                [sys.executable, str(ROOT / "simple_synth.py"), "--doctor", "--tools", "managed"],
                capture_output=True, text=True, env={**os.environ, "SIMPLESYNTH_CACHE": cache})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(f"uses managed yowasp-yosys {simple_synth.YOWASP_YOSYS}, installed on first use",
                          result.stdout)
            self.assertEqual(list(Path(cache).iterdir()), [])

    def test_interrupted_install_is_redone(self):
        with tempfile.TemporaryDirectory() as cache, \
             mock.patch.dict(os.environ, {"SIMPLESYNTH_CACHE": cache}):
            def fail(path):
                (path / "partial").touch()
                raise ValueError("download failed")
            with self.assertRaises(ValueError):
                simple_synth.install_dir("tool", fail)
            self.assertFalse((Path(cache) / "tool").exists())
            built = simple_synth.install_dir("tool", lambda path: (path / "bin").touch())
            self.assertTrue((built / "bin").exists() and (built / ".complete").exists())
            simple_synth.install_dir("tool", lambda path: self.fail("rebuilt a complete install"))


@unittest.skipUnless(shutil.which("yosys"), "Yosys is required")
class SynthesisTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="simple synth ")
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)

    def synth(self, top, *args):
        result = subprocess.run(
            [sys.executable, str(ROOT / "simple_synth.py"), "--top", top, *map(str, args)],
            cwd=self.work, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return json.loads((self.work / "synth-out" / "report.json").read_text())

    def test_file_list_includes_and_parameter_override(self):
        inc = self.work / "with spaces"
        inc.mkdir()
        (inc / "config.svh").write_text("`define DEFAULT_WIDTH 6\n")
        (self.work / "design.sv").write_text("""
`include "config.svh"
module top #(parameter int N = `DEFAULT_WIDTH)
(input logic clk, input logic [N-1:0] d, output logic [N-1:0] q);
  always_ff @(posedge clk) q <= d;
endmodule
""")
        (self.work / "files.f").write_text('+incdir+"with spaces"\ndesign.sv\n')
        report = self.synth("top", "--frontend", "builtin", "-f", "files.f", "-G", "N=9")
        self.assertEqual(report["flip_flop_bits"], 9)

    def test_inferred_ram_inventory(self):
        design = self.work / "ram.sv"
        design.write_text("""
module ram(input logic clk, we, input logic [3:0] addr,
           input logic [7:0] wdata, output logic [7:0] rdata);
  logic [7:0] mem [0:15];
  always_ff @(posedge clk) if (we) mem[addr] <= wdata;
  assign rdata = mem[addr];
endmodule
""")
        report = self.synth("ram", design, "--keep-memories")
        self.assertEqual(report["inferred_memories"], report["memories"])
        self.assertEqual(report["memories"][0]["bits"], 128)
        self.assertEqual(report["flip_flop_bits"], 0)

    def test_xilinx_resources(self):
        report = self.synth("accumulator", ROOT / "examples" / "accumulator.sv", "--mode", "xilinx")
        self.assertEqual(report["xilinx_resources"]["flip_flops"], 16)
        self.assertGreater(report["xilinx_resources"]["lut_cells"], 0)

    @unittest.skipUnless(os.environ.get("SIMPLESYNTH_TEST_LIBERTY") or os.environ.get("SIMPLESYNTH_TEST_MANAGED"),
                         "Needs a Liberty library, or the network to fetch one")
    def test_asic_total_area_includes_all_instances(self):
        design = self.work / "hierarchy.sv"
        design.write_text("""
module stage(input logic clk, input logic a, output logic q);
  always_ff @(posedge clk) q <= a;
endmodule
module top(input logic clk, a, b, output logic q, r);
  stage first(clk, a, q), second(clk, b, r);
endmodule
""")
        library = os.environ.get("SIMPLESYNTH_TEST_LIBERTY") or simple_synth.DEFAULT_LIBERTY
        child = self.synth("stage", design, "--mode", "asic", "--liberty", library)
        shutil.move(self.work / "synth-out", self.work / "child-report")
        report = self.synth("top", design, "--mode", "asic", "--liberty", library)
        self.assertGreater(child["cell_area"], 0)
        self.assertAlmostEqual(report["cell_area"], 2 * child["cell_area"], places=5)

    @unittest.skipUnless(os.environ.get("SIMPLESYNTH_TEST_MANAGED"), "Installing managed tools needs the network")
    def test_managed_yosys(self):
        report = self.synth("accumulator", ROOT / "examples" / "accumulator.sv", "--tools", "managed")
        self.assertIn(f"yowasp-yosys-{simple_synth.YOWASP_YOSYS}", report["inputs"]["yosys_path"])
        self.assertEqual(report["inputs"]["frontend"], "slang")
        self.assertEqual(report["flip_flop_bits"], 16)

    @unittest.skipUnless(os.environ.get("SIMPLESYNTH_TEST_MANAGED"), "Installing managed tools needs the network")
    def test_managed_sv2v_reads_packages(self):
        (self.work / "design.sv").write_text("""
package widths; localparam int W = 5; typedef struct packed { logic [W-1:0] a; logic b; } pair_t; endpackage
module top import widths::*; (input logic clk, input pair_t d, output pair_t q);
  always_ff @(posedge clk) q <= d;
endmodule
""")
        report = self.synth("top", "design.sv", "--tools", "managed", "--yosys", shutil.which("yosys"),
                            "--frontend", "sv2v")
        self.assertIn(f"sv2v-{simple_synth.SV2V_VERSION}", report["inputs"]["sv2v_path"])
        self.assertEqual(report["flip_flop_bits"], 6)

    @unittest.skipUnless((os.environ.get("SIMPLESYNTH_TEST_LIBERTY") and os.environ.get("SIMPLESYNTH_TEST_STA"))
                         or os.environ.get("SIMPLESYNTH_TEST_MANAGED"),
                         "Needs OpenSTA and a Liberty library, or the network to build and fetch them")
    def test_asic_timing_with_clock(self):
        library = os.environ.get("SIMPLESYNTH_TEST_LIBERTY") or simple_synth.DEFAULT_LIBERTY
        sta = ["--sta", os.environ["SIMPLESYNTH_TEST_STA"]] if os.environ.get("SIMPLESYNTH_TEST_STA") else []
        report = self.synth("accumulator", ROOT / "examples" / "accumulator.sv",
                            "--mode", "asic", "--liberty", library, *sta,
                            "--sdc", ROOT / "examples" / "accumulator.sdc")
        self.assertIsInstance(report["timing"]["worst_slack"], float)
        self.assertIn("Startpoint:", (self.work / "synth-out" / "timing.txt").read_text())


if __name__ == "__main__":
    unittest.main()
