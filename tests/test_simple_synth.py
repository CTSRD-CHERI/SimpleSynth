import argparse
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

    @unittest.skipUnless(os.environ.get("SIMPLESYNTH_TEST_LIBERTY"), "Liberty library is optional")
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
        library = Path(os.environ["SIMPLESYNTH_TEST_LIBERTY"]).resolve()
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

    @unittest.skipUnless(os.environ.get("SIMPLESYNTH_TEST_LIBERTY")
                         and os.environ.get("SIMPLESYNTH_TEST_STA"), "OpenSTA and Liberty are optional")
    def test_asic_timing_with_clock(self):
        library = Path(os.environ["SIMPLESYNTH_TEST_LIBERTY"]).resolve()
        sta = Path(os.environ["SIMPLESYNTH_TEST_STA"]).resolve()
        report = self.synth("accumulator", ROOT / "examples" / "accumulator.sv",
                            "--mode", "asic", "--liberty", library, "--sta", sta,
                            "--sdc", ROOT / "examples" / "accumulator.sdc")
        self.assertIsInstance(report["timing"]["worst_slack"], float)
        self.assertIn("Startpoint:", (self.work / "synth-out" / "timing.txt").read_text())


if __name__ == "__main__":
    unittest.main()
