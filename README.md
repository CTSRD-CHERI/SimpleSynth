# SimpleSynth

SimpleSynth produces comparable synthesis reports from SystemVerilog. It runs
Yosys and optionally OpenSTA. It needs Python 3.10 or newer and has no Python
package dependencies.

## Quick start

```sh
python3 simple_synth.py --top accumulator examples/accumulator.sv -o reports/generic
python3 simple_synth.py --top accumulator examples/accumulator.sv -G Width=32 -o reports/wide
```

The default frontend uses `read_slang` when available, including older Yosys
builds with the Slang plugin. Without it, SimpleSynth converts the sources to
Verilog-2005 with [sv2v](https://github.com/zachjs/sv2v), which handles
packages, structs and interfaces, and reads the result with Yosys's own reader.
Use `--frontend slang` or `--frontend sv2v` to require one, or
`--frontend builtin` for the subset supported by `read_verilog -sv`. The Slang
flow ignores assertions during synthesis and preserves hierarchy where possible.
Use a thin wrapper for IP with type parameters or interfaces that need concrete
types. Numeric top-level parameters can be overridden with `-G NAME=VALUE`.

The output directory must be new or empty. Each run records the source order,
includes, defines, top, frontend, Yosys version, leaf-cell counts and
per-instance cell totals in `report.json`. It also writes the generated Yosys
script, logs and JSON and Verilog netlists. Instance totals include descendants,
so nested rows overlap. Use `--yosys /path/to/yosys` to select a particular build.

## Tools

SimpleSynth needs no tools installed beforehand. With the default `--tools auto`
it uses the tools on `PATH` and installs pinned versions of anything missing
into its cache, `~/.cache/simplesynth` (or `$SIMPLESYNTH_CACHE`), on first use.
`--tools system` uses only `PATH`; `--tools managed` uses only the pinned
versions, so that reports from different machines are comparable. Area and
especially logic depth change between Yosys versions, so compare reports made
with the same tools: `report.json` records which Yosys ran and where from.

OpenSTA, needed only for timing (`--sdc`), has no binary releases. When it is
not on `PATH`, SimpleSynth builds a pinned version on first use, together with
pinned Bison, flex, SWIG, Tcl, CUDD and Eigen, so the machine needs only a C
and C++ compiler, `make` and CMake. The build takes a few minutes and goes into
the cache; its logs are kept there.

`--doctor` reports the tools SimpleSynth would use, where each comes from, the
frontend it would choose and what is missing, without installing anything.
`--setup` installs the managed tools now rather than on first use, for example
before working offline or in a CI image. With no names it installs Yosys,
sv2v and the default Liberty library; name `opensta` to build OpenSTA too
(`--setup yosys sv2v liberty opensta`).

```sh
python3 simple_synth.py --doctor
python3 simple_synth.py --setup
```

The managed Yosys is [YoWASP](https://yowasp.org)'s build, Yosys compiled to
WebAssembly with the Slang frontend built in. It is installed with `pip` into a
virtual environment in the cache and works wherever Python does. Its first run
compiles the WebAssembly module, which takes a little while. WebAssembly limits
it to one thread and 4 GiB of memory, so use a native Yosys for very large designs.

The managed sv2v is the pinned release binary for Linux (x86-64) or macOS,
whose binary is x86-64 and runs under Rosetta on Apple silicon. Downloads use
`curl` when it is available, since some Python builds lack CA certificates,
and every download is checked against a pinned SHA-256.

## Sources and dependencies

Pass source files in compilation order, or use a file list. Relative paths in a
file list are resolved from that list's directory. Supported entries include
source paths, `+incdir+`, `+define+`, `-I`, `-D` and nested `-f` lists.
Command-line `-I` and `-D` are repeatable.

```sh
python3 simple_synth.py --top my_top -f rtl/files.f -I include -D FEATURE=1 -o reports/my_top
```

For a Bender project, SimpleSynth uses `bender script flist-plus` and the
project's lockfile. Use `-t` to select a Bender target and
`--bender-bin /path/to/bender` to select the executable. Additional positional
sources are appended after the project sources, which lets you supply a wrapper
without modifying the project's manifest. Sources share a frontend invocation.

```sh
python3 simple_synth.py --frontend slang \
  --bender /path/to/axi_cheri_tagcontroller \
  --top simple_synth_tagctl --keep-memories \
  examples/tag_controller.sv -o reports/tagctl
```

The tag-controller example exposes the configuration, tagged and memory AXI
ports. It defaults to 64-bit AXI, 64-bit root flits, and four-bit leaf flits.
For a comparison, run the same wrapper on two checkouts or add
`-G MaxTransactions=4` and write the result to another directory.

## Area and timing

| Mode | Outputs |
|---|---|
| Generic | Yosys primitive counts, flip-flop bits and longest combinational path in logic levels (`depth.txt`). |
| Xilinx | Mapped LUT, FF, distributed RAM and BRAM cell counts for an out-of-context block. The default family is `xc7`. |
| ASIC | Liberty-mapped cell area (`area.txt`). Add an SDC file to run OpenSTA and get setup paths, worst slack and total negative slack, when available (`timing.txt`). |

```sh
python3 simple_synth.py --top accumulator examples/accumulator.sv \
  --mode xilinx --family xc7 -o reports/xc7

python3 simple_synth.py --top accumulator examples/accumulator.sv \
  --mode asic --liberty nangate45_typ \
  --sdc examples/accumulator.sdc -o reports/asic
```

`--liberty` takes a `.lib` file or the name of a library that SimpleSynth
downloads on first use from OpenSTA's examples, at a pinned commit and
SHA-256: `sky130hd_tt` (SkyWater 130 nm, the default in ASIC mode),
`nangate45_typ`, `nangate45_slow` or `nangate45_fast` (the Nangate 45 nm open
cell library, under Nangate's licence). These suit comparisons, not sign-off:
their absolute delays and areas belong to those processes.

Every mode inventories inferred memories before mapping, with each memory's
width, depth, and instance count. In generic mode, use `--keep-memories` to keep
those arrays out of the flop and gate counts. The depth calculation skips
preserved RAM cells and uses a flattened view of the mapped logic.

Generic depth is a relative metric. Xilinx resource counts come from synthesis.
ASIC timing uses the selected Liberty library and SDC before placement, routing,
or parasitic extraction. ASIC area includes the cells Yosys can price from the
library. It includes synthesized RAM logic if Yosys maps an array into registers
and gates. For an SRAM macro estimate, supply the actual macro model and timing
library in the design flow. Compare runs with the same tools, constraints, and
memory treatment.

## Tests

```sh
python3 -m unittest discover -s tests -v
# Also install and test the managed tools (needs the network), and OpenSTA:
SIMPLESYNTH_TEST_MANAGED=1 \
SIMPLESYNTH_TEST_LIBERTY=/path/to/typical.lib \
SIMPLESYNTH_TEST_STA=/path/to/sta \
  python3 -m unittest discover -s tests -v
```
