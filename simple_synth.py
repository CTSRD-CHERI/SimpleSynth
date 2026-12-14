#!/usr/bin/env python3
"""Synthesize a SystemVerilog block and report comparable area and timing metrics."""

import argparse
from collections import Counter, deque
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys


# Pinned tools that SimpleSynth installs into its cache when they are not on
# PATH (or always, with --tools managed). Area and depth are only comparable
# between runs that used the same tools, so these change by deliberate update.
# yowasp-yosys is Yosys compiled to WebAssembly, with the Slang frontend built
# in; one wheel serves every platform that has Python.
YOWASP_YOSYS = "0.71.0.0.post1285"


def cache_dir():
    if os.environ.get("SIMPLESYNTH_CACHE"):
        return Path(os.environ["SIMPLESYNTH_CACHE"]).expanduser()
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "simplesynth"


def note(message):
    print(f"simple-synth: {message}", file=sys.stderr, flush=True)


def install_dir(name, build):
    """Return a cache directory for name, populating it with build(path) first if needed.

    A directory is complete once its .complete marker exists, so an interrupted
    installation is discarded and redone. Builds happen in place because some
    (virtual environments) record their own path.
    """
    path = cache_dir() / name
    if (path / ".complete").exists():
        return path
    if path.exists():
        shutil.rmtree(path)
    path.mkdir(parents=True)
    try:
        build(path)
    except BaseException:
        shutil.rmtree(path, ignore_errors=True)
        raise
    (path / ".complete").touch()
    return path


def managed_yosys(install=True):
    """The pinned YoWASP Yosys, installed into a virtual environment in the cache."""
    name = f"yowasp-yosys-{YOWASP_YOSYS}"
    path = cache_dir() / name / "venv" / "bin" / "yowasp-yosys"
    if path.exists() and (cache_dir() / name / ".complete").exists():
        return str(path)
    if not install:
        return None

    def build(directory):
        note(f"installing yowasp-yosys {YOWASP_YOSYS} into {directory} (first use only)")
        run([sys.executable, "-m", "venv", str(directory / "venv")], log=directory / "venv.log")
        run([str(directory / "venv" / "bin" / "python"), "-m", "pip", "install", "--quiet",
             "--disable-pip-version-check", f"yowasp-yosys=={YOWASP_YOSYS}"], log=directory / "pip.log")
        # The first run compiles the WebAssembly module, which takes a while.
        note("preparing yowasp-yosys (first use only)")
        run([str(path), "-V"])

    install_dir(name, build)
    return str(path)


def resolve_yosys(args):
    """Choose the Yosys executable: an explicit --yosys, then by --tools."""
    if args.yosys:
        return args.yosys
    system = shutil.which("yosys")
    if args.tools == "system" or (args.tools == "auto" and system):
        if not system:
            raise ValueError("yosys is not on PATH. Use --tools managed to install the pinned version.")
        return system
    return managed_yosys()


def yosys_arg(value):
    value = str(value)
    if any(char in value for char in '"\\;\r\n'):
        raise ValueError(f"Unsupported character in Yosys argument {value!r}")
    return f'"{value}"'


def yosys_atom(value):
    yosys_arg(value)
    if re.search(r"\s|#", value):
        raise ValueError(f"Use the Slang frontend for this value: {value!r}")
    return value


def tcl_arg(value):
    escaped = "".join("\\" + c if c in '\\"$[]' else c for c in str(value))
    return '"' + escaped + '"'


def run(command, cwd=None, log=None, stdout_only=False):
    if log and not stdout_only:
        with log.open("w") as stream:
            result = subprocess.run(command, cwd=cwd, stdout=stream, stderr=subprocess.STDOUT)
        if result.returncode:
            with log.open(errors="replace") as stream:
                details = "".join(deque(stream, maxlen=12)).rstrip()
            raise ValueError(f"{command[0]} exited with status {result.returncode}\n{details}\nFull log: {log}")
        return ""

    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, errors="replace")
    transcript = result.stdout + result.stderr
    if log:
        log.write_text(transcript)
    if result.returncode:
        details = "\n".join(transcript.splitlines()[-12:])
        location = f"\nFull log: {log}" if log else ""
        raise ValueError(f"{command[0]} exited with status {result.returncode}\n{details}{location}")
    return result.stdout


def run_yosys(yosys, plugin, script, output):
    """Run a Yosys script, with Yosys writing its own log (yosys.log).

    Yosys builds such as YoWASP stop forwarding stdout after the first ABC
    call, so the transcript is taken from Yosys's -l log rather than stdout.
    """
    log = output / "yosys.log"
    result = subprocess.run([yosys, *plugin, "-Q", "-T", "-l", log.name, "-s", script.name], cwd=output,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, errors="replace")
    if result.returncode:
        transcript = log.read_text(errors="replace") if log.exists() else ""
        details = "\n".join((transcript + result.stderr).splitlines()[-12:])
        raise ValueError(f"{yosys} exited with status {result.returncode}\n{details}\nFull log: {log}")


def read_file_list(contents, directory, active=()):
    """Read an ordered Verilog list with +incdir+, +define+, -I, -D and -f."""
    files, includes, defines = [], [], []
    tokens = iter(shlex.split("\n".join(line for line in contents.splitlines()
                                       if not line.lstrip().startswith("//")), comments=True))
    for token in tokens:
        if token.startswith("+incdir+"):
            includes.extend(directory / item for item in token[len("+incdir+"):].split("+") if item)
        elif token.startswith("+define+"):
            defines.extend(item for item in token[len("+define+"):].split("+") if item)
        elif token[:2] in ("-I", "-D", "-f"):
            flag = token[:2]
            value = token[2:] or next(tokens, None)
            if not value:
                raise ValueError(f"Missing argument for {flag} in file list in {directory}")
            if flag == "-f":
                path = (directory / value).resolve()
                if path in active:
                    raise ValueError(f"Recursive file list: {path}")
                f, i, d = read_file_list(path.read_text(), path.parent, (*active, path))
                files.extend(f)
                includes.extend(i)
                defines.extend(d)
            elif flag == "-I":
                includes.append(directory / value)
            else:
                defines.append(value)
        elif token.startswith(("-", "+")):
            raise ValueError(f"Unsupported file-list option {token!r} in {directory}")
        else:
            files.append(directory / token)
    return files, includes, defines


def sources(args, output):
    files, includes, defines = [], [], []
    if args.bender:
        command = [args.bender_bin, "script", "flist-plus"]
        for target in args.target:
            command.extend(("-t", target))
        listing = run(command, cwd=args.bender, log=output / "bender.log", stdout_only=True)
        f, i, d = read_file_list(listing, args.bender)
        files.extend(f)
        includes.extend(i)
        defines.extend(d)
    for path in args.file_list:
        path = path.resolve()
        f, i, d = read_file_list(path.read_text(), path.parent, (path,))
        files.extend(f)
        includes.extend(i)
        defines.extend(d)
    files.extend(args.files)
    includes.extend(args.include)
    defines.extend(args.define)
    if not files:
        raise ValueError("Supply a source file, --file-list, or --bender")
    for path in files:
        if not path.is_file():
            raise ValueError(f"Source file does not exist: {path}")
    return [p.resolve() for p in files], list(dict.fromkeys(p.resolve() for p in includes)), defines


def frontend(args):
    if args.frontend == "builtin":
        return "builtin", []
    for plugin in ([], ["-m", "slang"]):
        probe = subprocess.run([args.yosys, *plugin, "-Q", "-T", "-p", "help read_slang"],
                               capture_output=True, text=True, errors="replace")
        if probe.returncode == 0 and "--top" in probe.stdout and "No such command" not in probe.stdout:
            return "slang", plugin
    if args.frontend == "slang":
        raise ValueError("read_slang is unavailable. Install Yosys with the Slang frontend.")
    return "builtin", []


def synth_script(args, reader, files, includes, defines, output):
    top = args.top
    if reader == "slang":
        flags = [f"-I {yosys_arg(path)}" for path in includes]
        flags.extend(f"-D {yosys_arg(define)}" for define in defines)
        flags.extend(f"-G {yosys_arg(param)}" for param in args.param)
        # A WebAssembly Yosys (YoWASP) cannot start threads.
        threads = ["--threads 1"] if args.yosys_wasm else []
        (output / "inputs.f").write_text("\n".join([
            f"--top {top}", "--best-effort-hierarchy", "--ignore-assertions", *threads, *flags,
            *(yosys_arg(path) for path in files),
        ]) + "\n")
        read = "read_slang -F inputs.f"
        elaborate = []
    else:
        # The built-in frontend requires -I and its argument in one token.
        # Relative aliases keep include paths with spaces representable.
        flags = []
        if includes:
            (output / "include-paths").mkdir()
            for i, path in enumerate(includes):
                alias = Path("include-paths") / str(i)
                (output / alias).symlink_to(path, target_is_directory=True)
                flags.append(f"-I{alias}")
        flags.extend(f"-D{yosys_atom(define)}" for define in defines)
        read = " ".join(["read_verilog -sv -defer", *flags, *(yosys_arg(path) for path in files)])
        overrides = []
        for assignment in args.param:
            name, value = assignment.split("=", 1)
            overrides.append(f"-chparam {name} {yosys_atom(value)}")
        elaborate = [f"hierarchy -check -top {top} {' '.join(overrides)}"] if overrides else []
    # Save the elaboration input for the mapping pass. The coarse pass inventories
    # inferred memories before they become registers, LUTRAM, or block RAM.
    lines = [
        read,
        *elaborate,
        "design -save rtl",
        f"synth -top {top} -run begin:fine",
        "write_json memories.json",
        "design -load rtl",
    ]
    if args.mode == "xilinx":
        lines.append(f"synth_xilinx -top {top} -family {args.family} -noiopad -noclkbuf")
    elif args.mode == "asic":
        liberty = yosys_arg(args.liberty.resolve())
        lines.extend([f"read_liberty -lib {liberty}", f"synth -top {top} -noabc",
                      f"dfflibmap -liberty {liberty}", f"abc -liberty {liberty}", "clean",
                      f"tee -o area.txt stat -top {top} -liberty {liberty}"])
    elif args.keep_memories:
        lines.extend([f"synth -top {top} -run begin:fine", "techmap", "opt", "abc", "clean"])
    else:
        lines.append(f"synth -top {top}")
    lines.extend(["check -assert", "write_json netlist.json", "write_verilog -noattr netlist.v"])
    if args.mode == "generic":
        lines.extend(["flatten", "clean", "tee -o depth.txt ltp -noff t:$mem_v2 %n"])
    return "\n".join(lines) + "\n"


def design_metrics(path, top):
    modules = json.loads(path.read_text())["modules"]
    cells, memories = Counter(), Counter()
    hierarchy = {}

    def visit(module, instance):
        counts = Counter()
        children = {}
        for name, cell in modules[module].get("cells", {}).items():
            kind = cell["type"]
            if kind == "$scopeinfo":
                continue
            target = modules.get(kind)
            if target is not None and not int(target.get("attributes", {}).get("blackbox", "0"), 2):
                children[name] = visit(kind, f"{instance}.{name}")
            else:
                counts[kind] += 1
                if kind in ("$mem", "$mem_v2"):
                    params = cell["parameters"]
                    memories[(module, int(params["SIZE"], 2), int(params["WIDTH"], 2))] += 1
        cells.update(counts)
        total = counts.total() + sum(children.values())
        hierarchy[instance] = {"module": module, "direct_cells": counts.total(), "total_cells": total}
        return total

    total = visit(top, top)
    return {
        "total_cells": total,
        "cell_counts": dict(sorted(cells.items())),
        "hierarchy": dict(sorted(hierarchy.items())),
        "memories": [{"module": m, "depth": d, "width": w, "count": n, "bits": d*w*n}
                     for (m, d, w), n in sorted(memories.items())],
    }


def time_design(args, output):
    script = output / "timing.tcl"
    script.write_text("\n".join([
        f"read_liberty {tcl_arg(args.liberty.resolve())}",
        "read_verilog netlist.v",
        f"link_design {tcl_arg(args.top)}",
        f"read_sdc {tcl_arg(args.sdc.resolve())}",
        "report_units",
        "check_setup -verbose",
        "report_checks -path_delay max -group_path_count 5",
        "report_worst_slack -max",
        "report_tns",
        "",
    ]))
    timing_log = output / "timing.txt"
    run([args.sta, "-no_init", "-exit", script.name], cwd=output, log=timing_log)
    log = timing_log.read_text(errors="replace")
    if re.search(r"^Error:", log, re.MULTILINE):
        raise ValueError(f"OpenSTA reported errors. See {output / 'timing.txt'}")
    metrics = {"report": "timing.txt", "constraints": str(args.sdc.resolve()),
               "opensta": run([args.sta, "-version"]).strip()}
    units = re.search(r"^\s*time\s+(\S+)", log, re.MULTILINE)
    if units:
        metrics["time_unit"] = units[1]
    for label, key in (("worst slack", "worst_slack"), ("tns", "tns")):
        match = re.search(rf"^{label}(?:\s+max)?\s+(-?\d+(?:\.\d+)?)\s*$", log, re.MULTILINE)
        if match:
            metrics[key] = float(match[1])
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", metavar="SOURCE", nargs="*", type=Path)
    parser.add_argument("--top", required=True, help="Elaborated top module")
    parser.add_argument("-f", "--file-list", type=Path, action="append", default=[])
    parser.add_argument("-I", "--include", type=Path, action="append", default=[])
    parser.add_argument("-D", "--define", action="append", default=[])
    parser.add_argument("-G", "--param", metavar="NAME=VALUE", action="append", default=[],
                        help="Top-level parameter override (repeatable)")
    parser.add_argument("--bender", metavar="PROJECT", type=Path, help="Directory containing Bender.yml")
    parser.add_argument("-t", "--target", action="append", default=[], help="Bender target, repeatable")
    parser.add_argument("--mode", choices=("generic", "xilinx", "asic"), default="generic")
    parser.add_argument("--frontend", choices=("auto", "slang", "builtin"), default="auto")
    parser.add_argument("--keep-memories", action="store_true", help="Preserve inferred RAM in generic mode")
    parser.add_argument("--family", default="xc7", help="Xilinx family (default: xc7)")
    parser.add_argument("--liberty", type=Path, help="Standard-cell library for ASIC mode")
    parser.add_argument("--sdc", type=Path, help="Run OpenSTA on the ASIC netlist with these constraints")
    parser.add_argument("-o", "--out-dir", type=Path, default=Path("synth-out"), help="New or empty directory")
    parser.add_argument("--tools", choices=("auto", "system", "managed"), default="auto",
                        help="auto: tools on PATH, else pinned versions installed into the cache; "
                             "system: PATH only; managed: pinned versions only (comparable across machines)")
    parser.add_argument("--yosys", help="Yosys executable (overrides --tools)")
    parser.add_argument("--sta", default="sta")
    parser.add_argument("--bender-bin", default="bender")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_$]*", args.top):
        parser.error("--top must be a plain SystemVerilog identifier")
    if not re.fullmatch(r"[a-zA-Z0-9]+", args.family):
        parser.error("--family must be a Yosys Xilinx family name")
    if (args.mode == "asic") != bool(args.liberty):
        parser.error("ASIC mode requires --liberty, which is only used in ASIC mode")
    if args.sdc and args.mode != "asic":
        parser.error("--sdc requires ASIC mode")
    if args.keep_memories and args.mode != "generic":
        parser.error("--keep-memories is available in generic mode")
    for assignment in args.param:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_$]*=.+", assignment):
            parser.error(f"Invalid parameter override: {assignment!r}")
    if args.target and not args.bender:
        parser.error("--target requires --bender")
    for path in (args.liberty, args.sdc):
        if path and not path.is_file():
            parser.error(f"File does not exist: {path}")

    for tool in ("yosys", "sta", "bender_bin"):
        executable = getattr(args, tool)
        if executable and "/" in executable:
            setattr(args, tool, str(Path(executable).expanduser().resolve()))
    try:
        output = args.out_dir.resolve()
        output.mkdir(parents=True, exist_ok=True)
        if any(output.iterdir()):
            raise ValueError(f"Output directory is not empty: {output}")
        files, includes, defines = sources(args, output)
        args.yosys = resolve_yosys(args)
        version = run([args.yosys, "-V"]).strip()
        args.yosys_wasm = "wasi" in version.lower()
        reader, plugin = frontend(args)
        script = output / "synth.ys"
        script.write_text(synth_script(args, reader, files, includes, defines, output))
        run_yosys(args.yosys, plugin, script, output)
        report = design_metrics(output / "netlist.json", args.top)
        report["inferred_memories"] = design_metrics(output / "memories.json", args.top)["memories"]
        report["inputs"] = {"top": args.top, "mode": args.mode, "frontend": reader, "yosys": version,
                            "yosys_path": args.yosys,
                            "files": list(map(str, files)), "includes": list(map(str, includes)),
                            "defines": defines, "parameters": args.param}
        if args.mode == "generic":
            match = re.search(r"\(length=(\d+)\)", (output / "depth.txt").read_text())
            report["logic_depth"] = int(match[1]) if match else None
            report["flip_flop_bits"] = sum(
                count for cell, count in report["cell_counts"].items()
                if cell.startswith("$_") and ("DFF" in cell or cell == "$_FF_")
            )
        if args.mode == "xilinx":
            report["inputs"]["family"] = args.family
            counts = report["cell_counts"]
            report["xilinx_resources"] = {
                "flip_flops": sum(n for cell, n in counts.items() if cell.startswith("FD")),
                "lut_cells": sum(n for cell, n in counts.items()
                                 if re.fullmatch(r"LUT[1-6](?:_2)?", cell)),
                "bram18": sum(n for cell, n in counts.items() if cell.startswith(("RAMB18", "FIFO18"))),
                "bram36": sum(n for cell, n in counts.items() if cell.startswith(("RAMB36", "FIFO36"))),
                "distributed_ram_cells": sum(n for cell, n in counts.items()
                                             if re.match(r"RAM\d", cell)),
            }
        if args.liberty:
            report["inputs"]["liberty"] = str(args.liberty.resolve())
            area = (output / "area.txt").read_text()
            match = re.search(r"Chip area for top module .*?:\s*([\d.eE+-]+)", area)
            if not match:
                match = re.search(r"Chip area for module \S+:\s*([\d.eE+-]+)", area)
                if match and len(report["hierarchy"]) != 1:
                    match = None
            report["cell_area"] = float(match[1]) if match else None
        if args.sdc:
            report["timing"] = time_design(args, output)
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"simple-synth: {error}\n")
    print(f"{args.top}: {report['total_cells']} {args.mode} cells. Report: {output / 'report.json'}")


if __name__ == "__main__":
    main()
