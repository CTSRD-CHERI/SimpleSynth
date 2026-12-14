#!/usr/bin/env python3
"""Synthesize a SystemVerilog block and report comparable area and timing metrics."""

import argparse
from collections import Counter, deque
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import zipfile


# Pinned tools that SimpleSynth installs into its cache when they are not on
# PATH (or always, with --tools managed). Area and depth are only comparable
# between runs that used the same tools, so these change by deliberate update.
# yowasp-yosys is Yosys compiled to WebAssembly, with the Slang frontend built
# in; one wheel serves every platform that has Python.
YOWASP_YOSYS = "0.71.0.0.post1285"
# Liberty libraries that --liberty accepts by name, from OpenSTA's examples.
# sky130hd (Apache-2.0) is the default; the Nangate45 files carry Nangate's
# own licence notice, so they are fetched rather than redistributed here.
# (OpenSTA's asap7_small libraries are too small a subset for ABC to map to.)
LIBERTY_SOURCE = ("https://raw.githubusercontent.com/parallaxsw/OpenSTA/"
                  "99c460bc9382c877ee910987abdd2036d0578e95/examples/{}.lib.gz")
LIBERTY = {
    "sky130hd_tt": "210e56be3a3a0907b5241a34d277f664cf4b4d91dcb49a27ff813df4406a5889",
    "nangate45_typ": "7ee6c11d0c8964f9971ba28b879a6cad28e178f86911adda71ac0672ce00f7ef",
    "nangate45_slow": "6bb0afb42df14944031c1aa10c49595f41726e867f69e39a411f563c2ae002ec",
    "nangate45_fast": "d93c6758c7ed42b90b010ed1ac12754477e67ed790db87fd1756e8ab6fe318c1",
}
DEFAULT_LIBERTY = "sky130hd_tt"
# OpenSTA has no binary releases, so it is built from source with the tools it
# needs, all pinned here, into the cache: a C/C++ compiler, make and CMake are
# the only prerequisites.
OPENSTA = "99c460bc9382c877ee910987abdd2036d0578e95"
OPENSTA_SOURCES = {
    "opensta": (f"https://github.com/parallaxsw/OpenSTA/archive/{OPENSTA}.tar.gz",
                "85d1cc6faf9cac8eff7122631d403eeb6b56ba818760ccbb7eeb9a720da01dcb"),
    "bison": ("https://ftp.gnu.org/gnu/bison/bison-3.8.2.tar.xz",
              "9bba0214ccf7f1079c5d59210045227bcf619519840ebfa80cd3849cff5a5bf2"),
    "flex": ("https://github.com/westes/flex/releases/download/v2.6.4/flex-2.6.4.tar.gz",
             "e87aae032bf07c26f85ac0ed3250998c37621d95f8bd748b31f15b33c45ee995"),
    "swig": ("https://downloads.sourceforge.net/project/swig/swig/swig-4.3.1/swig-4.3.1.tar.gz",
             "44fc829f70f1e17d635a2b4d69acab38896699ecc24aa023e516e0eabbec61b8"),
    "tcl": ("https://downloads.sourceforge.net/project/tcl/Tcl/8.6.16/tcl8.6.16-src.tar.gz",
            "91cb8fa61771c63c262efb553059b7c7ad6757afa5857af6265e4b0bdc2a14a5"),
    "cudd": ("https://github.com/ivmai/cudd/archive/refs/tags/cudd-3.0.0.tar.gz",
             "5fe145041c594689e6e7cf4cd623d5f2b7c36261708be8c9a72aed72cf67acce"),
    "eigen": ("https://gitlab.com/libeigen/eigen/-/archive/3.4.0/eigen-3.4.0.tar.gz",
              "8586084f71f9bde545ee7fa6d00288b264a2b7ac3607b974e54d13e7162c1c72"),
}
# sv2v release binaries, by platform. The macOS binary is x86_64 (Rosetta on Apple silicon).
SV2V_VERSION = "v0.0.13"
SV2V = {
    ("Darwin", "x86_64"): ("sv2v-macOS.zip",
                           "44737572fb42e4c8e8851a76c592f69216a6f3c80d9441dc4d55d557a0e8b8f1"),
    ("Darwin", "arm64"): ("sv2v-macOS.zip",
                          "44737572fb42e4c8e8851a76c592f69216a6f3c80d9441dc4d55d557a0e8b8f1"),
    ("Linux", "x86_64"): ("sv2v-Linux.zip",
                          "552799a1d76cd177b9b4cc63a3e77823a3d2a6eb4ec006569288abeff28e1ff8"),
}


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


def fetch(url, sha256, dest):
    """Download url to dest, checking its SHA-256. Retries, as large downloads get reset."""
    partial = dest.with_name(dest.name + ".partial")
    if shutil.which("curl"):
        # curl uses the system's certificates, which some Python builds lack.
        run(["curl", "-fsSL", "--retry", "5", "--retry-delay", "2", "--retry-all-errors",
             "-o", str(partial), url])
    else:
        import urllib.request
        for attempt in range(5):
            try:
                with urllib.request.urlopen(url, timeout=60) as response, partial.open("wb") as stream:
                    shutil.copyfileobj(response, stream)
                break
            except OSError:
                if attempt == 4:
                    raise
    digest = hashlib.sha256(partial.read_bytes()).hexdigest()
    if digest != sha256:
        partial.unlink()
        raise ValueError(f"{url} has SHA-256 {digest}, expected {sha256}")
    partial.rename(dest)
    return dest


def managed_sv2v(install=True):
    """The pinned sv2v release binary, downloaded into the cache."""
    name = f"sv2v-{SV2V_VERSION}"
    path = cache_dir() / name / "sv2v"
    if path.exists() and (cache_dir() / name / ".complete").exists():
        return str(path)
    if not install:
        return None
    key = (platform.system(), platform.machine())
    if key not in SV2V:
        raise ValueError(f"No sv2v release for {key[0]} {key[1]}. Install sv2v and use --tools system.")
    asset, sha256 = SV2V[key]

    def build(directory):
        note(f"downloading sv2v {SV2V_VERSION} into {directory} (first use only)")
        archive = fetch(f"https://github.com/zachjs/sv2v/releases/download/{SV2V_VERSION}/{asset}",
                        sha256, directory / asset)
        with zipfile.ZipFile(archive) as bundle:
            member = next(n for n in bundle.namelist() if n.rsplit("/", 1)[-1] == "sv2v")
            path.write_bytes(bundle.read(member))
        path.chmod(0o755)
        archive.unlink()

    install_dir(name, build)
    return str(path)


def resolve_sv2v(args, install=True):
    """Choose sv2v: an explicit --sv2v, then by --tools. None when unavailable."""
    if args.sv2v:
        return args.sv2v
    system = shutil.which("sv2v")
    if args.tools == "system" or (args.tools == "auto" and system):
        return system
    return managed_sv2v(install)


def managed_liberty(name, install=True):
    """A named Liberty library, downloaded into the cache and decompressed."""
    sha256 = LIBERTY[name]
    directory = f"liberty-{name}-{sha256[:12]}"
    path = cache_dir() / directory / f"{name}.lib"
    if path.exists() and (cache_dir() / directory / ".complete").exists():
        return path
    if not install:
        return None

    def build(target):
        note(f"downloading the {name} Liberty library into {target} (first use only)")
        archive = fetch(LIBERTY_SOURCE.format(name), sha256, target / f"{name}.lib.gz")
        with gzip.open(archive) as stream:
            path.write_bytes(stream.read())
        archive.unlink()

    install_dir(directory, build)
    return path


def resolve_liberty(value):
    """A Liberty path, or a library name from LIBERTY. A file of that name takes precedence."""
    path = Path(value).expanduser()
    if path.is_file():
        return path.resolve()
    if value in LIBERTY:
        return managed_liberty(value)
    raise ValueError(f"--liberty {value!r} is neither a file nor one of: {', '.join(LIBERTY)}")


def build_prerequisites():
    """The tools that building OpenSTA needs from the system, with those missing."""
    compilers = [shutil.which(c) for c in ("cc", "c++", "make", "cmake")]
    return [name for name, path in zip(("cc", "c++", "make", "cmake"), compilers) if not path]


def managed_sta(install=True):
    """The pinned OpenSTA, built from source into the cache on first use (a few minutes)."""
    name = f"opensta-{OPENSTA[:12]}"
    path = cache_dir() / name / "prefix" / "bin" / "sta"
    if path.exists() and (cache_dir() / name / ".complete").exists():
        return str(path)
    if not install:
        return None
    missing = build_prerequisites()
    if missing:
        raise ValueError(f"Building OpenSTA needs {', '.join(missing)}. Install them, or pass --sta PATH.")

    def build(directory):
        prefix, sources = directory / "prefix", directory / "src"
        sources.mkdir()
        jobs = str(os.cpu_count() or 2)
        env = {**os.environ, "PATH": f"{prefix / 'bin'}{os.pathsep}{os.environ.get('PATH', '')}"}
        note(f"building OpenSTA and the tools it needs into {directory} (first use only, a few minutes)")

        def unpack(package):
            url, sha256 = OPENSTA_SOURCES[package]
            archive = fetch(url, sha256, sources / url.rsplit("/", 1)[-1])
            with tarfile.open(archive) as bundle:
                top = bundle.getnames()[0].split("/")[0]
                if sys.version_info >= (3, 12):
                    bundle.extractall(sources, filter="data")
                else:
                    bundle.extractall(sources)
            archive.unlink()
            return sources / top

        def step(package, command, cwd):
            log = directory / f"build-{package}.log"
            with log.open("a") as stream:
                result = subprocess.run(command, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT)
            if result.returncode:
                with log.open(errors="replace") as stream:
                    details = "".join(deque(stream, maxlen=12)).rstrip()
                raise ValueError(f"Building {package} failed\n{details}\nFull log: {log}")

        def autotools(package, *options, subdirectory="."):
            source = unpack(package) / subdirectory
            note(f"building {package}")
            step(package, ["./configure", f"--prefix={prefix}", *options], source)
            step(package, ["make", f"-j{jobs}"], source)
            step(package, ["make", "install"], source)

        autotools("bison")
        autotools("flex", "--disable-nls")
        autotools("swig", "--without-pcre")
        autotools("tcl", subdirectory="unix")
        autotools("cudd")
        eigen = unpack("eigen")
        step("eigen", ["cmake", "-S", ".", "-B", "build", f"-DCMAKE_INSTALL_PREFIX={prefix}",
                       "-DBUILD_TESTING=OFF"], eigen)
        step("eigen", ["cmake", "--install", "build"], eigen)
        opensta = unpack("opensta")
        tcl = next((prefix / "lib").glob("libtcl8.6.*"))
        note("building OpenSTA")
        step("opensta", ["cmake", "-S", ".", "-B", "build", "-DCMAKE_BUILD_TYPE=Release",
                         f"-DCMAKE_PREFIX_PATH={prefix}", f"-DCUDD_DIR={prefix}",
                         f"-DTCL_LIBRARY={tcl}", f"-DTCL_HEADER={prefix / 'include' / 'tcl.h'}",
                         f"-DBISON_EXECUTABLE={prefix / 'bin' / 'bison'}",
                         f"-DFLEX_EXECUTABLE={prefix / 'bin' / 'flex'}", f"-DFLEX_INCLUDE_DIR={prefix / 'include'}",
                         f"-DSWIG_EXECUTABLE={prefix / 'bin' / 'swig'}"], opensta)
        step("opensta", ["cmake", "--build", "build", f"-j{jobs}"], opensta)
        shutil.copy2(opensta / "build" / "sta", path)
        shutil.rmtree(sources)

    install_dir(name, build)
    return str(path)


def resolve_sta(args):
    """Choose OpenSTA: an explicit --sta, then by --tools."""
    if args.sta:
        return args.sta
    system = shutil.which("sta")
    if args.tools == "system" or (args.tools == "auto" and system):
        if not system:
            raise ValueError("OpenSTA (sta) is not on PATH. Use --tools managed to build the pinned version.")
        return system
    return managed_sta()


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


def slang_plugin(yosys):
    """The Yosys arguments that load the Slang frontend, or None if it has none."""
    for plugin in ([], ["-m", "slang"]):
        probe = subprocess.run([yosys, *plugin, "-Q", "-T", "-p", "help read_slang"],
                               capture_output=True, text=True, errors="replace")
        if probe.returncode == 0 and "--top" in probe.stdout and "No such command" not in probe.stdout:
            return plugin
    return None


def frontend(args):
    """Choose the frontend: Slang if Yosys has it, else sv2v, else Yosys's own reader."""
    if args.frontend == "builtin":
        return "builtin", []
    if args.frontend in ("auto", "slang"):
        plugin = slang_plugin(args.yosys)
        if plugin is not None:
            return "slang", plugin
        if args.frontend == "slang":
            raise ValueError("read_slang is unavailable. Install Yosys with the Slang frontend, "
                             "or use --tools managed for a Yosys that has it.")
    try:
        args.sv2v = resolve_sv2v(args)
    except (OSError, ValueError) as error:
        if args.frontend == "sv2v":
            raise
        note(f"could not install sv2v: {error}")
    if args.sv2v:
        return "sv2v", []
    if args.frontend == "sv2v":
        raise ValueError("sv2v is not on PATH. Use --tools managed to install the pinned version.")
    note("Yosys has no Slang frontend and sv2v is unavailable: using read_verilog -sv")
    return "builtin", []


def convert_sv2v(args, files, includes, defines, output):
    """Convert the sources to Verilog-2005 with sv2v, for Yosys's own reader."""
    converted = output / "sv2v.v"
    command = [args.sv2v, f"--top={args.top}", f"--write={converted}"]
    command.extend(f"--incdir={path}" for path in includes)
    command.extend(f"--define={define}" for define in defines)
    command.extend(map(str, files))
    run(command, cwd=output, log=output / "sv2v.log")
    return [converted]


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
               "opensta": run([args.sta, "-version"]).strip(), "opensta_path": args.sta}
    units = re.search(r"^\s*time\s+(\S+)", log, re.MULTILINE)
    if units:
        metrics["time_unit"] = units[1]
    for label, key in (("worst slack", "worst_slack"), ("tns", "tns")):
        match = re.search(rf"^{label}(?:\s+max)?\s+(-?\d+(?:\.\d+)?)\s*$", log, re.MULTILINE)
        if match:
            metrics[key] = float(match[1])
    return metrics


def tool_version(executable, flag):
    try:
        result = subprocess.run([executable, flag], capture_output=True, text=True, errors="replace", timeout=300)
    except (OSError, subprocess.TimeoutExpired) as error:
        return f"does not run: {error}"
    lines = (result.stdout or result.stderr).strip().splitlines()
    return lines[0] if lines else f"exited with status {result.returncode}"


def doctor(args):
    """Report the tools each mode would use, and how to get any that are missing. Installs nothing."""
    lines = [f"SimpleSynth tools (--tools {args.tools}; cache {cache_dir()})"]

    def row(name, text):
        lines.append(f"  {name:<8} {text}")

    def describe(name, explicit, system, managed, pinned, flag):
        if explicit:
            row(name, f"{explicit} (--{name}): {tool_version(explicit, flag)}")
        elif system:
            row(name, f"{system}: {tool_version(system, flag)}")
        else:
            row(name, "not on PATH")
        if not explicit and args.tools != "system":
            row("", f"managed {pinned}: " + ("installed" if managed else "not installed; installed on first use"))
        use_managed = not explicit and (args.tools == "managed" or (args.tools == "auto" and not system))
        chosen = explicit or (managed if use_managed else system)
        if chosen:
            row("", f"-> uses {chosen}")
        elif use_managed:
            row("", f"-> uses managed {pinned}, installed on first use")
        else:
            row("", "-> none available")
        return chosen or ("pending" if use_managed else None)

    yosys = describe("yosys", args.yosys, shutil.which("yosys"), managed_yosys(install=False),
                     f"yowasp-yosys {YOWASP_YOSYS}", "-V")
    sv2v = describe("sv2v", args.sv2v, shutil.which("sv2v"), managed_sv2v(install=False),
                    f"sv2v {SV2V_VERSION}", "--version")
    fetched = [name for name in LIBERTY if managed_liberty(name, install=False)]
    pending = [name for name in LIBERTY if name not in fetched]
    row("liberty", f"downloaded: {', '.join(fetched) or 'none'}"
                   + (f"; fetched on first use: {', '.join(pending)}" if pending else ""))
    sta = describe("sta", args.sta, shutil.which("sta"), managed_sta(install=False),
                   f"OpenSTA {OPENSTA[:12]}", "-version")
    if sta == "pending":
        missing = build_prerequisites()
        row("", "needed only for --sdc (timing); built from source on first use"
                + (f", which needs {', '.join(missing)}" if missing else ""))
    bender = shutil.which(args.bender_bin)
    row("bender", bender or "not found: needed only for --bender")

    if yosys and yosys != "pending":
        reader = ("slang" if slang_plugin(yosys) is not None
                  else "sv2v" if sv2v or args.tools != "system" else "builtin")
        lines.append(f"Frontend with these tools (--frontend auto): {reader}")
    elif yosys:
        lines.append("Frontend with these tools (--frontend auto): slang, once the managed Yosys is installed")
    else:
        lines.append("No Yosys: install one, or use --tools auto or managed to install the pinned version.")
    print("\n".join(lines))


def setup(args):
    """Install the managed tools now, rather than on first use."""
    for item in args.setup or ("yosys", "sv2v", "liberty"):
        if item == "yosys":
            path = managed_yosys()
        elif item == "sv2v":
            path = managed_sv2v()
        elif item == "opensta":
            path = managed_sta()
        else:
            path = managed_liberty(DEFAULT_LIBERTY)
        print(f"{item}: {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", metavar="SOURCE", nargs="*", type=Path)
    parser.add_argument("--top", help="Elaborated top module (required to synthesize)")
    parser.add_argument("-f", "--file-list", type=Path, action="append", default=[])
    parser.add_argument("-I", "--include", type=Path, action="append", default=[])
    parser.add_argument("-D", "--define", action="append", default=[])
    parser.add_argument("-G", "--param", metavar="NAME=VALUE", action="append", default=[],
                        help="Top-level parameter override (repeatable)")
    parser.add_argument("--bender", metavar="PROJECT", type=Path, help="Directory containing Bender.yml")
    parser.add_argument("-t", "--target", action="append", default=[], help="Bender target, repeatable")
    parser.add_argument("--mode", choices=("generic", "xilinx", "asic"), default="generic")
    parser.add_argument("--frontend", choices=("auto", "slang", "sv2v", "builtin"), default="auto",
                        help="auto: Slang if Yosys has it, else sv2v, else read_verilog -sv")
    parser.add_argument("--keep-memories", action="store_true", help="Preserve inferred RAM in generic mode")
    parser.add_argument("--family", default="xc7", help="Xilinx family (default: xc7)")
    parser.add_argument("--liberty", help="Standard-cell library for ASIC mode: a .lib file or one of "
                                          f"{', '.join(LIBERTY)} (default {DEFAULT_LIBERTY})")
    parser.add_argument("--sdc", type=Path, help="Run OpenSTA on the ASIC netlist with these constraints")
    parser.add_argument("-o", "--out-dir", type=Path, default=Path("synth-out"), help="New or empty directory")
    parser.add_argument("--tools", choices=("auto", "system", "managed"), default="auto",
                        help="auto: tools on PATH, else pinned versions installed into the cache; "
                             "system: PATH only; managed: pinned versions only (comparable across machines)")
    parser.add_argument("--yosys", help="Yosys executable (overrides --tools)")
    parser.add_argument("--sv2v", help="sv2v executable (overrides --tools)")
    parser.add_argument("--sta", help="OpenSTA executable (overrides --tools)")
    parser.add_argument("--bender-bin", default="bender")
    parser.add_argument("--doctor", action="store_true",
                        help="Report the tools SimpleSynth would use and what is missing, then exit")
    parser.add_argument("--setup", nargs="*", choices=("yosys", "sv2v", "liberty", "opensta"),
                        help="Install the managed tools now, then exit (default: yosys, sv2v and liberty; "
                             "opensta, which is built from source, only when named)")
    args = parser.parse_args()
    if args.doctor or args.setup is not None:
        try:
            doctor(args) if args.doctor else setup(args)
        except (OSError, ValueError) as error:
            parser.exit(1, f"simple-synth: {error}\n")
        return
    if not args.top:
        parser.error("--top is required")
    if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_$]*", args.top):
        parser.error("--top must be a plain SystemVerilog identifier")
    if not re.fullmatch(r"[a-zA-Z0-9]+", args.family):
        parser.error("--family must be a Yosys Xilinx family name")
    if args.liberty and args.mode != "asic":
        parser.error("--liberty is only used in ASIC mode")
    if args.mode == "asic" and not args.liberty:
        args.liberty = DEFAULT_LIBERTY
    liberty_name = args.liberty if args.liberty in LIBERTY else None
    if args.sdc and args.mode != "asic":
        parser.error("--sdc requires ASIC mode")
    if args.keep_memories and args.mode != "generic":
        parser.error("--keep-memories is available in generic mode")
    for assignment in args.param:
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_$]*=.+", assignment):
            parser.error(f"Invalid parameter override: {assignment!r}")
    if args.target and not args.bender:
        parser.error("--target requires --bender")
    if args.sdc and not args.sdc.is_file():
        parser.error(f"File does not exist: {args.sdc}")

    for tool in ("yosys", "sv2v", "sta", "bender_bin"):
        executable = getattr(args, tool)
        if executable and "/" in executable:
            setattr(args, tool, str(Path(executable).expanduser().resolve()))
    try:
        output = args.out_dir.resolve()
        output.mkdir(parents=True, exist_ok=True)
        if any(output.iterdir()):
            raise ValueError(f"Output directory is not empty: {output}")
        if args.liberty:
            args.liberty = resolve_liberty(args.liberty)
        files, includes, defines = sources(args, output)
        args.yosys = resolve_yosys(args)
        version = run([args.yosys, "-V"]).strip()
        args.yosys_wasm = "wasi" in version.lower()
        reader, plugin = frontend(args)
        script = output / "synth.ys"
        if reader == "sv2v":
            # sv2v has applied the includes and defines.
            converted = convert_sv2v(args, files, includes, defines, output)
            script.write_text(synth_script(args, "builtin", converted, [], [], output))
        else:
            script.write_text(synth_script(args, reader, files, includes, defines, output))
        run_yosys(args.yosys, plugin, script, output)
        report = design_metrics(output / "netlist.json", args.top)
        report["inferred_memories"] = design_metrics(output / "memories.json", args.top)["memories"]
        report["inputs"] = {"top": args.top, "mode": args.mode, "frontend": reader, "yosys": version,
                            "yosys_path": args.yosys,
                            **({"sv2v": run([args.sv2v, "--version"]).strip(), "sv2v_path": args.sv2v}
                               if reader == "sv2v" else {}),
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
            report["inputs"]["liberty"] = str(args.liberty)
            if liberty_name:
                report["inputs"]["liberty_name"] = liberty_name
            area = (output / "area.txt").read_text()
            match = re.search(r"Chip area for top module .*?:\s*([\d.eE+-]+)", area)
            if not match:
                match = re.search(r"Chip area for module \S+:\s*([\d.eE+-]+)", area)
                if match and len(report["hierarchy"]) != 1:
                    match = None
            report["cell_area"] = float(match[1]) if match else None
        if args.sdc:
            args.sta = resolve_sta(args)
            report["timing"] = time_design(args, output)
        (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"simple-synth: {error}\n")
    print(f"{args.top}: {report['total_cells']} {args.mode} cells. Report: {output / 'report.json'}")


if __name__ == "__main__":
    main()
