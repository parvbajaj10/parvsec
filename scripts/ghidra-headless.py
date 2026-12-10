#!/usr/bin/env python3
"""ghidra-headless.py -- Ghidra headless binary analysis wrapper for parvsec ctf-solver.

Runs Ghidra's analyzeHeadless against a binary and extracts decompiled code,
strings with cross-references, imports, exports, symbol xrefs, and metadata.
Results are cached by SHA256 so repeat queries skip the expensive import+analysis.

Requires: Ghidra (11.x+), JDK 21+.
"""

import argparse
import glob
import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import textwrap

# ---------------------------------------------------------------------------
# Ghidra / Java detection
# ---------------------------------------------------------------------------

def _find_ghidra_home():
    """Locate Ghidra home directory. Search order:
    1. $GHIDRA_HOME
    2. Homebrew cask (macOS)
    3. Common Linux paths
    """
    env = os.environ.get("GHIDRA_HOME")
    if env and os.path.isdir(env):
        return env

    # Homebrew cask on macOS (arm64 or Intel)
    for base in ("/opt/homebrew/Caskroom/ghidra", "/usr/local/Caskroom/ghidra"):
        pattern = os.path.join(base, "*", "ghidra_*_PUBLIC")
        hits = sorted(glob.glob(pattern), reverse=True)
        if hits:
            return hits[0]

    # Common Linux locations
    for d in ("/opt/ghidra", "/usr/share/ghidra", "/usr/local/share/ghidra"):
        if os.path.isdir(d):
            return d

    return None


def _find_analyze_headless(ghidra_home):
    """Return the path to analyzeHeadless inside a Ghidra installation."""
    if ghidra_home:
        candidate = os.path.join(ghidra_home, "support", "analyzeHeadless")
        if os.path.isfile(candidate):
            return candidate

    # Fall back to $PATH
    which = shutil.which("analyzeHeadless")
    if which:
        return which

    return None


def _check_java():
    """Verify that java is available. Returns (ok, version_string)."""
    try:
        r = subprocess.run(
            ["java", "-version"],
            capture_output=True, text=True, timeout=10,
        )
        # java -version writes to stderr
        ver = (r.stderr or r.stdout).strip().split("\n")[0]
        return True, ver
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False, ""


# ---------------------------------------------------------------------------
# Cache helpers
# ---------------------------------------------------------------------------

def _cache_base():
    return os.environ.get(
        "PARVSEC_GHIDRA_CACHE",
        os.path.join(os.path.expanduser("~"), ".parvsec", "ghidra-cache"),
    )


def _sha256(filepath):
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Embedded Ghidra Jython scripts
#
# Each script receives arguments via getScriptArgs():
#   args[0] = output file path (results written here)
#   args[1..] = subcommand-specific parameters
#
# Scripts run inside Ghidra's Jython (Python 2.7) interpreter, so no
# f-strings, no pathlib, print-as-function via __future__ not guaranteed.
# ---------------------------------------------------------------------------

SCRIPT_DECOMPILE = textwrap.dedent("""\
    # @category parvsec
    from ghidra.app.decompiler import DecompInterface

    args = getScriptArgs()
    output_path = str(args[0])
    mode = str(args[1])          # "all" or "named"
    func_names = []
    if len(args) > 2 and str(args[2]):
        func_names = str(args[2]).split(",")

    decomp = DecompInterface()
    decomp.openProgram(currentProgram)

    fm = currentProgram.getFunctionManager()
    results = []

    for func in fm.getFunctions(True):
        name = func.getName()
        if mode == "named" and name not in func_names:
            continue
        dr = decomp.decompileFunction(func, 60, monitor)
        if dr.decompileCompleted():
            df = dr.getDecompiledFunction()
            if df:
                results.append("// Function: %s @ 0x%s" % (name, func.getEntryPoint()))
                results.append(df.getC())
        else:
            results.append("// Function: %s @ 0x%s (decompilation failed: %s)" % (
                name, func.getEntryPoint(), dr.getErrorMessage()))

    decomp.dispose()

    fh = open(output_path, "w")
    fh.write("\\n".join(results))
    fh.close()
""")

SCRIPT_STRINGS = textwrap.dedent("""\
    # @category parvsec
    args = getScriptArgs()
    output_path = str(args[0])

    fm = currentProgram.getFunctionManager()
    listing = currentProgram.getListing()
    ref_mgr = currentProgram.getReferenceManager()

    results = []
    for d in listing.getDefinedData(True):
        if not d.hasStringValue():
            continue
        val = d.getValue()
        if val is None:
            continue
        s = str(val)
        if len(s) < 2:
            continue
        addr = d.getAddress()
        callers = set()
        for ref in ref_mgr.getReferencesTo(addr):
            f = fm.getFunctionContaining(ref.getFromAddress())
            if f:
                callers.add(f.getName())
        caller_str = ", ".join(sorted(callers)) if callers else "(no xrefs)"
        display = s.replace("\\n", "\\\\n").replace("\\r", "\\\\r").replace("\\t", "\\\\t")
        results.append('0x%s  "%s"  <- %s' % (addr, display, caller_str))

    fh = open(output_path, "w")
    fh.write("\\n".join(results))
    fh.close()
""")

SCRIPT_IMPORTS = textwrap.dedent("""\
    # @category parvsec
    args = getScriptArgs()
    output_path = str(args[0])

    fm = currentProgram.getFunctionManager()
    ref_mgr = currentProgram.getReferenceManager()

    results = []
    for func in fm.getExternalFunctions():
        ext_loc = func.getExternalLocation()
        lib = str(ext_loc.getLibraryName()) if ext_loc else "<unknown>"
        name = func.getName()

        callers = set()
        # Check thunks (most common call path for imports)
        thunks = func.getFunctionThunkAddresses()
        if thunks:
            for ta in thunks:
                for ref in ref_mgr.getReferencesTo(ta):
                    c = fm.getFunctionContaining(ref.getFromAddress())
                    if c and not c.isThunk():
                        callers.add(c.getName())
        # Direct symbol references
        sym = func.getSymbol()
        if sym:
            for ref in sym.getReferences():
                c = fm.getFunctionContaining(ref.getFromAddress())
                if c and not c.isThunk():
                    callers.add(c.getName())

        caller_str = ", ".join(sorted(callers)) if callers else "(uncalled)"
        results.append("%s::%s  <- %s" % (lib, name, caller_str))

    fh = open(output_path, "w")
    fh.write("\\n".join(sorted(results)))
    fh.close()
""")

SCRIPT_EXPORTS = textwrap.dedent("""\
    # @category parvsec
    args = getScriptArgs()
    output_path = str(args[0])

    st = currentProgram.getSymbolTable()
    results = []

    ep_iter = st.getExternalEntryPointIterator()
    while ep_iter.hasNext():
        addr = ep_iter.next()
        syms = st.getSymbols(addr)
        for sym in syms:
            results.append("0x%s  %s  [%s]" % (addr, sym.getName(), sym.getSymbolType()))

    fh = open(output_path, "w")
    fh.write("\\n".join(results))
    fh.close()
""")

SCRIPT_XREFS = textwrap.dedent("""\
    # @category parvsec
    args = getScriptArgs()
    output_path = str(args[0])
    target_name = str(args[1])

    st = currentProgram.getSymbolTable()
    fm = currentProgram.getFunctionManager()
    ref_mgr = currentProgram.getReferenceManager()

    results = []
    symbols = list(st.getSymbols(target_name))

    if not symbols:
        results.append("Symbol not found: %s" % target_name)
    else:
        for sym in symbols:
            addr = sym.getAddress()
            results.append("Symbol: %s @ 0x%s [%s]" % (
                sym.getName(), addr, sym.getSymbolType()))

            for ref in ref_mgr.getReferencesTo(addr):
                from_addr = ref.getFromAddress()
                ref_type = str(ref.getReferenceType())
                func = fm.getFunctionContaining(from_addr)
                func_name = func.getName() if func else "(unknown)"
                results.append("  <- 0x%s  [%s]  in %s" % (from_addr, ref_type, func_name))

            # Follow thunks for function symbols
            func = fm.getFunctionAt(addr)
            if func:
                thunks = func.getFunctionThunkAddresses()
                if thunks:
                    for ta in thunks:
                        for tref in ref_mgr.getReferencesTo(ta):
                            from_addr = tref.getFromAddress()
                            ref_type = str(tref.getReferenceType())
                            caller = fm.getFunctionContaining(from_addr)
                            cname = caller.getName() if caller else "(unknown)"
                            results.append("  <- 0x%s  [%s, via thunk]  in %s" % (
                                from_addr, ref_type, cname))

    fh = open(output_path, "w")
    fh.write("\\n".join(results))
    fh.close()
""")

SCRIPT_INFO = textwrap.dedent("""\
    # @category parvsec
    args = getScriptArgs()
    output_path = str(args[0])

    prog = currentProgram
    lang = prog.getLanguage()
    results = []

    results.append("Binary: %s" % prog.getExecutablePath())
    results.append("Format: %s" % prog.getExecutableFormat())
    results.append("Language: %s" % prog.getLanguageID())
    results.append("Compiler: %s" % prog.getCompilerSpec().getCompilerSpecID())
    results.append("Address size: %d-bit" % (prog.getDefaultPointerSize() * 8))
    results.append("Endian: %s" % ("big" if lang.isBigEndian() else "little"))
    results.append("Image base: 0x%s" % prog.getImageBase())

    entry_points = []
    ep_iter = prog.getSymbolTable().getExternalEntryPointIterator()
    while ep_iter.hasNext():
        entry_points.append("0x%s" % ep_iter.next())
    results.append("Entry points: %s" % (", ".join(entry_points) if entry_points else "(none)"))

    results.append("")
    results.append("Sections:")
    results.append("%-20s %-14s %-12s %s" % ("Name", "Start", "Size", "Perms"))
    for block in prog.getMemory().getBlocks():
        perms = ""
        if block.isRead(): perms += "r"
        if block.isWrite(): perms += "w"
        if block.isExecute(): perms += "x"
        results.append("%-20s 0x%-12s %-12d %s" % (
            block.getName(), block.getStart(), block.getSize(), perms))

    fm = prog.getFunctionManager()
    results.append("")
    results.append("Functions: %d" % fm.getFunctionCount())

    fh = open(output_path, "w")
    fh.write("\\n".join(results))
    fh.close()
""")


# ---------------------------------------------------------------------------
# Core runner
# ---------------------------------------------------------------------------

def _run_ghidra(analyze_headless, binary_path, script_content, script_args,
                timeout, use_cache, cache_base_dir, user_script_path=None):
    """Import/analyze (or reuse cache), run the extraction script, return output text.

    If user_script_path is set, script_content is ignored and the user's script
    is passed directly to analyzeHeadless (for the 'script' subcommand).
    """
    binary_path = os.path.abspath(binary_path)
    if not os.path.isfile(binary_path):
        return None, "File not found: %s" % binary_path

    sha = _sha256(binary_path)
    project_dir = os.path.join(cache_base_dir, sha) if use_cache else None
    project_name = "proj"

    # Determine if we have a cached project
    cached = False
    if project_dir and os.path.isfile(os.path.join(project_dir, project_name + ".gpr")):
        cached = True
    elif project_dir:
        os.makedirs(project_dir, exist_ok=True)
    else:
        project_dir = tempfile.mkdtemp(prefix="ghidra_parvsec_")

    # Write the Jython extraction script to a temp file
    tmp_script = None
    if user_script_path is None:
        tmp_script = tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", prefix="ghidra_extract_", delete=False,
        )
        tmp_script.write(script_content)
        tmp_script.close()
        run_script = tmp_script.name
    else:
        run_script = os.path.abspath(user_script_path)

    # Output file for built-in scripts
    output_fd, output_path = tempfile.mkstemp(prefix="ghidra_out_", suffix=".txt")
    os.close(output_fd)

    # Build the analyzeHeadless command
    cmd = [analyze_headless, project_dir, project_name]

    if cached:
        cmd += ["-process", "-noanalysis"]
    else:
        cmd += ["-import", binary_path]

    cmd += ["-postScript", run_script]

    # Pass output path + extra args to the script
    if user_script_path is None:
        cmd.append(output_path)
        cmd.extend(script_args)
    else:
        # For user scripts, pass the extra args from the command line
        cmd.extend(script_args)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        _cleanup(tmp_script, output_path, project_dir, use_cache)
        return None, "Ghidra analysis timed out after %d seconds. Try --timeout with a larger value." % timeout
    except Exception as e:
        _cleanup(tmp_script, output_path, project_dir, use_cache)
        return None, "Failed to run analyzeHeadless: %s" % e
    finally:
        if tmp_script:
            try:
                os.unlink(tmp_script.name)
            except OSError:
                pass

    if result.returncode != 0:
        # Check for common failure modes
        stderr = result.stderr or ""
        stdout = result.stdout or ""
        combined = stderr + stdout

        if "java" in combined.lower() and "not found" in combined.lower():
            msg = "Java not found. Ghidra requires JDK 21+."
        elif "unsupported" in combined.lower() or "unrecognized" in combined.lower():
            msg = "Ghidra could not recognize this binary format. It may be corrupted or an unsupported architecture."
        else:
            # Show last 20 lines of output for diagnosis
            lines = combined.strip().split("\n")
            tail = "\n".join(lines[-20:])
            msg = "analyzeHeadless exited with code %d.\n%s" % (result.returncode, tail)

        _cleanup(None, output_path, project_dir, use_cache)
        return None, msg

    # Read the extraction output
    if user_script_path is not None:
        # User scripts write to stdout; show everything
        output = (result.stdout or "") + (result.stderr or "")
        os.unlink(output_path)
        return output, None

    try:
        with open(output_path, "r") as f:
            output = f.read()
    except Exception:
        output = ""
    finally:
        try:
            os.unlink(output_path)
        except OSError:
            pass

    return output, None


def _cleanup(tmp_script, output_path, project_dir, use_cache):
    """Remove temp files. Only remove project_dir if not caching."""
    if tmp_script:
        try:
            os.unlink(tmp_script.name)
        except OSError:
            pass
    try:
        os.unlink(output_path)
    except OSError:
        pass
    if not use_cache and project_dir:
        shutil.rmtree(project_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Subcommand handlers
# ---------------------------------------------------------------------------

def _resolve_ghidra(args):
    """Resolve Ghidra paths and check Java. Returns (analyzeHeadless, error_msg)."""
    java_ok, java_ver = _check_java()
    if not java_ok:
        return None, (
            "Java not found. Ghidra requires JDK 21+.\n"
            "Install it with: brew install --cask temurin  (macOS)\n"
            "                 apt install openjdk-21-jdk   (Ubuntu/Debian)"
        )

    ghidra_home = _find_ghidra_home()
    ah = _find_analyze_headless(ghidra_home)
    if not ah:
        return None, (
            "Ghidra not found. Searched:\n"
            "  $GHIDRA_HOME (not set or not a directory)\n"
            "  /opt/homebrew/Caskroom/ghidra/*/ghidra_*_PUBLIC\n"
            "  /usr/local/Caskroom/ghidra/*/ghidra_*_PUBLIC\n"
            "  $PATH (analyzeHeadless not found)\n\n"
            "Install: brew install --cask ghidra"
        )

    return ah, None


def cmd_decompile(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    if args.all:
        mode = "all"
        func_list = ""
    elif args.functions:
        mode = "named"
        func_list = args.functions
    else:
        # Default: try to decompile main, entry, and any function whose name
        # looks like a flag checker
        mode = "named"
        func_list = "main,entry,_start"

    script_args = [mode, func_list]
    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_DECOMPILE, script_args,
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    if output:
        print(output)
    else:
        print("No functions matched.", file=sys.stderr)
    return 0


def cmd_strings(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_STRINGS, [],
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    print(output or "(no strings found)")
    return 0


def cmd_imports(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_IMPORTS, [],
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    print(output or "(no imports found)")
    return 0


def cmd_exports(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_EXPORTS, [],
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    print(output or "(no exports found)")
    return 0


def cmd_xrefs(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_XREFS, [args.symbol],
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    print(output)
    return 0


def cmd_info(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, SCRIPT_INFO, [],
        args.timeout, use_cache, _cache_base(),
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    print(output)
    return 0


def cmd_script(args):
    ah, err = _resolve_ghidra(args)
    if err:
        print(err, file=sys.stderr)
        return 1

    script_path = args.ghidra_script
    if not os.path.isfile(script_path):
        print("Script not found: %s" % script_path, file=sys.stderr)
        return 1

    extra_args = args.script_args or []
    use_cache = not args.no_cache
    output, error = _run_ghidra(
        ah, args.binary, None, extra_args,
        args.timeout, use_cache, _cache_base(),
        user_script_path=script_path,
    )
    if error:
        print(error, file=sys.stderr)
        return 1
    if output:
        print(output)
    return 0


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------

EXAMPLES = """\
examples:
  %(prog)s decompile ./challenge --all
  %(prog)s decompile ./challenge --functions main,check_flag
  %(prog)s strings ./challenge
  %(prog)s imports ./challenge
  %(prog)s exports ./challenge
  %(prog)s xrefs ./challenge --symbol check_password
  %(prog)s info ./challenge
  %(prog)s script ./challenge my_analysis.py
  %(prog)s decompile ./challenge --timeout 300 --no-cache
"""


def main():
    parser = argparse.ArgumentParser(
        prog="ghidra-headless.py",
        description="Ghidra headless binary analysis for parvsec ctf-solver.",
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--timeout", type=int, default=120,
        help="Timeout in seconds for Ghidra analysis (default: 120)",
    )
    parser.add_argument(
        "--no-cache", action="store_true",
        help="Skip the SHA256-keyed project cache; always re-import and re-analyze",
    )

    subs = parser.add_subparsers(dest="command", help="analysis subcommand")

    # -- decompile --
    p = subs.add_parser("decompile", help="Decompile functions to C pseudocode")
    p.add_argument("binary", help="Path to the binary file")
    p.add_argument(
        "--functions", "-f", metavar="NAMES",
        help="Comma-separated function names to decompile (e.g. main,check_flag)",
    )
    p.add_argument("--all", action="store_true", help="Decompile all functions")
    p.set_defaults(func=cmd_decompile)

    # -- strings --
    p = subs.add_parser("strings", help="Extract strings with cross-reference info")
    p.add_argument("binary", help="Path to the binary file")
    p.set_defaults(func=cmd_strings)

    # -- imports --
    p = subs.add_parser("imports", help="List imported functions and their callers")
    p.add_argument("binary", help="Path to the binary file")
    p.set_defaults(func=cmd_imports)

    # -- exports --
    p = subs.add_parser("exports", help="List exported symbols")
    p.add_argument("binary", help="Path to the binary file")
    p.set_defaults(func=cmd_exports)

    # -- xrefs --
    p = subs.add_parser("xrefs", help="Find cross-references to a symbol")
    p.add_argument("binary", help="Path to the binary file")
    p.add_argument("--symbol", "-s", required=True, help="Symbol name to look up")
    p.set_defaults(func=cmd_xrefs)

    # -- info --
    p = subs.add_parser("info", help="Binary metadata (arch, sections, entry point)")
    p.add_argument("binary", help="Path to the binary file")
    p.set_defaults(func=cmd_info)

    # -- script --
    p = subs.add_parser("script", help="Run an arbitrary Ghidra Python script")
    p.add_argument("binary", help="Path to the binary file")
    p.add_argument("ghidra_script", help="Path to the Ghidra Python (.py) script")
    p.add_argument("script_args", nargs="*", help="Arguments passed to the script")
    p.set_defaults(func=cmd_script)

    args = parser.parse_args()
    if not args.command:
        parser.print_help()
        return 2

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
