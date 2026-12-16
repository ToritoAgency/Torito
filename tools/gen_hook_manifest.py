#!/usr/bin/env python3
"""Generate hooks/manifest.json from the C++ registration table and the Lua hook files.

Lua registrations are obtained from the engine after executing the scripts.
Build the test tools first, then run this script from any directory.
"""
import argparse
import json
import re
import sys
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TABLE = ROOT / "src/System/DefaultHookRegistrations.cpp"
# Reasons are matched against the C++ body and the APIHooks helpers it calls
REASONS = [
    ("unwinding", r"PerformUnwind|DispatchException|ResumeCxxCatch|ContinueUnwind"),
    ("re-entrant", r"CallGuestCallback|AdvanceInitTerm|InvokeHookChain|DeliverPendingApcs"),
    ("context switch", r"isContextSwitching|ApplyCONTEXT|programExited|RegId::IP\b"),
    ("blocking", r"ThreadStatus::Waiting|waitingFor|PerformWait"),
    ("memory/loader", r"heapManager|Allocator|AllocateMemory|ProtectMemory|FreeMemory|moduleLoader|ModuleLoader|LoadLibrary"),
    ("snapshot state", r"windowsSystem|processInfo\.|lastError|CreateHandle|GetHandle"),
]
# Entries whose classification is covered by tests in tests/unit/test_lua_layers.cpp or test_amsi_lua.cpp
VERIFIED = {
    "amsi!AmsiScanBuffer", "inseng!DownloadFile", "kernel32!WaitForSingleObject",
    "pstorec!PStoreCreateInstance", "usp10!ScriptIsComplex",
}


def cpp_definitions():
    """Map APIHooks::Namespace::Function to (relative path, line, body)."""
    result = {}
    pattern = re.compile(r"^[A-Za-z].*?\b(APIHooks::\w+::\w+)\s*\(")
    for path in sorted((ROOT / "src/Hooks").rglob("*.cpp")):
        lines = path.read_text(encoding="utf-8").split("\n")
        for number, line in enumerate(lines):
            match = pattern.match(line)
            if not match or line.rstrip().endswith(";"):
                continue
            end = number + 1
            while end < len(lines) and lines[end].rstrip() != "}":
                end += 1
            body = "\n".join(lines[number + 1:end])
            key = match.group(1)
            previous = result.get(key)
            result[key] = (previous[0], previous[1], previous[2] + body) if previous else (
                path.relative_to(ROOT).as_posix(), number + 1, body)
    return result


def full_body(key, definitions, seen):
    """Body of a hook plus the APIHooks functions it calls."""
    if key in seen or key not in definitions:
        return ""
    seen.add(key)
    body = definitions[key][2]
    text = body
    for namespace, function in re.findall(r"APIHooks::(\w+)::(\w+)\s*\(", body):
        text += full_body(f"APIHooks::{namespace}::{function}", definitions, seen)
    return text


def lua_registrations(tool):
    """Read effective registrations from the real engine and preserve script provenance."""
    result = subprocess.run([str(tool), str(ROOT / "hooks")], check=True,
                            stdout=subprocess.PIPE, text=True)
    registry = json.loads(result.stdout)

    def relative(source):
        path = Path(source.removeprefix("@")).resolve()
        return path.relative_to(ROOT).as_posix()

    bases = {name: relative(source) for name, source in registry["bases"].items()}
    wraps = {name: [relative(source) for source in sources]
             for name, sources in registry["wraps"].items()}
    return bases, wraps, set(registry["cpp"])


def build(tool):
    """Assemble the manifest text."""
    definitions = cpp_definitions()
    bases, wraps, runtime_cpp = lua_registrations(tool)
    table = re.sub(r"//[^\n]*", "", TABLE.read_text(encoding="utf-8"))
    calls = re.findall(r'RegisterSystemCodeHook\("([^"]+)",\s*(APIHooks::\w+::\w+)', table)
    if len(calls) != table.count("RegisterSystemCodeHook("):
        sys.exit("unparsed registration in " + TABLE.name)
    if {name for name, _ in calls} != runtime_cpp:
        sys.exit("C++ table does not match the engine registry")
    entries = {}
    for name, function in calls:
        if function not in definitions:
            sys.exit(f"no definition found for {function}")
        path, line, _ = definitions[function]
        body = full_body(function, definitions, set())
        reasons = [reason for reason, pattern in REASONS if re.search(pattern, body)]
        entries[name] = {"category": "wrap", "base": f"{path}:{line}",
                         "reason": reasons or ["not yet migrated"]}
    for name, path in bases.items():
        entries[name] = {"category": "edit", "base": path, "reason": ["Lua base"]}
    orphan_wraps = set(wraps) - set(entries)
    if orphan_wraps:
        sys.exit("wraps without registered bases: " + ", ".join(sorted(orphan_wraps)))
    lines = []
    for name in sorted(entries):
        dll, export = name.split("!", 1)
        entry = {"dll": dll, "export": export, **entries[name], "wraps": wraps.get(name, []),
                 "original_refused": False,
                 "classification": "verified" if name in VERIFIED else "heuristic"}
        lines.append("    " + json.dumps(entry, ensure_ascii=False))
    note = ("Generated by tools/gen_hook_manifest.py; do not edit. original() works from any wrap over a listed "
            "base and is refused only where no implementation lies below (inside an edit base itself). "
            "Debug CRT and forwarder aliases and kernel-driver callbacks are not listed.")
    return '{\n  "note": ' + json.dumps(note) + ',\n  "hooks": [\n' + ",\n".join(lines) + "\n  ]\n}\n"


def main():
    """Write the manifest, or verify it with --check."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail when the manifest is stale")
    parser.add_argument("--registry-tool", type=Path, default=ROOT / "build/tests/torito_dump_hook_registry",
                        help="path to the built engine registry dumper")
    arguments = parser.parse_args()
    target = ROOT / "hooks/manifest.json"
    text = build(arguments.registry_tool)
    if arguments.check:
        if not target.exists() or target.read_text(encoding="utf-8") != text:
            sys.exit("hooks/manifest.json is stale: run tools/gen_hook_manifest.py")
        return
    target.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
