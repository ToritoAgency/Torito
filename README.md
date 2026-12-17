<div align="center">

<br><br>

<img src=".github/assets/icon.svg" width="96" alt="">

<br><br>

<img src=".github/assets/title.svg" width="600" alt="Torito">
<br>
<img src=".github/assets/tagline.svg" width="700" alt="Windows binary emulation and instrumentation platform.">

<br><br>

<a href="https://github.com/ToritoAgency/Torito/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/ToritoAgency/Torito/release.yml?label=build&style=flat-square&labelColor=2b2f33" alt="Build"></a>
<img src="https://img.shields.io/badge/status-in_development-505760?style=flat-square&labelColor=2b2f33" alt="Status: in development">
<img src="https://img.shields.io/badge/C%2B%2B-20-505760?style=flat-square&labelColor=2b2f33" alt="C++20">
<img src="https://img.shields.io/badge/platform-linux_x86__64-505760?style=flat-square&labelColor=2b2f33" alt="Platform: Linux x86_64">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--2.0--only-505760?style=flat-square&labelColor=2b2f33" alt="License: GPL-2.0-only"></a>

[Documentation](https://toritoagency.github.io/ToritoDocs/)

<br>

</div>

Torito is a C++20 library (`libtorito.so`) that runs x86 and x86-64 Windows EXE and DLL binaries inside a Linux
process. It loads the image, runs it on [Unicorn](https://www.unicorn-engine.org/), and handles Windows API calls
directly without a Windows kernel or VM.

You write the program that drives it: load a binary, observe what it does, pause, read memory and registers, alter
API results, and resume.

> **Torito is not a sandbox.** A hostile binary could break out of it and reach your machine. Run untrusted
> files only inside an isolated guest.

## Overview

| | |
|---|---|
| Loader | PE32 and PE32+, imports, relocations, TLS callbacks, API sets, WOW64 |
| Process | Threads and a scheduler, virtual memory, heaps, SEH and VEH |
| System | Virtual file system and registry, confined to a folder you choose |
| Hooks | 1,226 Windows API entries, editable or wrappable in Lua |
| Inspection | Events, instruction traces, breakpoints, handles, memory maps and dumps |
| Snapshots | Capture the machine state and return to it |
| Drivers | WDM driver loading (experimental) |

## Example

```cpp
#include <torito/Torito.hpp>
#include <iostream>

int main() {
    torito::EngineConfig config;
    config.vfsRoot = "/path/to/vfs";   // guest C:\ is /path/to/vfs/C/

    torito::Engine engine(config);
    engine.SetEventCallback([](const ToritoEvent& event) {
        std::cout << event.description << "\n";
    });
    engine.LoadBinary(engine.DropFile("/path/to/sample.exe"));
    engine.Start(30);                  // seconds
}
```

`DropFile` copies a file from the host into the guest `%TEMP%` folder. Pass a second argument to place it elsewhere,
such as `"%USERPROFILE%\\Desktop"`.

## Hooks

Every Windows API call routes through a hook. 215 hooks are editable Lua files; the rest are implemented in C++ and
can be wrapped in Lua:

```lua
torito.wrap("kernel32!GetLastError", function(proc)
    local code = proc:original()
    -- look at it, change it, log it
    return code
end)
```

## Building

Debian or Ubuntu, with Capstone 5.0 and Unicorn 2.0 or newer:

```bash
sudo apt install build-essential cmake ninja-build pkg-config \
  libcapstone-dev libunicorn-dev nlohmann-json3-dev liblua5.4-dev

cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
cmake --install build --prefix /opt/torito
```

If CMake cannot find Lua or sol2 on your system, it downloads pinned sources automatically (pass
`-DTORITO_ALLOW_FETCHCONTENT=OFF` to disable this).

## Running examples

Configure the build with `-DTORITO_BUILD_EXAMPLES=ON`:

- `build/examples/minimal_runner` runs without Windows files.
- `build/examples/run_file <vfs-root> <host-exe> [--dir <guest-folder>] [-- args...]` runs your own binary.

Running real programs requires Windows DLLs from a copy you are licensed to use; Torito ships none. See
[Prepare the VFS](https://toritoagency.github.io/ToritoDocs/vfs/) for details.

## Limitations

Many hooks are simplified or stubs. Functions without a hook return 0 without running their DLL code, so programs
that depend on graphics, COM, or rarer APIs will need additional hooks written for them. Driver support covers only a
handful of kernel functions and has no tests.

## Security reports

Report vulnerabilities privately through **Security → Advisories → Report a vulnerability**. Include the version or
commit, the affected component, a harmless proof of concept, and what you expected to happen.

## License

Copyright (C) 2026 Christian Leone. Torito is free software under the GNU General Public License, version 2 only ([GPL-2.0-only](LICENSE)).

## Third party

| Component | Version | License |
|---|---|---|
| [Unicorn](https://github.com/unicorn-engine/unicorn) | 2.0 or newer | GPL-2.0 |
| [Capstone](https://github.com/capstone-engine/capstone) | 5.0 or newer | BSD-3-Clause |
| [Lua](https://www.lua.org/) | 5.4 | MIT, © Lua.org, PUC-Rio |
| [sol2](https://github.com/ThePhD/sol2) | 3.3 or newer | MIT |
| [nlohmann/json](https://github.com/nlohmann/json) | 3.9 or newer | MIT |
| [GoogleTest](https://github.com/google/googletest) | tests only | BSD-3-Clause |

The structure offsets in `data/kernel_offsets.json` come from the [Vergilius Project](https://www.vergiliusproject.com).

---

<div align="center">

[GPL-2.0-only](LICENSE) · [Contributing](CONTRIBUTING.md)

</div>
