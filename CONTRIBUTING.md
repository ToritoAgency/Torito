# Contributing to Torito

This guide covers development setup, repository layout, coding style, testing, and pull request requirements.

## 1. Development setup

Requirements are listed in the [documentation](https://toritoagency.github.io/ToritoDocs/). On Debian or Ubuntu:

```bash
sudo apt install build-essential cmake ninja-build pkg-config \
  libcapstone-dev libunicorn-dev nlohmann-json3-dev liblua5.4-dev libgtest-dev
```

Configure a development build with tests, warnings, and optional sanitizers:

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug -DTORITO_BUILD_TESTS=ON
cmake --build build --parallel
```

### Offline builds

If Lua 5.4 or sol2 are not installed system-wide, install them or point CMake at pre-downloaded sources so no network access is required:

```bash
cmake -S . -B build -G Ninja \
  -DTORITO_ALLOW_FETCHCONTENT=OFF \
  -DFETCHCONTENT_SOURCE_DIR_LUA=/path/to/lua-5.4.6 \
  -DFETCHCONTENT_SOURCE_DIR_SOL2=/path/to/sol2-3.5.0
```

### CMake options

| Option | Default | Purpose |
|---|---|---|
| `TORITO_BUILD_TESTS` | `OFF` | GoogleTest unit / integration / regression suites |
| `TORITO_BUILD_EXAMPLES` | `OFF` | SDK examples |
| `TORITO_ENABLE_ASAN` / `TORITO_ENABLE_UBSAN` | `OFF` | Sanitizer builds |
| `TORITO_ALLOW_FETCHCONTENT` | `ON` | Allow pinned network fetch of missing Lua/sol2 |

---

## 2. Repository layout

| Path | Purpose |
|---|---|
| `include/torito/` | **Public SDK headers only** (no Unicorn/Capstone/Lua/sol2/nlohmann includes) |
| `src/include/torito/` | Private implementation headers (never installed) |
| `src/` | Engine implementation (`Core`, `Emulation`, `Format`, `Hooks`, `Memory`, `System`) |
| `tests/` | `unit/` (internal), `integration/` and `regression/` (public SDK only), `fixtures/` |
| `examples/` | SDK examples |

See the [documentation](https://toritoagency.github.io/ToritoDocs/) for an architecture overview.

---

## 3. Coding style

- Use C++20 with 4-space indentation and a 120-column line limit. Formatting is defined in [`.clang-format`](.clang-format) and static analysis in [`.clang-tidy`](.clang-tidy).
- Format only the lines you change (for example, with `git clang-format`); do not mass-reformat files in feature PRs.
- Keep public headers free of third-party types. Expose new functionality through `torito::Engine` or `EngineConfig` and document it with Doxygen comments.
- Replace magic numbers with named `constexpr` constants, and keep log levels consistent with `LogLevel`.
- Ensure new code compiles without warnings under `-Wall -Wextra -Wformat=2`.
- Preserve numeric ordinals of `ToritoEventType`, `ToritoEventCategory`, and `ExecPhase` (append only; never renumber).

---

## 4. Testing

Run the full suite before opening a PR:

```bash
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

### Sanitizers

```bash
cmake -S . -B build-asan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DTORITO_BUILD_TESTS=ON -DTORITO_ENABLE_ASAN=ON -DTORITO_ENABLE_UBSAN=ON
cmake --build build-asan -j 4          # sanitizer builds are memory hungry; limit parallelism
ASAN_OPTIONS=detect_leaks=0 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  ctest --test-dir build-asan --output-on-failure
```

### Adding tests

- Bug fixes require a regression test in `tests/regression/` that fails before the fix.
- Public-API behavior belongs in `tests/integration/` or `tests/regression/` and may include only `<torito/*.hpp>` and GoogleTest.
- Tests for internal components (`PEFile`, allocators, VFS, registry) go in `tests/unit/`.
- Synthesize guest binaries with `tests/fixtures/PeFixtureBuilder.hpp` rather than committing binary blobs or requiring a cross-compiler.

---

## 5. Pull request expectations

1. Keep each PR focused on one change, with a clear description of the problem and behavior change.
2. Ensure all CI jobs pass (build and test, ASan+UBSan).
3. Add or update tests.
4. Avoid unrelated formatting changes, new warnings, or unpinned network dependencies.
5. Justify any added dependency, check its license, pin its version, and verify its hash.
6. Label stubbed or unsupported behavior as such rather than implying it is complete.

By contributing, you agree that your contributions are licensed under the project license (see [LICENSE](LICENSE)).
