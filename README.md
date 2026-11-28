# Clang & Ninja Trace Viewer for VS Code

Inspect Clang `-ftime-trace` profiles, `compile_commands.json` databases and `.ninja_log` build timing logs locally with zero network calls. Runs 100% offline in Cursor, Windsurf, VSCodium, Trae, and VS Code.

Clang `-ftime-trace`, CMake `CMAKE_EXPORT_COMPILE_COMMANDS` and Ninja build logs capture why C and C++ builds take minutes instead of seconds, which headers or templates dominate frontend parse time, and what flags each translation unit compiles with. This extension parses all three formats statically in plain JavaScript without launching a browser trace viewer or uploading proprietary source paths to a remote service.

![Clang & Ninja Trace Viewer showing slow template instantiations, heavy headers, build metrics and findings](https://github.com/theluckystrike/zovo-clang-ninja-trace-viewer/raw/HEAD/images/screenshot.png)

## What it opens

- Clang compiler time-trace profiles (`*.ftime-trace.json`, `*.time-trace.json`).
- CMake, Meson and Bazel compilation databases (`compile_commands.json`, `*.compile_commands.json`).
- Ninja build timing logs (`.ninja_log`, `*.ninja_log`).

## The free part

- Summary bar shows build dialect, total duration, hot compiler phases or targets, build counters and findings.
- Main table lists every parsed trace event, translation unit or Ninja target with duration, share and risk status.
- Hot Targets & Phases view isolates slow template instantiations, heavy header includes and critical-path Ninja targets.
- Build Metadata view shows phase totals, parallelism estimates, compiler command counts and flag summaries.
- Findings view flags slow template instantiations, heavy header parses, slow Ninja targets, unsafe hardening flags (`-fno-stack-protector`, `-D_FORTIFY_SOURCE=0`, `-z execstack`), local workstation paths and embedded tokens in `-D` macros.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown build performance and flag audit for one trace file or a folder, compare two `-ftime-trace`, `compile_commands.json` or `.ninja_log` captures in Markdown to spot regressions, or export Markdown and CSV target and finding inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Raw `-ftime-trace` JSON files contain thousands of microsecond event records, and `.ninja_log` files are dense tab-separated tables of millisecond timestamps and command hashes. Opening them in a local table viewer surfaces slow headers, template spikes and insecure compiler flags immediately without leaving your editor.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-clang-ninja-trace-viewer/](https://vscode.zovo.one/extensions/zovo-clang-ninja-trace-viewer/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [CMake & Meson Build Viewer](https://open-vsx.org/extension/zovo/zovo-cmake-meson-build-viewer)
- [Clangd & C++ Config Viewer](https://open-vsx.org/extension/zovo/zovo-clangd-cpp-config-viewer)
- [Perf & Valgrind Trace Viewer](https://open-vsx.org/extension/zovo/zovo-perf-valgrind-viewer)
