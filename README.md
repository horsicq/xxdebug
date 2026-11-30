# xxdebug

A C11 debugger library with one API for native and emulated targets.
It supports native debugging on Windows, Linux, and Apple Silicon macOS,
and emulated debugging through xxemul.

See the [build instructions](docs/BUILD.md), [public API](include/xxdebug/xxdebug.h),
and [debugging guide](docs/USAGE.md). CMake users link `xxdebug::xxdebug`.
