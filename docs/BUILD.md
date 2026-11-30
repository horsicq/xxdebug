# Building xxdebug

Requires CMake 3.20+, a C11 compiler and sibling `xxemul`, `cdisasm`,
`xxfclib` and `xxbyte` source trees.

Run from the `xxdebug` source directory:

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release --parallel
```

`XXDEBUG_WITH_NATIVE` and `XXDEBUG_WITH_EMUL` select the backends.
`XXDEBUG_BUILD_TOOLS` controls the `xxdebug` console program.

```sh
ctest --test-dir build -C Release --output-on-failure
```

See [README](../README.md) for the API and usage.
