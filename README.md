# `@awesome-os/cap-holo-compiler`

Self-contained, zero-npm-dependency Awesome-OS capability (`io.github.awesome-os.cap-holo-compiler`) extracted from `intersections/holo-compiler` (Gap #2 from `awesome-os#105`).

All modules use Node.js built-ins only and follow `erasableSyntaxOnly: true` for native Node 24+ TypeScript execution.

## SemVer-Triplet

- **Version**: `0.0.0-te2175b1c.b554130c.b7f46f92.0`
- **ABI**: `e2175b1c` (SHA-256 prefix of canonical manifest ABI contract)
- **Signature**: `b554130c` (SHA-256 prefix of `src/index.mts`)
- **Implementation**: `b7f46f92` (SHA-256 prefix of sorted `src/*.mts` sources)

## Included Modules

| Module | Purpose |
| --- | --- |
| `src/cas-v11-store.mts` | pnpm-v12-compatible content-addressed store (`v11/files/XX/<sha512>`), hardlink projection, SQLite WAL index with JSON-line fallback. |
| `src/lockfile.mts` | `holo-compiler-lockfile.json` (v3) generator, bottom-up topological walker, CAS verifier, hardlink hydrator, and sequential v0–v2 → v3 migrator. |
| `src/compile-exe.mts` | Single-executable **C11 launcher stub** packager (`ghost` and `standalone` modes) backed by `CasV11Store` and `zig cc` (`B8G_ABI_MAGIC_V3`, `B8GEXE01` 24-byte footer). |
| `src/daemon.mts` | Resident OS named-pipe / Unix-socket daemon (`startHoloDaemon`, `HoloDaemonClient`) and 64-byte-aligned `B8G_ARENA_V1` frame codec over `SharedArrayBuffer`. |
| `src/effect-system.mts` | Cross-language algebraic effect bitmask (`EffectBit`), 7-tuple `ExecutionContext` capability gating, annotation parser across C/Rust/Zig/WASI/TS, call-graph propagation, handler discharge, and `<E>` polymorphism. |
| `src/effect-types.mts` | Minimal standalone `ExecutionContext` / `ToolchainKind` types extracted so `effect-system.mts` has zero external package imports. |
| `src/sub-tu-splicer.mts` | Item-level source splitter across `cxx`, `rust`, `zig`, `wasi`, and `ts`, body-only vs signature invalidation, and `.b8p` disk CAS chunk splicing. |
| `src/stealify-ssa.mts` | Typed arithmetic AST parser, escape/SSA pass, and direct binary **WebAssembly arithmetic kernel** emitter persisted into `CasV11Store`. |
| `src/capability.mts` | Native capability factory (`createHoloCompilerCapability`) and manifest loader. |

## Honest Scope Limitations

- **`compile-exe.mts` is a C11 launcher stub packager, NOT a JS→native AOT compiler.** It compiles a small C11 stub using `zig cc` (`ghost` mode resolves the payload from `<casRoot>/v11/files/<XX>/<sha512>`; `standalone` mode appends the raw JS/TS payload bytes and a 24-byte `B8GEXE01` footer) and launches that payload through a Node runtime (`node` / `process.execPath`).
- **`stealify-ssa.mts` emits arithmetic WASM kernels, NOT a general-purpose JS/TS→WASM compiler.** It supports a typed arithmetic function subset (parameters, `const` local bindings, constant folding, binary/unary arithmetic, `f64`/`i32` WASM opcodes) suitable for numeric kernels.
- **`git-remote-repository.test.mts` is excluded** because it depends on a missing local mirror not present in this standalone capability package.
- **`compile-exe.test.mts` requires `zig cc`** on `PATH` (or `bin/zig.cmd` / `bin/zig`) to compile the C11 stub executable.

## Testing

```bash
npm test
```

Runs `node --test tests/*.test.mts` on Node 24+.
