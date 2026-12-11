---
name: rust-module-layout
description: "Use when creating, moving, renaming, or refactoring Rust modules in this project. Enforces the modern `foo.rs` + `foo/` directory layout and forbids the legacy `mod.rs` layout."
---

# Rust Module Layout

Always use the modern module layout (`foo.rs` + `foo/` directory) instead of the legacy `mod.rs` layout. Never create or add code to `mod.rs` files.

```
# Prefer
src/
  foo.rs        // declares `mod bar;` for src/foo/bar.rs
  foo/
    bar.rs

# Avoid
src/
  foo/
    mod.rs      // legacy layout
    bar.rs
```

* A module `foo` lives in `src/foo.rs`, and its submodules live in `src/foo/`.
* When refactoring an existing `mod.rs` into `foo.rs`, keep the file's contents unchanged and only move it up one directory level.
* Declare submodules from the parent file (`src/foo.rs`), not from a `mod.rs`.
