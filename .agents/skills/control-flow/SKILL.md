---
name: control-flow
description: "Use when writing or editing nested `if` / `if let` blocks in this project. Forbids collapsing nested conditions into a single `&&` chain."
---

# Control Flow

Do not collapse nested `if` / `if let` blocks into a single condition joined by `&&`.

```rust
// Good
if let Some(extra) = class {
    if !extra.is_empty() {
        classes.push(extra);
    }
}

// Bad
if let Some(extra) = class && !extra.is_empty() {
    classes.push(extra);
}
```

Why:

- When the inner block has an `else`, merging conditions silently changes behaviour: the `else` starts running whenever the outer condition is false.
- Merging `if let` + `if` produces a let-chain, which changes binding scope and is newer syntax than the surrounding code.
- Keeping the blocks nested leaves each condition independently readable and produces smaller, reviewable diffs.

Keep the nesting. Do not "fix" a `clippy::collapsible_if` suggestion by merging the conditions; leave the lint alone or allow it explicitly.

## Clippy

Always check edited code with clippy before reporting a step as complete:

```sh
cargo clippy -p <crate> --all-targets -- -D warnings
```

The workspace allows `clippy::collapsible_if` in `[workspace.lints.clippy]`, so
intentionally nested blocks do not need per-function `#[allow]` attributes.
Do not merge the conditions to satisfy clippy.
