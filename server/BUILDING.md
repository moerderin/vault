# Building Shelf

Shelf is a normal Rust crate. No special toolchain, system libraries or build scripts are needed.

1. Install Rust with [rustup](https://rustup.rs/) (a recent stable toolchain).
2. From this `server/` directory:

```bash
cargo build --release   # binary at target/release/shelf
cargo test              # runs the unit and integration tests
```

Dependencies are pinned by `Cargo.lock`. The tests start in-process servers on loopback ports and
use temporary directories; they need no network access.
