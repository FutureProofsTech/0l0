# Ferrocene

Ferrocene is a paid, authenticated toolchain. Installation requires
`criticalup` and a customer token:

```text
criticalup auth set
cd formal/ferrocene
criticalup install
criticalup run --strict cargo test --locked
```

`criticalup.toml` pins `stable-26.08.0` (Rust 1.96–1.97 lineage). The
project remains on stable 1.99.0 for local/CI development until the
Ferrocene credential is available. `tools/ferrocene_v9.sh` reports
`BLOCKED` when `criticalup` is absent rather than pretending to qualify.
