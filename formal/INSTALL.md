# Formal/tooling installation record

Host: Fedora 44 x86_64, 2026-12-04. Installed locally:

| Tool | Version / location |
|---|---|
| Kani | 0.68.0, CBMC 6.11.0 (`cargo kani`) |
| cargo-mutants | 27.1.0 |
| cargo-fuzz | 0.13.2 |
| cargo-tarpaulin | 0.37.6 |
| cargo-show-asm | 0.2.65 (`cargo asm`) |
| Frama-C / AORAI | 33.0 (Arsenic) |
| Creusot | 0.15.0-dev, Why3 1.8.2 |
| Z3 | 4.16.0 |
| Sage | 10.10 (conda-forge, `/home/workstation/miniforge3/envs/sage`) |

## Commands used

```text
# Sage via conda-forge
curl -L -o miniforge.sh \
  https://github.com/conda-forge/miniforge/releases/latest/download/Miniforge3-Linux-x86_64.sh
bash miniforge.sh -b -p /home/workstation/miniforge3
/home/workstation/miniforge3/bin/conda create -y -n sage -c conda-forge sage gap
```

A `/usr/bin/sage` wrapper prepends the conda environment `bin` directory
so Sage's `gap` subprocess is found.
