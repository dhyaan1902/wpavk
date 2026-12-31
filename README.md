# wpavk

A small, self-contained **Vulkan GPU WPA2-PSK (HC22000)** cracker built for learning low-level GPU compute and squeezing maximum speed out of older integrated GPUs like the **Intel HD Graphics 4000 (Ivy Bridge GT2, `hasvk`)** — where modern OpenCL (`intel-compute-runtime` / `rusticl`) isn't available.

- Zero runtime dependencies beyond `libvulkan` (`pbkdf2.spv` is embedded directly into the binary).
- Supports **HC22000 EAPOL (`WPA*02`)** and **PMKID (`WPA*01`)**.
- Supports **wordlist** (`-w` / stdin `-`), **mask** (`-m` with `?l ?u ?d ?s ?a ?b ??`), and **benchmark** (`-b`) modes.
- Optimized for Gen7 (`INTEL_DEBUG=cs`: `SIMD16`, `5,586` instructions, `0:0 spills:fills`, ~**3.05 kH/s** on HD 4000).

## Benchmarks (ThinkPad/Latitude i5-3320M + Intel HD 4000)

| Tool | Device | Speed |
|---|---|---|
| `hashcat -m 22000` (PoCL) | i5-3320M CPU | 1,844 H/s |
| `wpa-cracker` (4-way SSE2) | i5-3320M CPU | 1,895–2,574 H/s |
| **`wpavk` (Vulkan SIMD16)** | **Intel HD 4000** | **3,053 H/s (3.05 kH/s)** |

## Build & Install (Arch Linux)

Dependencies:
```bash
sudo pacman -S vulkan-icd-loader vulkan-headers vulkan-intel shaderc gcc vim
```

Build and install to `~/.local/bin/wpavk` (or `sudo make PREFIX=/usr/local install`):
```bash
make
make install
```

## Usage

```bash
# Benchmark (default 10s)
wpavk handshake.hc22000 --benchmark 10

# Mask attack (like hashcat)
wpavk handshake.hc22000 -m 'air@?d?d?d?d'

# Dictionary attack (or pipe from stdin with -)
wpavk handshake.hc22000 -w rockyou.txt
cat words.txt | wpavk handshake.hc22000 -w -

# Tune GPU batch size
wpavk handshake.hc22000 -m '?d?d?d?d?d?d?d?d' -B 16384
```

### Mask tokens
- `?l` lowercase `a-z`
- `?u` uppercase `A-Z`
- `?d` digits `0-9`
- `?s` printable symbols (incl. space)
- `?a` all printable ASCII (`0x20..0x7e`)
- `?b` all bytes (`0x00..0xff`)
- `??` literal `?`

## Key Shader Optimizations (`pbkdf2.comp`)
- **One PBKDF2 block per GPU invocation** (`even gid -> INT(1)`, `odd gid -> INT(2)`), halving live registers to unlock `SIMD16` on Ivy Bridge with `0:0 spills:fills`.
- **Pre-built salt blocks** (`s1`, `s2`) passed in push constants from the host.
- **Zero-word skipping** in rounds `6..15` and schedule expansion `16..31` for 20-byte HMAC blocks.
- **16-word circular schedule buffer** and 5-round register rotation.
- **Persistently mapped host-coherent SSBOs** (no map/unmap per batch).
