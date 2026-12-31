# wpavk

A small, self-contained **Vulkan GPU WPA2-PSK (HC22000)** cracker with a **hashcat-style CLI**, built for learning low-level GPU compute and squeezing maximum speed out of older integrated GPUs like the **Intel HD Graphics 4000 (Ivy Bridge GT2, `hasvk`)** — where modern OpenCL (`intel-compute-runtime` / `rusticl`) isn't available.

- Zero runtime dependencies beyond `libvulkan` (`pbkdf2.spv` is embedded directly into the binary).
- Supports **HC22000 EAPOL (`WPA*02`)** and **PMKID (`WPA*01`)**.
- Supports **wordlists** (`-w` / stdin `-`), **masks** (`-m`), **`.hcmask` queue files** (including CSV custom charsets), and **custom charsets** (`-1`..`-4`).
- **Hashcat-style status & controls**: quiet by default, press **`s`** (or `Enter`) for full status + ETA, **`p`** to pause/resume, **`q`** (or `Ctrl+C`) to quit cleanly and save a restore checkpoint.
- **Sessions / resume** (`--session <NAME>`, `--restore`), **potfile** (`~/.local/share/wpavk/wpavk.potfile`, `--show`, `--potfile-disable`), **`--skip`**, **`--limit`**, **`--outfile`**, **`--status` / `--status-timer`**.
- Tuned for Gen7 (`INTEL_DEBUG=cs`: `SIMD16`, `5,586` instructions, `0:0 spills:fills`, ~**3.05 kH/s** on HD 4000).

## Benchmarks (i5-3320M + Intel HD 4000)

| Tool | Device | Speed |
|---|---|---|
| `hashcat -m 22000` (PoCL) | i5-3320M CPU | 1,844 H/s |
| `wpa-cracker` (4-way SSE2) | i5-3320M CPU | 1,895–2,574 H/s |
| **`wpavk` (Vulkan SIMD16)** | **Intel HD 4000** | **3,002–3,053 H/s (3.0 kH/s)** |

## Build & Install (Arch Linux)

```bash
sudo pacman -S vulkan-icd-loader vulkan-headers vulkan-intel shaderc gcc vim
make
make install   # installs to ~/.local/bin/wpavk
```

## Usage

```bash
# Mask attack (quiet; press 's' for status + ETA, 'p' pause, 'q' quit & save)
wpavk handshake.hc22000 -m '?d?d?d?d?d?d?d?d'

# Auto-print status every 10s
wpavk handshake.hc22000 -m '?d?d?d?d?d?d?d?d' --status --status-timer 10

# Custom charsets (-1..-4)
wpavk handshake.hc22000 -1 ?l?d -m 'wifi?1?1?1?1'

# .hcmask queue file (plain masks or CSV cs1,cs2,cs3,cs4,mask)
wpavk handshake.hc22000 -m masks.hcmask

# Resume a stopped session
wpavk --restore --session wpavk

# Dictionary attack (or pipe from stdin with -)
wpavk handshake.hc22000 -w rockyou.txt
cat words.txt | wpavk handshake.hc22000 -w -

# Show already-cracked hash from potfile
wpavk handshake.hc22000 --show

# Benchmark
wpavk handshake.hc22000 --benchmark 10
```

### Mask tokens
`?l` (`a-z`) · `?u` (`A-Z`) · `?d` (`0-9`) · `?s` (symbols + space) · `?a` (printable ASCII) · `?b` (`0x00..0xff`) · `??` (literal `?`) · `?1`..`?4` (custom charsets)

## Key Shader Optimizations (`pbkdf2.comp`)
- **One PBKDF2 block per GPU invocation** (`even gid -> INT(1)`, `odd gid -> INT(2)`), halving live registers to unlock `SIMD16` on Ivy Bridge with `0:0 spills:fills`.
- **Pre-built salt blocks** (`s1`, `s2`) passed in push constants from the host.
- **Zero-word skipping** in rounds `6..15` and schedule expansion `16..31` for 20-byte HMAC blocks.
- **16-word circular schedule buffer** and 5-round register rotation.
- **Persistently mapped host-coherent SSBOs** (no map/unmap per batch).
