# Cell BE PPU Microcode ROM Decoder

A zero-dependency Python 3 disassembler, structural auditor, and technical reference for the **Cell Broadband Engine (Cell BE) PPU (PowerPC64) horizontal microcode ROM** (`1,024 × 60`-bit control store, `0x1E00` bytes raw).

> **Scope & Clean-Room Policy:** This repository contains **only** the decoder script and technical documentation. No proprietary Sony/IBM mask-ROM dumps, SEM/die imagery, or bootrom/cryptographic material are included.

## Key Finding

This `0x1E00`-byte (`61,440`-bit) silicon ROM array is **confirmed to be the PPU's horizontal microcode control store**—not a system bootrom, not SPU code, and not a cryptographic engine (`lv0ldr`/`metldr` per-console crypto). It translates complex PowerPC64 macro-instructions (unaligned memory accesses, string/multiple loads and stores, sign-extensions, `mtcrf`, and `Rc=1`/`OE=1` ALU ops) into simpler internal PPU micro-ops.

## 1. Physical Array Geometry & Addressing

The physical ROM array is arranged as **256 rows × 240 columns** (`61,440` bits = `0x1E00` bytes):

* **4:1 Column Multiplexing:** Adjacent columns in the silicon array belong to four interleaved words. Reshaping `(256 rows, 240 cols)` as `(256 rows, 60 bits, 4 ways)` yields **1,024 × 60-bit microcode words**.
* **Guard Columns:** Physical layouts that include separator/guard columns (`256 × 248`) add 8 all-zero columns (at indices `0–1`, `122–125`, and `246–247`), splitting the array into two 120-column banks (`bits 0–29` and `bits 30–59`).
* **Logical Addressing Order:** Rows execute in reverse physical order:
  ```text
  logical_addr = (255 - file_row) * 4 + way    (0x000..0x3FF)
  ```
* **Occupancy:** `881` active words and `143` all-zero slots.
* **Routine Segmentation (Dynamically Computed):**
  * **104** static-EOM routines (`bit 41 = 1`)
  * **7** hardware-looped string/multiple routines (`LOOP_END`, terminated by hardware register/byte counters)
  * **2** non-EOM residual fragments (`FRAGMENT_END` at `0x2BF` and `0x3BC..0x3BE`)
* **Zero-Gap Audit (Dynamically Computed):** `43` total zero-word gaps — `34` after `EOM`, `7` after `LOOP`, `0` leading, and `2` unterminated (`0x2C0..0x2C1`, `0x3BF..0x3D7`) following the two residual fragments.

## 2. 60-Bit Microcode Word Anatomy

The 60-bit horizontal word combines a field-swizzled PowerPC64 micro-op template with internal register-mux, sequencer, loop-control, and execution-pipe fields:

| Bit Range | Width | Provenance | Function |
| :--- | :---: | :--- | :--- |
| **`0`** | 1 | Inferred | Special / internal micro-op flag (always `1` on `cmpi`, `rlwnm`, `stfd`, `int60*`, `fpd_xo64*`, and subset of `op 31`). |
| **`1..6`** | 6 | **Architectural** | PowerPC64 primary opcode (`OPCD`). |
| **`7..16`** | 10 | **Architectural** | 10-bit extended opcode (`XO`) on `op 31`/`19`/`63`, or MD/M-form `MB`/`ME`/`XO3`/`SH[5]`. |
| **`7..17`** | 11 | **Architectural** | Signed 11-bit immediate / displacement on `addi`, `lwz`, `stw`, `lbz`, `stb`, `lhz`. |
| **`18..23`** | 6 | Inferred | Three 2-bit scratch register IDs (`S0 | S1 | S2` for `t0..t3`); `bit 23` gates the 5th EA scratch register `t4`. |
| **`24..32`** | 9 | Inferred | Three 3-bit operand-source multiplexers (`T0 | T1 | T2`) steering PPC `RT/RS`, `RA`, and `RB/SH/D`. |
| **`33..36`** | 4 | Inferred | Sequencer & operand-routing flags (`b33`: macro-D/loop-step update; `b34`: scratch steering; `b35`: macro pass-through; `b36`: EA base-temp select). |
| **`37..40`** | 4 | Inferred | Hardware loop controller for `lmw`, `stmw`, `lswi`, `stswi`, `lswx`, and `stswx`. |
| **`41`** | 1 | Inferred | Static End-of-Microcode (`EOM`) flag. |
| **`42..46`** | 5 | **Architectural** / Inferred | PPC bits `11..15` (`RA` / `SH[0..4]` / `mtocrf` `FXM[0..3]`), raw 5-bit internal SPR index `ispr(N)`, and `t4` MSB extension (`b42`/`b43` when `b23=1`). |
| **`47..50`** | 4 | Inferred | Execution pipe / issue class tag (derived empirically per `(op, sub)`). |
| **`51..53, 55..59`** | 8 | Architectural / Unused | Strictly `0` across all 1,024 words. |
| **`54`** | 1 | Inferred | Mirror / parity copy of `bit 50` (matches on `1,022 / 1,024` words). |

## 3. Provenance & Methodological Boundaries

`export_ppu_microcode_v9.py` computes all routine summaries and anomaly flags dynamically from the input bit-grid (with zero hand-curated address lists) and separates verified ISA encodings from reverse-engineered labels:

* **Directly Architectural (PowerPC64 ISA):** Primary opcodes (`bits 1..6`), extended opcodes (`bits 7..16`), shift/mask fields, signed 11-bit displacements, and the `mtocrf` walking `FXM` mask (`0x80 → 0x01` at `0x311..0x318`).
* **Reverse-Engineered / Inferred:**
  * Column short names (`pay`, `mux`, `c`, `ra`, `p`, `LOOP`, `EOM`).
  * Internal SPR indices written as `ispr(N)` — the raw 5-bit index in `bits 42..46`, **not** an architected PowerPC SPR number.
  * Symbolic mux operand names (`t0..t4`, `spr_tmp`, `loop_wreg`, `loop_breg`, `str_src`, `str_acc`, `str_dst`).
  * Non-ISA / PPU-internal operations (marked with `*`): `sradi_noca*` (`op31/xo=831`), `int60*` (`op60`), `lfsx*` (`b0=1 op31/xo=535`), `fpd_xo64*` (`op63/xo=64`), and `ctrl*` (`op0`).
  * Routine headers (prefixed `[auto-inferred]`): deduced dynamically from decoded micro-ops. Exact macro-opcode → ROM entry-address bindings reside in the PPU's external decode PLA, and live PPE silicon semantics cannot be verified from the ROM bits alone.

## 4. Cracked Macro-Instruction Families

| Category | Auto-Inferred Macro-Instructions / Behavior |
| :--- | :--- |
| **Unaligned Integer Loads/Stores (BE)** | `lhz`/`lhzu`/`lhzx`/`lhzux`, `lha`/`lhau`/`lhax`/`lhaux`, `lwz`/`lwzu`/`lwzx`/`lwzux`, `lwa`/`lwax`/`lwaux`, `ld`/`ldu`/`ldx`/`ldux`, `sth`/`sthu`/`sthx`/`sthux`, `stw`/`stwu`/`stwx`/`stwux`, `std`/`stdu`/`stdx`/`stdux` |
| **Aligned Sign-Extending Loads** | `lwa`/`lwax`/`lwaux` (`lwz + extsw`), `lha`/`lhau`/`lhax`/`lhaux` (`lhz + extsh`) |
| **Byte-Reversed (LE) Accesses** | `lhbrx`, `lwbrx`, `sthbrx`, `stwbrx`, plus byte-reversed 8-byte load/store (`X`-form, `8× lbz` / `8× stb`) |
| **Unaligned Floating-Point** | `lfd`/`lfdu`/`lfdx`/`lfdux` (`2× lwz` → `lfsx*`), `stfd`/`stfdu`/`stfdx`/`stfdux` (`stfd` + `int60*`), 2-cycle FP control (`op63/xo=64`, cf. `mcrfs`) |
| **Hardware-Looped String & Multiple** | `lmw`, `stmw`, `lswi`, `stswi`, `lswx`, `stswx` |
| **Sign-Extend, Rotate & `Rc=1`/`OE=1`** | `extsb[.]`, `extsh[.]`, `extsw[.]`, `andi.`, `andis.`, `rlwimi.`, `rlwinm.`, `rlwnm[.]`, `rld*.`, `srawi[.]`, `sradi[.]`, generic `op31` `Rc=1`/`OE=1` |
| **System, CR & Sync** | `mtcrf` (`8× mtocrf`), context-sync wrapper (`sync + <macro_op31> + sync + isync`), `ispr(17)` bit-toggle (`PPC MSB-0: set b6, clear b6/b14`) + `isync`, internal `ispr(21/22/23)` sequences |

## 5. Tiered Readout Audit & Detector Coverage

The disassembler **never alters raw ROM bits**. Instead, it runs a three-tier algorithmic audit and reports exact detector coverage and deduplicated `(word, bit)` sites:

* **Detector Coverage (on reference readout):** `sibling-consensus = 441/881 (50.1%)`, `pipe-op-majority = 809/881 (91.8%)`. Zero flags outside the flagged span means no detector fired there—not that uncovered unique routines (such as `mtcrf`, `ispr(17)` toggle, sync wrapper, or FP control) are proven error-free.
* **Tier 1 — Bit Self-Consistency (`2` flags):**
  * `TIED_ZERO_NONZERO` (`0`): non-zero values in unused bits `51..53, 55..59`.
  * `MIRROR_MISMATCH` (`2` at `0x031`, `0x03A`): `bit 50 != bit 54`.
* **Tier 2 — Empirical / Heuristic Outliers (`21` raw flags across `15` words):**
  * `PIPE_OP_OUTLIER` (`10`): empirical per-`(op, sub)` pipe majority (`>= 5` instances, `>= 80%` share; no hardcoded pipe whitelist).
  * `SIBLING_OUTLIER` (`7`): maximal opcode-aligned sibling consensus including pipe and mirror bits (`4`-word window, `>= 2` peers, `<= 0.34` diff ratio).
  * `STRUCT_ANOMALY` (`4`): three heuristic field invariants (`ldst_T2=100_b33=0`, `or_dest=0`, `rld_T2=110_outside_loop`) partly motivated by inspecting the reference map.
* **Deduplicated Sites:** `18` distinct `(word, bit)` positions across `16` words (`0→1: 18`, `1→0: 0`; `pipe + sibling`: `17` raw flags → `14` distinct sites), all clustered in `0x010..0x072` (rows `f227..f251`). Until a second SEM readout is verified via `--diff`, the dropout explanation remains a hypothesis.
* **Tier 3 — Dataflow Context Notes (`11` total, hidden by default):**
  * `UNINIT_T4_NOTE`: `6` reads of `t4` in flagged routines (which may be downstream of Tier-1/2 flags such as `0x02A`) and `5` in unflagged routines (consistent with frontend-preloaded `t4` or dead prefix words).

## 6. Usage

Requires **Python 3** only (zero third-party dependencies). The baseline JSON file is optional; the script runs standalone without one.

```bash
# Basic disassembly (reads map.txt, writes ppu_microcode_disasm_v9.txt)
python3 export_ppu_microcode_v9.py [input_map.txt] [output_disasm.txt]

# Include Tier-3 uninitialized-t4 context notes in the output
python3 export_ppu_microcode_v9.py map.txt ppu_microcode_disasm_v9.txt --dataflow-notes

# Compare against a second SEM readout: scores predictions by detector class AND audits the re-read
python3 export_ppu_microcode_v9.py map.txt ppu_microcode_disasm_v9.txt --diff=map_reread.txt

# Export a schema_version=2 verification baseline JSON (keep local / out of clean-room repos)
python3 export_ppu_microcode_v9.py map.txt ppu_microcode_disasm_v9.txt --write-baseline=map_baseline.json

# Strict CI gating against a v2 baseline (defaults to --fail-on=tier2; exits 2 on new flags or bit changes)
python3 export_ppu_microcode_v9.py map.txt ppu_microcode_disasm_v9.txt --strict --baseline=map_baseline.json
```

### CLI Options

* `--strict` — Exit with code `2` if any unbaselined gating check fails.
* `--fail-on=tier1|tier2|all` — Severity threshold for `--strict` (default: `tier2`).
* `--baseline=<file.json>` — Strictly validated `schema_version: 2` baseline JSON. Matches on exact 60-bit word strings and stable canonical `flag_keys` (immune to unrelated denominator or peer-list shifts), reports resolved or modified baselined words explicitly, and warns on entries still marked `unverified_known_issue`.
* `--write-baseline=<file.json>` — Generates a `schema_version: 2` baseline JSON from the current readout.
* `--allow-words=0x031,0x03A` — Lightweight CLI allowlist for specific word addresses.
* `--allow-gaps=0x2C0..0x2C1,0x3BF..0x3D7` — Lightweight CLI allowlist for known unterminated gaps.
* `--dataflow-notes` — Prints Tier-3 `UNINIT_T4_NOTE` annotations inline.
* `--diff=<reread_map.txt>` — Diffs two readouts bit-by-bit, scores predictions broken down by detector class, and runs the full audit on the re-read to report resolved, remaining, and newly introduced flags.