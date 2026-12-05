# Cell BE PPU Microcode ROM Decoder

A zero-dependency Python 3 disassembler and technical documentation for the **Cell Broadband Engine (Cell BE) PPU (PowerPC64) horizontal microcode ROM** (`1,024 × 60`-bit control store, `0x1E00` bytes raw).

> **Note on Scope & Legal Clean-Room Policy:** This repository contains **only** the decoder script and technical documentation. No proprietary Sony/IBM mask-ROM dumps, die imagery, or bootrom/cryptographic material are included.

---

## Key Finding

This `0x1E00`-byte (`61,440`-bit) silicon ROM array is **confirmed to be the PPU's horizontal microcode control store**—not a system bootrom, not SPU code, and not a cryptographic engine (`lv0ldr`/`metldr` per-console crypto). It translates complex PowerPC64 macro-instructions (unaligned memory accesses, string/multiple loads and stores, sign-extensions, `mtcrf`, and `Rc=1`/`OE=1` ALU ops) into simpler internal PPU micro-ops.

---

## 1. Physical Array Geometry & Addressing

The physical ROM array is arranged as **256 rows × 240 columns** (`61,440` bits = `0x1E00` bytes):

- **4:1 Column Multiplexing:** Adjacent columns in the silicon array belong to four interleaved words. Reshaping `(256 rows, 240 cols)` as `(256 rows, 60 bits, 4 ways)` yields **1,024 × 60-bit microcode words**.
- **Guard Columns:** Physical layouts that include separator/guard columns (`256 × 248`) add 8 all-zero columns (at indices `0–1`, `122–125`, and `246–247`), splitting the array into two 120-column banks (`bits 0–29` and `bits 30–59`).
- **Logical Addressing Order:** Rows execute in reverse physical order:
  ```text
  logical_addr = (255 - file_row) * 4 + way    (0x000..0x3FF)
  ```
- **Occupancy:** `881` active words and `143` all-zero slots across `43` gaps (`0` mid-routine gaps).
- **Routine Segmentation:**
  - **104** static-EOM routines (`bit 41 = 1`)
  - **7** hardware-looped string/multiple routines (`LOOP_END`, terminated by hardware register/byte counters)
  - **2** unreachable overwrite/patch residual fragments (`FRAGMENT_END` at `0x2BF` and `0x3BC..0x3BE`)

---

## 2. 60-Bit Microcode Word Anatomy

The 60-bit horizontal word combines a field-swizzled PowerPC64 micro-op template with internal register-mux, sequencer, loop-control, and execution-pipe fields:

| Bit Range | Width | Provenance | Function |
|---|---:|---|---|
| **`0`** | 1 | Inferred | Special / internal micro-op flag (always `1` on `cmpi`, `rlwnm`, `stfd`, `int60*`, `fpd_xo64*`, and subset of `op 31`). |
| **`1..6`** | 6 | **Architectural** | PowerPC64 primary opcode (`OPCD`). |
| **`7..16`** | 10 | **Architectural** | 10-bit extended opcode (`XO`) on `op 31`/`19`/`63`, or MD/M-form `MB`/`ME`/`XO3`/`SH[5]`. |
| **`7..17`** | 11 | **Architectural** | Signed 11-bit immediate / displacement on `addi`, `lwz`, `stw`, `lbz`, `stb`, `lhz`. |
| **`18..23`** | 6 | Inferred | Three 2-bit scratch register IDs (`S0 \| S1 \| S2` for `t0..t3`); `bit 23` gates the 5th EA scratch register `t4`. |
| **`24..32`** | 9 | Inferred | Three 3-bit operand-source multiplexers (`T0 \| T1 \| T2`) steering PPC `RT/RS`, `RA`, and `RB/SH/D`. |
| **`33..36`** | 4 | Inferred | Sequencer & operand-routing flags (`b33`: macro-D/loop-step update; `b34`: scratch steering; `b35`: macro pass-through; `b36`: EA base-temp select). |
| **`37..40`** | 4 | Inferred | Hardware loop controller for `lmw`, `stmw`, `lswi`, `stswi`, `lswx`, and `stswx`. |
| **`41`** | 1 | Inferred | Static End-of-Microcode (`EOM`) flag. |
| **`42..46`** | 5 | **Architectural** / Inferred | PPC bits `11..15` (`RA` / `SH[0..4]` / `SPR` / `mtocrf` `FXM[0..3]`), and `t4` MSB extension (`b42`/`b43` when `b23=1`). |
| **`47..50`** | 4 | Inferred | Execution pipe / issue class tag (`1010`=LSU, `1100`=ADD, `1111`=FXU, `0111`=INS, `0010`=SPR/CTL, `0000`=CMP/SYNC). |
| **`51..53, 55..59`** | 8 | Architectural / Unused | Strictly `0` across all 1,024 words. |
| **`54`** | 1 | Inferred | Mirror / parity copy of `bit 50` (matches on `1,022 / 1,024` words). |

---

## 3. Provenance: Architectural vs. Inferred

To avoid overstating what can be proven from raw ROM bits alone, the disassembler (`export_ppu_microcode_v4.py`) explicitly separates verified ISA encodings from reverse-engineered labels:

- **Directly Architectural (PowerPC64 ISA):** Primary opcodes (`bits 1..6`), extended opcodes (`bits 7..16`), shift/mask fields, signed 11-bit displacements, and the `mtocrf` walking `FXM` mask (`0x80 → 0x01` at `0x311..0x318`).
- **Reverse-Engineered / Inferred:**
  - Column short names (`pay`, `mux`, `c`, `ra`, `p`, `LOOP`, `EOM`).
  - Symbolic mux operand names (`t0..t4`, `spr_tmp`, `loop_wreg`, `loop_breg`, `str_src`, `str_acc`, `str_dst`).
  - Non-ISA / PPU-internal operations (marked with `*` in the output): `sradi_noca*` (`op31/xo=831`), `int60*` (`op60`), `lfsx*` (`b0=1 op31/xo=535`), `fpd_xo64*` (`op63/xo=64`), and `ctrl*` (`op0`).
  - Routine titles (prefixed `[inferred]`): deduced from micro-op behavior. Exact macro-opcode → ROM entry-address bindings reside in the PPU's decode PLA, which is not stored in this ROM.

---

## 4. Cracked Macro-Instruction Families

| Category | Inferred Macro-Instructions |
|---|---|
| **Unaligned Integer Loads/Stores (BE)** | `lhz`/`lhzu`/`lhzx`/`lhzux`, `lha`/`lhau`/`lhax`/`lhaux`, `lwz`/`lwzu`/`lwzx`/`lwzux`, `lwa`/`lwax`/`lwaux`, `ld`/`ldu`/`ldx`/`ldux`, `sth`/`sthu`/`sthx`/`sthux`, `stw`/`stwu`/`stwx`/`stwux`, `std`/`stdu`/`stdx`/`stdux` |
| **Aligned Sign-Extending Loads** | `lwa`/`lwax`/`lwaux` (`lwz + extsw`), `lha`/`lhau`/`lhax`/`lhaux` (`lhz + extsh`) |
| **Unaligned Byte-Reversed (LE)** | `lhbrx`, `lwbrx`, `sthbrx`, `stwbrx`, `ldbrx`, `stdbrx` |
| **Unaligned Floating-Point** | `lfd`/`lfdu`/`lfdx`/`lfdux` (2× `lwz` → `lfsx*`), `stfd`/`stfdu`/`stfdx`/`stfdux` (`stfd` + `int60*`), `mcrfs` (`fpd_xo64*`) |
| **Hardware-Looped String & Multiple** | `lmw`, `stmw`, `lswi`, `stswi`, `lswx`, `stswx` |
| **Sign-Extend, Rotate & `Rc=1`/`OE=1`** | `extsb[.]`, `extsh[.]`, `extsw[.]`, `andi.`, `andis.`, `rlwimi.`, `rlwinm.`, `rlwnm[.]`, `rld* .`, `srawi[.]`, `sradi[.]`, generic `op31` `Rc=1`/`OE=1` |
| **System, CR & Sync** | `mtcrf` (8× `mtocrf`), context-sync wrapper (`sync + op31 + sync + isync`), `SPR 17` bit-toggle + `isync`, internal `SPR 21/22/23` pairs |

---

## 5. SEM Readout Audit

Auditing pipe tags (`bits 47..50`), the `b50`/`b54` mirror bit, and identical sibling routines shows that rows `f000..f226` are clean, while rows `f227..f251` (`0x010..0x072`) contain a localized cluster of single-bit `1 → 0` SEM readout dropouts (including two confirmed `b50 != b54` mismatches at `0x031` and `0x03A`).

The disassembler **never alters raw ROM bits**—it preserves them verbatim and appends `SEM_FLIP`, `SEM_SUSPECT_PIPE`, or `SEM_SUSPECT_BIT` tags to affected lines.

---

## 6. Usage

Requires **Python 3** only (no third-party packages such as `numpy`).

Place `export_ppu_microcode_v4.py` in the same folder as your `256 × 240` binary text grid (`map.txt`) and run:

```bash
python3 export_ppu_microcode_v4.py
```

Or specify custom input/output paths:

```bash
python3 export_ppu_microcode_v4.py path/to/map.txt path/to/output.txt
```

This writes the full annotated disassembly (`ppu_microcode_disasm_v4.txt`) containing the provenance legend, all 113 segmented routines, raw bit-fields, symbolic PowerPC64 micro-ops, and SEM anomaly flags.