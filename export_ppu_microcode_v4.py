#!/usr/bin/env python3
"""
Zero-dependency Cell BE PPU Microcode ROM disassembler (pure Python 3, v4).
Reads map.txt (256 rows x 240 cols, 4:1 column-multiplexed) and writes
ppu_microcode_disasm_v4.txt with an architectural-vs-inferred legend,
tagged routine headers, non-ISA mnemonic markers (*), and SEM anomaly flags.

Usage on macOS / Linux / Windows:
    python3 export_ppu_microcode_v4.py [input_map.txt] [output_disasm.txt]
"""

import sys
from pathlib import Path

# PowerPC64 architectural primary opcodes (bits 1..6)
OPCODES = {
    0: "ctrl*", 11: "cmpi", 14: "addi", 18: "b", 19: "op19",
    20: "rlwimi", 21: "rlwinm", 23: "rlwnm", 24: "ori", 28: "andi.",
    29: "andis.", 30: "rld*", 31: "ext31", 32: "lwz", 34: "lbz",
    36: "stw", 38: "stb", 40: "lhz", 54: "stfd", 60: "int60*", 63: "fpd",
}

# PowerPC64 architectural extended opcodes for primary op=31 (bits 7..16)
# Non-ISA / PPU-internal opcodes are suffixed with '*'
EXT31 = {
    0: "cmp", 40: "subf", 266: "add", 339: "mfspr", 444: "or",
    467: "mtspr", 535: "lfsx*", 598: "sync", 824: "srawi", 826: "sradi",
    831: "sradi_noca*", 922: "extsh", 986: "extsw",
}

STD_PIPES = {0b0000, 0b0010, 0b0111, 0b1010, 0b1100, 0b1111}

# Additional single-bit 1->0 SEM dropout suspects in rows f227..f251
# inferred by comparing against identical sibling routines in f000..f226.
SEM_SIBLING_SUSPECTS = {
    0x010: "b33=0 (sibling 0x00A has b33=1)",
    0x018: "b27=0 -> mux T1=000 (siblings have T1=100 RT)",
    0x01C: "b42=0 -> sh=40 (siblings 0x02D/0x1E1/0x1E9 have sh=56)",
    0x02A: "b42=0 -> t0 (0x02B reads t4; sibling 0x0A6 writes t4)",
    0x02D: "b32=0 -> mux T2=110 (siblings have T2=111)",
    0x036: "b34=0 -> c=0000 (siblings have c=0100)",
    0x067: "b32=0 -> mux T2=110 (sibling 0x06C has T2=111)",
}

# All routine titles below are [inferred] from micro-op behavior;
# actual macro-opcode -> entry-address bindings live in the PPU dispatch PLA.
ROUTINE_LABELS = {
    0x000: "[inferred] nop / ori EOM sentinel",
    0x001: "[inferred] andis. (CR0-recording)",
    0x003: "[inferred] andi. (CR0-recording)",
    0x005: "[inferred] Internal SPR pair (mtspr 21 -> mfspr 22)",
    0x007: "[inferred] Unaligned ldu (word-aligned, 2x lwz + RA update; legacy D-form)",
    0x010: "[inferred] Unaligned ldx (word-aligned, 2x lwz; legacy 2-word stub + active body)",
    0x019: "[inferred] Unaligned lha (D-form, 2x lbz + sign-ext)",
    0x029: "[inferred] Unaligned lhax (X-form, 2x lbz + sign-ext)",
    0x031: "[inferred] Unaligned lwa (4x lbz + sign-ext)",
    0x03C: "[inferred] rld* + mtspr(0) + macro pass-through op30",
    0x042: "[inferred] rldcl./rldcr. (mtspr(0) + macro pass-through op30 + cmpi)",
    0x04C: "[inferred] op30 Rc=1 (macro pass-through rotate/shift + cmpi)",
    0x04E: "[inferred] rlwnm (mtspr(0) + macro pass-through)",
    0x050: "[inferred] rlwnm. (mtspr(0) + macro pass-through + cmpi)",
    0x053: "[inferred] rlwimi. (macro pass-through + cmpi)",
    0x055: "[inferred] rlwinm. (macro pass-through + cmpi)",
    0x057: "[inferred] op30 Rc=1 (macro pass-through rotate/shift + cmpi)",
    0x05A: "[inferred] extsw",
    0x05C: "[inferred] extsw. (CR0-recording)",
    0x05F: "[inferred] Generic op31 Rc=1 ALU crack (macro pass-through + cmpi)",
    0x061: "[inferred] Generic op31 OE=1/Rc=1 ALU crack (mtspr(0) + macro pass-through + cmpi)",
    0x064: "[inferred] extsh. (CR0-recording)",
    0x067: "[inferred] extsb. (CR0-recording)",
    0x06A: "[inferred] extsh",
    0x06C: "[inferred] extsb",
    0x06E: "[inferred] Dual-SPR write (mtspr 23 -> mtspr 22)",
    0x070: "[inferred] Unaligned lhz (D-form, 2x lbz)",
    0x076: "[inferred] SPR read-modify / XER sync (macro op31 -> mtspr 21 -> mfspr 23)",
    0x079: "[inferred] stswx word+byte & byte-only hardware loops + unaligned lhzx",
    0x0AC: "[inferred] Unaligned ldx (X-form, 8x lbz byte-wise)",
    0x0BF: "[inferred] Unaligned ldux (XU-form, 8x lbz byte-wise + RA update)",
    0x0D4: "[inferred] Unaligned lwz (D-form, 4x lbz)",
    0x0DE: "[inferred] sradi. (XER[CA] + CR0 update)",
    0x0E4: "[inferred] srawi. (XER[CA] + CR0 update)",
    0x0EA: "[inferred / residual] Unaligned 4-byte tail merge (direct-RT)",
    0x0EF: "[inferred] Unaligned lwzx (X-form, 4x lbz)",
    0x0FA: "[inferred] Unaligned std (word-aligned D-form, 2x stw; legacy)",
    0x0FF: "[inferred] Unaligned stdu (word-aligned DU-form, 2x stw + RA update; legacy)",
    0x105: "[inferred] Unaligned stdx (word-aligned X-form, 2x stw)",
    0x10B: "[inferred] lswx word+byte hardware loop + residual 5x stw tail",
    0x121: "[inferred] Unaligned stdx (X-form, 8x stb byte-wise)",
    0x133: "[inferred] Unaligned stdux (word-aligned XU-form, 2x stw + RA update)",
    0x13B: "[inferred] Unaligned stdux (XU-form, 8x stb byte-wise + RA update)",
    0x14D: "[inferred] Unaligned stdu (DU-form, 8x stb byte-wise + RA update)",
    0x15F: "[inferred] Unaligned ld (word-aligned D-form, 2x lwz)",
    0x167: "[inferred / residual] D-form lbz tail + Unaligned ldu (DU-form, 8x lbz + RA update)",
    0x183: "[inferred] Unaligned stw (D-form, 4x stb)",
    0x18E: "[inferred] Unaligned stwu (DU-form, 4x stb + RA update)",
    0x199: "[inferred] Unaligned stwx (X-form, 4x stb)",
    0x1A3: "[inferred] Unaligned stwux (XU-form, 4x stb + RA update)",
    0x1AE: "[inferred] Unaligned sth (D-form, 2x stb)",
    0x1B3: "[inferred] Unaligned sthu (DU-form, 2x stb + RA update)",
    0x1BA: "[inferred] Unaligned sthx (X-form, 2x stb)",
    0x1C0: "[inferred] Unaligned sthux (XU-form, 2x stb + RA update)",
    0x1C7: "[inferred] Unaligned ldux (word-aligned XU-form, 2x lwz + RA update)",
    0x1CF: "[inferred] Unaligned lwaux (XU-form, 4x lbz + sign-ext + RA update)",
    0x1DC: "[inferred] Unaligned lhau (DU-form, 2x lbz + sign-ext + RA update)",
    0x1E6: "[inferred] Unaligned lhaux (XU-form, 2x lbz + sign-ext + RA update)",
    0x1EE: "[inferred] Unaligned lhzu (DU-form, 2x lbz + RA update)",
    0x1F5: "[inferred] Unaligned lhzux (XU-form, 2x lbz + RA update)",
    0x200: "[inferred] Unaligned lfd (D-form, 2x lwz -> FPR)",
    0x207: "[inferred] Unaligned lfdu (DU-form, 2x lwz -> FPR + RA update)",
    0x20F: "[inferred] Unaligned lfdx (X-form, 2x lwz -> FPR)",
    0x216: "[inferred] Unaligned lfdux (XU-form, 2x lwz -> FPR + RA update)",
    0x21F: "[inferred] Unaligned lwzu (DU-form, 4x lbz + RA update)",
    0x22B: "[inferred] Unaligned lwzux (XU-form, 4x lbz + RA update)",
    0x236: "[inferred] Unaligned stfd (D-form, hi/lo word stores)",
    0x23C: "[inferred] Unaligned stfdu (DU-form, hi/lo word stores + RA update)",
    0x243: "[inferred] Unaligned stfdx (X-form, hi/lo word stores)",
    0x24A: "[inferred] Unaligned stfdux (XU-form, hi/lo word stores + RA update)",
    0x253: "[inferred] Context-sync wrapper (sync -> macro op31 -> sync -> isync)",
    0x257: "[inferred] rldcl/rldcr (mtspr(0) + 2x ori + macro pass-through op30)",
    0x25C: "[inferred] rldcl./rldcr. (mtspr(0) + 2x ori + macro pass-through op30 + cmpi)",
    0x263: "[inferred] rlwnm (mtspr(0) + 2x ori + macro pass-through)",
    0x267: "[inferred] rlwnm. (mtspr(0) + 2x ori + macro pass-through + cmpi)",
    0x26E: "[inferred] sraw/srad (mtspr(0) + 2x ori + macro pass-through op31)",
    0x274: "[inferred] sraw./srad. (mtspr(0) + 2x ori + macro pass-through op31 + cmpi)",
    0x27D: "[inferred] sradi (mtspr(0) + 2x ori + sradi)",
    0x281: "[inferred] srawi (mtspr(0) + 2x ori + srawi)",
    0x288: "[inferred] lswx byte-only hardware loop",
    0x29E: "[inferred] Unaligned lwa (D-form, 4x lbz + sign-ext)",
    0x2AB: "[inferred] Unaligned ld (D-form, 8x lbz byte-wise)",
    0x2BF: "[inferred / residual] Stray 1-word ori prologue artifact before 0x2C0..0x2C1 gap",
    0x2C2: "[inferred] Unaligned ldu (word-aligned D-form, 2x lwz + RA update)",
    0x2CD: "[inferred] Unaligned std (word-aligned D-form, 2x stw)",
    0x2D4: "[inferred] Unaligned stdu (word-aligned DU-form, 2x stw + or RA)",
    0x2DF: "[inferred] Unaligned stdu (DU-form, 8x stb byte-wise + RA update)",
    0x2F6: "[inferred] Unaligned std (D-form, 8x stb byte-wise)",
    0x310: "[inferred] mtcrf (multi-field CR write: macro b + 8x mtocrf 0x80..0x01)",
    0x31D: "[inferred] Unaligned lhbrx (byte-reversed 2-byte load)",
    0x327: "[inferred] Unaligned lwbrx (byte-reversed 4-byte load)",
    0x334: "[inferred] Unaligned sthbrx (byte-reversed 2-byte store)",
    0x33D: "[inferred] Unaligned stwbrx (byte-reversed 4-byte store)",
    0x34C: "[inferred] mcrfs / 2-cycle FP control (op63/xo=64)",
    0x350: "[inferred] Unaligned ldbrx / LE ldx (byte-reversed 8-byte load)",
    0x36A: "[inferred] Unaligned stdbrx / LE stdx (byte-reversed 8-byte store)",
    0x380: "[inferred] SPR 17 bit-toggle (set b6, clear b6 & b14) + isync",
    0x38D: "[inferred] Aligned lwa (lwz + extsw)",
    0x393: "[inferred / residual] 2-word dead unaligned tail + Aligned lwax (lwz + extsw)",
    0x39A: "[inferred / residual] 2-word dead unaligned tail + Aligned lwaux (lwz + extsw + RA update)",
    0x3A1: "[inferred / residual] 2-word dead unaligned tail + Aligned lha (lhz + extsh)",
    0x3A7: "[inferred / residual] 2-word dead unaligned tail + Aligned lhau (lhz + extsh + RA update)",
    0x3AE: "[inferred / residual] 2-word dead unaligned tail + Aligned lhax (lhz + extsh)",
    0x3B5: "[inferred / residual] 2-word dead unaligned tail + Aligned lhaux (lhz + extsh + RA update)",
    0x3BC: "[inferred / residual] 3-word dead unaligned tail after 0x3BB EOM (before 0x3BF..0x3D7 gap)",
    0x3D8: "[inferred] stswi byte-only hardware loop",
    0x3DC: "[inferred] lswi byte-only hardware loop",
    0x3E0: "[inferred] stswi word+byte hardware loop",
    0x3E4: "[inferred] Unaligned lwax (X-form, 4x lbz + sign-ext)",
    0x3F0: "[inferred] lswi word+byte hardware loop",
    0x3F6: "[inferred] stmw hardware loop",
    0x3FA: "[inferred] lmw hardware loop",
    0x3FF: "[inferred] Bare ctrl* EOM sentinel",
}

HEADER_LEGEND = """====================================================================================================================
Cell BE PPU Microcode ROM — Symbolic Disassembly (v4)
====================================================================================================================
ROM Geometry & Addressing (verified from map.txt):
  - Physical array : 256 rows x 240 cols (61,440 bits = 0x1E00 bytes), 4:1 column-multiplexed -> 1,024 x 60-bit words
  - Logical address: logical_addr = (255 - file_row) * 4 + way   (range 0x000..0x3FF)
  - Active / zero  : {active} active words, {zeros} all-zero slots across {gaps} gaps (0 mid-routine gaps)
  - Segmentation   : {n_eom} static-EOM routines (bit 41=1), {n_loop} hardware-looped routines (LOOP_END),
                     {n_frag} overwrite/patch residual fragments (FRAGMENT_END: 0x2BF and 0x3BC..0x3BE)

Provenance Legend — Architectural vs. Reverse-Engineered / Inferred:
  [ARCHITECTURAL — PowerPC64 ISA, directly encoded in ROM bits]
    - bits 1..6     : PowerPC64 primary opcode (OPCD)
    - bits 7..16    : PowerPC64 10-bit extended opcode (XO) on op 31 / op 19 / op 63, or MD/M-form MB/ME/XO3/SH[5]
    - bits 7..17    : Signed 11-bit immediate / displacement on addi, lwz, stw, lbz, stb, lhz
    - bits 43..46 || 13..16 : mtocrf 8-bit FXM walking mask (0x80..0x01 at 0x311..0x318, with bit 42=1)

  [INFERRED — Reverse-engineered nomenclature, NOT official IBM RTL names]
    - Column labels : pay (bits 7..23), mux (T0|T1|T2 = bits 24..32), c (bits 33..36), ra (bits 42..46), p (bits 47..50)
    - Control tags  : LOOP (bits 37..40 hardware loop mode), EOM (bit 41 static end-of-microcode), b54 (mirror of b50)
    - Mux operands  : t0..t4 (scratch regs; t4 gated by bit 23 + bits 42/43), spr_tmp, loop_wreg, loop_breg,
                      str_src, str_acc, str_dst, str_sh, str_mask
    - Mnemonics (*) : Non-ISA / PPU-internal operations suffixed with '*':
                        sradi_noca* (op31/xo=831, internal shift-right-arith without XER[CA]),
                        int60*      (op60, second-word unaligned FP store micro-op),
                        lfsx*       (b0=1 op31/xo=535, internal GPR->FPR transfer),
                        fpd_xo64*   (op63/xo=64, 2-cycle FP control micro-op),
                        ctrl*       (op0, EOM sentinel at 0x3FF)
    - <macro_...>   : Macro-instruction pass-through templates (bit 35=1 with zeroed XO/mask payload)
    - Routine titles: All titles prefixed [inferred] are deduced from micro-op sequences; exact macro-opcode ->
                      entry-address dispatch bindings reside in the PPU's decode PLA (not stored in this ROM).

SEM Readout Anomaly Flags (raw bits are NEVER altered):
  - SEM_FLIP(...)          : Confirmed 1-bit mismatch between bit 50 and mirror bit 54 (0x031, 0x03A)
  - SEM_SUSPECT_PIPE(...)  : Pipe tag outside the 6 standard encodings {{0000,0010,0111,1010,1100,1111}}
  - SEM_SUSPECT_BIT(...)   : Additional single-bit 1->0 dropout in rows f227..f251 inferred vs. sibling routines
====================================================================================================================
"""


def b2i(bits):
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v


def fmt_op0(t0, s0, b42, op, xo=0):
    if t0 == 0:
        return "cr0" if op == 11 else "-"
    if t0 == 1:
        is_src = (
            op in (20, 21, 23, 28, 29, 30, 36, 38, 54, 60)
            or (op == 31 and xo in (444, 824, 826, 831, 922, 986))
        )
        return "RS" if is_src else "RT"
    if t0 == 2:
        return f"t{(b42 << 2) | s0}"
    if t0 == 3:
        return "spr_tmp"
    if t0 == 4:
        return "loop_wreg"
    if t0 == 5:
        return "loop_breg"
    if t0 == 6:
        return "RA"
    if t0 == 7:
        return "str_src"


def fmt_op1(t1, s1, b43):
    if t1 == 0:
        return "0"
    if t1 == 1:
        return "RA"
    if t1 == 2:
        return f"t{(b43 << 2) | s1}"
    if t1 == 3:
        return "spr_tmp"
    if t1 == 4:
        return "RT"
    if t1 == 5:
        return "str_acc"
    if t1 == 7:
        return "str_dst"
    return f"T1_{t1}"


def fmt_op2(t2, s2, imm11, sh5, sh_hi, use_macro_d=True):
    if t2 == 0:
        return f"{imm11}"
    if t2 == 1:
        return "RB"
    if t2 == 2:
        return f"t{s2}"
    if t2 == 3:
        return "FXM"
    if t2 == 4:
        if not use_macro_d:
            return f"{imm11}"
        return "D" if imm11 == 0 else f"D+{imm11}"
    if t2 == 5:
        return "str_sh"
    if t2 == 6:
        return "str_mask"
    if t2 == 7:
        return f"sh={(sh_hi << 5) | sh5}"


def disasm_word(w):
    op = b2i(w[1:7])
    xo = b2i(w[7:17])
    imm11 = b2i(w[7:18])
    if imm11 >= 1024:
        imm11 -= 2048
    s0, s1, s2 = b2i(w[18:20]), b2i(w[20:22]), b2i(w[22:24])
    t0, t1, t2 = b2i(w[24:27]), b2i(w[27:30]), b2i(w[30:33])
    sh5 = b2i(w[42:47])
    b23, b33, b35, b42, b43 = w[23], w[33], w[35], w[42], w[43]

    # Bit 23 gates t4 extension (via b42 for s0, b43 for s1) on addi, add, and loads/stores
    use_t4_s0 = b42 if (b23 == 1 and (op == 14 or (op == 31 and xo == 266))) else 0
    use_t4_s1 = b43 if (b23 == 1 and (op in (14, 32, 34, 36, 38, 40) or (op == 31 and xo == 266))) else 0

    o0 = fmt_op0(t0, s0, use_t4_s0, op, xo)
    o1 = fmt_op1(t1, s1, use_t4_s1)

    # mtocrf walking mask (0x311..0x318)
    if op == 31 and t0 == 1 and t1 == 0 and t2 == 3 and b42 == 1:
        fxm = (b2i(w[43:47]) << 4) | b2i(w[13:17])
        return f"mtocrf 0x{fxm:02X}, RS"

    # Macro pass-through templates (bit 35 == 1 with zeroed XO/mask payload)
    if b35 == 1 and xo == 0 and op in (18, 20, 21, 23, 28, 29, 30, 31):
        if op == 18:
            return "<macro_b>"
        if op == 31:
            return "<macro_op31> RT, RA, RB"
        if op == 30:
            return "<macro_op30> RA, RS, SH/MB"
        if op in (20, 21):
            return f"<macro_{OPCODES[op]}> RA, RS, SH, MB, ME"
        if op == 23:
            return "<macro_rlwnm> RA, RS, RB, MB, ME"
        return f"<macro_{OPCODES[op]}> RA, RS, UI"

    if op == 30:
        xo3 = b2i(w[13:16])
        sh6 = (w[16] << 5) | sh5
        mb6 = (w[12] << 5) | b2i(w[7:12])
        name = {0: "rldicl", 1: "rldicr", 2: "rldic", 3: "rldimi"}.get(xo3, f"rld_{xo3}*")
        return f"{name} {o1}, {o0}, {sh6}, {mb6}"
    if op in (20, 21):
        mb, me = b2i(w[7:12]), b2i(w[12:17])
        name = "rlwimi" if op == 20 else "rlwinm"
        return f"{name} {o1}, {o0}, {sh5}, {mb}, {me}"
    if op == 23:
        return f"rlwnm {o1}, {o0}, RB"
    if op in (32, 34, 36, 38, 40, 54, 60):
        disp = fmt_op2(t2, s2, imm11, sh5, 0, use_macro_d=(b33 == 1))
        return f"{OPCODES[op]} {o0}, {disp}({o1})"
    if op == 14:
        rhs = fmt_op2(t2, s2, imm11, sh5, 0, use_macro_d=(b33 == 1))
        if t1 == 0 and b33 == 0:
            return f"li {o0}, {rhs}"
        return f"addi {o0}, {o1}, {rhs}"
    if op == 24:
        return f"ori {o1}, {o0}, {imm11}"
    if op == 31:
        name = EXT31.get(xo, f"ext31_{xo}*")
        if name == "sradi_noca*":
            return f"sradi_noca* {o1}, {o0}, {32 + sh5}"
        if name in ("srawi", "sradi"):
            return f"{name} {o1}, {o0}, <macro_SH>"
        if name in ("extsw", "extsh"):
            return f"{name} {o1}, {o0}"
        if name in ("mtspr", "mfspr"):
            return f"{name} spr({sh5}), {o0}" if name == "mtspr" else f"{name} {o0}, spr({sh5})"
        if name == "or":
            return f"or {o1}, {o0}, {fmt_op2(t2, s2, 0, sh5, 0)}"
        if name == "sync":
            return "sync"
        if name == "lfsx*":
            return f"lfsx* {o0}, {o1}, {fmt_op2(t2, s2, 0, sh5, 0)}"
        return f"{name} {o0}, {o1}, {fmt_op2(t2, s2, 0, sh5, 0)}"
    if op == 19 and xo == 150:
        return "isync"
    if op == 11:
        return f"cmpi cr0, {o1}, 0"
    if op == 63 and xo == 64:
        return f"fpd_xo64* {o0}, {o1} (b17={w[17]})"
    return f"{OPCODES.get(op, f'op{op}*')} {o0}, {o1}"


def main():
    base = Path(__file__).resolve().parent
    src = Path(sys.argv[1]) if len(sys.argv) > 1 else base / "map.txt"
    dst = Path(sys.argv[2]) if len(sys.argv) > 2 else base / "ppu_microcode_disasm_v4.txt"

    with src.open(encoding="utf-8") as f:
        rows = [[int(c) for c in line.strip()] for line in f if line.strip()]

    if len(rows) != 256 or any(len(r) != 240 for r in rows):
        raise ValueError(f"Expected 256x240 bit grid in {src}, got {len(rows)} rows")

    words = []
    for lrow in range(256):
        row = rows[255 - lrow]
        for way in range(4):
            words.append([row[b * 4 + way] for b in range(60)])

    # Count zero gaps
    gap_count = 0
    in_gap = False
    for w in words:
        if sum(w) == 0:
            if not in_gap:
                gap_count += 1
                in_gap = True
        else:
            in_gap = False

    # Segment routines and classify terminators cleanly
    routines = []
    cur = []
    for addr, w in enumerate(words):
        if sum(w) == 0:
            if cur:
                has_loop = any(any(words[a][37:41]) for a in cur)
                term = "LOOP_END" if has_loop else "FRAGMENT_END"
                routines.append((cur, term))
                cur = []
            continue
        cur.append(addr)
        if w[41] == 1:
            routines.append((cur, "EOM"))
            cur = []
    if cur:
        has_loop = any(any(words[a][37:41]) for a in cur)
        routines.append((cur, "LOOP_END" if has_loop else "FRAGMENT_END"))

    active = sum(1 for w in words if sum(w) > 0)
    n_eom = sum(1 for _, t in routines if t == "EOM")
    n_loop = sum(1 for _, t in routines if t == "LOOP_END")
    n_frag = sum(1 for _, t in routines if t == "FRAGMENT_END")

    lines = [
        HEADER_LEGEND.format(
            active=active,
            zeros=1024 - active,
            gaps=gap_count,
            n_eom=n_eom,
            n_loop=n_loop,
            n_frag=n_frag,
        )
    ]

    for idx, (addrs, term) in enumerate(routines):
        s, e = addrs[0], addrs[-1]
        label = ROUTINE_LABELS.get(s, "[inferred] Unclassified routine")
        lines.append(f"=== Routine {idx:03d} | 0x{s:03X}..0x{e:03X} (len={len(addrs):2d}, {term}) | {label} ===")
        for a in addrs:
            w = words[a]
            fr, way = 255 - (a // 4), a % 4
            asm = disasm_word(w)
            pay = "".join(str(b) for b in w[7:24])
            mux = f"{''.join(str(b) for b in w[24:27])}|{''.join(str(b) for b in w[27:30])}|{''.join(str(b) for b in w[30:33])}"
            ctl = "".join(str(b) for b in w[33:37])
            lp = "".join(str(b) for b in w[37:41])
            ra = "".join(str(b) for b in w[42:47])
            pipe_val = b2i(w[47:51])
            pipe = f"{pipe_val:04b}"
            tags = []
            if lp != "0000":
                tags.append(f"LOOP={lp}")
            if w[41]:
                tags.append("EOM")
            if w[50] != w[54]:
                tags.append(f"SEM_FLIP(b50={w[50]},b54={w[54]})")
            elif pipe_val not in STD_PIPES:
                tags.append(f"SEM_SUSPECT_PIPE({pipe})")
            if a in SEM_SIBLING_SUSPECTS:
                tags.append(f"SEM_SUSPECT_BIT({SEM_SIBLING_SUSPECTS[a]})")
            tag_str = f" ; {' '.join(tags)}" if tags else ""
            lines.append(
                f"  0x{a:03X} (f{fr:03d}.{way}) b0={w[0]} {asm:<36s} | pay={pay} mux={mux} c={ctl} ra={ra} p={pipe}{tag_str}"
            )
        lines.append("")

    dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {active} active micro-ops ({n_eom} EOM, {n_loop} LOOP_END, {n_frag} FRAGMENT_END) to {dst}")


if __name__ == "__main__":
    main()
