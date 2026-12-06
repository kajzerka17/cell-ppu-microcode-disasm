#!/usr/bin/env python3
"""
Zero-dependency Cell BE PPU Microcode ROM disassembler & audit tool (pure Python 3, v9).

Reads a 256x240 bit-grid file (4:1 column-multiplexed -> 1,024 x 60-bit words)
and produces a symbolic disassembly with:
  - Input SHA-256 fingerprint
  - Dynamically computed zero-gap audit (zero hardcoded counts)
  - Explicit detector-coverage statistics (words covered vs. uncovered by sibling & pipe consensus)
  - Deduplicated (word, bit) site counts alongside raw per-detector flag counts
  - Three-tier, 100% algorithmic anomaly classification (zero hand-curated address lists):
      Tier 1 (Bit Self-Consistency)  : tied-zero violations (bits 51..53, 55..59),
                                       b50!=b54 mirror mismatches
      Tier 2 (Empirical / Heuristic) : per-(op,sub) pipe-majority outliers (no hardcoded pipe whitelist),
                                       maximal-block sibling-consensus outliers (INCLUDING pipe & mirror bits),
                                       heuristic structural invariants (transparently labeled)
      Tier 3 (Dataflow Context)      : uninitialized-t4 reads split by whether the routine has Tier-1/2 flags
  - Strict schema-validated baseline handling (v2 schema check, clean CLI errors, explicit
    reporting of resolved/modified baselined words and gaps)
  - Default --strict gating on Tier 1 + Tier 2 (--fail-on=tier2 default; override with tier1 or all)
  - Full --diff=<reread_map.txt> verification: per-detector-class prediction scoring AND
    complete re-read audit showing resolved, remaining, and newly introduced flags

Usage:
    python3 export_ppu_microcode_v9.py [input_map.txt] [output_disasm.txt] [options]

Options:
    --strict                         Exit with code 2 if unbaselined gating checks fail
    --fail-on=tier1|tier2|all        Severity tier for --strict (default: tier2)
    --baseline=<file.json>           Baseline JSON file (schema_version=2) excluded from --strict failure
    --write-baseline=<file.json>     Write current flagged words & unterminated gaps to a v2 JSON baseline
    --allow-words=A1,A2,...          Comma-separated hex word addresses excluded from --strict failure
    --allow-gaps=R1,R2,...           Comma-separated hex gap ranges (e.g. 0x2C0..0x2C1,0x3BF..0x3D7)
    --dataflow-notes                 Annotate disassembly lines with Tier-3 UNINIT_T4 notes
    --diff=<reread_map.txt>          Compare input_map.txt against a second readout, score predictions
                                     by detector class, and audit the re-read for new/remaining flags
"""

import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

BASELINE_SCHEMA_VERSION = 2

# PowerPC64 architectural primary opcodes (bits 1..6)
OPCODES = {
    0: "ctrl*", 11: "cmpi", 14: "addi", 18: "b", 19: "op19",
    20: "rlwimi", 21: "rlwinm", 23: "rlwnm", 24: "ori", 28: "andi.",
    29: "andis.", 30: "rld*", 31: "ext31", 32: "lwz", 34: "lbz",
    36: "stw", 38: "stb", 40: "lhz", 54: "stfd", 60: "int60*", 63: "fpd",
}

# PowerPC64 architectural extended opcodes for primary op=31 (bits 7..16)
# Non-ISA / PPU-internal operations are suffixed with '*'
EXT31 = {
    0: "cmp", 40: "subf", 266: "add", 339: "mfspr", 444: "or",
    467: "mtspr", 535: "lfsx*", 598: "sync", 824: "srawi", 826: "sradi",
    831: "sradi_noca*", 922: "extsh", 986: "extsw",
}

TIED_ZERO_BITS = (51, 52, 53, 55, 56, 57, 58, 59)


def cli_error(tag, msg, code=1):
    print(f"ERROR({tag}): {msg}", file=sys.stderr)
    sys.exit(code)


def b2i(bits):
    v = 0
    for b in bits:
        v = (v << 1) | b
    return v


def op_key(w):
    op = b2i(w[1:7])
    if op == 31:
        return (op, b2i(w[7:17]))
    if op == 30:
        return (op, b2i(w[13:16]))
    return (op, 0)


def core_diffs(w1, w2):
    """Bit diffs excluding LOOP (37..40), EOM (41), and pipe/mirror (47..54) — used only for block alignment."""
    return [i for i in range(60) if not (37 <= i <= 41) and not (47 <= i <= 54) and w1[i] != w2[i]]


def full_nonseq_diffs(w1, w2):
    """All bit diffs excluding LOOP (37..40) and EOM (41) — INCLUDES pipe (47..50) and mirror (54)."""
    return [i for i in range(60) if not (37 <= i <= 41) and w1[i] != w2[i]]


def load_words(path, label="Input"):
    if not path.exists():
        cli_error(label, f"File not found: {path}")
    if not path.is_file():
        cli_error(label, f"Not a regular file: {path}")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        cli_error(label, f"Failed to read {path}: {exc}")

    sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        cli_error(label, f"Invalid UTF-8 in {path}: {exc}")

    rows = []
    for line_no, raw_line in enumerate(text.splitlines(), 1):
        s = raw_line.strip()
        if not s:
            continue
        if any(c not in ("0", "1") for c in s):
            cli_error(label, f"Non-binary character on line {line_no} of {path}")
        rows.append([int(c) for c in s])

    if len(rows) != 256 or any(len(r) != 240 for r in rows):
        cli_error(label, f"Expected 256x240 bit grid in {path}, got {len(rows)} rows")

    # 4:1 column demux, reversed row order: logical_addr = (255 - file_row) * 4 + way
    words = []
    for lrow in range(256):
        row = rows[255 - lrow]
        for way in range(4):
            words.append([row[b * 4 + way] for b in range(60)])
    return words, sha256


def load_baseline(path):
    """Load and strictly validate a schema_version=2 baseline JSON file."""
    if not path.exists():
        cli_error("Baseline", f"Baseline file not found: {path}")
    if not path.is_file():
        cli_error("Baseline", f"Baseline path is not a regular file: {path}")
    try:
        bdata = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        cli_error("Baseline", f"Failed to parse JSON in {path}: {exc}")

    if not isinstance(bdata, dict):
        cli_error("Baseline", f"Expected top-level JSON object in {path}")

    version = bdata.get("schema_version")
    if version != BASELINE_SCHEMA_VERSION:
        cli_error(
            "Baseline",
            f"Unsupported or missing schema_version in {path} "
            f"(got {version!r}, expected {BASELINE_SCHEMA_VERSION}). "
            f"Regenerate with --write-baseline=<file.json>.",
        )

    if "baselined_words" not in bdata or not isinstance(bdata["baselined_words"], dict):
        cli_error("Baseline", f"Missing or invalid 'baselined_words' object in {path}")

    raw_gaps = bdata.get("allowed_unterminated_gaps", [])
    if not isinstance(raw_gaps, list) or any(not isinstance(g, str) for g in raw_gaps):
        cli_error("Baseline", f"Invalid 'allowed_unterminated_gaps' list in {path}")

    baselined_gaps = set()
    for g_str in raw_gaps:
        try:
            baselined_gaps |= parse_allow_gaps(g_str)
        except ValueError as exc:
            cli_error("Baseline", f"Invalid gap range {g_str!r} in {path}: {exc}")

    baselined_words = {}
    for addr_hex, entry in bdata["baselined_words"].items():
        if not isinstance(entry, dict):
            cli_error("Baseline", f"Invalid entry for {addr_hex!r} in {path} (expected object)")
        try:
            addr = int(addr_hex, 16)
        except ValueError:
            cli_error("Baseline", f"Invalid hex address {addr_hex!r} in {path}")
        if not (0 <= addr < 1024):
            cli_error("Baseline", f"Out-of-range word address {addr_hex!r} in {path}")

        bits = entry.get("bits")
        if not isinstance(bits, str) or len(bits) != 60 or any(c not in ("0", "1") for c in bits):
            cli_error("Baseline", f"Missing or invalid 60-bit 'bits' string for {addr_hex} in {path}")

        flag_keys = entry.get("flag_keys")
        if not isinstance(flag_keys, list) or any(not isinstance(k, str) for k in flag_keys):
            cli_error(
                "Baseline",
                f"Missing or invalid 'flag_keys' list for {addr_hex} in {path} "
                f"(old schema v1 files with 'flags' only are not supported; regenerate with --write-baseline)",
            )

        status = entry.get("status", "unverified_known_issue")
        if status not in ("unverified_known_issue", "verified_silicon"):
            cli_error(
                "Baseline",
                f"Invalid status {status!r} for {addr_hex} in {path} "
                f"(expected 'unverified_known_issue' or 'verified_silicon')",
            )

        baselined_words[addr] = {
            "bits": bits,
            "flag_keys": set(flag_keys),
            "status": status,
        }

    return baselined_words, baselined_gaps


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


def fmt_op2(t2, s2, imm11, sh5, use_macro_d=True):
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
        return f"sh={sh5}"


def decode_word(w):
    """Return structured decoded fields + formatted mnemonic string for one 60-bit word."""
    op = b2i(w[1:7])
    xo = b2i(w[7:17])
    imm11 = b2i(w[7:18])
    if imm11 >= 1024:
        imm11 -= 2048
    s0, s1, s2 = b2i(w[18:20]), b2i(w[20:22]), b2i(w[22:24])
    t0, t1, t2 = b2i(w[24:27]), b2i(w[27:30]), b2i(w[30:33])
    sh5 = b2i(w[42:47])
    b23, b33, b35, b42, b43 = w[23], w[33], w[35], w[42], w[43]

    use_t4_s0 = b42 if (b23 == 1 and (op == 14 or (op == 31 and xo == 266))) else 0
    use_t4_s1 = b43 if (b23 == 1 and (op in (14, 32, 34, 36, 38, 40) or (op == 31 and xo == 266))) else 0

    o0 = fmt_op0(t0, s0, use_t4_s0, op, xo)
    o1 = fmt_op1(t1, s1, use_t4_s1)

    writes_t4 = (o0 == "t4") and (op in (14, 32, 34, 40) or (op == 31 and xo == 266))
    reads_t4 = (
        (o1 == "t4" and op in (14, 32, 34, 36, 38, 40))
        or (o1 == "t4" and op == 31 and xo == 266)
    )

    info = {
        "op": op, "xo": xo, "imm11": imm11, "sh5": sh5,
        "t0": t0, "t1": t1, "t2": t2, "b33": b33,
        "o0": o0, "o1": o1, "sh": None, "mb": None, "me": None,
        "writes_t4": writes_t4, "reads_t4": reads_t4,
        "is_mtocrf": False, "is_macro": False, "mn": "", "asm": "",
    }

    if op == 31 and t0 == 1 and t1 == 0 and t2 == 3 and b42 == 1:
        fxm = (b2i(w[43:47]) << 4) | b2i(w[13:17])
        info["is_mtocrf"] = True
        info["mn"] = "mtocrf"
        info["asm"] = f"mtocrf 0x{fxm:02X}, RS"
        return info

    if b35 == 1 and xo == 0 and op in (18, 20, 21, 23, 28, 29, 30, 31):
        info["is_macro"] = True
        if op == 18:
            info["mn"], info["asm"] = "<macro_b>", "<macro_b>"
        elif op == 31:
            info["mn"], info["asm"] = "<macro_op31>", "<macro_op31> RT, RA, RB"
        elif op == 30:
            info["mn"], info["asm"] = "<macro_op30>", "<macro_op30> RA, RS, SH/MB"
        elif op in (20, 21):
            info["mn"] = f"<macro_{OPCODES[op]}>"
            info["asm"] = f"<macro_{OPCODES[op]}> RA, RS, SH, MB, ME"
        elif op == 23:
            info["mn"] = "<macro_rlwnm>"
            info["asm"] = "<macro_rlwnm> RA, RS, RB, MB, ME"
        else:
            info["mn"] = f"<macro_{OPCODES[op]}>"
            info["asm"] = f"<macro_{OPCODES[op]}> RA, RS, UI"
        return info

    if op == 30:
        xo3 = b2i(w[13:16])
        sh6 = (w[16] << 5) | sh5
        mb6 = (w[12] << 5) | b2i(w[7:12])
        name = {0: "rldicl", 1: "rldicr", 2: "rldic", 3: "rldimi"}.get(xo3, f"rld_{xo3}*")
        info["mn"], info["sh"], info["mb"] = name, sh6, mb6
        info["asm"] = f"{name} {o1}, {o0}, {sh6}, {mb6}"
    elif op in (20, 21):
        mb, me = b2i(w[7:12]), b2i(w[12:17])
        name = "rlwimi" if op == 20 else "rlwinm"
        info["mn"], info["sh"], info["mb"], info["me"] = name, sh5, mb, me
        info["asm"] = f"{name} {o1}, {o0}, {sh5}, {mb}, {me}"
    elif op == 23:
        mb, me = b2i(w[7:12]), b2i(w[12:17])
        info["mn"], info["mb"], info["me"] = "rlwnm", mb, me
        info["asm"] = f"rlwnm {o1}, {o0}, RB, {mb}, {me}"
    elif op in (32, 34, 36, 38, 40, 54, 60):
        disp = fmt_op2(t2, s2, imm11, sh5, use_macro_d=(b33 == 1))
        info["mn"] = OPCODES[op]
        info["asm"] = f"{OPCODES[op]} {o0}, {disp}({o1})"
    elif op == 14:
        rhs = fmt_op2(t2, s2, imm11, sh5, use_macro_d=(b33 == 1))
        if t1 == 0 and b33 == 0:
            info["mn"], info["asm"] = "li", f"li {o0}, {rhs}"
        else:
            info["mn"], info["asm"] = "addi", f"addi {o0}, {o1}, {rhs}"
    elif op == 24:
        info["mn"], info["asm"] = "ori", f"ori {o1}, {o0}, {imm11}"
    elif op == 31:
        name = EXT31.get(xo, f"ext31_{xo}*")
        info["mn"] = name
        if name == "sradi_noca*":
            info["sh"] = 32 + sh5
            info["asm"] = f"sradi_noca* {o1}, {o0}, {32 + sh5}"
        elif name in ("srawi", "sradi"):
            info["asm"] = f"{name} {o1}, {o0}, <macro_SH>"
        elif name in ("extsw", "extsh"):
            info["asm"] = f"{name} {o1}, {o0}"
        elif name in ("mtspr", "mfspr"):
            info["asm"] = f"{name} ispr({sh5}), {o0}" if name == "mtspr" else f"{name} {o0}, ispr({sh5})"
        elif name == "or":
            info["asm"] = f"or {o1}, {o0}, {fmt_op2(t2, s2, 0, sh5)}"
        elif name == "sync":
            info["asm"] = "sync"
        elif name == "lfsx*":
            info["asm"] = f"lfsx* {o0}, {o1}, {fmt_op2(t2, s2, 0, sh5)}"
        else:
            info["asm"] = f"{name} {o0}, {o1}, {fmt_op2(t2, s2, 0, sh5)}"
    elif op == 19 and xo == 150:
        info["mn"], info["asm"] = "isync", "isync"
    elif op == 11:
        info["mn"], info["asm"] = "cmpi", f"cmpi cr0, {o1}, 0"
    elif op == 63 and xo == 64:
        info["mn"], info["asm"] = "fpd_xo64*", f"fpd_xo64* {o0}, {o1} (b17={w[17]})"
    else:
        name = OPCODES.get(op, f"op{op}*")
        info["mn"], info["asm"] = name, f"{name} {o0}, {o1}"
    return info


def find_pipe_op_outliers(words, decoded, min_group=5, min_share=0.80):
    """Derive pipe consensus empirically per non-macro (op, sub) without any hardcoded pipe whitelist."""
    pipe_counts = defaultdict(Counter)
    words_by_op = defaultdict(list)

    for a, w in enumerate(words):
        if sum(w) == 0:
            continue
        d = decoded[a]
        if d["is_macro"]:
            continue
        k = op_key(w)
        p = b2i(w[47:51])
        pipe_counts[k][p] += 1
        words_by_op[k].append((a, p))

    covered = set()
    outliers = {}
    for k, cnts in pipe_counts.items():
        tot = sum(cnts.values())
        maj_p, maj_c = cnts.most_common(1)[0]
        if tot >= min_group and (maj_c / tot) >= min_share:
            for a, p in words_by_op[k]:
                covered.add(a)
                if p != maj_p:
                    diff_bits = [
                        (47 + i, (p >> (3 - i)) & 1, (maj_p >> (3 - i)) & 1)
                        for i in range(4)
                        if ((p >> (3 - i)) & 1) != ((maj_p >> (3 - i)) & 1)
                    ]
                    outliers[a] = (p, maj_p, maj_c, tot, diff_bits)
    return outliers, covered


def find_sibling_outliers(routines, words, max_ratio=0.34, min_peers=2):
    """
    Align maximal opcode blocks (len >= 4) using core non-pipe bits so pipe errors do not break
    alignment, then compare ALL non-sequencer bits (INCLUDING pipe 47..50 and mirror 54).
    """
    windows_by_seq = defaultdict(list)
    for r_idx, (addrs, _) in enumerate(routines):
        if len(addrs) < 4:
            continue
        for start in range(len(addrs) - 3):
            seq = tuple(op_key(words[a]) for a in addrs[start : start + 4])
            if all(s == (24, 0) for s in seq):
                continue
            windows_by_seq[seq].append((r_idx, start))

    peer_sets = defaultdict(set)
    exact_matches = defaultdict(set)
    diff_votes = defaultdict(lambda: defaultdict(set))

    for seq, items in windows_by_seq.items():
        if len(items) < min_peers + 1:
            continue
        for i1 in range(len(items)):
            r1, s1 = items[i1]
            A1 = routines[r1][0]
            for i2 in range(len(items)):
                if i1 == i2:
                    continue
                r2, s2 = items[i2]
                A2 = routines[r2][0]
                if r1 == r2 and s1 == s2:
                    continue

                l_ext = 0
                while (
                    s1 - l_ext - 1 >= 0
                    and s2 - l_ext - 1 >= 0
                    and op_key(words[A1[s1 - l_ext - 1]]) == op_key(words[A2[s2 - l_ext - 1]])
                ):
                    l_ext += 1
                r_ext = 4
                while (
                    s1 + r_ext < len(A1)
                    and s2 + r_ext < len(A2)
                    and op_key(words[A1[s1 + r_ext]]) == op_key(words[A2[s2 + r_ext]])
                ):
                    r_ext += 1

                b1 = A1[s1 - l_ext : s1 + r_ext]
                b2 = A2[s2 - l_ext : s2 + r_ext]
                per_word_core = [core_diffs(words[x], words[y]) for x, y in zip(b1, b2)]
                n_diff_core = sum(1 for d in per_word_core if d)
                if n_diff_core > 2 or (n_diff_core / len(b1)) > max_ratio:
                    continue

                for x, y in zip(b1, b2):
                    if x == y:
                        continue
                    peer_sets[x].add(y)
                    df = full_nonseq_diffs(words[x], words[y])
                    if len(df) == 0:
                        exact_matches[x].add(y)
                    elif 1 <= len(df) <= 2:
                        sig = tuple((bit, words[x][bit], words[y][bit]) for bit in df)
                        diff_votes[x][sig].add(y)

    covered = {a for a, ps in peer_sets.items() if len(ps) >= min_peers}
    outliers = {}
    for a, dmap in diff_votes.items():
        if exact_matches[a]:
            continue
        best_sig, peers = max(dmap.items(), key=lambda x: len(x[1]))
        if len(peers) >= min_peers:
            outliers[a] = (best_sig, sorted(peers))
    return outliers, covered


def analyze_gaps(words):
    gaps = []
    i = 0
    while i < len(words):
        if sum(words[i]) == 0:
            s = i
            while i < len(words) and sum(words[i]) == 0:
                i += 1
            e = i - 1
            if s == 0:
                kind = "leading"
            elif words[s - 1][41] == 1:
                kind = "after_eom"
            else:
                j = s - 1
                has_loop = False
                while j >= 0 and sum(words[j]) > 0:
                    if any(words[j][37:41]):
                        has_loop = True
                    if j < s - 1 and words[j][41] == 1:
                        break
                    j -= 1
                kind = "after_loop" if has_loop else "unterminated"
            gaps.append((s, e, kind))
        else:
            i += 1
    return gaps


def audit_words(words, show_dataflow_notes=False):
    """Run the complete decode, segmentation, gap analysis, and 3-tier audit on a 1024x60 array."""
    decoded = [decode_word(w) if sum(w) > 0 else None for w in words]

    gaps = analyze_gaps(words)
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

    pipe_outliers, pipe_covered = find_pipe_op_outliers(words, decoded, min_group=5, min_share=0.80)
    sibling_outliers, sibling_covered = find_sibling_outliers(routines, words, max_ratio=0.34, min_peers=2)

    word_flags_t1 = defaultdict(list)
    word_flags_t2 = defaultdict(list)
    predictions = {}  # (addr, bit) -> (old_val, pred_val, [sources])
    ps_distinct_sites = set()

    def add_pred(addr, bit, old_v, pred_v, source):
        if (addr, bit) in predictions:
            predictions[(addr, bit)][2].append(source)
        else:
            predictions[(addr, bit)] = (old_v, pred_v, [source])

    tier1 = {"TIED_ZERO_NONZERO": 0, "MIRROR_MISMATCH": 0}
    tier2 = {"PIPE_OP_OUTLIER": 0, "SIBLING_OUTLIER": 0, "STRUCT_ANOMALY": 0}

    for addrs, term in routines:
        has_loop = any(any(words[a][37:41]) for a in addrs)
        for a in addrs:
            w = words[a]
            d = decoded[a]

            bad_zeros = [b for b in TIED_ZERO_BITS if w[b] != 0]
            if bad_zeros:
                key = f"TIED_ZERO_NONZERO:{','.join(f'b{b}' for b in bad_zeros)}"
                disp = f"TIED_ZERO_NONZERO({bad_zeros})"
                word_flags_t1[a].append((key, disp))
                tier1["TIED_ZERO_NONZERO"] += 1
                for b in bad_zeros:
                    add_pred(a, b, w[b], 0, "TIED_ZERO")

            if w[50] != w[54]:
                key = f"MIRROR_MISMATCH:b50={w[50]},b54={w[54]}"
                disp = f"MIRROR_MISMATCH(b50={w[50]},b54={w[54]})"
                word_flags_t1[a].append((key, disp))
                tier1["MIRROR_MISMATCH"] += 1
                if a in pipe_outliers and any(b == 50 for b, _, _ in pipe_outliers[a][4]):
                    add_pred(a, 50, w[50], w[54], "MIRROR_MISMATCH")
                else:
                    add_pred(a, 54, w[54], w[50], "MIRROR_MISMATCH")

            if a in pipe_outliers:
                p, maj_p, maj_c, tot, diff_bits = pipe_outliers[a]
                bdesc = ",".join(f"b{b}:{vo}->{vn}" for b, vo, vn in diff_bits)
                key = f"PIPE_OP_OUTLIER:{bdesc}"
                disp = f"PIPE_OP_OUTLIER({p:04b}!={maj_p:04b}[{maj_c}/{tot}],{bdesc})"
                word_flags_t2[a].append((key, disp))
                tier2["PIPE_OP_OUTLIER"] += 1
                for b, vo, vn in diff_bits:
                    add_pred(a, b, vo, vn, "PIPE_OP_OUTLIER")
                    ps_distinct_sites.add((a, b))

            if a in sibling_outliers:
                sig, peers = sibling_outliers[a]
                sdesc = ",".join(f"b{b}:{vc}->{vs}" for b, vc, vs in sig)
                peer_preview = ",".join(f"0x{p:03X}" for p in peers[:4])
                if len(peers) > 4:
                    peer_preview += ",..."
                key = f"SIBLING_OUTLIER:{sdesc}"
                disp = f"SIBLING_OUTLIER({sdesc}_vs_{len(peers)}p[{peer_preview}])"
                word_flags_t2[a].append((key, disp))
                tier2["SIBLING_OUTLIER"] += 1
                for b, vc, vs in sig:
                    add_pred(a, b, vc, vs, "SIBLING_OUTLIER")
                    ps_distinct_sites.add((a, b))

            if d["op"] in (32, 34, 36, 38, 40) and d["t2"] == 4 and d["b33"] == 0:
                word_flags_t2[a].append(("STRUCT_ANOMALY:ldst_T2=100_b33=0", "STRUCT_ANOMALY(ldst_T2=100_b33=0)"))
                tier2["STRUCT_ANOMALY"] += 1
                add_pred(a, 33, 0, 1, "STRUCT_ANOMALY")
            if d["op"] == 31 and d["xo"] == 444 and d["t1"] == 0:
                word_flags_t2[a].append(("STRUCT_ANOMALY:or_dest=0", "STRUCT_ANOMALY(or_dest=0)"))
                tier2["STRUCT_ANOMALY"] += 1
                add_pred(a, 27, 0, 1, "STRUCT_ANOMALY")
            if d["op"] == 30 and d["t2"] == 6 and not has_loop:
                word_flags_t2[a].append(("STRUCT_ANOMALY:rld_T2=110_outside_loop", "STRUCT_ANOMALY(rld_T2=110_outside_loop)"))
                tier2["STRUCT_ANOMALY"] += 1
                add_pred(a, 32, 0, 1, "STRUCT_ANOMALY")

    word_flags_t3 = defaultdict(list)
    tier3 = {"UNINIT_T4_FLAGGED_ROUTINE": 0, "UNINIT_T4_UNFLAGGED_ROUTINE": 0}
    for addrs, term in routines:
        routine_flagged = any((a in word_flags_t1 or a in word_flags_t2) for a in addrs)
        t4_written = False
        prior_flag_seen = False
        for a in addrs:
            d = decoded[a]
            if d["reads_t4"] and not t4_written:
                if routine_flagged:
                    tier3["UNINIT_T4_FLAGGED_ROUTINE"] += 1
                    if show_dataflow_notes:
                        kind = "downstream_of_flag" if prior_flag_seen else "in_flagged_routine"
                        word_flags_t3[a].append(f"UNINIT_T4_NOTE({kind})")
                else:
                    tier3["UNINIT_T4_UNFLAGGED_ROUTINE"] += 1
                    if show_dataflow_notes:
                        word_flags_t3[a].append("UNINIT_T4_NOTE(unflagged_routine)")
            if d["writes_t4"]:
                t4_written = True
            if a in word_flags_t1 or a in word_flags_t2:
                prior_flag_seen = True

    return {
        "decoded": decoded,
        "gaps": gaps,
        "routines": routines,
        "pipe_covered": pipe_covered,
        "sibling_covered": sibling_covered,
        "word_flags_t1": word_flags_t1,
        "word_flags_t2": word_flags_t2,
        "word_flags_t3": word_flags_t3,
        "tier1": tier1,
        "tier2": tier2,
        "tier3": tier3,
        "predictions": predictions,
        "ps_distinct_sites": ps_distinct_sites,
    }


def _ppc_form_name(base, has_rb, ra_update):
    if base.endswith("brx"):
        return base
    suffix = ("ux" if ra_update else "x") if has_rb else ("u" if ra_update else "")
    return f"{base}{suffix}"


def _find_active_body_start(addrs, decoded):
    for i in range(1, len(addrs) - 2):
        d = decoded[addrs[i]]
        is_ea_start = (
            (d["mn"] == "addi" and d["o0"] in ("t2", "t4") and d["o1"] == "RA")
            or (d["mn"] == "add" and d["o0"] == "t4" and d["o1"] == "RA")
        )
        if not is_ea_start:
            continue
        prev_mns = [decoded[addrs[j]]["mn"] for j in range(i)]
        if any(m in ("lbz", "lwz", "rldimi", "sradi_noca*") for m in prev_mns) or (
            i == 1 and decoded[addrs[0]]["mn"] == "addi" and decoded[addrs[0]]["o0"] == "RA"
        ):
            return i
    return 0


def infer_routine_summary(addrs, words, decoded, term):
    infos = [decoded[a] for a in addrs]
    mns = [d["mn"] for d in infos]
    counts = {}
    for m in mns:
        counts[m] = counts.get(m, 0) + 1

    if term == "FRAGMENT_END":
        return f"[auto-inferred / non-EOM fragment] {' -> '.join(mns)}"
    if len(addrs) == 1:
        return f"[auto-inferred] single-word {mns[0]} EOM sentinel"

    loop_codes = ["".join(str(b) for b in words[a][37:41]) for a in addrs if any(words[a][37:41])]
    if loop_codes:
        if "1100" in loop_codes:
            return "[auto-inferred] lmw hardware loop"
        if "1101" in loop_codes:
            return "[auto-inferred] stmw hardware loop"
        if "0110" in loop_codes:
            return "[auto-inferred] lswi (word+byte) hardware loop"
        if "0001" in loop_codes and len(addrs) <= 5:
            return "[auto-inferred] lswi (byte-only) hardware loop"
        if "0111" in loop_codes:
            return "[auto-inferred] stswi (word+byte) hardware loop"
        if "0010" in loop_codes:
            return "[auto-inferred] stswi (byte-only) hardware loop"
        if "1111" in loop_codes or "1010" in loop_codes:
            parts = []
            if mns[0] in ("srawi", "sradi"):
                parts.append(f"{mns[0]}/mtspr prefix")
            loop_modes = []
            if "1111" in loop_codes:
                loop_modes.append("word+byte")
            if "1010" in loop_codes:
                loop_modes.append("byte-only")
            parts.append(f"stswx ({' & '.join(loop_modes)}) loops")
            last_lp = max(i for i, a in enumerate(addrs) if any(words[a][37:41]))
            tail = addrs[last_lp + 1 :]
            if len(tail) >= 5:
                tail_sum = infer_routine_summary(tail, words, decoded, "EOM").replace("[auto-inferred] ", "")
                parts.append(f"trailing {tail_sum}")
            return f"[auto-inferred] {' + '.join(parts)}"
        if "1110" in loop_codes:
            last_lp = max(i for i, a in enumerate(addrs) if any(words[a][37:41]))
            tail = [decoded[a]["mn"] for a in addrs[last_lp + 1 :]]
            tail_note = f" + trailing {len(tail)}x {tail[0]} residual" if (tail and len(set(tail)) == 1) else ""
            return f"[auto-inferred] lswx (word+byte) hardware loop{tail_note}"
        if "1001" in loop_codes:
            return "[auto-inferred] lswx (byte-only) hardware loop"

    if counts.get("mtocrf", 0) >= 4:
        return f"[auto-inferred] mtcrf ({counts['mtocrf']}x mtocrf walking FXM 0x80..0x01)"
    if counts.get("sync", 0) >= 2 and "isync" in counts:
        return "[auto-inferred] context-sync wrapper (sync -> <macro_op31> -> sync -> isync)"
    if "isync" in counts and "mfspr" in counts and "mtspr" in counts:
        spr_nums = sorted({d["sh5"] for d in infos if d["mn"] in ("mfspr", "mtspr")})
        li_vals = {d["o0"]: d["imm11"] for d in infos if d["mn"] == "li"}
        set_bits = [f"b{d['mb']}" for d in infos if d["mn"] == "rldimi" and li_vals.get(d["o0"]) == -1]
        clr_bits = [f"b{d['mb']}" for d in infos if d["mn"] == "rldimi" and li_vals.get(d["o0"]) == 0]
        ops = []
        if set_bits:
            ops.append("set " + "/".join(set_bits))
        if clr_bits:
            ops.append("clear " + "/".join(clr_bits))
        detail = f" (PPC MSB-0: {', '.join(ops)})" if ops else ""
        spr_str = "/".join(str(s) for s in spr_nums)
        return f"[auto-inferred] internal SPR index ispr({spr_str}) bit-toggle{detail} + isync"
    if counts.get("fpd_xo64*", 0) == 2:
        return "[auto-inferred] 2-cycle FP control (op63/xo=64; cf. mcrfs)"

    body_start = _find_active_body_start(addrs, decoded)
    prefix_note = f" (+ {body_start}-word leading residual prefix)" if body_start > 0 else ""
    body_addrs = addrs[body_start:]
    body_infos = [decoded[a] for a in body_addrs]
    body_mns = [d["mn"] for d in body_infos]
    bcounts = {}
    for m in body_mns:
        bcounts[m] = bcounts.get(m, 0) + 1

    ra_update = (body_infos[-1]["mn"] == "addi" and body_infos[-1]["o0"] == "RA") or (
        body_infos[-1]["mn"] == "or" and body_infos[-1]["o1"] == "RA"
    )
    has_cmpi = body_mns[-1] == "cmpi"
    has_rb = any(
        words[a][30:33] == [0, 0, 1] and b2i(words[a][1:7]) == 31 and b2i(words[a][7:17]) == 266
        for a in body_addrs
    )

    if "lfsx*" in bcounts and bcounts.get("lwz", 0) == 2:
        return f"[auto-inferred] unaligned {_ppc_form_name('lfd', has_rb, ra_update)} (2x lwz -> FPR){prefix_note}"
    if "stfd" in bcounts and "int60*" in bcounts:
        return f"[auto-inferred] unaligned {_ppc_form_name('stfd', has_rb, ra_update)} (hi/lo word FP store){prefix_note}"
    if "extsw" in bcounts and "lwz" in bcounts:
        return f"[auto-inferred] aligned {_ppc_form_name('lwa', has_rb, ra_update)} (lwz + extsw){prefix_note}"
    if "extsh" in bcounts and "lhz" in bcounts:
        return f"[auto-inferred] aligned {_ppc_form_name('lha', has_rb, ra_update)} (lhz + extsh){prefix_note}"
    if bcounts.get("lbz", 0) == 8:
        rld_sh = [d["sh"] for d in body_infos if d["mn"] == "rldimi"]
        if len(rld_sh) >= 2 and rld_sh[0] < rld_sh[-1]:
            return f"[auto-inferred] byte-reversed 8-byte load (X-form, 8x lbz){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('ld', has_rb, ra_update)} (byte-wise, 8x lbz){prefix_note}"
    if bcounts.get("stb", 0) == 8:
        rld_sh = [d["sh"] for d in body_infos if d["mn"] == "rldicl"]
        if len(rld_sh) >= 2 and rld_sh[0] == 0 and rld_sh[1] == 56:
            return f"[auto-inferred] byte-reversed 8-byte store (X-form, 8x stb){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('std', has_rb, ra_update)} (byte-wise, 8x stb){prefix_note}"
    if bcounts.get("lbz", 0) == 4:
        if "sradi_noca*" in bcounts:
            return f"[auto-inferred] unaligned {_ppc_form_name('lwa', has_rb, ra_update)} (4x lbz + sign-ext){prefix_note}"
        rlw_sh = [d["sh"] for d in body_infos if d["mn"] == "rlwimi"]
        if len(rlw_sh) >= 2 and rlw_sh[0] < rlw_sh[-1]:
            return f"[auto-inferred] byte-reversed 4-byte load / lwbrx (X-form, 4x lbz){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('lwz', has_rb, ra_update)} (4x lbz){prefix_note}"
    if bcounts.get("stb", 0) == 4:
        rlw_sh = [d["sh"] for d in body_infos if d["mn"] == "rlwimi"]
        if len(rlw_sh) >= 2 and rlw_sh[0] == 0:
            return f"[auto-inferred] byte-reversed 4-byte store / stwbrx (X-form, 4x stb){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('stw', has_rb, ra_update)} (4x stb){prefix_note}"
    if bcounts.get("lbz", 0) == 2:
        if "sradi_noca*" in bcounts:
            return f"[auto-inferred] unaligned {_ppc_form_name('lha', has_rb, ra_update)} (2x lbz + sign-ext){prefix_note}"
        rlw_sh = [d["sh"] for d in body_infos if d["mn"] == "rlwimi"]
        if rlw_sh and rlw_sh[0] == 8:
            return f"[auto-inferred] byte-reversed 2-byte load / lhbrx (X-form, 2x lbz){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('lhz', has_rb, ra_update)} (2x lbz){prefix_note}"
    if bcounts.get("stb", 0) == 2:
        rlw_sh = [d["sh"] for d in body_infos if d["mn"] == "rlwimi"]
        if rlw_sh and rlw_sh[0] == 0:
            return f"[auto-inferred] byte-reversed 2-byte store / sthbrx (X-form, 2x stb){prefix_note}"
        return f"[auto-inferred] unaligned {_ppc_form_name('sth', has_rb, ra_update)} (2x stb){prefix_note}"
    if bcounts.get("lwz", 0) == 2 and "rldimi" in bcounts:
        return f"[auto-inferred] word-aligned {_ppc_form_name('ld', has_rb, ra_update)} (2x lwz){prefix_note}"
    if bcounts.get("stw", 0) == 2 and "rldicl" in bcounts:
        return f"[auto-inferred] word-aligned {_ppc_form_name('std', has_rb, ra_update)} (2x stw){prefix_note}"
    if "rldic" in bcounts and "sradi_noca*" in bcounts and bcounts.get("lbz", 0) == 0:
        sh = next(d["sh"] for d in body_infos if d["mn"] == "sradi_noca*")
        ext_name = {32: "extsw", 48: "extsh", 56: "extsb"}.get(sh, f"sign-ext(sh={sh})")
        return f"[auto-inferred] {ext_name}{'.' if has_cmpi else ''}"
    if "sradi" in bcounts:
        return f"[auto-inferred] sradi{'.' if has_cmpi else ''} (XER[CA]{' + CR0' if has_cmpi else ''})"
    if "srawi" in bcounts:
        return f"[auto-inferred] srawi{'.' if has_cmpi else ''} (XER[CA]{' + CR0' if has_cmpi else ''})"
    macro_ops = [d["mn"] for d in body_infos if d["is_macro"]]
    if macro_ops:
        has_mtspr0 = any(d["mn"] == "mtspr" and d["sh5"] == 0 for d in body_infos)
        if has_mtspr0:
            suffix = " + cmpi (CR0)" if has_cmpi else ""
            return f"[auto-inferred] mtspr(ispr=0) + {macro_ops[0]}{suffix}"
        if "mtspr" in bcounts or "mfspr" in bcounts:
            seq = [f"{d['mn']}(ispr={d['sh5']})" if d["mn"] in ("mtspr", "mfspr") else d["mn"] for d in body_infos]
            return f"[auto-inferred] {' -> '.join(seq)}"
        suffix = " + cmpi (CR0)" if has_cmpi else ""
        return f"[auto-inferred] {macro_ops[0]}{suffix}"
    if "mtspr" in bcounts or "mfspr" in bcounts:
        seq = [f"{d['mn']}(ispr={d['sh5']})" if d["mn"] in ("mtspr", "mfspr") else d["mn"] for d in body_infos]
        return f"[auto-inferred] internal SPR sequence ({' -> '.join(seq)})"
    return f"[auto-inferred / residual?] {' -> '.join(body_mns[:6])}{' ...' if len(body_mns) > 6 else ''}"


def parse_allow_gaps(raw):
    allowed = set()
    if not raw:
        return allowed
    for token in raw.split(","):
        token = token.strip()
        if not token:
            continue
        if ".." in token:
            s_str, e_str = token.split("..", 1)
            allowed.add((int(s_str, 16), int(e_str, 16)))
        else:
            v = int(token, 16)
            allowed.add((v, v))
    return allowed


def parse_allow_words(raw):
    allowed = set()
    if not raw:
        return allowed
    for token in raw.split(","):
        token = token.strip()
        if token:
            allowed.add(int(token, 16))
    return allowed


def _collect_key_map(audit):
    """Map addr -> set of canonical (tier, flag_key) tuples."""
    out = defaultdict(set)
    for a, fl in audit["word_flags_t1"].items():
        for k, _ in fl:
            out[a].add(("Tier-1", k))
    for a, fl in audit["word_flags_t2"].items():
        for k, _ in fl:
            out[a].add(("Tier-2", k))
    return out


def run_diff_check(words_old, audit_old, words_new, audit_new, old_name, new_name):
    """
    Compare two 1024x60 readouts bit-by-bit, score predictions broken down by detector class,
    and audit the re-read itself for resolved, remaining, and newly introduced flags.
    """
    predictions = audit_old["predictions"]
    actual_changes = {}
    for a in range(1024):
        for b in range(60):
            if words_old[a][b] != words_new[a][b]:
                actual_changes[(a, b)] = (words_old[a][b], words_new[a][b])

    confirmed, unchanged = [], []
    by_detector = defaultdict(lambda: {"predicted": 0, "confirmed": 0, "unchanged": 0})

    for (a, b), (v_old, v_pred, srcs) in sorted(predictions.items()):
        flipped = (a, b) in actual_changes
        if flipped:
            confirmed.append((a, b, v_old, actual_changes[(a, b)][1], srcs))
        else:
            unchanged.append((a, b, v_old, v_pred, srcs))
        for src_name in srcs:
            by_detector[src_name]["predicted"] += 1
            if flipped:
                by_detector[src_name]["confirmed"] += 1
            else:
                by_detector[src_name]["unchanged"] += 1

    unpredicted = [
        (a, b, v_old, v_new)
        for (a, b), (v_old, v_new) in sorted(actual_changes.items())
        if (a, b) not in predictions
    ]

    print(f"=== Readout Diff: {old_name} -> {new_name} ===")
    print(f"Total changed bits     : {len(actual_changes)}")
    print(f"Predicted (word, bit)  : {len(predictions)} distinct sites -> {len(confirmed)} confirmed, {len(unchanged)} unchanged")
    print("Prediction breakdown by detector class:")
    for det in sorted(by_detector):
        st = by_detector[det]
        print(f"  {det:<18s} : {st['confirmed']:2d}/{st['predicted']:2d} confirmed, {st['unchanged']:2d} unchanged")
    print(f"Unpredicted bit flips  : {len(unpredicted)}")
    for a, b, vo, vn, srcs in confirmed:
        print(f"  [CONFIRMED]   0x{a:03X} (f{255-a//4:03d}.{a%4}) b{b:02d}: {vo}->{vn} ({', '.join(srcs)})")
    for a, b, vo, vp, srcs in unchanged:
        print(f"  [UNCHANGED]   0x{a:03X} (f{255-a//4:03d}.{a%4}) b{b:02d}: stayed {vo}, pred={vp} ({', '.join(srcs)})")
    for a, b, vo, vn in unpredicted:
        print(f"  [UNPREDICTED] 0x{a:03X} (f{255-a//4:03d}.{a%4}) b{b:02d}: {vo}->{vn}")

    # Full audit comparison on the re-read
    old_map = _collect_key_map(audit_old)
    new_map = _collect_key_map(audit_new)
    all_addrs = sorted(set(old_map) | set(new_map))

    resolved_flags, remaining_flags, new_flags = [], [], []
    for a in all_addrs:
        o_set = old_map.get(a, set())
        n_set = new_map.get(a, set())
        for item in sorted(o_set - n_set):
            resolved_flags.append((a, item[0], item[1]))
        for item in sorted(o_set & n_set):
            remaining_flags.append((a, item[0], item[1]))
        for item in sorted(n_set - o_set):
            new_flags.append((a, item[0], item[1]))

    old_t1 = sum(audit_old["tier1"].values())
    new_t1 = sum(audit_new["tier1"].values())
    old_t2 = sum(audit_old["tier2"].values())
    new_t2 = sum(audit_new["tier2"].values())
    old_unterm = [g for g in audit_old["gaps"] if g[2] == "unterminated"]
    new_unterm = [g for g in audit_new["gaps"] if g[2] == "unterminated"]

    print(f"=== Re-read Audit: {new_name} ===")
    print(f"Tier-1 flags           : {old_t1} -> {new_t1}  [tied-zero={audit_new['tier1']['TIED_ZERO_NONZERO']}, b50!=b54={audit_new['tier1']['MIRROR_MISMATCH']}]")
    print(f"Tier-2 raw flags       : {old_t2} -> {new_t2}  [pipe-op={audit_new['tier2']['PIPE_OP_OUTLIER']}, sibling={audit_new['tier2']['SIBLING_OUTLIER']}, struct={audit_new['tier2']['STRUCT_ANOMALY']}]")
    print(f"Distinct (word, bit)   : {len(audit_old['predictions'])} -> {len(audit_new['predictions'])}")
    print(f"Unterminated gaps      : {len(old_unterm)} -> {len(new_unterm)}")
    print(f"Flag delta             : {len(resolved_flags)} resolved, {len(remaining_flags)} remaining, {len(new_flags)} NEW")
    for a, tier, key in new_flags:
        print(f"  [NEW FLAG]       0x{a:03X} (f{255-a//4:03d}.{a%4}) [{tier}] {key}")
    for a, tier, key in remaining_flags:
        print(f"  [REMAINING FLAG] 0x{a:03X} (f{255-a//4:03d}.{a%4}) [{tier}] {key}")


def main():
    pos_args = []
    strict = False
    fail_on = "tier2"  # Default gates both Tier-1 and Tier-2
    allow_gaps_raw = ""
    allow_words_raw = ""
    baseline_path = None
    write_baseline_path = None
    diff_path = None
    show_dataflow_notes = False

    for arg in sys.argv[1:]:
        if arg == "--strict":
            strict = True
        elif arg.startswith("--fail-on="):
            fail_on = arg.split("=", 1)[1].strip().lower()
            if fail_on not in ("tier1", "tier2", "all"):
                cli_error("Args", f"Invalid --fail-on value: {fail_on!r} (expected tier1|tier2|all)")
        elif arg.startswith("--allow-gaps="):
            allow_gaps_raw = arg.split("=", 1)[1]
        elif arg.startswith("--allow-words="):
            allow_words_raw = arg.split("=", 1)[1]
        elif arg.startswith("--baseline="):
            baseline_path = Path(arg.split("=", 1)[1])
        elif arg.startswith("--write-baseline="):
            write_baseline_path = Path(arg.split("=", 1)[1])
        elif arg.startswith("--diff="):
            diff_path = Path(arg.split("=", 1)[1])
        elif arg == "--dataflow-notes":
            show_dataflow_notes = True
        elif arg.startswith("--"):
            cli_error("Args", f"Unknown option: {arg}")
        else:
            pos_args.append(arg)

    try:
        allowed_gaps = parse_allow_gaps(allow_gaps_raw)
        allowed_words = parse_allow_words(allow_words_raw)
    except ValueError as exc:
        cli_error("Args", f"Invalid hex address/range in CLI option: {exc}")

    baseline_words = {}
    baseline_gaps = set()
    if baseline_path is not None:
        baseline_words, baseline_gaps = load_baseline(baseline_path)
        allowed_gaps |= baseline_gaps

    base = Path(__file__).resolve().parent
    src = Path(pos_args[0]) if len(pos_args) >= 1 else base / "map.txt"
    dst = Path(pos_args[1]) if len(pos_args) >= 2 else base / "ppu_microcode_disasm_v9.txt"

    words, sha256 = load_words(src, label="Input")
    audit = audit_words(words, show_dataflow_notes=show_dataflow_notes)

    decoded = audit["decoded"]
    gaps = audit["gaps"]
    routines = audit["routines"]
    pipe_covered = audit["pipe_covered"]
    sibling_covered = audit["sibling_covered"]
    word_flags_t1 = audit["word_flags_t1"]
    word_flags_t2 = audit["word_flags_t2"]
    word_flags_t3 = audit["word_flags_t3"]
    tier1 = audit["tier1"]
    tier2 = audit["tier2"]
    tier3 = audit["tier3"]
    predictions = audit["predictions"]
    ps_distinct_sites = audit["ps_distinct_sites"]

    gaps_eom = [g for g in gaps if g[2] == "after_eom"]
    gaps_loop = [g for g in gaps if g[2] == "after_loop"]
    gaps_unterm = [g for g in gaps if g[2] == "unterminated"]
    gaps_lead = [g for g in gaps if g[2] == "leading"]
    unterm_set = {(g[0], g[1]) for g in gaps_unterm}
    unallowed_unterm = [g for g in gaps_unterm if (g[0], g[1]) not in allowed_gaps]

    # Evaluate baseline status & detect silent resolutions / bit changes
    unverified_baselined_hits = set()
    resolved_baselined_words = []
    changed_baselined_words = []
    partial_resolved_words = []
    resolved_baselined_gaps = sorted(g for g in baseline_gaps if g not in unterm_set)

    if baseline_words:
        for addr, entry in sorted(baseline_words.items()):
            cur_bits = "".join(str(b) for b in words[addr])
            cur_keys = {k for k, _ in word_flags_t1.get(addr, []) + word_flags_t2.get(addr, [])}
            bits_changed = cur_bits != entry["bits"]
            if not cur_keys:
                resolved_baselined_words.append((addr, bits_changed))
            elif bits_changed:
                changed_baselined_words.append((addr, sorted(cur_keys)))
            elif cur_keys < entry["flag_keys"]:
                partial_resolved_words.append((addr, sorted(entry["flag_keys"] - cur_keys)))

    def is_word_baselined(addr, flag_tuples):
        if addr in allowed_words:
            return True
        if addr not in baseline_words:
            return False
        cur_bits = "".join(str(b) for b in words[addr])
        entry = baseline_words[addr]
        cur_keys = {k for k, _ in flag_tuples}
        if entry["bits"] == cur_bits and cur_keys.issubset(entry["flag_keys"]):
            if entry["status"] != "verified_silicon":
                unverified_baselined_hits.add(addr)
            return True
        return False

    unbaselined_t1 = [a for a, fl in sorted(word_flags_t1.items()) if not is_word_baselined(a, fl)]
    unbaselined_t2 = [a for a, fl in sorted(word_flags_t2.items()) if not is_word_baselined(a, fl)]

    if write_baseline_path is not None:
        all_flagged_addrs = sorted(set(word_flags_t1) | set(word_flags_t2))
        b_out = {
            "schema_version": BASELINE_SCHEMA_VERSION,
            "note": "Baseline tracks known unverified readout anomalies using stable flag_keys (no dynamic counts). "
                    "Change status to 'verified_silicon' ONLY after re-verifying against primary SEM imagery.",
            "source_file": src.name,
            "source_sha256": sha256,
            "allowed_unterminated_gaps": [f"0x{s:03X}..0x{e:03X}" for s, e, _ in gaps_unterm],
            "baselined_words": {
                f"0x{a:03X}": {
                    "file_pos": f"f{255 - a // 4:03d}.{a % 4}",
                    "status": "unverified_known_issue",
                    "bits": "".join(str(b) for b in words[a]),
                    "flag_keys": [k for k, _ in word_flags_t1[a] + word_flags_t2[a]],
                    "display_flags": [d for _, d in word_flags_t1[a] + word_flags_t2[a]],
                }
                for a in all_flagged_addrs
            },
        }
        write_baseline_path.write_text(json.dumps(b_out, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote v2 baseline ({len(all_flagged_addrs)} flagged words, {len(gaps_unterm)} gaps) to {write_baseline_path}")

    if diff_path is not None:
        words_new, _ = load_words(diff_path, label="Diff")
        audit_new = audit_words(words_new, show_dataflow_notes=show_dataflow_notes)
        run_diff_check(words, audit, words_new, audit_new, src.name, diff_path.name)

    active = sum(1 for w in words if sum(w) > 0)
    n_eom = sum(1 for _, t in routines if t == "EOM")
    n_loop = sum(1 for _, t in routines if t == "LOOP_END")
    n_frag = sum(1 for _, t in routines if t == "FRAGMENT_END")
    unterm_desc = ", ".join(f"0x{s:03X}..0x{e:03X}" for s, e, _ in gaps_unterm) or "none"

    t1_total = sum(tier1.values())
    t2_total = sum(tier2.values())
    flagged_words_all = sorted(set(word_flags_t1) | set(word_flags_t2))
    span_desc = (
        f"0x{flagged_words_all[0]:03X}..0x{flagged_words_all[-1]:03X} "
        f"(rows f{255 - flagged_words_all[-1] // 4:03d}..f{255 - flagged_words_all[0] // 4:03d})"
        if flagged_words_all
        else "none"
    )
    n_sites = len(predictions)
    n_0to1 = sum(1 for vo, vp, _ in predictions.values() if vo == 0 and vp == 1)
    n_1to0 = sum(1 for vo, vp, _ in predictions.values() if vo == 1 and vp == 0)
    ps_raw = tier2["PIPE_OP_OUTLIER"] + tier2["SIBLING_OUTLIER"]

    header = [
        "=" * 118,
        "Cell BE PPU Microcode ROM — Symbolic Disassembly (v9, Validated Baseline + Re-read Audit)",
        "=" * 118,
        f"Input file       : {src.name}  (SHA-256: {sha256})",
        "ROM geometry     : 256 rows x 240 cols (61,440 bits = 0x1E00 bytes), 4:1 column-muxed -> 1,024 x 60-bit words",
        "Logical address  : logical_addr = (255 - file_row) * 4 + way   (range 0x000..0x3FF)",
        f"Word counts      : {active} active words, {1024 - active} all-zero slots",
        f"Segmentation     : {n_eom} EOM routines (bit 41=1), {n_loop} LOOP_END routines, {n_frag} FRAGMENT_END segments",
        f"Zero-gap audit   : {len(gaps)} total gaps -> {len(gaps_eom)} after EOM, {len(gaps_loop)} after LOOP, "
        f"{len(gaps_lead)} leading, {len(gaps_unterm)} UNTERMINATED ({unterm_desc})",
        f"Detector coverage: sibling-consensus={len(sibling_covered)}/{active} ({100*len(sibling_covered)/active:.1f}%), "
        f"pipe-op-majority={len(pipe_covered)}/{active} ({100*len(pipe_covered)/active:.1f}%)",
        f"Tier-1 (Bit)     : {t1_total} self-consistency flag(s) "
        f"[tied-zero={tier1['TIED_ZERO_NONZERO']}, b50!=b54={tier1['MIRROR_MISMATCH']}]",
        f"Tier-2 (Empiric) : {t2_total} raw empirical/heuristic flag(s) "
        f"[pipe-op={tier2['PIPE_OP_OUTLIER']}, sibling={tier2['SIBLING_OUTLIER']}, struct={tier2['STRUCT_ANOMALY']}]",
        f"Distinct sites   : {n_sites} distinct (word, bit) position(s) across {len(flagged_words_all)} word(s) "
        f"[0->1:{n_0to1}, 1->0:{n_1to0}; pipe+sibling: {ps_raw} raw -> {len(ps_distinct_sites)} distinct]",
        f"Flagged span     : {span_desc}",
        f"Tier-3 (Context) : {tier3['UNINIT_T4_FLAGGED_ROUTINE']} uninit-t4 in flagged routine(s) "
        f"(may be downstream of Tier-1/2 flags), {tier3['UNINIT_T4_UNFLAGGED_ROUTINE']} in unflagged routine(s) "
        f"({'shown' if show_dataflow_notes else 'hidden; pass --dataflow-notes to show'})",
        "",
        "Provenance Legend — Architectural vs. Inferred:",
        "  [ARCHITECTURAL — PowerPC64 ISA, directly encoded in ROM bits]",
        "    - bits 1..6             : PowerPC64 primary opcode (OPCD)",
        "    - bits 7..16            : PowerPC64 10-bit XO (op 31/19/63) or MD/M-form MB/ME/XO3/SH[5]",
        "    - bits 7..17            : Signed 11-bit immediate / displacement (addi, lwz, stw, lbz, stb, lhz)",
        "    - bits 43..46 || 13..16 : mtocrf 8-bit FXM walking mask (with bit 42=1)",
        "  [INFERRED — Reverse-engineered nomenclature, NOT official IBM RTL names]",
        "    - Column labels         : pay (7..23), mux (T0|T1|T2 = 24..32), c (33..36), ra (42..46), p (47..50)",
        "    - Control tags          : LOOP (37..40), EOM (41), b54 (mirror of b50)",
        "    - Internal SPR index    : ispr(N) denotes the raw 5-bit index in bits 42..46 (NOT an architected SPR #)",
        "    - Mux operands          : t0..t4 (t4 gated by b23 + b42/b43), spr_tmp, loop_wreg, loop_breg, str_*",
        "    - Non-ISA mnemonics (*) : sradi_noca* (op31/xo=831), int60* (op60), lfsx* (b0=1 op31/xo=535),",
        "                              fpd_xo64* (op63/xo=64), ctrl* (op0)",
        "    - Routine headers       : [auto-inferred] dynamically from decoded micro-ops; actual macro-opcode ->",
        "                              entry-address dispatch bindings live in the PPU decode PLA (external to ROM).",
        "",
        "Methodological Limitations:",
        "  - Raw input bits are NEVER modified. All flags and routine summaries are computed dynamically from input.",
        "  - Tier-1 flags check internal bit-level invariants. Tier-2 flags are empirical/heuristic consensus outliers",
        "    (with hand-tuned thresholds and 3 STRUCT_ANOMALY rules partly motivated by inspecting map.txt).",
        "  - Zero flags outside the flagged span means no detector fired there — NOT that uncovered words (e.g. unique",
        "    routines with <2 sibling peers) are proven clean. Live PPE semantics cannot be verified from ROM alone.",
        "=" * 118,
        "",
    ]

    lines = list(header)
    for idx, (addrs, term) in enumerate(routines):
        s, e = addrs[0], addrs[-1]
        summary = infer_routine_summary(addrs, words, decoded, term)
        lines.append(f"=== Routine {idx:03d} | 0x{s:03X}..0x{e:03X} (len={len(addrs):2d}, {term}) | {summary} ===")
        for a in addrs:
            w = words[a]
            fr, way = 255 - (a // 4), a % 4
            asm = decoded[a]["asm"]
            pay = "".join(str(b) for b in w[7:24])
            mux = f"{''.join(str(b) for b in w[24:27])}|{''.join(str(b) for b in w[27:30])}|{''.join(str(b) for b in w[30:33])}"
            ctl = "".join(str(b) for b in w[33:37])
            lp = "".join(str(b) for b in w[37:41])
            ra = "".join(str(b) for b in w[42:47])
            pipe = "".join(str(b) for b in w[47:51])
            tags = []
            if lp != "0000":
                tags.append(f"LOOP={lp}")
            if w[41]:
                tags.append("EOM")
            tags.extend(disp for _, disp in word_flags_t1.get(a, []))
            tags.extend(disp for _, disp in word_flags_t2.get(a, []))
            tags.extend(word_flags_t3.get(a, []))
            tag_str = f" ; {' '.join(tags)}" if tags else ""
            lines.append(
                f"  0x{a:03X} (f{fr:03d}.{way}) b0={w[0]} {asm:<36s} | pay={pay} mux={mux} c={ctl} ra={ra} p={pipe}{tag_str}"
            )
        lines.append("")

    dst.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Wrote {active} active micro-ops ({n_eom} EOM, {n_loop} LOOP_END, {n_frag} FRAGMENT_END) to {dst}")

    if resolved_baselined_words:
        rdesc = ", ".join(
            f"0x{a:03X}({'bits changed' if chg else 'bits unchanged'})"
            for a, chg in resolved_baselined_words
        )
        print(f"INFO(Baseline): {len(resolved_baselined_words)} baselined word(s) resolved (no longer flagged): {rdesc}", file=sys.stderr)
    if partial_resolved_words:
        pdesc = ", ".join(f"0x{a:03X}({';'.join(ks)})" for a, ks in partial_resolved_words)
        print(f"INFO(Baseline): {len(partial_resolved_words)} baselined word(s) had flags resolved: {pdesc}", file=sys.stderr)
    if resolved_baselined_gaps:
        gdesc = ", ".join(f"0x{s:03X}..0x{e:03X}" for s, e in resolved_baselined_gaps)
        print(f"INFO(Baseline): {len(resolved_baselined_gaps)} baselined gap(s) resolved: {gdesc}", file=sys.stderr)
    if changed_baselined_words:
        cdesc = ", ".join(f"0x{a:03X}" for a, _ in changed_baselined_words)
        print(f"WARN(Baseline): {len(changed_baselined_words)} baselined word(s) changed bits and remain flagged: {cdesc}", file=sys.stderr)
    if unverified_baselined_hits:
        print(
            f"INFO(Baseline): {len(unverified_baselined_hits)} suppressed word(s) are marked "
            f"'unverified_known_issue' (re-image pending)",
            file=sys.stderr,
        )
    if unbaselined_t1:
        print(
            f"ERROR(Tier-1): {len(unbaselined_t1)} unbaselined bit-consistency word(s): "
            f"{', '.join(f'0x{a:03X}' for a in unbaselined_t1)}",
            file=sys.stderr,
        )
    if unbaselined_t2:
        print(
            f"WARN(Tier-2): {len(unbaselined_t2)} unbaselined empirical/heuristic word(s): "
            f"{', '.join(f'0x{a:03X}' for a in unbaselined_t2)}",
            file=sys.stderr,
        )
    if unallowed_unterm:
        udesc = ", ".join(f"0x{s:03X}..0x{e:03X}" for s, e, _ in unallowed_unterm)
        print(f"WARN(Gaps): {len(unallowed_unterm)} unbaselined unterminated gap(s) ({udesc})", file=sys.stderr)

    if strict:
        fail = False
        if fail_on == "tier1":
            fail = (len(unbaselined_t1) > 0) or (len(unallowed_unterm) > 0)
        elif fail_on == "tier2":
            fail = (len(unbaselined_t1) > 0) or (len(unbaselined_t2) > 0) or (len(unallowed_unterm) > 0)
        elif fail_on == "all":
            fail = (
                (len(unbaselined_t1) > 0)
                or (len(unbaselined_t2) > 0)
                or (tier3["UNINIT_T4_FLAGGED_ROUTINE"] + tier3["UNINIT_T4_UNFLAGGED_ROUTINE"] > 0)
                or (len(unallowed_unterm) > 0)
            )
        if fail:
            sys.exit(2)


if __name__ == "__main__":
    main()
