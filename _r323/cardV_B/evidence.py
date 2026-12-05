#!/usr/bin/env python3
"""R323V Card B: one streaming TSV pass, bounded PE reads, bounded symbol reads.

Records all C7 /0 stores of 0x7e4dd8 inside the strict ret body, including
both mod=10 disp32 and mod=01 disp8 forms.
"""
import hashlib
import json
import os

from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r323/cardV_B/result.txt")

LO, HI = 0x665647, 0x667A26
TARGET_WRITES = (0x665FF9, 0x66608E)
CALL_ADDRS = (0x665FE8, 0x66607D)
FAKE_ADDRS = (0x665FE9, 0x66607E)
EXPECTED_CTRL = {
    0x665647: ("c20400", "ret", "4"),
    0x665FE8: ("e8f31be1ff", "call", "0x477be0"),
    0x665FF9: ("c786cc060000d84d7e00", "mov", "dword ptr [esi + 0x6cc], 0x7e4dd8"),
    0x66607D: ("e85e1be1ff", "call", "0x477be0"),
    0x66608E: ("c78634070000d84d7e00", "mov", "dword ptr [esi + 0x734], 0x7e4dd8"),
    0x667A26: ("c3", "ret", ""),
}
VTABLE = 0x7E4DD8
CTOR = 0x477BE0

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False  # streaming: no whole-text detail disassembly


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def imm32_from_bytes(raw):
    b = bytes.fromhex(raw)
    if len(b) == 6 and b[0] == 0xC7:
        return int.from_bytes(b[2:6], "little")
    return None


def parse_mov_insn(addr, raw, mnemonic, operands):
    """Parse C7 /0 ModRM disp8/disp32 stores and return (base, disp, imm32)."""
    b = bytes.fromhex(raw)
    if len(b) not in (7, 10) or b[0] != 0xC7:
        return None
    modrm = b[1]
    mod = (modrm >> 6) & 3
    if mod not in (1, 2) or ((modrm >> 3) & 7) != 0:
        return None
    rm = modrm & 7
    idx = 2
    base = None
    if rm == 4:
        sib = b[idx]
        idx += 1
        base_reg = sib & 7
        if base_reg == 5 and mod == 0:
            return None
        base = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][base_reg]
    else:
        if rm == 5 and mod == 0:
            return None
        base = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"][rm]
    if mod == 1:
        disp = int.from_bytes(b[idx:idx + 1], "little", signed=True)
        idx += 1
    else:
        disp = int.from_bytes(b[idx:idx + 4], "little", signed=True)
        idx += 4
    imm = int.from_bytes(b[idx:idx + 4], "little")
    if imm != VTABLE:
        return None
    ops_norm = operands.replace(" ", "")
    if not ops_norm.startswith("dwordptr[%s" % base) or not ops_norm.endswith(",0x%x" % VTABLE):
        return None
    return base, disp, imm


def parse_call(raw):
    b = bytes.fromhex(raw)
    if len(b) != 5 or b[0] != 0xE8:
        return None
    rel = int.from_bytes(b[1:5], "little", signed=True)
    return rel  # caller-resolved target computed after row address known


def q(v):
    return "0x%x" % (v & 0xFFFFFFFF)


lines = []
lines.append("R323V_CARD_B_EVIDENCE")
lines.append("== CONTROLS: CORPUS ==")
for name, path in (("TSV", TSV), ("PE", PE), ("SYMBOLS", SYM)):
    lines.append("%s sha256 %s" % (name, sha256(path)))
with open(TSV, "rb") as fh:
    physical_lines = sum(1 for _ in fh)
lines.append("TSV physical lines %d" % physical_lines)

# ---- ONE streaming TSV pass ----
body_rows = 0
body_first_row = None
body_last_row = None
ret_rows_in_range = []
all_body_rows = []
wanted_rows = {}
fake_seen = {}
for rawline in open(TSV, "r", encoding="utf-8", errors="replace"):
    line = rawline.rstrip("\n")
    parts = line.split("\t")
    try:
        a = int(parts[0], 16)
    except (ValueError, IndexError):
        continue
    if a in EXPECTED_CTRL or a in FAKE_ADDRS:
        if a in FAKE_ADDRS:
            fake_seen[a] = True
        else:
            wanted_rows.setdefault(a, []).append(tuple(parts[1:4]))
    if a < LO:
        continue
    if a > HI:
        continue
    body_rows += 1
    if body_first_row is None:
        body_first_row = (a, line)
    body_last_row = (a, line)
    op = parts[2].strip().lower() if len(parts) > 2 else ""
    if op == "ret":
        ret_rows_in_range.append((a, line))
    all_body_rows.append((a, parts[1], parts[2], parts[3] if len(parts) > 3 else ""))

lines.append("== CONTROL: BODY BOUNDS ==")
lines.append("body range %s..%s inclusive" % (q(LO), q(HI)))
lines.append("body rows %d" % body_rows)
lines.append("body first row addr %s" % q(body_first_row[0]))
lines.append("body last row addr %s" % q(body_last_row[0]))
lines.append("ret rows inside body %d" % len(ret_rows_in_range))
for a, line in ret_rows_in_range:
    lines.append("ret %s %s" % (q(a), line))

# ---- classify writes and calls from the in-body stream ----
writes = []
calls = []
for a, raw, mnem, ops in all_body_rows:
    w = parse_mov_insn(a, raw, mnem, ops)
    if w is not None:
        writes.append({"addr": a, "bytes": raw, "mnemonic": mnem, "operands": ops,
                       "base": w[0], "disp": w[1], "imm": w[2]})
    rel = parse_call(raw)
    if rel is not None and (a + 5 + rel) == CTOR:
        calls.append({"addr": a, "bytes": raw, "target": CTOR})

lines.append("== DECODED 0x7e4dd8 WRITES ==")
lines.append("write count %d" % len(writes))
lines.append("all bytes start c7: %s" % ("yes" if all(w["bytes"].startswith("c7") for w in writes) else "no"))
mod32 = sum(1 for w in writes if len(bytes.fromhex(w["bytes"])) == 10)
mod8 = sum(1 for w in writes if len(bytes.fromhex(w["bytes"])) == 7)
lines.append("C7 forms: mod10_disp32=%d mod01_disp8=%d" % (mod32, mod8))
lines.append("store width: all dword ptr written = %s" % (
    "yes" if all("dword ptr" in w["operands"] for w in writes) else "no"))
for w in writes:
    lines.append("W %s %s %s %s base=%s disp=%s imm=%s" % (
        q(w["addr"]), w["bytes"], w["mnemonic"], w["operands"],
        w["base"], q(w["disp"]), q(w["imm"])))

from collections import Counter
by_base = {}
for w in writes:
    by_base.setdefault(w["base"], []).append(w["disp"])
lines.append("== DISPLACEMENT MULTISET BY BASE ==")
for base in sorted(by_base):
    ds = by_base[base]
    c = Counter(ds)
    lines.append("BASE %s count %d distinct %d" % (base, len(ds), len(c)))
    for d, n in sorted(c.items()):
        lines.append("  disp %s count %d" % (q(d), n))
all_disp = sorted(set(w["disp"] for w in writes))
lines.append("ALL distinct disp32 count %d" % len(all_disp))
lines.append("ALL distinct disp32 %s" % ",".join(q(d) for d in all_disp))

lines.append("== DIRECT E8 CALLS TO 0x477be0 ==")
lines.append("call count %d" % len(calls))
for c in calls:
    lines.append("C %s %s target=%s" % (q(c["addr"]), c["bytes"], q(c["target"])))

lines.append("== CONSTRUCTOR TO SLOT ADJACENCY ==")
for call_addr, slot_addr in zip(CALL_ADDRS, TARGET_WRITES):
    nearest = None
    for w in writes:
        if w["addr"] > call_addr and (nearest is None or w["addr"] < nearest["addr"]):
            nearest = w
    between_calls = [c for c in calls if call_addr < c["addr"] < nearest["addr"]]
    target_w = next((w for w in writes if w["addr"] == slot_addr), None)
    same_base_between = []
    if target_w:
        same_base_between = [w for w in writes
                             if call_addr < w["addr"] < slot_addr
                             and w["base"] == target_w["base"]]
    lines.append("CALL %s -> nearest write %s base=%s disp=%s" % (
        q(call_addr), q(nearest["addr"]), nearest["base"], q(nearest["disp"])))
    lines.append("  target slot %s present=%s" % (q(slot_addr), "yes" if target_w else "no"))
    lines.append("  nearest is target slot: %s" % ("yes" if nearest["addr"] == slot_addr else "no"))
    lines.append("  intervening 0x477be0 calls %d" % len(between_calls))
    for c in between_calls:
        lines.append("    intervening call %s" % q(c["addr"]))
    lines.append("  same-base decoded writes between call and slot %d" % len(same_base_between))
    for w in same_base_between:
        lines.append("    same-base write %s disp=%s" % (q(w["addr"]), q(w["disp"])))
    lines.append("  bytes from call end to slot start: %d" % (slot_addr - (call_addr + 5)))
    lines.append("  total bytes covered call-to-slot: %d" % (slot_addr - call_addr))

# ---- address ordered sequence ----
ordered = sorted(writes, key=lambda w: w["addr"])
lines.append("== ADDRESS ORDERED DISPLACEMENT SEQUENCE ==")
lines.append("POS addr disp base label")
for i, w in enumerate(ordered, 1):
    mark = ""
    if w["disp"] in (0x6CC, 0x734):
        mark = " TARGET_DISP"
    lines.append("%d %s %s %s%s" % (i, q(w["addr"]), q(w["disp"]), w["base"], mark))
lines.append("COMPACT %s" % ",".join("%s@%s" % (q(w["disp"]), w["base"]) for w in ordered))
for d in (0x6CC, 0x734):
    pos = [i for i, w in enumerate(ordered, 1) if w["disp"] == d]
    lines.append("POSITION disp %s at %s" % (q(d), ",".join(str(p) for p in pos)))

# ---- bounded PE reads ----
pe = pefile.PE(PE, fast_load=True)
lines.append("== PE ANCHORS ==")
lines.append("ImageBase %s" % q(pe.OPTIONAL_HEADER.ImageBase))
for a in TARGET_WRITES:
    rva = a - pe.OPTIONAL_HEADER.ImageBase
    off = pe.get_offset_from_rva(rva)
    with open(PE, "rb") as fh:
        fh.seek(off)
        blob = fh.read(64)
    w = next((w for w in writes if w["addr"] == a), None)
    fields = "no TSV write"
    if w:
        b = bytes.fromhex(w["bytes"])
        mod = (b[1] >> 6) & 3
        idx = 2
        if (b[1] & 7) == 4:
            idx += 1
        disp_len = 1 if mod == 1 else 4
        disp = int.from_bytes(b[idx:idx + disp_len], "little", signed=True)
        idx += disp_len
        imm = int.from_bytes(b[idx:idx + 4], "little")
        fields = "disp=%s immediate=%s" % (q(disp), q(imm))
    lines.append("ANCHOR %s rva=%s file_offset=%s bytes64=%s %s" % (
        q(a), q(rva), q(off), blob.hex(), fields))
    lines.append("  PE_TSV_MATCH %s" % ("yes" if blob[:10].hex() == w["bytes"] else "no"))

# ---- bounded symbols.json reads (only the vtable owner) ----
with open(SYM, "r", encoding="utf-8", errors="replace") as fh:
    sym = json.load(fh)
owner = None
for name, cls in sym["classes"].items():
    if str(cls.get("vtable_va", "")).upper().lstrip("0") == "7E4DD8":
        owner = (name, cls)
        break
lines.append("== SYMBOL MAPPING ==")
if owner:
    lines.append("vtable %s owner %s kind=%s col=%s type_descriptor=%s" % (
        q(VTABLE), owner[0], owner[1].get("kind"),
        owner[1].get("col_va"), owner[1].get("type_descriptor_va")))
else:
    lines.append("vtable %s owner not found in classes" % q(VTABLE))

# ---- explicit positive and negative controls ----
lines.append("== CONTROL: EXACT TSV ROWS ==")
all_ctrl_ok = True
for a in sorted(EXPECTED_CTRL):
    vals = wanted_rows.get(a, [])
    exp = EXPECTED_CTRL[a]
    ok = len(vals) == 1 and tuple(vals[0]) == exp
    all_ctrl_ok &= ok
    lines.append("ROW %s present=%s exact=%s value=%s" % (
        q(a), "yes" if vals else "no", "yes" if ok else "no",
        repr(vals[0]) if vals else "-"))
lines.append("FAKE ROWS")
for a in sorted(FAKE_ADDRS):
    lines.append("ROW %s absent=%s" % (q(a), "yes" if a not in fake_seen and a not in wanted_rows else "no"))

lines.append("== CONTROL SUMMARY ==")
body_ok = body_first_row and body_first_row[0] == LO and body_last_row and body_last_row[0] == HI
count_ok = len(writes) == 55
ctrl_disp_ok = all(any(w["disp"] == d for w in writes) for d in (0x6CC, 0x734))
lines.append("POSITIVE body bounds exact: %s" % ("yes" if body_ok else "no"))
lines.append("POSITIVE exact rows present: %s" % ("yes" if all_ctrl_ok else "no"))
lines.append("POSITIVE fake rows absent: %s" % ("yes" if all(a not in fake_seen and a not in wanted_rows for a in FAKE_ADDRS) else "no"))
lines.append("POSITIVE 55 writes reproduced: %s" % ("yes" if count_ok else "no"))
lines.append("POSITIVE target disp32 values decoded: %s" % ("yes" if ctrl_disp_ok else "no"))
lines.append("NEGATIVE no non-C7 among decoded writes: %s" % ("yes" if all(w["bytes"].startswith("c7") for w in writes) else "no"))
lines.append("NEGATIVE no extra direct E8 calls beyond listed: %d total" % len(calls))

# ---- verdict ----
distinct_ok = len(all_disp) <= 8
recur_ok = all(sum(1 for w in writes if w["disp"] == d) >= 2 for d in (0x6CC, 0x734))
adj_ok = True
for call_addr, slot_addr in zip(CALL_ADDRS, TARGET_WRITES):
    nearest = min((w["addr"] for w in writes if w["addr"] > call_addr), default=None)
    if nearest != slot_addr:
        adj_ok = False
    if any(call_addr < c["addr"] < slot_addr for c in calls):
        adj_ok = False
    tw = next((w for w in writes if w["addr"] == slot_addr), None)
    if tw and any(call_addr < w["addr"] < slot_addr and w["base"] == tw["base"] for w in writes):
        adj_ok = False
repro_ok = count_ok and all_ctrl_ok and all(w["bytes"].startswith("c7") for w in writes)
if not repro_ok:
    verdict = "H3"
elif distinct_ok and recur_ok and adj_ok:
    verdict = "H1"
else:
    verdict = "H2"
lines.append("== VERDICT ==")
lines.append("distinct<=8 %s" % ("yes" if distinct_ok else "no"))
lines.append("targets recur>=2 %s" % ("yes" if recur_ok else "no"))
lines.append("adjacency clean %s" % ("yes" if adj_ok else "no"))
lines.append("bounded scan reproducible %s" % ("yes" if repro_ok else "no"))
lines.append("VERDICT %s" % verdict)

text = "\n".join(lines) + "\n"
BT = chr(96)
assert "\r" not in text and BT not in text
with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
    fh.write(text)
print("wrote", OUT, "lines", len(lines), "verdict", verdict,
      "writes", len(writes), "calls", len(calls), "distinct", len(all_disp))
