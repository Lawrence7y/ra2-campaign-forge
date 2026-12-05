#!/usr/bin/env python3
"""R319 independent audit. One invocation measures every required check from raw bytes.

All numbers are computed from the target PE; expected values come only from the
dispatch card and the two source task cards. capstone detail=True is restricted
to small windows (16..173 bytes). Wider work is raw byte scanning only.
"""
import hashlib
import json
import os
import re
import struct

import capstone
import pefile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
PE_PATH = os.path.join(ROOT, "ra2bench", "gamemd.exe")
AUDIT_CARD = os.path.join(ROOT, "lead", "next_re_20261117_r14", "_cards", "R319_AUD.md")
OUT_JSON = os.path.join(os.path.dirname(os.path.abspath(__file__)), "audit_evidence.json")
OUT_TXT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "AUDIT_REPORT.txt")

TOKEN = 0x87C584
FAKE_TOKEN = 0x87C585
GETTER = 0x7CF762
SETTER = 0x7CF768
FAKE_ADDR = 0x7CF769
BODY_ADDRS = [0x7CF762, 0x7CF768, 0x7CF776, 0x7CF778]
POS_E8_SRC = 0x7CFBDF
POS_E8_DST = 0x7CFE1C
WRONG_E8_DST = 0x7CFE1D
WIN_START = 0x7CFEEA
WIN_END = 0x7CFF76          # exclusive; includes byte at 0x7CFF75
PRO_START = 0x7CFECD
IAT_VA = 0x7E1294

EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_IB = 0x400000
EXPECT_SECTIONS = {
    ".text":  {"va": 0x401000, "rva": 0x1000,   "raw": 0x1000,   "vsz": 0x3DF38D, "rsz": 0x3E0000},
    ".rdata": {"va": 0x7E1000, "rva": 0x3E1000, "raw": 0x3E1000, "vsz": 0x30074,  "rsz": 0x31000},
    ".data":  {"va": 0x812000, "rva": 0x412000, "raw": 0x412000, "vsz": 0x367BE4, "rsz": 0x6C000},
}

with open(PE_PATH, "rb") as fh:
    data = fh.read()
pe = pefile.PE(data=data)
IB = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    sections.append({
        "name": name, "va": IB + s.VirtualAddress, "rva": s.VirtualAddress,
        "raw": s.PointerToRawData, "vsz": s.Misc_VirtualSize,
        "rsz": s.SizeOfRawData,
    })
by_name = {s["name"]: s for s in sections}


def rva2off(rva):
    for s in sections:
        if s["rva"] <= rva < s["rva"] + max(s["vsz"], s["rsz"]):
            return s["raw"] + (rva - s["rva"])
    return None


def off2va(off):
    for s in sections:
        if s["raw"] <= off < s["raw"] + s["rsz"]:
            return s["va"] + (off - s["raw"]), s["name"]
    return None, None


def rd(va, n):
    off = rva2off(va - IB)
    if off is None:
        return b""
    return data[off:off + n]


md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_detail.detail = True
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_lite.detail = False

lines = []


def emit(fmt=""):
    line = str(fmt)
    lines.append(line)
    print(line)


def verdict(ok):
    return "PASS" if ok else "FAIL"


def sha256_bytes(blob):
    return hashlib.sha256(blob).hexdigest()


# ---------------- raw byte helpers ----------------

def raw_hits(value):
    needle = struct.pack("<I", value)
    out = []
    pos = 0
    while True:
        i = data.find(needle, pos)
        if i < 0:
            break
        out.append(i)
        pos = i + 1
    return out


def raw_e8e9(target):
    s = by_name[".text"]
    blob = data[s["raw"]:s["raw"] + s["rsz"]]
    out = {"E8": [], "E9": [], "opcode_counts": {"E8": 0, "E9": 0}}
    for op, nm in ((0xE8, "E8"), (0xE9, "E9")):
        needle = bytes([op])
        pos = 0
        while True:
            i = blob.find(needle, pos)
            if i < 0:
                break
            out["opcode_counts"][nm] += 1
            if i + 5 <= len(blob):
                rel = struct.unpack_from("<i", blob, i + 1)[0]
                dst = s["va"] + i + 5 + rel
                if dst == target:
                    out[nm].append({
                        "src": hex(s["va"] + i),
                        "file_off": hex(s["raw"] + i),
                        "rel32_signed": rel,
                        "rel32_word": hex(rel & 0xFFFFFFFF),
                        "dst": hex(dst),
                    })
            pos = i + 1
    out["total_matches"] = len(out["E8"]) + len(out["E9"])
    return out


def disasm_window(start, end_exclusive):
    off = rva2off(start - IB)
    buf = data[off:off + (end_exclusive - start)]
    rows = []
    for ins in md_detail.disasm(buf, start):
        rows.append({
            "addr": ins.address, "bytes": ins.bytes.hex(),
            "size": ins.size, "mnemonic": ins.mnemonic,
            "op_str": ins.op_str,
        })
    return off, buf, rows


def fmt_rows(rows):
    return ["%08x  %-22s %-7s %s" % (r["addr"], r["bytes"], r["mnemonic"], r["op_str"])
            for r in rows]


def access_class(access):
    if access == capstone.CS_AC_READ:
        return "READ"
    if access == capstone.CS_AC_WRITE:
        return "WRITE"
    if access == (capstone.CS_AC_READ | capstone.CS_AC_WRITE):
        return "READ_WRITE"
    return "UNKNOWN_ACCESS"


def classify_token_va(va):
    # Classify by exact byte pattern from the raw dword hit backwards. This avoids
    # false decodes from arbitrary start addresses (e.g. hitting inside push 1).
    patterns = [
        (b"\xa1", 5, "READ",   "mov eax, dword ptr [0x87c584]"),
        (b"\x3b\x35", 6, "READ",  "cmp esi, dword ptr [0x87c584]"),
        (b"\x3b\x1d", 6, "READ",  "cmp ebx, dword ptr [0x87c584]"),
        (b"\xa3", 5, "WRITE",  "mov dword ptr [0x87c584], eax"),
    ]
    for prefix, size, cls, text in patterns:
        start = va - (size - 4)
        blob = rd(start, size)
        if len(blob) == size and blob[:len(prefix)] == prefix and \
                blob[-4:] == struct.pack("<I", TOKEN):
            return {"insn_addr": hex(start), "bytes": blob.hex(),
                    "mnemonic": text.split()[0], "op_str": " ".join(text.split()[1:]),
                    "class": cls, "access_raw": cls}
    # Fallback: resync by trying starts in [va-15, va] with detail decoder.
    for st in range(va - 15, va + 1):
        blob = rd(st, 32)
        if not blob:
            continue
        for ins in md_detail.disasm(blob, st):
            if ins.address <= va < ins.address + ins.size:
                for op in ins.operands:
                    if op.type == capstone.x86.X86_OP_MEM and op.mem.disp == TOKEN:
                        return {
                            "insn_addr": hex(ins.address),
                            "bytes": ins.bytes.hex(),
                            "mnemonic": ins.mnemonic,
                            "op_str": ins.op_str,
                            "class": access_class(op.access),
                            "access_raw": int(op.access),
                        }
                return {
                    "insn_addr": hex(ins.address),
                    "bytes": ins.bytes.hex(),
                    "mnemonic": ins.mnemonic,
                    "op_str": ins.op_str,
                    "class": "NO_MEM_DISP",
                    "access_raw": None,
                }
            break
    return None


def mem_disp_from_reg(op_str, reg):
    pat = r"\[\s*" + reg + r"\s*(?:([+-])\s*(0x[0-9a-fA-F]+|\d+))?\s*\]"
    m = re.search(pat, op_str)
    if not m:
        return None
    if m.group(1) is None:
        return 0
    n = int(m.group(2), 0)
    return -n if m.group(1) == "-" else n


def hex_imms(op_str):
    return [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", op_str)]


result = {
    "task": "R319AUD",
    "role": "auditor",
    "family": "hy4",
    "target": PE_PATH,
    "claims": {},
    "controls": {},
}

# ---------------- 1. anchors ----------------
sha = sha256_bytes(data)
card_sha = sha256_bytes(open(AUDIT_CARD, "rb").read())
emit("=== ANCHORS ===")
emit("sha256_gamemd %s expect %s -> %s" % (sha, EXPECT_SHA, verdict(sha == EXPECT_SHA)))
emit("sha256_audit_card %s" % card_sha)
emit("file_size %d" % len(data))
emit("image_base 0x%x expect 0x%x -> %s" % (IB, EXPECT_IB, verdict(IB == EXPECT_IB)))
anchor_ok = sha == EXPECT_SHA and IB == EXPECT_IB
for name in (".text", ".rdata", ".data"):
    s = by_name[name]
    e = EXPECT_SECTIONS[name]
    ok = all(s[k] == e[k] for k in ("va", "rva", "raw", "vsz", "rsz"))
    anchor_ok = anchor_ok and ok
    emit("section %-7s VA=0x%08x RVA=0x%08x RAW=0x%08x VSZ=0x%x RSZ=0x%x expect %s -> %s"
         % (name, s["va"], s["rva"], s["raw"], s["vsz"], s["rsz"],
            " ".join("%s=0x%x" % (k, e[k]) for k in ("va", "rva", "raw", "vsz", "rsz")),
            verdict(ok)))
result["anchors"] = {
    "sha256": sha, "sha256_ok": sha == EXPECT_SHA, "card_sha256": card_sha,
    "file_size": len(data), "image_base": hex(IB), "sections": sections,
}
result["claims"]["C1_PE_ANCHORS"] = {"pass": anchor_ok, "value": "sha256=%s ib=0x%x sections_ok=%s"
                                    % (sha, IB, anchor_ok)}

# ---------------- 2. getter/setter bodies ----------------
emit("")
emit("=== GETTER / SETTER BODIES ===")
body_result = {}
body_ok = True
for va in BODY_ADDRS:
    off = rva2off(va - IB)
    raw = data[off:off + 24]
    _, _, rows = disasm_window(va, va + 24)
    rows = [r for r in rows if r["addr"] in range(va, va + 24)]
    emit("body 0x%x raw24 %s" % (va, raw.hex(" ")))
    for txt in fmt_rows(rows):
        emit("  " + txt)
    body_result[hex(va)] = {"raw24": raw.hex(" "), "rows": rows}

getter_row = next(r for r in body_result[hex(GETTER)]["rows"] if r["addr"] == GETTER)
setter_row = next(r for r in body_result[hex(SETTER)]["rows"] if r["addr"] == SETTER)
push1_row = next(r for r in body_result[hex(0x7CF776)]["rows"] if r["addr"] == 0x7CF776)
store_row = next(r for r in body_result[hex(0x7CF778)]["rows"] if r["addr"] == 0x7CF778)
b_ok = (getter_row["bytes"] == "a184c58700" and
        getter_row["mnemonic"] == "mov" and "0x87c584" in getter_row["op_str"].lower() and
        setter_row["bytes"] == "8b442404" and setter_row["mnemonic"] == "mov" and
        push1_row["bytes"] == "6a01" and push1_row["mnemonic"] == "push" and
        store_row["bytes"] == "a384c58700" and store_row["mnemonic"] == "mov" and
        "0x87c584" in store_row["op_str"].lower())
result["bodies"] = body_result
result["claims"]["C2_GETTER_SETTER_BODIES"] = {
    "pass": b_ok,
    "value": "getter=%s setter=%s 0x7cf776=%s 0x7cf778=%s" %
             (getter_row["bytes"], setter_row["bytes"], push1_row["bytes"], store_row["bytes"]),
}
emit("bodies_claim %s" % verdict(b_ok))

# ---------------- 3. every raw dword hit of 0x87c584 ----------------
emit("")
emit("=== RAW DWORD HITS 0x87c584 ===")
token_hits = []
for off in raw_hits(TOKEN):
    va, sec = off2va(off)
    row = {"file_off": hex(off), "va": hex(va) if va is not None else None,
           "section": sec}
    if va is not None and sec == ".text":
        info = classify_token_va(va)
        row["instruction"] = info
        emit("token off=0x%x va=0x%x sec=%s insn=%s %s %s class=%s bytes=%s"
             % (off, va, sec, info["insn_addr"] if info else "?",
                info["mnemonic"] if info else "?", info["op_str"] if info else "?",
                info["class"] if info else "?", info["bytes"] if info else "?"))
    else:
        emit("token off=0x%x va=%s sec=%s NON_CODE_OR_UNMAPPED"
             % (off, hex(va) if va is not None else "?", sec))
    token_hits.append(row)
emit("token_hit_count %d" % len(token_hits))
writes = [r for r in token_hits if r.get("instruction", {}) and
          r["instruction"]["class"] in ("WRITE", "READ_WRITE")]
reads = [r for r in token_hits if r.get("instruction", {}) and
         r["instruction"]["class"] in ("READ", "READ_WRITE")]
store_claim = (len(writes) == 1 and
               writes[0]["instruction"]["insn_addr"] == hex(0x7CF778) and
               len(reads) >= 1)
emit("token_read_count %d token_write_count %d store_claim %s"
     % (len(reads), len(writes), verdict(store_claim)))
result["token_hits"] = token_hits
result["claims"]["C3_TOKEN_ACCESS_CLASSIFICATION"] = {
    "pass": store_claim,
    "value": "hits=%d reads=%d writes=%d write_insn=%s"
             % (len(token_hits), len(reads), len(writes),
                writes[0]["instruction"]["insn_addr"] if writes else "none"),
}

# ---------------- 4. raw E8/E9 xrefs ----------------
emit("")
emit("=== RAW E8/E9 REL32 XREFS ===")
xrefs = {}
for target, label in ((GETTER, "getter"), (SETTER, "setter"),
                      (POS_E8_DST, "positive"), (WRONG_E8_DST, "wrong_control")):
    x = raw_e8e9(target)
    xrefs[label] = x
    emit("xrefs_to 0x%x (%s) total=%d E8=%d E9=%d total_E8_opcodes=%d total_E9_opcodes=%d %s"
         % (target, label, x["total_matches"], len(x["E8"]), len(x["E9"]),
            x["opcode_counts"]["E8"], x["opcode_counts"]["E9"], x))
no_direct = (xrefs["getter"]["total_matches"] == 0 and
             xrefs["setter"]["total_matches"] == 0)
result["xrefs"] = xrefs
result["claims"]["C4_NO_DIRECT_E8_E9"] = {
    "pass": no_direct,
    "value": "getter_E8=%d getter_E9=%d setter_E8=%d setter_E9=%d" %
             (len(xrefs["getter"]["E8"]), len(xrefs["getter"]["E9"]),
              len(xrefs["setter"]["E8"]), len(xrefs["setter"]["E9"])),
}
emit("no_direct_claim %s" % verdict(no_direct))

# ---------------- 5. dword slots equal to getter/setter and code refs ----------------
emit("")
emit("=== DATA SLOTS EQUAL TO GETTER / SETTER ===")
slots_out = {}
for addr, label in ((GETTER, "getter"), (SETTER, "setter")):
    entries = []
    for off in raw_hits(addr):
        va, sec = off2va(off)
        if sec not in (".rdata", ".data"):
            continue
        needle = struct.pack("<I", va)
        s = by_name[".text"]
        blob = data[s["raw"]:s["raw"] + s["rsz"]]
        refs = []
        pos = 0
        while True:
            i = blob.find(needle, pos)
            if i < 0:
                break
            refs.append(hex(s["va"] + i))
            pos = i + 1
        emit("slot_for 0x%x sec=%s va=0x%x code_ref_count=%d refs=%s"
             % (addr, sec, va, len(refs), refs))
        entries.append({"sec": sec, "va": hex(va), "code_refs": refs})
    if not entries:
        emit("slot_for 0x%x count=0" % addr)
    slots_out[label] = entries
result["data_slots"] = slots_out

# ---------------- 6. window 0x7cfeea..0x7cff75 plus prologue ----------------
emit("")
emit("=== WINDOW 0x7cfeea..0x7cff75 AND PROLOGUE ===")
win_off, win_buf, win_rows_all = disasm_window(PRO_START, WIN_END)
emit("prologue_file_offset 0x%x window_length %d" % (rva2off(WIN_START - IB), len(win_buf)))
emit("raw_hex_0x7cfeea_0x7cff75 %s" % win_buf[WIN_START - PRO_START:].hex())
emit("--- prologue 0x7cfecd..0x7cfee9 ---")
for txt in fmt_rows([r for r in win_rows_all if r["addr"] < WIN_START]):
    emit("  " + txt)
emit("--- disassembly 0x7cfeea..0x7cff75 ---")
win_rows = [r for r in win_rows_all if WIN_START <= r["addr"] < WIN_END]
for txt in fmt_rows(win_rows):
    emit("  " + txt)
row_by_addr = {r["addr"]: r for r in win_rows_all}

# measured immediates
entry_row = row_by_addr[0x7CFF3A]
bound_row = row_by_addr[0x7CFF30]
shl_row = row_by_addr[0x7CFF0D]
alloc_push_row = row_by_addr[0x7CFF18]
inc_row = row_by_addr[0x7CFF6A]
cmp_row = row_by_addr[0x7CFF72]
jbe_row = row_by_addr[0x7CFF74]
guard_cmp_row = row_by_addr[0x7CFF36]
guard_ja_row = row_by_addr[0x7CFF38]
next_lea_row = row_by_addr[0x7CFF6F]

entry_disp = mem_disp_from_reg(entry_row["op_str"], "edi")
bound_delta = hex_imms(bound_row["op_str"])[-1]
shift_bits = hex_imms(shl_row["op_str"])[-1]
alloc_size = hex_imms(alloc_push_row["op_str"])[-1]
stride = hex_imms(inc_row["op_str"])[-1]
jbe_target = hex_imms(jbe_row["op_str"])[-1]
guard_target = hex_imms(guard_ja_row["op_str"])[-1]
next_row_disp = mem_disp_from_reg(next_lea_row["op_str"], "eax")
iterations = bound_delta // stride + 1
row_bases = [i * stride for i in range(iterations)]
guard_delta = 0  # guard compares edi to edx, both registers: no immediate operand
guard_ja_delta_to_end = WIN_END - guard_target
emit("measured entry_disp=%s bound_delta=%s shift_bits=%d derived_base_span=0x%x alloc_size=0x%x stride=0x%x iterations=%d jbe_target=0x%x guard_target=0x%x guard_ja_delta_to_end=0x%x next_row_disp=%s"
     % (hex(entry_disp), hex(bound_delta), shift_bits, 1 << shift_bits, alloc_size, stride,
        iterations, jbe_target, guard_target, guard_ja_delta_to_end, hex(next_row_disp)))
emit("row_bases_rel_edi %s" % " ".join(hex(b) for b in row_bases))

store_specs = [
    (0x7CFF3D, "8348f8ff", "or"),
    (0x7CFF41, "8388ec0f0000ff", "or"),
    (0x7CFF4E, "c740fcf00f0000", "mov"),
    (0x7CFF55, "8908", "mov"),
    (0x7CFF5D, "894804", "mov"),
    (0x7CFF60, "c780e80f0000f00f0000", "mov"),
]
store_rows = []
for addr, exp_bytes, exp_mnem in store_specs:
    r = row_by_addr[addr]
    disp = mem_disp_from_reg(r["op_str"], "eax")
    rel = entry_disp + disp
    ok = r["bytes"] == exp_bytes and r["mnemonic"] == exp_mnem
    emit("store 0x%x bytes=%s expect=%s mnem=%s eax_disp=%s rel_row_base=%s %s"
         % (addr, r["bytes"], exp_bytes, r["mnemonic"], hex(disp), hex(rel), verdict(ok)))
    store_rows.append({"addr": hex(addr), "bytes": r["bytes"], "expect": exp_bytes,
                       "mnemonic": r["mnemonic"], "eax_disp": disp,
                       "rel_row_base": rel, "match": ok})

header_disp = mem_disp_from_reg(row_by_addr[0x7CFF4E]["op_str"], "eax")
header_off = entry_disp + header_disp
fwd_disp = mem_disp_from_reg(row_by_addr[0x7CFF48]["op_str"], "eax")
bwd_disp = mem_disp_from_reg(row_by_addr[0x7CFF57]["op_str"], "eax")
fwd_delta = entry_disp + fwd_disp - header_off
bwd_delta = entry_disp + bwd_disp - header_off
emit("link_header_off=0x%x forward_row_delta=0x%x backward_row_delta=0x%x"
     % (header_off, fwd_delta, bwd_delta))

window_claim = (
    alloc_size == 0x8000 and bound_delta == 0x7000 and stride == 0x1000 and
    iterations == 8 and (1 << shift_bits) == 0x8000 and
    jbe_target == 0x7CFF3D and next_row_disp == -0x10 and
    guard_ja_delta_to_end == 0 and
    all(s["match"] for s in store_rows) and
    fwd_delta == stride and bwd_delta == -stride
)
result["window"] = {
    "start": hex(WIN_START), "end_inclusive": hex(WIN_END - 1),
    "file_offset": hex(rva2off(WIN_START - IB)),
    "raw_hex": win_buf[WIN_START - PRO_START:].hex(),
    "rows": win_rows,
    "entry_disp": hex(entry_disp), "bound_delta": hex(bound_delta),
    "shift_bits": shift_bits, "derived_base_span": hex(1 << shift_bits),
    "alloc_size": hex(alloc_size), "stride": hex(stride),
    "iterations": iterations, "row_bases_rel_edi": [hex(b) for b in row_bases],
    "jbe_target": hex(jbe_target), "guard_delta": None,
    "guard_target": hex(guard_target), "guard_ja_delta_to_end": hex(guard_ja_delta_to_end), "next_row_disp": hex(next_row_disp),
    "store_rows": store_rows, "header_off": hex(header_off),
    "forward_row_delta": hex(fwd_delta), "backward_row_delta": hex(bwd_delta),
}
result["claims"]["C5_SUBARENA_ROW_LAYOUT"] = {
    "pass": window_claim,
    "value": "stride=0x%x bound=0x%x iterations=%d alloc=0x%x fwd=0x%x bwd=0x%x"
             % (stride, bound_delta, iterations, alloc_size, fwd_delta, bwd_delta & 0xFFFFFFFF),
}
emit("subarena_claim %s" % verdict(window_claim))

# ---------------- 7. IAT resolution ----------------
emit("")
emit("=== IAT 0x7e1294 ===")
iat_off = rva2off(IAT_VA - IB)
iat_raw = data[iat_off:iat_off + 4].hex()
import_hits = []
for desc in pe.DIRECTORY_ENTRY_IMPORT:
    dll = desc.dll.decode("ascii", "replace")
    for imp in desc.imports:
        nm = imp.name.decode("ascii", "replace") if imp.name else "?"
        if imp.address == IAT_VA:
            import_hits.append({"dll": dll, "function": nm, "iat": hex(imp.address)})
emit("iat_off=0x%x raw=%s resolved=%s" % (iat_off, iat_raw, import_hits))
iat_ok = any(h["dll"] == "KERNEL32.dll" and h["function"] == "VirtualAlloc"
             for h in import_hits)
result["iat"] = {"va": hex(IAT_VA), "off": hex(iat_off), "raw": iat_raw,
                 "resolved": import_hits}
result["claims"]["C6_IAT_VIRTUALALLOC"] = {"pass": iat_ok, "value": str(import_hits)}
emit("iat_claim %s" % verdict(iat_ok))

# ---------------- 8. controls ----------------
emit("")
emit("=== CONTROLS ===")
ctrl = {}
pos_x = raw_e8e9(POS_E8_DST)
pos_found = any(x["src"] == hex(POS_E8_SRC) for x in pos_x["E8"] + pos_x["E9"])
ctrl["positive_E8_0x7cfbdf_to_0x7cfe1c"] = {"pass": pos_found, "count": pos_x["total_matches"],
                                           "detail": pos_x}
emit("positive_E8 src=0x%x dst=0x%x count=%d -> %s"
     % (POS_E8_SRC, POS_E8_DST, pos_x["total_matches"], verdict(pos_found)))

pos_tok = [r for r in token_hits if r["va"] == hex(0x7CF763)]
ctrl["positive_token_0x7cf763"] = {"pass": bool(pos_tok), "detail": pos_tok}
emit("positive_token va=0x7cf763 count=%d -> %s" % (len(pos_tok), verdict(bool(pos_tok))))

fake_tok = raw_hits(FAKE_TOKEN)
ctrl["negative_fake_token_0x87c585"] = {"pass": len(fake_tok) == 0, "count": len(fake_tok)}
emit("negative_fake_token 0x87c585 count=%d -> %s" % (len(fake_tok), verdict(len(fake_tok) == 0)))

fake_addr = raw_hits(FAKE_ADDR)
ctrl["negative_fake_addr_0x7cf769"] = {"pass": len(fake_addr) == 0, "count": len(fake_addr)}
emit("negative_fake_addr 0x7cf769 count=%d -> %s" % (len(fake_addr), verdict(len(fake_addr) == 0)))

wrong_x = raw_e8e9(WRONG_E8_DST)
ctrl["negative_wrong_E8_target_0x7cfe1d"] = {"pass": wrong_x["total_matches"] == 0,
                                             "count": wrong_x["total_matches"]}
emit("negative_wrong_E8_target 0x7cfe1d count=%d -> %s"
     % (wrong_x["total_matches"], verdict(wrong_x["total_matches"] == 0)))

win_bytes = win_buf[WIN_START - PRO_START:]
fake_7010_bytes = struct.pack("<I", 0x7010)
fake_ff1_bytes = struct.pack("<I", 0xFF1)
seen_7010 = win_bytes.find(fake_7010_bytes) >= 0 or any("0x7010" in r["op_str"] for r in win_rows)
seen_ff1 = win_bytes.find(fake_ff1_bytes) >= 0 or any("0xff1" in r["op_str"].lower() for r in win_rows)
ctrl["negative_fake_immediate_0x7010"] = {"pass": not seen_7010, "seen": seen_7010}
ctrl["negative_fake_store_offset_0xff1"] = {"pass": not seen_ff1, "seen": seen_ff1}
emit("negative_fake_0x7010 seen=%s -> %s" % (seen_7010, verdict(not seen_7010)))
emit("negative_fake_0xff1 seen=%s -> %s" % (seen_ff1, verdict(not seen_ff1)))

ctrl["positive_virtualalloc_import"] = {"pass": iat_ok}
ctrl["positive_store_bytes"] = {"pass": all(s["match"] for s in store_rows)}
emit("positive_virtualalloc_import -> %s" % verdict(iat_ok))
emit("positive_store_bytes -> %s" % verdict(all(s["match"] for s in store_rows)))

all_ctrl = all(c["pass"] for c in ctrl.values())
result["controls"] = ctrl
result["claims"]["C7_CONTROLS"] = {"pass": all_ctrl, "value": "all_controls_pass=%s" % all_ctrl}
emit("all_controls %s" % verdict(all_ctrl))

# ---------------- summary ----------------
emit("")
emit("=== CLAIM SUMMARY ===")
for key, val in result["claims"].items():
    emit("%s %s %s" % (key, verdict(val["pass"]), val["value"]))
overall = all(v["pass"] for v in result["claims"].values())
result["overall_pass"] = overall
emit("OVERALL %s" % verdict(overall))

with open(OUT_JSON, "w") as fh:
    json.dump(result, fh, indent=2)
    fh.write("\n")
with open(OUT_TXT, "w") as fh:
    fh.write("\n".join(lines) + "\n")
print("JSON_WRITTEN " + OUT_JSON)
print("TXT_WRITTEN " + OUT_TXT)
