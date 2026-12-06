#!/usr/bin/env python3
# R411 Card B: 0xa83d10 member call chain and +0x3c cache slot static forensics
# Single-pass, memory-safe: byte scan for anchors; detail disasm only at hit windows.
import hashlib, json, os, struct, collections
import pefile
import capstone
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_OP_REG

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r411/cardb"
os.makedirs(OUT, exist_ok=True)

raw = open(EXE, "rb").read()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

# ---- locate .text ----
sec = None
for s in pe.sections:
    if s.Name.rstrip(b"\x00") == b".text":
        sec = s
        break
if sec is None:
    raise SystemExit("no .text")
TVA = IB + sec.VirtualAddress
TRAW = sec.PointerToRawData
TSIZE = sec.SizeOfRawData
TB = raw[TRAW:TRAW + TSIZE]

sha = lambda b: hashlib.sha256(b).hexdigest()

def va2off(va):
    """VA -> file offset using section table."""
    rva = va - IB
    for s in pe.sections:
        vsz = getattr(s, "Misc_VirtualSize", 0)
        lo, hi = s.VirtualAddress, max(vsz, s.SizeOfRawData)
        if lo <= rva < lo + hi:
            return s.PointerToRawData + (rva - lo)
    return None

def scan_all(buf, pat):
    hits, p = [], 0
    while True:
        i = buf.find(pat, p)
        if i < 0:
            break
        hits.append(i)
        p = i + 1
    return hits

# ---- disassemblers ----
md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)  # detail=False default
md_det = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
md_det.detail = True

def fmt_op(op, insn):
    if op.type == X86_OP_REG:
        return "reg:" + insn.reg_name(op.reg)
    if op.type == X86_OP_IMM:
        return "imm:0x%x" % (op.imm & 0xffffffff)
    if op.type == X86_OP_MEM:
        m = op.mem
        parts = []
        if m.base: parts.append(insn.reg_name(m.base))
        if m.index: parts.append(insn.reg_name(m.index) + ("*%d" % m.scale if m.scale > 1 else ""))
        if m.disp:
            parts.append(("0x%x" % (m.disp & 0xffffffff)) if m.disp > 0 else ("-0x%x" % (-m.disp)))
        return "mem:[" + "+".join(parts if parts else ["0"]) + "]"
    return "?"

def det_insns(buf, start_off, length):
    out = []
    for i in md_det.disasm(buf[start_off:start_off + length], TVA + start_off):
        ops = [fmt_op(o, i) for o in i.operands]
        out.append({
            "va": "0x%x" % i.address,
            "bytes": i.bytes.hex(),
            "asm": i.mnemonic + " " + i.op_str,
            "mnemonic": i.mnemonic,
            "op_str": i.op_str,
            "operands": ops,
        })
    return out

def window_at_target(va_target, before=12, after=12, max_back=256):
    """Find a disasm start offset such that an instruction boundary lands exactly on va_target."""
    off = va2off(va_target)                     # absolute file offset
    if off is None or not (TRAW <= off < TRAW + TSIZE):
        return {"error": "target VA not in .text", "va": "0x%x" % va_target}
    rel = off - TRAW                            # index into TB
    best = None
    for back in range(1, min(max_back, rel) + 1):
        st = rel - back
        cand = det_insns(TB, st, back + 48)
        idx = next((k for k, x in enumerate(cand) if int(x["va"], 16) == va_target), None)
        if idx is not None:
            best = (st, cand, idx)
            break
    if best is None:
        cand = det_insns(TB, rel, 48)
        return {"resync": False, "start_off": rel, "instructions": cand,
                "target_found": any(int(x["va"], 16) == va_target for x in cand),
                "before": [], "target": None, "after": cand[:after]}
    st, cand, idx = best
    return {
        "resync": True,
        "start_va": "0x%x" % (TVA + st),
        "start_back": rel - st,
        "before": cand[max(0, idx - before):idx],
        "target": cand[idx],
        "after": cand[idx + 1:idx + 1 + after],
    }

# ============ 1. mov ecx,0xa83d10 anchors ============
MOV_PAT = b"\xb9\x10\x3d\xa8\x00"          # mov ecx, 0xa83d10
hits = scan_all(TB, MOV_PAT)
anchors = []
call_counter_first = collections.Counter()   # first instruction after anchor is E8
call_counter_window = collections.Counter()  # any E8 within 12-byte window
direct_e8_next = 0
call_targets_detail = []
for o in hits:
    ava = TVA + o
    win = TB[o + 5:o + 5 + 12]
    ins = []
    for i in md_lite.disasm(win, ava + 5):
        b = bytes(i.bytes)
        rec = {"va": "0x%x" % i.address, "bytes": b.hex(), "asm": i.mnemonic + " " + i.op_str}
        if b[:1] == b"\xe8" and len(b) >= 5:
            rel = struct.unpack("<i", b[1:5])[0]
            tgt = (i.address + 5 + rel) & 0xffffffff
            rec["is_e8"] = True
            rec["target"] = "0x%x" % tgt
            call_counter_window[tgt] += 1
            if not ins:  # first instruction in window
                call_counter_first[tgt] += 1
            call_targets_detail.append({"anchor": "0x%x" % ava, "call_va": "0x%x" % i.address,
                                        "target": "0x%x" % tgt, "position": len(ins)})
        else:
            rec["is_e8"] = False
        ins.append(rec)
    first = ins[0] if ins else None
    if first and first.get("is_e8"):
        direct_e8_next += 1
    anchors.append({"anchor_va": "0x%x" % ava, "file_off": "0x%x" % (TRAW + o), "first_after": first, "window_insns": ins})

# ============ 2. write / read patterns to absolute 0xa83d4c ============
addr_bytes = b"\x4c\x3d\xa8\x00"           # 0xa83d4c little endian
addr1_bytes = b"\x4d\x3d\xa8\x00"           # 0xa83d4d (+1) control
WRITE_PATS = {
    "a3_mov_abs_eax": b"\xa3" + addr_bytes,
    "a2_mov_abs_al":  b"\xa2" + addr_bytes,
    "89_05_mov_abs_eax": b"\x89\x05" + addr_bytes,
    "89_0d_mov_abs_ecx": b"\x89\x0d" + addr_bytes,
    "89_15_mov_abs_edx": b"\x89\x15" + addr_bytes,
    "89_1d_mov_abs_ebx": b"\x89\x1d" + addr_bytes,
    "89_25_mov_abs_esp": b"\x89\x25" + addr_bytes,
    "89_2d_mov_abs_ebp": b"\x89\x2d" + addr_bytes,
    "89_35_mov_abs_esi": b"\x89\x35" + addr_bytes,
    "89_3d_mov_abs_edi": b"\x89\x3d" + addr_bytes,
    "c7_05_mov_abs_imm32": b"\xc7\x05" + addr_bytes,
    "c6_05_mov_abs_imm8": b"\xc6\x05" + addr_bytes,
}
READ_PATS = {
    "a1_mov_eax_abs": b"\xa1" + addr_bytes,
    "a0_mov_al_abs":  b"\xa0" + addr_bytes,
    "8b_05_eax": b"\x8b\x05" + addr_bytes,
    "8b_0d_ecx": b"\x8b\x0d" + addr_bytes,
    "8b_15_edx": b"\x8b\x15" + addr_bytes,
    "8b_1d_ebx": b"\x8b\x1d" + addr_bytes,
    "8b_25_esp": b"\x8b\x25" + addr_bytes,
    "8b_2d_ebp": b"\x8b\x2d" + addr_bytes,
    "8b_35_esi": b"\x8b\x35" + addr_bytes,
    "8b_3d_edi": b"\x8b\x3d" + addr_bytes,
    "8a_05_al": b"\x8a\x05" + addr_bytes,
}
def scan_pats(pats):
    res = {}
    for name, p in pats.items():
        hs = scan_all(TB, p)
        res[name] = {"count": len(hs), "vas": ["0x%x" % (TVA + h) for h in hs]}
    res["_total"] = sum(v["count"] for k, v in res.items() if not k.startswith("_"))
    return res
writes = scan_pats(WRITE_PATS)
reads = scan_pats(READ_PATS)

# +1 control (same patterns against 0xa83d4d)
ctrl1 = {}
for name, p in WRITE_PATS.items():
    p1 = p.replace(addr_bytes, addr1_bytes)
    hs = scan_all(TB, p1)
    ctrl1[name] = {"count": len(hs), "vas": ["0x%x" % (TVA + h) for h in hs]}
ctrl1["_total"] = sum(v["count"] for k, v in ctrl1.items() if not k.startswith("_"))
for name, p in READ_PATS.items():
    p1 = p.replace(addr_bytes, addr1_bytes)
    hs = scan_all(TB, p1)
    ctrl1["read_" + name] = {"count": len(hs), "vas": ["0x%x" % (TVA + h) for h in hs]}

# ============ 3. four disputed write sites ============
sites = [0x52d9de, 0x685231, 0x688109, 0x68ace9]
site_data = {}
for va in sites:
    off = va2off(va)
    raw16 = raw[off:off + 24] if off is not None else b""
    w = window_at_target(va)
    site_data["0x%x" % va] = {
        "va": "0x%x" % va,
        "file_off": "0x%x" % off if off is not None else None,
        "bytes24": raw16.hex(),
        "window_sha256_32": sha(raw[off:off + 32]) if off is not None else None,
        "disasm": w,
    }

# ============ 4. controls ============
pos_off = va2off(0x68ace9)
control = {
    "positive_0x68ace9_bytes8": raw[pos_off:pos_off + 8].hex(),
    "positive_0x68ace9_expect_a34c3da800": raw[pos_off:pos_off + 5] == b"\xa3\x4c\x3d\xa8\x00",
    "negative_disasm_0x68ace9_plus1": [{"va": "0x%x" % i.address, "bytes": i.bytes.hex(), "asm": i.mnemonic + " " + i.op_str}
                                       for i in md_lite.disasm(raw[pos_off + 1:pos_off + 1 + 16], 0x68ace9 + 1)],
    "aligned_disasm_0x68ace9": [{"va": "0x%x" % i.address, "bytes": i.bytes.hex(), "asm": i.mnemonic + " " + i.op_str}
                                for i in md_lite.disasm(raw[pos_off:pos_off + 16], 0x68ace9)],
}

# ============ 5. assemble ============
ev = {
    "meta": {
        "exe": EXE,
        "image_base": "0x%x" % IB,
        "section_text_va": "0x%x" % TVA,
        "section_text_raw_ptr": "0x%x" % TRAW,
        "section_text_raw_size": "0x%x" % TSIZE,
        "capstone_version": capstone.__version__,
        "pefile_version": pefile.__version__,
    },
    "sha256": {
        "exe": sha(raw),
        "text_section_raw": sha(TB),
    },
    "anchors_mov_ecx_a83d10": {
        "pattern": MOV_PAT.hex(),
        "count": len(hits),
        "direct_e8_as_first_instruction": direct_e8_next,
        "call_targets_first": [{"target": "0x%x" % k, "count": v} for k, v in sorted(call_counter_first.items(), key=lambda kv: -kv[1])],
        "call_targets_window": [{"target": "0x%x" % k, "count": v} for k, v in sorted(call_counter_window.items(), key=lambda kv: -kv[1])],
        "call_targets_first_total": sum(call_counter_first.values()),
        "call_targets_window_total": sum(call_counter_window.values()),
        "target_0x7207f0_first": call_counter_first.get(0x7207f0, 0),
        "target_0x7207f0_window": call_counter_window.get(0x7207f0, 0),
        "detail": call_targets_detail,
        "all_anchors": anchors,
    },
    "abs_0xa83d4c_writes": writes,
    "abs_0xa83d4c_reads": reads,
    "control_plus1_0xa83d4d": ctrl1,
    "disputed_sites": site_data,
    "controls": control,
}
with open(os.path.join(OUT, "evidence.json"), "w") as f:
    json.dump(ev, f, indent=2, ensure_ascii=False)

# ============ stdout compact summary ============
print("=== SHA256 ===")
print("exe      ", ev["sha256"]["exe"])
print(".text    ", ev["sha256"]["text_section_raw"])
print("=== .text ===", hex(TVA), hex(TRAW), hex(TSIZE), "IB", hex(IB))
print("=== mov ecx,0xa83d10 ===")
print("anchors", len(hits), "direct E8 first", direct_e8_next, "total E8 in windows", sum(call_counter_window.values()))
print("call targets FIRST instruction after anchor (total %d):" % sum(call_counter_first.values()))
for k, v in sorted(call_counter_first.items(), key=lambda kv: -kv[1]):
    print("   0x%x  x%d" % (k, v))
print("call targets ANY E8 in 12-byte window (total %d):" % sum(call_counter_window.values()))
for k, v in sorted(call_counter_window.items(), key=lambda kv: -kv[1]):
    print("   0x%x  x%d" % (k, v))
print("0x7207f0 first", call_counter_first.get(0x7207f0, 0), "window", call_counter_window.get(0x7207f0, 0))
print("=== abs 0xa83d4c writes total", writes["_total"], "===")
for k, v in writes.items():
    if not k.startswith("_"):
        print("  ", k, v["count"], " ".join(v["vas"][:8]))
print("=== abs 0xa83d4c reads total", reads["_total"], "===")
for k, v in reads.items():
    if not k.startswith("_"):
        print("  ", k, v["count"], " ".join(v["vas"][:4]))
print("=== +1 control 0xa83d4d writes", ctrl1["_total"], "===")
for k, v in ctrl1.items():
    if k.startswith("read_"):
        print("   read", k, v["count"])
    elif not k.startswith("_") and v["count"]:
        print("   ", k, v["count"], v["vas"][:4])
print("=== disputed sites ===")
for va, d in site_data.items():
    w = d["disasm"]
    print("--", va, "bytes", d["bytes24"][:32], "w32sha", d["window_sha256_32"][:16], "resync", w.get("resync"))
    if "target" in w and w["target"]:
        print("   TARGET", w["target"]["va"], w["target"]["bytes"], w["target"]["asm"], w["target"]["operands"])
    for x in w.get("before", [])[-4:]:
        print("   B", x["va"], x["bytes"], x["asm"], x["operands"])
    for x in w.get("after", [])[:4]:
        print("   A", x["va"], x["bytes"], x["asm"], x["operands"])
print("=== controls ===")
print("pos", control["positive_0x68ace9_bytes8"], "expect", control["positive_0x68ace9_expect_a34c3da800"])
print("aligned", control["aligned_disasm_0x68ace9"][:2])
print("neg+1  ", control["negative_disasm_0x68ace9_plus1"][:2])
print("=== wrote evidence.json ===", os.path.join(OUT, "evidence.json"))
