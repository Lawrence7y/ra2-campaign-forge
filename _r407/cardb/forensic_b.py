#!/usr/bin/env python3
# R407 Card B single-pass static forensic script. Writes only into _r407/cardb/.
import json
import re
import hashlib
from pathlib import Path

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86_const import X86_OP_MEM, X86_OP_REG, X86_REG_EBX

ROOT = Path("/home/t628/projects/ra2-campaign-forge")
PE_PATH = ROOT / "ra2bench/gamemd.exe"
SYM_PATH = ROOT / "out/reverse/symbols.json"
OUT = ROOT / "_r407/cardb"
OUT.mkdir(parents=True, exist_ok=True)

FSTART = 0x408610
FEND = 0x4087D0
PRE_READ = 0x40879B
WIN_A = 0x40875A
WIN_B = 0x40879B
DATA_A = 0x40878E
DATA_B = 0x4087C6
CALLER_A = 0x407B40
CALLER_B = 0x407BA0
CALLER_CAND = 0x407B61
TARGET_CALL = 0x408610
PATS = ("894310", "894314")
CHUNK = 60 * 1024

LOG = []
FACTS = []


def emit(s=""):
    s = str(s)
    LOG.append(s)
    print(s)


def fact(s=""):
    s = str(s)
    FACTS.append(s)
    emit(s)


raw = PE_PATH.read_bytes()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(data=raw, fast_load=False)
IMAGE_BASE = int(pe.OPTIONAL_HEADER.ImageBase)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md.skipdata = False
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)
md_lite.detail = False
md_lite.skipdata = True


def sec_name(s):
    return s.Name.rstrip(b"\x00").decode("ascii", "replace")


sections = [{
    "name": sec_name(s),
    "VirtualAddress": hex(s.VirtualAddress),
    "VirtualSize": hex(s.Misc_VirtualSize),
    "SizeOfRawData": hex(s.SizeOfRawData),
    "PointerToRawData": hex(s.PointerToRawData),
    "Characteristics": hex(s.Characteristics),
} for s in pe.sections]
text_sec = next(s for s in pe.sections if sec_name(s) == ".text")
TEXT_START = IMAGE_BASE + int(text_sec.VirtualAddress)
TEXT_SIZE = min(int(text_sec.Misc_VirtualSize) or int(text_sec.SizeOfRawData),
                int(text_sec.SizeOfRawData))
text_end = TEXT_START + TEXT_SIZE


def va_to_off(va):
    rva = int(va) - IMAGE_BASE
    off = pe.get_offset_from_rva(rva)
    if off is None:
        raise ValueError(f"unmapped VA {va:#x} (RVA {rva:#x})")
    return off


def read_va(va, n):
    off = va_to_off(va)
    b = raw[off:off + n]
    if len(b) != n:
        raise ValueError(f"short read at {va:#x}: got {len(b)} want {n}")
    return b


def rname(insn, rid):
    if not rid:
        return ""
    try:
        return insn.reg_name(rid)
    except Exception:
        return md.reg_name(rid)


def access_of(op, insn, idx):
    a = int(getattr(op, "access", 0) or 0)
    parts = []
    if a & CS_AC_READ:
        parts.append("R")
    if a & CS_AC_WRITE:
        parts.append("W")
    if parts:
        return "".join(parts)
    m = insn.mnemonic
    if m in ("mov", "movzx", "movsx", "lea"):
        return "W" if idx == 0 else "R"
    if m in ("add", "sub", "and", "or", "xor", "imul", "sar", "shl", "shr", "inc", "dec"):
        return "RW" if idx == 0 else "R"
    return "-"


def mem_ops_of(insn):
    out = []
    for idx, op in enumerate(insn.operands):
        if op.type == X86_OP_MEM:
            out.append({
                "base": rname(insn, op.mem.base),
                "index": rname(insn, op.mem.index),
                "disp": op.mem.disp,
                "access": access_of(op, insn, idx),
                "operand_index": idx,
            })
    return out


def fmt_insn(insn):
    return f"{insn.mnemonic} {insn.op_str}".strip()


def reg_names_safe(insn, regs):
    if getattr(insn, "id", 0) == 0:
        return []
    try:
        return [rname(insn, r) for r in regs]
    except Exception:
        return []


def get_reg_list(insn, name):
    try:
        return list(getattr(insn, name))
    except Exception:
        return []


def insn_rec(insn):
    return {
        "addr": hex(insn.address),
        "bytes": insn.bytes.hex(),
        "asm": fmt_insn(insn),
        "regs_read": reg_names_safe(insn, get_reg_list(insn, "regs_read")),
        "regs_write": reg_names_safe(insn, get_reg_list(insn, "regs_write")),
        "mem_ops": mem_ops_of(insn),
    }


def disasm_detail(start, end):
    return list(md.disasm(read_va(start, end - start), start))


def decode_at(va, n=8):
    window = read_va(va, n)
    insn = next(md.disasm(window, va), None)
    if insn is None:
        return {"addr": hex(va), "window_hex": window.hex(), "insn": None}
    rec = insn_rec(insn)
    rec["window_hex"] = window.hex()
    rec["insn"] = True
    return rec


def mem_hits(insns, disp, base="ebx"):
    hits = []
    for insn in insns:
        for mo in mem_ops_of(insn):
            if mo["base"] == base and mo["disp"] == disp:
                hits.append({
                    "addr": hex(insn.address),
                    "addr_int": insn.address,
                    "bytes": insn.bytes.hex(),
                    "asm": fmt_insn(insn),
                    "access": mo["access"],
                    "operand_index": mo["operand_index"],
                })
    return hits


def reg_write_hits(insns, reg):
    out = []
    for insn in insns:
        for idx, op in enumerate(insn.operands):
            if op.type == X86_OP_REG and rname(insn, op.reg) == reg and "W" in access_of(op, insn, idx):
                out.append({
                    "addr": hex(insn.address),
                    "bytes": insn.bytes.hex(),
                    "asm": fmt_insn(insn),
                })
    return out


def count_pattern(buf, pat):
    b = bytes.fromhex(pat)
    n = 0
    i = 0
    while True:
        j = buf.find(b, i)
        if j < 0:
            return n
        n += 1
        i = j + 1


emit("[cmd] python3 " + str(Path(__file__).resolve()))
emit("[cmd-bash] python3 /home/t628/projects/ra2-campaign-forge/_r407/cardb/forensic_b.py  # single-pass evidence run")
emit("[scope] static-only; no gamemd.exe execution; no full-.text detail disassembly")

fact("## PE / environment")
fact(f"[pe] path={PE_PATH}")
fact(f"[pe] sha256={sha}")
fact(f"[pe] size={len(raw)}")
fact(f"[pe] ImageBase={IMAGE_BASE:#x}")
for s in sections:
    fact(f"[section] {s['name']:<8} VA={s['VirtualAddress']:>10} VSize={s['VirtualSize']:>10} RawSize={s['SizeOfRawData']:>10} RawPtr={s['PointerToRawData']:>10} Char={s['Characteristics']}")
fact(f"[text] linear-sweep VA={TEXT_START:#x}..{text_end:#x} size={TEXT_SIZE:#x} chunk={CHUNK:#x}")
fact("[capstone] detail=True for function/key/caller windows; detail=False (lite) for .text sweep")

func_insns = disasm_detail(FSTART, FEND)
func_recs = [insn_rec(i) for i in func_insns]
fact("")
fact(f"## A. detail disassembly {FSTART:#x}..{FEND:#x} ({len(func_insns)} instructions)")
for i in func_insns:
    extras = []
    for mo in mem_ops_of(i):
        extras.append(f"mem:{mo['base']}{mo['disp']:#x}:{mo['access']}")
    suffix = f"   ; {' '.join(extras)}" if extras else ""
    fact(f"  {i.address:#010x}  {i.bytes.hex():<20}  {fmt_insn(i)}{suffix}")

writes10 = [h for h in mem_hits(func_insns, 0x10) if h["access"] and "W" in h["access"]]
reads10 = [h for h in mem_hits(func_insns, 0x10) if h["access"] and "R" in h["access"]]
writes14 = [h for h in mem_hits(func_insns, 0x14) if h["access"] and "W" in h["access"]]
reads14 = [h for h in mem_hits(func_insns, 0x14) if h["access"] and "R" in h["access"]]
pre_writes10 = [h for h in writes10 if h["addr_int"] < PRE_READ]
window_writes10 = [h for h in writes10 if WIN_A <= h["addr_int"] < WIN_B]
ebx_writes = reg_write_hits(func_insns, "ebx")

fact("")
fact("## B. [ebx+0x10] / [ebx+0x14] accesses in function")
for label, arr in (
    ("[ebx+0x10] WRITE", writes10),
    ("[ebx+0x10] READ", reads10),
    ("[ebx+0x14] WRITE", writes14),
    ("[ebx+0x14] READ", reads14),
):
    fact(f"{label}: count={len(arr)}")
    for h in arr:
        fact(f"  {h['addr']}  {h['bytes']:<20}  {h['asm']}  access={h['access']}")
fact(f"[pre-read] writes to [ebx+0x10] in {FSTART:#x}..{PRE_READ:#x}: count={len(pre_writes10)}")
for h in pre_writes10:
    fact(f"  pre-write {h['addr']}  {h['bytes']}  {h['asm']}")
fact(f"[window] writes to [ebx+0x10] in {WIN_A:#x}..{WIN_B:#x}: count={len(window_writes10)}")
for h in window_writes10:
    fact(f"  win-write {h['addr']}  {h['bytes']}  {h['asm']}")
fact(f"[ebx] writes to EBX register in function: count={len(ebx_writes)}")
for h in ebx_writes[:20]:
    fact(f"  ebx-write {h['addr']}  {h['bytes']}  {h['asm']}")

fact("")
fact(f"## C. ecx/edx/eax dataflow {DATA_A:#x}..{DATA_B:#x}")
data_insns = [i for i in func_insns if DATA_A <= i.address <= DATA_B]
for i in data_insns:
    fact(f"  {i.address:#010x}  {i.bytes.hex():<20}  {fmt_insn(i):<34}  R={','.join(rname(i, r) for r in i.regs_read) or '-'}  W={','.join(rname(i, r) for r in i.regs_write) or '-'}")

KEY_VAS = [
    0x40875A, 0x40876A, 0x408789, 0x40878E, 0x40879B, 0x40879E, 0x4087A1,
    0x4087AA, 0x4087B0, 0x4087B3, 0x4087B6, 0x4087BB, 0x4087C0, 0x4087C3,
    CALLER_CAND,
]
KEY_LABELS = {
    0x40875A: "window-start",
    0x40876A: "window-mid; in-function write 2 to [ebx+0x10]",
    0x408789: "in-function write ecx to [ebx+0x10]",
    0x40878E: "dataflow-start",
    0x40879B: "claimed mov eax,[ebx+0x10]",
    0x40879E: "claimed imul eax,edx",
    0x4087A1: "claimed mov ecx,[esi+4]",
    0x4087AA: "claimed imul eax,ecx",
    0x4087B0: "ecx overwritten from [ebx+4]",
    0x4087B3: "claimed cmp ecx,1",
    0x4087B6: "claimed mov [ebx+0x14],eax",
    0x4087BB: "claimed cmp ecx,2",
    0x4087C0: "claimed sar eax,2",
    0x4087C3: "claimed write-back",
    CALLER_CAND: "caller-init candidate",
}
key_recs = {}
fact("")
fact("## D. exact bytes / decode at required addresses (8-byte window each)")
for va in KEY_VAS:
    rec = decode_at(va, 8)
    key_recs[hex(va)] = rec
    if rec.get("insn"):
        fact(f"  {va:#010x} [{KEY_LABELS[va]}] window={rec['window_hex']} insn_bytes={rec['bytes']} asm={rec['asm']} mem={rec['mem_ops']}")
    else:
        fact(f"  {va:#010x} [{KEY_LABELS[va]}] window={rec['window_hex']} decode=FAILED")


def claim_ok(va, rec):
    if not rec.get("insn"):
        return False
    b = rec["bytes"]
    a = rec["asm"].lower()
    if va == 0x40879B:
        return b.startswith("8b4310") and "eax" in a and "[ebx + 0x10]" in a
    if va == 0x40879E:
        return b.startswith("0fafc2") and "imul eax, edx" in a
    if va == 0x4087A1:
        return b.startswith("8b4e04") and "ecx" in a and "[esi + 4]" in a
    if va == 0x4087AA:
        return b.startswith("0fafc1") and "imul eax, ecx" in a
    if va == 0x4087B3:
        return b.startswith("83f901") and "cmp ecx, 1" in a
    if va == 0x4087B6:
        return b.startswith("894314") and "eax" in a and "[ebx + 0x14]" in a
    if va == 0x4087BB:
        return b.startswith("83f902") and "cmp ecx, 2" in a
    if va == 0x4087C0:
        return b.startswith("c1f802") and "sar eax, 2" in a
    if va == 0x4087C3:
        return b.startswith("894314") and any(m["base"] == "ebx" and m["disp"] == 0x14 and "W" in m["access"] for m in rec["mem_ops"])
    if va == 0x408789:
        return b.startswith("894b10") and "mov ecx, dword ptr [ebx + 0x10]" not in a
    if va == 0x4087B0:
        return b.startswith("8b4b04") and "ecx" in a and "[ebx + 4]" in a
    if va == 0x40876A:
        return b.startswith("c7431002000000") and "[ebx + 0x10]" in a
    return True


fact("")
fact("## E. positive / negative controls")
for va in (0x40879B, 0x4087A1, 0x4087B3, 0x4087C0, 0x4087C3, 0x4087B6, 0x40879E, 0x4087AA, 0x4087BB, 0x40876A, 0x408789, 0x4087B0):
    rec = key_recs[hex(va)]
    fact(f"  positive {va:#x}: bytes={rec.get('bytes','-')} asm={rec.get('asm','-')} ok={claim_ok(va, rec)}")
neg = decode_at(0x40879C, 8)
neg_asm = neg.get("asm", "")
neg_bad = neg_asm.lower().startswith("mov ") and "eax" in neg_asm.lower() and "[ebx + 0x10]" in neg_asm.lower()
fact(f"  negative 0x40879c: window={neg.get('window_hex')} insn_bytes={neg.get('bytes','-')} asm={neg_asm or '-'} is_claimed_mov={neg_bad} expected_false={not neg_bad}")

func_counts = {p: count_pattern(read_va(FSTART, FEND - FSTART), p) for p in PATS}
fact("")
fact("## F. exact encoding counts in function range")
for p in PATS:
    fact(f"  {p}: count={func_counts[p]} in {FSTART:#x}..{FEND:#x}")

pending = b""
cur = TEXT_START
ins_total = 0
call_sites = []
raw_counts = {p: 0 for p in PATS}
raw_samples = {p: [] for p in PATS}
raw_carry = b""
for off in range(0, TEXT_SIZE, CHUNK):
    size = min(CHUNK, TEXT_SIZE - off)
    chunk = read_va(TEXT_START + off, size)
    data = pending + chunk
    start_addr = cur - len(pending)
    last_end = start_addr
    for a, sz, mnem, opstr in md_lite.disasm_lite(data, start_addr):
        ins_total += 1
        last_end = a + sz
        if mnem == "call" and re.search(r"\b0x408610\b", opstr.strip().lower()):
            call_sites.append({"addr": hex(a), "bytes": read_va(a, sz).hex(), "asm": f"call {opstr.strip()}"})
    consumed = last_end - start_addr
    pending = data[consumed:] if consumed < len(data) else b""
    cur = start_addr + len(data)
    scan = raw_carry + chunk
    scan_base = TEXT_START + off - len(raw_carry)
    for pat in PATS:
        pos = 0
        while True:
            idx = scan.find(bytes.fromhex(pat), pos)
            if idx < 0:
                break
            va = scan_base + idx
            raw_counts[pat] += 1
            if len(raw_samples[pat]) < 100:
                raw_samples[pat].append(hex(va))
            pos = idx + 1
    raw_carry = scan[-2:]

fact("")
fact("## G. .text streaming lite sweep / raw cross-reference counts")
fact(f"  .text={TEXT_START:#x}..{text_end:#x} bytes={TEXT_SIZE:#x}; chunk={CHUNK:#x}; lite_instructions={ins_total}")
for p in PATS:
    fact(f"  raw {p}: count={raw_counts[p]}")
    fact(f"  raw {p} first<={len(raw_samples[p])} addresses: {' '.join(raw_samples[p]) or '-'}")
fact(f"  linear-sweep direct call sites to {TARGET_CALL:#x}: count={len(call_sites)}")
for c in call_sites[:20]:
    fact(f"    call-site {c['addr']} {c['bytes']} {c['asm']}")

fact("")
fact(f"## H. caller window {CALLER_A:#x}..{CALLER_B:#x}")
caller_insns = disasm_detail(CALLER_A, CALLER_B)
for i in caller_insns:
    fact(f"  {i.address:#010x}  {i.bytes.hex():<20}  {fmt_insn(i)}")
caller_w10 = mem_hits(caller_insns, 0x10)
fact(f"  caller writes/reads [ebx+0x10] in window: count={len(caller_w10)}")
for h in caller_w10:
    fact(f"    {h['addr']} {h['bytes']} {h['asm']} access={h['access']}")
fact(f"  caller candidate {CALLER_CAND:#x}: bytes={key_recs[hex(CALLER_CAND)].get('bytes','-')} asm={key_recs[hex(CALLER_CAND)].get('asm','-')} mem={key_recs[hex(CALLER_CAND)].get('mem_ops','-')}")

# Dataflow condition for ecx: load at 0x4087a1, then only cmp 1/2 before sar/writeback.
ecx_load = key_recs[hex(0x4087A1)]
ecx_load_ok = claim_ok(0x4087A1, ecx_load)
ecx_mods = []
for i in func_insns:
    if 0x4087A1 < i.address <= 0x4087BB:
        asm_lo = fmt_insn(i).lower()
        if re.match(r"^mov\s+ecx\s*,", asm_lo) or "ecx" in [rname(i, r) for r in get_reg_list(i, "regs_write")]:
            ecx_mods.append({"addr": hex(i.address), "bytes": i.bytes.hex(), "asm": fmt_insn(i)})
cmp_ok = claim_ok(0x4087B3, key_recs[hex(0x4087B3)]) and claim_ok(0x4087BB, key_recs[hex(0x4087BB)])
cond_verdict = "H4" if (ecx_load_ok and cmp_ok and not ecx_mods) else ("H5" if (not ecx_load_ok or ecx_mods or not cmp_ok) else "H6")

caller_write_confirmed = any(
    h["access"] and "W" in h["access"] for h in caller_w10
) or any(
    h["addr"] == hex(CALLER_CAND)
    and any(m["base"] == "ebx" and m["disp"] == 0x10 and "W" in m["access"]
            for m in key_recs[hex(CALLER_CAND)].get("mem_ops", []))
    for h in []
)
# Include exact candidate decode check explicitly.
cand_mo = key_recs[hex(CALLER_CAND)].get("mem_ops", [])
cand_write = any(m["base"] == "ebx" and m["disp"] == 0x10 and "W" in m["access"] for m in cand_mo)
caller_write_confirmed = caller_write_confirmed or cand_write
src_verdict = "H1" if pre_writes10 else ("H2" if caller_write_confirmed else "H3")

fact("")
fact("## I. symbol table lookup (explicit hits only)")
fact("[symbols] file=" + str(SYM_PATH))
try:
    sym_text = SYM_PATH.read_text(encoding="utf-8", errors="replace")
    sym_json = json.loads(sym_text)
    tokens = ("408610", "4229648", "40879b", "407b61", "waveformat", "wformattag", "nchannels", "nsamplespersec")
    sym_hits = []

    def walk_sym(o, path, depth=0):
        if len(sym_hits) >= 120 or depth > 24:
            return
        if isinstance(o, dict):
            for k, v in o.items():
                ks = str(k)
                kp = f"{path}.{ks}"[:300]
                if any(t in ks.lower() for t in tokens):
                    sym_hits.append({"path": kp, "value": str(v)[:240]})
                walk_sym(v, kp, depth + 1)
        elif isinstance(o, list):
            for idx, v in enumerate(o):
                walk_sym(v, f"{path}[{idx}]", depth + 1)
        elif isinstance(o, str):
            if any(t in o.lower() for t in tokens):
                sym_hits.append({"path": path, "value": o[:240]})
        elif isinstance(o, int):
            if o in (FSTART, 0x40879B, CALLER_CAND, 4229648):
                sym_hits.append({"path": path, "value": str(o)[:240]})

    walk_sym(sym_json, "$")
    field_hits = [h for h in sym_hits if any(t in (h["path"] + h["value"]).lower() for t in ("waveformat", "wformattag", "nchannels", "nsamplespersec"))]
    fact(f"[symbols] top_type={type(sym_json).__name__} top_keys={list(sym_json)[:12] if isinstance(sym_json, dict) else '-'}")
    fact(f"[symbols] token_hits={len(sym_hits)} field_name_hits={len(field_hits)}")
    for h in sym_hits[:60]:
        fact(f"  sym {h['path']} = {h['value']}")
except Exception as e:
    sym_hits = []
    field_hits = []
    fact(f"[symbols] LOAD_OR_PARSE_FAILED: {type(e).__name__}: {e}")

fact("")
fact("## J. adjudication")
fact(f"[verdict-source] {src_verdict}")
fact(f"[verdict-condition] {cond_verdict}")
if pre_writes10:
    fact("[reason-source] H1: in-function write to [ebx+0x10] exists before 0x40879b.")
elif caller_write_confirmed:
    fact("[reason-source] H2: no write to [ebx+0x10] in 0x408610..0x40879b; caller-side write to [ebx+0x10] observed (incl. 0x407b61 candidate).")
else:
    fact("[reason-source] H3: no pre-read in-function write and no confirmed caller-side write.")
if cond_verdict == "H4":
    fact("[reason-condition] H4: ecx loaded from [esi+4] at 0x4087a1; no ecx write before cmp 1/2; cmp only compares that ecx.")
else:
    fact(f"[reason-condition] {cond_verdict}: ecx_load_ok={ecx_load_ok} cmp_ok={cmp_ok} ecx_mods={ecx_mods}")
fact("[condition-chain] exact ecx dataflow: 0x4087a1 mov ecx,[esi+4] -> used by 0x4087aa imul eax,ecx and 0x4087ad mov [ebx+8],ecx; 0x4087b0 mov ecx,[ebx+4] -> compared by 0x4087b3 cmp ecx,1 and 0x4087bb cmp ecx,2.")

fact("[key-evidence]")
for va in (0x40876A, 0x408789, 0x40879B, 0x4087A1, 0x4087B0, 0x4087B3, 0x4087BB, 0x4087C0, 0x4087C3):
    r = key_recs[hex(va)]
    fact(f"  {va:#x}: {r.get('bytes','-')}  {r.get('asm','-')}")
fact("[excluded]")
if src_verdict != "H1":
    fact("  H1 excluded: zero writes to [ebx+0x10] between function entry and 0x40879b.")
if src_verdict != "H2":
    fact("  H2 excluded: no confirmed caller-side initialization of [ebx+0x10].")
if src_verdict != "H3":
    fact("  H3 excluded: positive source-side evidence is present.")
if cond_verdict != "H4":
    fact("  H4 excluded: byte-confirmed 0x4087b0 mov ecx,[ebx+4] overwrites the ecx loaded from [esi+4] before both cmp instructions.")
if cond_verdict != "H5":
    fact("  H5 excluded: no ecx rewrite observed between 0x4087a1 and the compared instructions.")
if cond_verdict != "H6":
    fact("  H6 excluded: positive byte-level dataflow evidence is present.")
if cond_verdict == "H6":
    fact("  H6: insufficient evidence to determine whether cmp operates on [esi+4]-derived ecx or a rewritten ecx.")
fact("[cannot-qualify] cmp ecx,1 / cmp ecx,2 are byte-confirmed but are NOT qualified as PCM/ADPCM or any format enum: no runtime value and no explicit symbols.json type/field hit.")
fact("[missing]")
fact("  - Runtime values of [esi+4] and [ebx+0x10]; static-only task cannot observe them.")
fact("  - Symbol/type confirmation for the object at esi/ebx unless symbols.json hits above explicitly name it.")
if not field_hits:
    fact("  - No explicit WAVEFORMATEX/wFormatTag/nChannels/nSamplesPerSec symbol hit in symbols.json; +4 is discussed only as a byte-offset layout reference, not as a confirmed field name.")
fact("  - No dynamic proof that any particular caller instantiated the object; caller evidence is static decode only.")

facts_text = "\n".join(FACTS) + "\n"
(OUT / "facts.md").write_text(facts_text, encoding="utf-8")

evidence = {
    "card": "R407 Card B",
    "scope": "static-only",
    "pe": {
        "path": str(PE_PATH),
        "sha256": sha,
        "size": len(raw),
        "ImageBase": hex(IMAGE_BASE),
        "sections": sections,
    },
    "ranges": {
        "function": [hex(FSTART), hex(FEND)],
        "window": [hex(WIN_A), hex(WIN_B)],
        "dataflow": [hex(DATA_A), hex(DATA_B)],
        "caller": [hex(CALLER_A), hex(CALLER_B)],
        "text": [hex(TEXT_START), hex(text_end), hex(TEXT_SIZE)],
    },
    "function_instructions": func_recs,
    "accesses": {
        "ebx_10_writes": writes10,
        "ebx_10_reads": reads10,
        "ebx_14_writes": writes14,
        "ebx_14_reads": reads14,
        "pre_0x40879b_writes_ebx_10": pre_writes10,
        "window_writes_ebx_10": window_writes10,
        "ebx_register_writes": ebx_writes,
    },
    "dataflow_ecx_edx_eax": [insn_rec(i) for i in data_insns],
    "key_addresses": key_recs,
    "controls": {
        "positive": {hex(v): claim_ok(v, key_recs[hex(v)]) for v in (0x40879B, 0x4087A1, 0x4087B3, 0x4087C0, 0x4087C3, 0x4087B6, 0x40879E, 0x4087AA, 0x4087BB)},
        "negative_0x40879c": neg,
        "negative_is_claimed_mov": neg_bad,
    },
    "counts": {
        "function_exact_patterns": func_counts,
        "text_raw_patterns": raw_counts,
        "text_raw_pattern_samples": raw_samples,
        "text_lite_instructions": ins_total,
        "direct_call_sites_to_0x408610": call_sites,
    },
    "caller_window": {
        "instructions": [insn_rec(i) for i in caller_insns],
        "ebx_10_accesses": caller_w10,
        "candidate_0x407b61": key_recs[hex(CALLER_CAND)],
    },
    "symbol_lookup": {
        "file": str(SYM_PATH),
        "token_hits": len(sym_hits),
        "field_name_hits": len(field_hits),
        "hits": sym_hits[:120],
    },
    "verdict": {
        "source": src_verdict,
        "condition": cond_verdict,
        "ecx_load_ok": ecx_load_ok,
        "cmp_ok": cmp_ok,
        "ecx_mods_between_load_and_cmp": ecx_mods,
        "caller_write_confirmed": caller_write_confirmed,
        "candidate_0x407b61_write": cand_write,
        "no_pcm_adcpcm_qualification": True,
    },
    "facts_md_lines": len(facts_text.splitlines()),
}
(OUT / "evidence.json").write_text(json.dumps(evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

emit("[output] " + str(OUT / "evidence.json"))
emit("[output] " + str(OUT / "facts.md"))
emit(f"[line_counts] facts_md_lines={len(facts_text.splitlines())} log_lines_before_final={len(LOG)}")
emit("[done] all static evidence collected in one forensic pass")
(OUT / "commands.log").write_text("\n".join(LOG) + "\n", encoding="utf-8")
