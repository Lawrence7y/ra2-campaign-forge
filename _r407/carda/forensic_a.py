#!/usr/bin/env python3
# R407 Card A : single-pass static PE/byte/disassembly forensics (read-only)
import os, json, re, hashlib
from collections import Counter
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_EDI, X86_REG_EBX

ROOT = "/home/t628/projects/ra2-campaign-forge"
EXE  = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYMS = os.path.join(ROOT, "out/reverse/symbols.json")
OUT  = os.path.join(ROOT, "_r407/carda")
os.makedirs(OUT, exist_ok=True)

TARGETS = [0x720833, 0x7208c1, 0x7208cc, 0x7208e1, 0x7208ec]
NEG = 0x720834
EXPECT = {
    0x720833: ("lea",  r"^esi, \[ebx\*4\]$"),
    0x7208c1: ("mov",  r"^ebp, dword ptr \[edi \+ 0x18\]$"),
    0x7208cc: ("add",  r"^ebp, esi$"),
    0x7208e1: ("mov",  r"^edx, dword ptr \[ebp\]$"),
    0x7208ec: ("fstp", r"^dword ptr \[edx \+ 0x284\]$"),
}

blob = open(EXE, "rb").read()
sha = hashlib.sha256(blob).hexdigest()
pe = pefile.PE(EXE, fast_load=False)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append(dict(name=s.Name.rstrip(b"\0").decode("latin1"),
                         va=IB + s.VirtualAddress, rva=s.VirtualAddress,
                         vsize=s.Misc_VirtualSize, rawptr=s.PointerToRawData,
                         rawsize=s.SizeOfRawData,
                         sha256=hashlib.sha256(blob[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]).hexdigest()))
t = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
TVA, TPTR, TSZ = IB + t.VirtualAddress, t.PointerToRawData, t.SizeOfRawData
traw = blob[TPTR:TPTR+TSZ]

def rd(va, n):
    o = TPTR + (va - TVA)
    return blob[o:o+n]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def dec(va, n=16):
    for i in md.disasm(rd(va, n), va):
        return dict(va=i.address, hex=i.bytes.hex(), mnem=i.mnemonic, ops=i.op_str,
                    read=[md.reg_name(r) for r in i.regs_read],
                    write=[md.reg_name(r) for r in i.regs_write])
    return None

def mem18(i):
    for op in i.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_EDI and op.mem.disp == 0x18 and op.mem.index == 0:
            return True
    return False

def rich(va, n):
    out = []
    for i in md.disasm(rd(va, n), va):
        ops = []
        for op in i.operands:
            if op.type == X86_OP_REG:
                ops.append(("reg", md.reg_name(op.reg)))
            elif op.type == X86_OP_MEM:
                ops.append(("mem", md.reg_name(op.mem.base) if op.mem.base else None,
                            md.reg_name(op.mem.index) if op.mem.index else None, op.mem.scale, op.mem.disp))
            elif op.type == X86_OP_IMM:
                ops.append(("imm", op.imm))
            else:
                ops.append(("other", str(op)))
        out.append(dict(va=i.address, hex=i.bytes.hex(), mnem=i.mnemonic, ops=i.op_str,
                        operands=ops,
                        read=[md.reg_name(r) for r in i.regs_read],
                        write=[md.reg_name(r) for r in i.regs_write],
                        mem18=mem18(i),
                        imm=(i.operands[-1].imm if i.operands and i.operands[-1].type != X86_OP_MEM else None)))
    return out

# ---- controls ----
controls = {}
for a in TARGETS + [NEG]:
    d = dec(a)
    exp = EXPECT.get(a)
    if exp:
        ok = bool(d and d["mnem"] == exp[0] and re.match(exp[1], d["ops"]))
        verdict = "PASS" if ok else "FAIL"
        expected = list(exp)
    else:
        ok = bool(d and not (d["mnem"] == "lea" and re.match(r"esi, \[ebx\*4\]$", d["ops"])))
        verdict = "PASS" if ok else "FAIL"
        expected = "NOT lea esi,[ebx*4]"
    controls[hex(a)] = dict(decoded=d, expected=expected, verdict=verdict)

# ---- function entry discovery (deterministic: ret+c3 then nop padding then entry) ----
# anchor: measured lea esi,[ebx*4] byte pattern at 0x720833
anchor = 0x720833
ao = TPTR + (anchor - TVA)
# walk back to nearest c3 (function terminator of previous function)
p = blob.rfind(b"\xc3", TPTR + (0x720600 - TVA), ao)
entry = None
if p >= 0:
    q = p + 1
    while q < ao and blob[q] == 0x90:   # nop padding
        q += 1
    if q < ao:
        d0 = dec(TVA + (q - TPTR))
        # entry must lead to all five target addresses with no ret before them
        ins0 = rich(TVA + (q - TPTR), 0x720940 - (TVA + (q - TPTR)))
        addrs = {i["va"] for i in ins0}
        if all(a in addrs for a in TARGETS) and not any(
                i["mnem"].startswith("ret") or i["mnem"] == "int3" for i in ins0 if i["va"] < 0x7208ec):
            entry = TVA + (q - TPTR)
entry_candidates = [dict(va=hex(entry), why="first insn after c3 + 0x90 nop padding",
                         ctx=blob[(p-16):(p+48)].hex())] if entry else []

# ---- detail listing (entry through function ret, loop tail included) ----
listing = [i for i in rich(entry, 0x720940 - entry) if i["va"] <= 0x720938] if entry else []
def writes_reg(i, reg):
    # structural: capstone 5.0.7 regs_write omits explicit destination for some mov/xor forms
    if i["operands"] and i["operands"][0][0] == "reg" and i["operands"][0][1] == reg:
        return True
    return reg in i["write"]
loop_range = [i for i in listing if 0x720800 <= i["va"] <= 0x7208ec]
loop_tail = [i for i in listing if 0x7208f2 <= i["va"] <= 0x720938]
edi_writes = [i for i in listing if writes_reg(i, "edi") and i["mnem"] not in ("push","pop")]
ebx_writes = [i for i in listing if writes_reg(i, "ebx") and i["mnem"] not in ("push","pop")]
mem18_reads = [i for i in listing if i["mem18"]]
jcc = [i for i in listing if i["mnem"].startswith("j") and i["mnem"] != "jmp"]
cmps = [i for i in listing if i["mnem"].startswith("cmp")]

# ---- byte pattern counting, targeted window ----
def count_exact(hay, pat):
    return hay.count(pat)
def count_masked(hay, patbytes, maskbytes):
    n = len(patbytes); c = 0
    for i in range(len(hay) - n + 1):
        if all((hay[i+j] & maskbytes[j]) == patbytes[j] for j in range(n)):
            c += 1
    return c
win = rd(0x720700, 0x200)
win_counts = {
    "8b5f18_exact": count_exact(win, bytes.fromhex("8b5f18")),
    "8b4f18_exact": count_exact(win, bytes.fromhex("8b4f18")),
    "8b4700_exact": count_exact(win, bytes.fromhex("8b4700")),
    "8b4718_exact": count_exact(win, bytes.fromhex("8b4718")),
    "8b6f18_exact": count_exact(win, bytes.fromhex("8b6f18")),
    "8b5718_exact": count_exact(win, bytes.fromhex("8b5718")),
    "8b5f24_exact": count_exact(win, bytes.fromhex("8b5f24")),
    "8b4724_exact": count_exact(win, bytes.fromhex("8b4724")),
    "mem18_disp_masked": count_masked(win, bytes.fromhex("8b0000"), bytes.fromhex("ff00ff")),
}

# ---- lite streaming xref counts, 64KB chunks; all .text (raw) ----
xref = Counter(); xref_by_chunk = {}
CH = 65536
pos = 0
for ci in range(0, len(traw), CH):
    chunk = traw[ci:ci+CH]
    c1 = count_masked(chunk, bytes.fromhex("8d34"), bytes.fromhex("ffff"))   # lea esi,[ebx*4 + disp8]? handled below
    c2 = count_masked(chunk, bytes.fromhex("8d34 00"), bytes.fromhex("ffff f8")) # lea esi,[eax+ebx*4] family
    c3 = count_exact(chunk, bytes.fromhex("8d34 8d")) # too specific, count anyway
    c4 = count_exact(chunk, bytes.fromhex("8b5f18"))
    key = hex(TVA + ci)
    xref_by_chunk[key] = dict(lea_8d34_prefix=c1, lea_8d34_modrm_masked=c2,
                              lea_8d34_8d=c3, mov_ebx_edi18=c4)
    for k, v in xref_by_chunk[key].items(): xref[k] += v
    pos += len(chunk)

# ---- symbols.json exact name lookup ----
sdata = json.load(open(SYMS))
sym_hits = {}
for key in ["0x720833","0x7208c1","0x7208cc","0x7208e1","0x7208ec", "720833", "7208c1"]:
    if key in sdata: sym_hits[key] = sdata[key]
# scan class keys for the numeric values
def walk(obj, path=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from walk(v, path + "/" + str(k))
    elif isinstance(obj, list):
        for j, v in enumerate(obj):
            yield from walk(v, path + "/" + str(j))
    else:
        yield path, obj
sym_scan = []
for path, val in walk(sdata):
    s = str(val)
    if any(hex(a)[2:].lower() in s.lower() for a in TARGETS):
        sym_scan.append(dict(path=path, val=s[:200]))
sym_scan = sym_scan[:40]

# ---- verdict logic ----
# H1 : edi from entry param (ecx/ebx/[esp+imm]) into edi and mem18 near entry
h1 = bool(any(writes_reg(i,"edi") and i["va"] - (entry or 0) < 0x80 for i in listing)
          and any(i["mem18"] and i["va"] - (entry or 0) < 0x80 for i in listing))
# H2 : edi loaded from allocation chain near 0x7c8e17 (check calls in listing)
calls = [i for i in listing if i["mnem"] == "call"]
h2 = any(i["imm"] is not None and 0x7c8e00 <= i["imm"] <= 0x7c8f00 for i in calls)
h = "H1" if h1 else ("H2" if h2 else "H3")
# H4 : xor/inc ebx + cmp + jcc within 0x720800..0x720938 (loop tail included)
win4 = loop_range + loop_tail
idx_ops = [i for i in win4 if i["mnem"] in ("xor","inc","add","imul","lea") and writes_reg(i,"ebx")]
cmp_bound = [i for i in win4 if i["mnem"] == "cmp" and any(op[0]=="reg" and op[1]=="ebx" for op in i["operands"])]
h4 = bool(idx_ops and cmp_bound and any(i["mnem"].startswith("j") and i["mnem"] != "jmp" for i in win4))
h4_strict = bool(any(i["mnem"]=="xor" and writes_reg(i,"ebx") for i in win4)
                 and any(i["mnem"]=="inc" and writes_reg(i,"ebx") for i in win4)
                 and cmp_bound and any(i["mnem"].startswith("j") and i["mnem"]!="jmp" for i in win4))
# H5 : ebx from memory/param (mov ebx,[...] or ebx from ecx etc.) near 0x720833
ext = [i for i in listing if 0x7207c0 <= i["va"] <= 0x720833 and writes_reg(i,"ebx") and i["mnem"] in ("mov","pop")]
h5 = bool(ext) and not h4
ebx_verdict = "H4" if h4 else ("H5" if h5 else "H6")

evidence = dict(
    meta=dict(card="R407 Card A", role="executor_hy4", generated_utc=__import__("datetime").datetime.utcnow().isoformat()+"Z",
              exe=EXE, exe_sha256=sha, image_base=hex(IB), sym_count_hits=len(sym_scan),
              controls=controls, control_all_pass=all(v["verdict"]=="PASS" for v in controls.values())),
    pe=dict(image_base=hex(IB), sections=sections),
    entry=dict(chosen=(hex(entry) if entry else None), candidates=entry_candidates),
    disasm=dict(n=len(listing), ins=listing),
    writes=dict(edi=edi_writes, ebx=ebx_writes),
    mem18_reads=mem18_reads,
    jumps=jcc, cmps=cmps, calls=calls, loop_tail=loop_tail,
    byte_windows=dict(range="0x720700..0x720900", counts=win_counts),
    text_xref=dict(chunk_size=CH, total=dict(xref), per_chunk=xref_by_chunk),
    symbols=dict(direct_hits=sym_hits, scanned_hits=sym_scan),
    verdict=dict(edi_origin=h, ebx_origin=ebx_verdict, h1=h1, h2=h2, h4=h4, h5=h5,
                 h4_strict=h4_strict,
                 cmp_bound=[dict(va=hex(i["va"]),hex=i["hex"],mnem=i["mnem"],ops=i["ops"]) for i in cmp_bound],
                 idx_ops=[dict(va=hex(i["va"]),hex=i["hex"],mnem=i["mnem"],ops=i["ops"]) for i in idx_ops],
                 ext_ops=[dict(va=hex(i["va"]),hex=i["hex"],mnem=i["mnem"],ops=i["ops"]) for i in ext]),
)

with open(os.path.join(OUT,"evidence.json"),"w") as f:
    json.dump(evidence,f,indent=2)

# ---- compact full summary to stdout ----
print("=== META ===")
print("exe_sha256",sha,"image_base",hex(IB),".text",hex(TVA),hex(TPTR),hex(TSZ))
print("controls", {k:(v["verdict"],v["decoded"] and (v["decoded"]["hex"],v["decoded"]["mnem"],v["decoded"]["ops"])) for k,v in controls.items()})
print("=== SECTIONS ===")
for s in sections: print(s)
print("=== ENTRY CANDIDATES ===")
for x in entry_candidates: print(x["va"],x["why"],x["ctx"])
print("=== ENTRY CHOSEN ===", hex(entry) if entry else None)
print("=== WRITES edi ===")
for i in edi_writes: print(hex(i["va"]),i["hex"],i["mnem"],i["ops"],"W",i["write"],"OPS",i["operands"])
print("=== WRITES ebx ===")
for i in ebx_writes: print(hex(i["va"]),i["hex"],i["mnem"],i["ops"],"W",i["write"],"OPS",i["operands"])
print("=== MEM18 ===")
for i in mem18_reads: print(hex(i["va"]),i["hex"],i["mnem"],i["ops"])
print("=== CMP/JCC/CALL ===")
for tag, arr in [("cmp",cmps),("jcc",jcc),("call",calls)]:
    for i in arr: print(tag,hex(i["va"]),i["hex"],i["mnem"],i["ops"])
print("=== WINDOW BYTE COUNTS ===", win_counts)
print("=== TEXT XREF TOTALS ===", dict(xref))
print("=== SYMBOL HITS ===", len(sym_scan), sym_scan[:10])
print("=== VERDICT ===", h, ebx_verdict, "h1",h1,"h2",h2,"h4",h4,"h4_strict",h4_strict,"h5",h5)
print("=== CMP BOUND ===")
for i in cmp_bound: print(hex(i["va"]),i["hex"],i["mnem"],i["ops"])
print("=== LOOP TAIL ===")
for i in loop_tail: print(hex(i["va"]),i["hex"],i["mnem"],i["ops"])
print("=== FULL LISTING ("+str(len(listing))+" ins) ===")
for i in listing:
    mark = (" MEM18" if i["mem18"] else "") + (" W:"+",".join(i["write"]) if i["write"] else "")
    print(hex(i["va"]), i["hex"], i["mnem"], i["ops"], mark)
print("=== DONE ===")
