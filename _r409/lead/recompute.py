#!/usr/bin/env python3
"""R409 lead-side recomputation: PE section attribution, initial values, .text refs, control tests, and fmt-window disassembly."""
import json, hashlib, re, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r409/lead/lead_recompute.json"
BASE = 0x400000

with open(EXE, "rb") as f:
    blob = f.read()
sha = hashlib.sha256(blob).hexdigest()
pe = pefile.PE(data=blob, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secs.append(dict(name=name, va=s.VirtualAddress, vsize=s.Misc_VirtualSize,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData,
                     flags=hex(s.Characteristics)))

def sec_of(va):
    rva = va - ib
    for s in secs:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rsize"]):
            return s
    return None

def read_va(va, n):
    s = sec_of(va)
    if not s:
        return None
    off = s["raw"] + (va - ib - s["va"])
    if off + n > len(blob):
        return None
    return blob[off:off+n]

text = next(s for s in secs if s["name"] == ".text")
rdata = next(s for s in secs if s["name"] == ".rdata")
text_start = ib + text["va"]
text_end = text_start + text["rsize"]
text_bytes = blob[text["raw"]:text["raw"]+text["rsize"]]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

TARGET = 0xA83D10
CTRL = 0xA83D11
def scan_refs(target):
    """disasm_lite streaming over .text, collect instructions mentioning target as imm or disp."""
    pat_imm = re.compile(r"0x%x\b" % target, re.I)
    ref = []
    # capstone disasm_lite yields (addr, size, mnemonic, op_str)
    for ins in md.disasm_lite(text_bytes, text_start):
        addr, size, mn, ops = ins
        if pat_imm.search(ops):
            ref.append(dict(addr=hex(addr), mnem=mn, ops=ops))
    return ref

refs_a83d10 = scan_refs(TARGET)
refs_ctrl = scan_refs(CTRL)

s_a83 = sec_of(TARGET)
init4 = read_va(TARGET, 4)
init_info = None
if s_a83 and init4 is not None:
    init_info = dict(section=s_a83["name"], bytes=init4.hex(),
                     u32=hex(int.from_bytes(init4, "little")),
                     file_offset=hex(s_a83["raw"] + (TARGET - ib - s_a83["va"])))
elif s_a83:
    init_info = dict(section=s_a83["name"], zero_fill_or_unmapped=True,
                     file_offset=hex(s_a83["raw"] + (TARGET - ib - s_a83["va"])))

# window details for direct-E8 call sites to 0x7207f0 (recomputed)
F7207F0 = 0x7207F0
pattern = bytes([0xE8])  # rel32 direct call
call_sites = []
for i in range(len(text_bytes)-4):
    if text_bytes[i] != 0xE8:
        continue
    rel = int.from_bytes(text_bytes[i+1:i+5], "little", signed=True)
    if text_start + i + 5 + rel == F7207F0:
        call_sites.append(text_start + i)

# detail disassembly of limited windows
md.detail = True
def detail_window(start, end):
    data = read_va(start, end-start)
    if data is None:
        return []
    return [dict(addr=hex(i.address), bytes=i.bytes.hex(), mnem=i.mnemonic, ops=i.op_str)
            for i in md.disasm(data, start)]

call_ctx = {hex(a): detail_window(a-48, a+4) for a in call_sites}

# fmt window: 0x408610 .. 0x4087e0
fmt_start, fmt_end = 0x408610, 0x4087E0
fmt_ins = detail_window(fmt_start, fmt_end)
fmt_bytes = read_va(fmt_start, fmt_end-fmt_start)
fmt_sha = hashlib.sha256(fmt_bytes).hexdigest() if fmt_bytes else None

key_fmt = []
for i in fmt_ins:
    a = int(i["addr"], 16)
    if 0x4087A0 <= a <= 0x4087D0:
        key_fmt.append(i)

# byte-level controls
def bytes_at(va, n):
    b = read_va(va, n)
    return b.hex() if b else None

ctrl_bytes = dict(
    pos_7207ff=bytes_at(0x7207FF, 2),
    neg_7207f1=bytes_at(0x7207F1, 4),
    pos_4087b6=bytes_at(0x4087B6, 6),
    neg_4087b7=bytes_at(0x4087B7, 4),
    pos_40876a=bytes_at(0x40876A, 7),
    pos_408789=bytes_at(0x408789, 5),
)

# symbol lookup counts (strict: textual hit of exact hex address)
sym_hits = dict(a83d10=0, fmt_408610=0, f7207f0=0)
try:
    with open("/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json", "r", encoding="utf-8", errors="replace") as f:
        st = f.read()
    for k, pat in [("a83d10", "a83d10"), ("fmt_408610", "408610"), ("f7207f0", "7207f0")]:
        sym_hits[k] = len(re.findall(pat, st, re.I))
except Exception as e:
    sym_hits["error"] = str(e)

result = dict(
    meta=dict(exe_sha256=sha, imagebase=hex(ib), capstone=__import__("capstone").__version__,
              method="disasm_lite full .text + detail only on small windows"),
    sections=secs,
    global_a83d10=dict(addr=hex(TARGET), init=init_info, refs_count=len(refs_a83d10),
                       refs=refs_a83d10[:200], refs_truncated=max(0, len(refs_a83d10)-200)),
    control=dict(addr=hex(CTRL), refs_count=len(refs_ctrl), bytes=ctrl_bytes),
    call_sites_7207f0=[hex(a) for a in call_sites], call_ctx=call_ctx,
    fmt_window=dict(start=hex(fmt_start), end=hex(fmt_end), sha256=fmt_sha,
                    insn_count=len(fmt_ins), key_4087a0_4087d0=key_fmt),
    symbols=sym_hits,
)
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

# human summary
print(json.dumps(dict(
    exe_sha256=sha,
    target_section=init_info,
    refs_a83d10=len(refs_a83d10),
    refs_ctrl=len(refs_ctrl),
    call_sites=[hex(a) for a in call_sites],
    fmt_window_sha=fmt_sha,
    fmt_insn_count=len(fmt_ins),
    key_fmt=key_fmt,
    ctrl_bytes=ctrl_bytes,
    symbols=sym_hits,
), indent=2))
