#!/usr/bin/env python3
"""R409 lead-side verify pass: byte-level ref count, ecx loads, fmt-window imul/write semantics."""
import json, hashlib, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r409/lead/lead_verify2.json"
BASE = 0x400000
d = open(EXE, "rb").read()
pe = pefile.PE(data=d, fast_load=True)
t = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
tstart = BASE + t.VirtualAddress
tend = tstart + t.SizeOfRawData
tbody = d[t.PointerToRawData:t.PointerToRawData+t.SizeOfRawData]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def read_va(va, n):
    off = va - BASE
    if off < 0 or off+n > len(d):
        return None
    return d[off:off+n]

def dis(va, n):
    b = read_va(va, n)
    if b is None:
        return []
    return [dict(addr=hex(i.address), bytes=i.bytes.hex(), mnem=i.mnemonic, ops=i.op_str)
            for i in md.disasm(b, va)]

# ---- 1) byte-level scan: mov ecx, imm32 0xa83d10 = b9 10 3d a8 00
sig = bytes.fromhex("b9103da800")
byte_hits = []
for m in re.finditer(re.escape(sig), tbody):
    byte_hits.append(tstart + m.start())
# control: b9 11 3d a8 00
ctrl_sig = bytes.fromhex("b9113da800")
ctrl_hits = [tstart+m.start() for m in re.finditer(re.escape(ctrl_sig), tbody)]

# disassembly confirmation at each hit and last ecx write before three call sites
detail_hits = []
for a in byte_hits:
    ins = dis(a, 5)
    if ins:
        detail_hits.append(dict(addr=hex(a), insn=ins[0]))
call_sites = [0x4795cd, 0x52c934, 0x530d00]
call_ctx = {}
for a in call_sites:
    ctx = dis(a-64, 64)
    # last ecx write in preceding 64 bytes
    last_ecx = None
    for i in ctx:
        if re.search(r"\becx\b", i["ops"]) and i["mnem"] in ("mov", "lea", "xor", "pop", "add", "sub"):
            last_ecx = i
    call_ctx[hex(a)] = dict(last_ecx=last_ecx, tail=[i for i in ctx[-6:]])

# field writes to [0xa83d10+disp] : match byte patterns of mov byte/dword [disp32],reg
# C6 05 disp32 imm8 ; 89 05 disp32 (eax) ; 88 05 disp32 (al)
field_writes = []
for pat, name in [(bytes.fromhex("c605"), "mov byte [disp32], imm8"),
                  (bytes.fromhex("8905"), "mov dword [eax] to disp32"),
                  (bytes.fromhex("8805"), "mov byte [al] to disp32")]:
    for m in re.finditer(re.escape(pat), tbody):
        i = m.start()
        disp = int.from_bytes(tbody[i+2:i+6], "little", signed=True)
        va = tstart + i + 6 + disp
        if 0xa83d00 <= va <= 0xa83d80:
            ins = dis(tstart+i, 12)
            field_writes.append(dict(addr=hex(tstart+i), target=hex(va), pattern=name,
                                     insn=ins[0] if ins else None))

# ---- 2) fmt window full detail 0x408750..0x4087d0
fmt_start, fmt_end = 0x408750, 0x4087D0
fmt_ins = dis(fmt_start, fmt_end-fmt_start)
imuls = [i for i in fmt_ins if i["mnem"].startswith("imul")]
writes_14 = [i for i in fmt_ins if "[ebx + 0x14]" in i["ops"]]
writes_10 = [i for i in fmt_ins if "[ebx + 0x10]" in i["ops"]]
writes_04 = [i for i in fmt_ins if "[ebx + 4]" in i["ops"]]
writes_esi8 = [i for i in fmt_ins if "[esi + 8]" in i["ops"]]
sar = [i for i in fmt_ins if i["mnem"] == "sar"]
cmps = [i for i in fmt_ins if i["mnem"] == "cmp" and re.search(r"\becx\b", i["ops"])]

result = dict(
    meta=dict(exe_sha256=hashlib.sha256(d).hexdigest(), base=hex(BASE),
              method="byte signature scan + capstone detail on hit windows"),
    global_a83d10=dict(sig=sig.hex(), byte_hits=len(byte_hits), control_sig=ctrl_sig.hex(),
                       control_hits=len(ctrl_hits), hit_addrs=[hex(a) for a in byte_hits[:200]],
                       detail_sample=detail_hits[:5], field_writes=field_writes,
                       calls_last_ecx=call_ctx),
    fmt=dict(window=[hex(fmt_start), hex(fmt_end)], sha256=hashlib.sha256(read_va(fmt_start,fmt_end-fmt_start)).hexdigest(),
             insn_count=len(fmt_ins), imuls=imuls, writes_ebx14=writes_14, writes_ebx10=writes_10,
             writes_ebx04=writes_04, writes_esi8=writes_esi8, sar=sar, cmp_ecx=cmps,
             full=[f"{i['addr']}  {i['bytes']:<20} {i['mnem']:<8} {i['ops']}" for i in fmt_ins]),
)
with open(OUT, "w") as f:
    json.dump(result, f, indent=2)
print(json.dumps({k:v for k,v in result.items() if k != "fmt"}, indent=2)[:12000])
print("===== FMT =====")
for k in ("window","sha256","insn_count","imuls","writes_ebx14","writes_ebx10","writes_ebx04","writes_esi8","sar","cmp_ecx"):
    print(k, json.dumps(result["fmt"][k], indent=2))
print("===== FMT FULL =====")
print("\n".join(result["fmt"]["full"]))
