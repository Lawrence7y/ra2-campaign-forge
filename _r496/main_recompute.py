#!/usr/bin/env python3
"""R496 main-session independent recompute. Raw-byte + capstone cross-checks for cards A & B.
One run outputs all evidence and positive/negative controls. No full-.text detail.
"""
import hashlib, json, struct, subprocess, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM

EXE = Path('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe')
OUT = Path('/home/t628/projects/ra2-campaign-forge/_r496/main_recompute.json')

def check(name, got, expected):
    ok = (got == expected)
    print(f'{"PASS" if ok else "FAIL"} {name}: got={got!r} expected={expected!r}')
    return ok

checks, evidence = [], {}

def C(name, got, exp):
    checks.append(check(name, got, exp))

data = EXE.read_bytes()
C('sha256', hashlib.sha256(data).hexdigest(), '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
C('size', len(data), 4825360)
pe = pefile.PE(data=data, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append(dict(name=s.Name.rstrip(b'\0').decode('latin1'), va=s.VirtualAddress,
                         vsize=s.Misc_VirtualSize, raw=s.PointerToRawData, rawsize=s.SizeOfRawData,
                         chars=s.Characteristics))
evidence['pe'] = dict(base=hex(base), sections=sections)

def rva2off(rva):
    for s in sections:
        if s['va'] <= rva < s['va'] + max(s['vsize'], s['rawsize']):
            return s['raw'] + (rva - s['va'])
    return None

def sec_of(va):
    r = va - base
    for s in sections:
        if s['va'] <= r < s['va'] + max(s['vsize'], s['rawsize']):
            return s['name']
    return 'NONE'

def u32_va(va):
    o = rva2off(va - base)
    return None if o is None or o+4 > len(data) else struct.unpack_from('<I', data, o)[0]

def u8_va(va):
    o = rva2off(va - base)
    return None if o is None else data[o]

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

# ---- anchor / negative controls ----
C('anchor_disp0_7e8b38', u32_va(0x7e8b38), 0x410260)
C('anchor_disp4_7e8b1c', u32_va(0x7e8b1c), 0x4105e0)
C('8b3d10_bss_no_file_bytes', u32_va(0x8b3d10), None)
for a in (0x7e8b39, 0x7e8b3a, 0x8b3d11, 0x8b3d12, 0xdeadbeef):
    C(f'negative_dword_{a:#x}', u32_va(a) in (0x4d0860, 0x4d255c, 0x8b3d10), False)

# ---- card A: 0x8b3d10 absolute dword references ----
needle = struct.pack('<I', 0x8b3d10)
hits = []
start = 0
while True:
    i = data.find(needle, start)
    if i < 0:
        break
    hits.append(i)
    start = i + 1
text_sec = next(s for s in sections if s['name'] == '.text')
t_lo, t_hi = base + text_sec['va'], base + text_sec['va'] + text_sec['vsize']
text_hits = [h for h in hits if t_lo <= base + (h - text_sec['raw'] + text_sec['va']) < t_hi]
evidence['cardA'] = dict(total_file_hits=len(hits), text_hits=len(text_hits),
                         hit_offsets=[hex(h) for h in hits[:64]])
C('8b3d10_text_hits_nonzero', len(text_hits) > 0, True)

# decode around each .text hit to find containing instruction start (scan window [-32,+8], find insn covering hit)
def insns_in(va, nbytes):
    o = rva2off(va-base)
    if o is None: return []
    return list(md.disasm(data[o:o+nbytes], va))

covering = []
for h in text_hits:
    hva = base + (h - text_sec['raw'] + text_sec['va'])
    # try candidate starts up to 12 bytes before; shortest path: decode from 15 bytes before
    cands = []
    for back in range(1, 16):
        cva = hva - back
        try:
            il = list(md.disasm(data[rva2off(cva-base):rva2off(cva-base)+24], cva))
        except Exception:
            continue
        for ins in il:
            if ins.address <= hva < ins.address + ins.size:
                cands.append((back, ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
                break
    covering.append(dict(hit=hex(hva), candidates=cands[:6]))
evidence['cardA']['covering_candidates'] = covering

# categorize writes to 0x8b3d10: any insn whose operand is mem disp == 0x8b3d10 and is destination
writes, reads = [], []
for c in covering:
    for _, ia, ib, mn, ops in c['candidates']:
        il = list(md.disasm(bytes.fromhex(ib), ia))
        if not il: continue
        ins = il[0]
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.disp == 0x8b3d10 and op.mem.base == 0 and op.mem.index == 0:
                rec = dict(addr=hex(ia), bytes=ib, mnemonic=mn, op_str=ops)
                (writes if mn in ('mov','and','or','add','sub','xor','inc','dec','xchg') and op in ins.operands[1:] else reads).append(rec)
                break
evidence['cardA']['writes'] = writes
evidence['cardA']['reads'] = reads
C('8b3d10_has_write_or_read', len(writes)+len(reads) > 0, True)

# exact bytes at 0x4d0956 (call [eax+8]) and vtable-install writes
C('4d0956_bytes', data[rva2off(0x4d0956-base):rva2off(0x4d0956-base)+3].hex(), 'ff5008')
C('4d1855_bytes', data[rva2off(0x4d1855-base):rva2off(0x4d1855-base)+7].hex(), 'c7475cc08b7e00')
C('4d2d16_bytes', data[rva2off(0x4d2d16-base):rva2off(0x4d2d16-base)+6].hex(), 'c706c08b7e00')

# ---- card B: 0x822cf1 displacement + jmp sites ----
C('4d1c04_bytes', data[rva2off(0x4d1c04-base):rva2off(0x4d1c04-base)+6].hex(), 'ffa0f12c8200')
C('4d19bd_bytes', data[rva2off(0x4d19bd-base):rva2off(0x4d19bd-base)+7].hex(), 'ff248d34234d00')
C('822cf1_section', sec_of(0x822cf1), '.data')
C('822cf1_first_dword', u32_va(0x822cf1), 0x0a000101)
disp_va = 0x822cf1
disp_dwords = [u32_va(disp_va+4*i) for i in range(32)]
disp_text = [d for d in disp_dwords if d is not None and t_lo <= d < t_hi]
evidence['cardB'] = dict(disp_va=hex(disp_va), first32=[None if d is None else hex(d) for d in disp_dwords],
                         text_pointing=len(disp_text))
C('822cf1_32dwords_text_targets_zero', len(disp_text), 0)

# literal references to 0x822cf1 across whole file
needle2 = struct.pack('<I', 0x822cf1)
hits2, s2 = [], 0
while True:
    i = data.find(needle2, s2)
    if i < 0: break
    hits2.append(i); s2 = i+1
evidence['cardB']['literal_822cf1_file_hits'] = [hex(h) for h in hits2[:64]]

# jump table 0x4d2348 values 0..4 and targets
jt = [u8_va(0x4d2348+i) for i in range(8)]
# table base 0x4d2334, indices dword? R495 says byte index table; base + index*4
targets = [u32_va(0x4d2334+4*jt[i]) for i in range(5)]
evidence['cardB']['jump_table_bytes'] = jt
evidence['cardB']['jump_table_targets'] = [None if t is None else hex(t) for t in targets]
C('jump_table_targets_all_text', all(t is not None and t_lo <= t < t_hi for t in targets), True)

# second vtable 7 .text targets from 0x7e8bc0
vt7 = [u32_va(0x7e8bc0+4*i) for i in range(7)]
evidence['cardB']['vtable7'] = [None if x is None else hex(x) for x in vt7]
C('vtable7_all_text', all(x is not None and t_lo <= x < t_hi for x in vt7), True)

inter = set(disp_text) & set(vt7)
inter2 = set(disp_text) & set(targets)
evidence['cardB']['intersect_disp_vtable7'] = [hex(x) for x in sorted(inter)]
evidence['cardB']['intersect_disp_jumptbl'] = [hex(x) for x in sorted(inter2)]

# ---- controls: E8 inbound for known functions via raw rel32 scan over .text ----
text_off = text_sec['raw']
text_bytes = data[text_off:text_off+text_sec['rawsize']]
e8_targets = {}
for i in range(len(text_bytes)-4):
    if text_bytes[i] == 0xe8:
        rel = struct.unpack_from('<i', text_bytes, i+1)[0]
        dest = t_lo + i + 5 + rel
        e8_targets[dest] = e8_targets.get(dest, 0) + 1
known = [0x410170, 0x4101c0, 0x410320, 0x410380, 0x565730, 0x6d2790]
evidence['controls'] = {hex(k): e8_targets.get(k,0) for k in known}
C('positive_controls_at_least_5', sum(1 for k in known if e8_targets.get(k,0)>0) >= 5, True)
C('negative_control_deadbeef_e8', e8_targets.get(0xdeadbeef,0), 0)

OUT.write_text(json.dumps(evidence, indent=2, ensure_ascii=False))
print(f'\nRESULT {sum(checks)}/{len(checks)} PASS')
print('OUTPUT', OUT)
sys.exit(0 if all(checks) else 1)
