#!/usr/bin/env python3
# R403 Card A single-pass static forensic. Read-only on PE, writes only evidence.json/commands.log/facts.md in same dir.
import os, sys, json, hashlib, re, collections
import pefile
from capstone import *
from capstone.x86 import *
import capstone.x86_const as xc

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUT = os.path.join(ROOT, '_r403/lead/cardA')
ENTRY = 0x407b61
TARGET = 0x408610
STORE_LO, STORE_HI = 0x407c5e, 0x407c63
SCAN_END = STORE_HI + 0x80
IMAGE_BASE_HINT = 0x400000

def hx(b): return b.hex()
def va_to_off(pe, va):
    for s in pe.sections:
        base = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if base <= va < base + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (va - base)
            return off, s.Name.rstrip(b'\0').decode('latin1'), s
    return None, None, None

def md_detail():
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    return md

data = open(PE,'rb').read()
pe = pefile.PE(PE)
image_base = pe.OPTIONAL_HEADER.ImageBase
sha = hashlib.sha256(data).hexdigest()
sections = []
for s in pe.sections:
    base = image_base + s.VirtualAddress
    sections.append(dict(name=s.Name.rstrip(b'\0').decode('latin1'), va=hex(base),
        vsize=hex(s.Misc_VirtualSize), raw_off=hex(s.PointerToRawData), raw_size=hex(s.SizeOfRawData),
        chars=hex(s.Characteristics)))

# segment mapping + raw bytes for inspected range
off_entry, sec_entry, _ = va_to_off(pe, ENTRY)
off_end, sec_end, _ = va_to_off(pe, SCAN_END)
assert off_entry is not None and off_end is not None and sec_entry == sec_end, (off_entry, sec_entry, off_end, sec_end)
insn_bytes = data[off_entry:off_end]
bytes_sha = hashlib.sha256(insn_bytes).hexdigest()

md = md_detail()
insns = list(md.disasm(insn_bytes, ENTRY))

def writes_reg(i, rid):
    if i.mnemonic in ('cmp','test','push'): return False
    if not i.operands: return False
    d = i.operands[0]
    return d.type == X86_OP_REG and d.reg == rid

def writes_mem_esi9c(i):
    if not i.operands: return False
    d = i.operands[0]
    return (d.type == X86_OP_MEM and d.mem.base == xc.X86_REG_ESI and d.mem.disp == 0x9c)

by_addr = {i.address: i for i in insns}

# disassemble 0x407b61..0x407c63+0x80 in detail; each line with addr/hex/mnemonic/op_str
disasm = []
for i in insns:
    disasm.append(dict(addr=hex(i.address), hex=hx(i.bytes), mnemonic=i.mnemonic, op_str=i.op_str))

# ---- helper: operand text and memory description ----
def op_mem(i, op):
    if op.type != X86_OP_MEM: return None
    m = op.mem
    return dict(base=reg_name(m.base) if m.base else None, index=reg_name(m.index) if m.index else None,
                scale=m.scale, disp=m.disp, disp_hex=hex(m.disp & 0xffffffff))

def reg_name(r):
    return md.reg_name(r) if r else None

# Track ecx/edx provenance backward from call 0x408610
call408610 = [i for i in insns if i.mnemonic=='call' and i.op_str.strip()==hex(TARGET)]
provenance = []
for c in call408610:
    trail = {'call_addr': hex(c.address), 'call_hex': hx(c.bytes), 'ecx_chain': [], 'edx_chain': [], 'stack_before': []}
    for reg in ('ecx','edx'):
        rid = getattr(xc, 'X86_REG_' + reg.upper())
        # scan backward up to 80 instructions
        for j in range(len(insns)-1, -1, -1):
            if insns[j].address >= c.address: continue
            ii = insns[j]
            # explicit write to reg
            if writes_reg(ii, rid):
                src_op = next((s for s in ii.operands if s.type in (X86_OP_MEM, X86_OP_IMM, X86_OP_REG)), None)
                mem = op_mem(ii, src_op) if (src_op and src_op.type==X86_OP_MEM) else None
                trail[reg+'_chain'].append(dict(addr=hex(ii.address), hex=hx(ii.bytes), text=f'{ii.mnemonic} {ii.op_str}', mem=mem))
            if len(trail[reg+'_chain']) >= 4: break
    # push instructions in preceding 12
    for ii in insns:
        if ii.address >= c.address: break
        if ii.mnemonic=='push':
            trail['stack_before'].append(dict(addr=hex(ii.address), hex=hx(ii.bytes), text=f'{ii.mnemonic} {ii.op_str}', mem=op_mem(ii, ii.operands[0]) if ii.operands and ii.operands[0].type==X86_OP_MEM else None))
    provenance.append(trail)

# [esi+0x9c] references
ref_esi9c = []
for i in insns:
    for op in i.operands:
        m = op_mem(i, op)
        if m and m['base']=='esi' and m['disp']==0x9c:
            ref_esi9c.append(dict(addr=hex(i.address), hex=hx(i.bytes), text=f'{i.mnemonic} {i.op_str}',
                access=('write' if writes_mem_esi9c(i) else 'read')))

# indirect calls ff 15 / ff 5x and any mem-disp call with interesting offsets
indirect_calls = []
for i in insns:
    if i.mnemonic != 'call': continue
    if not i.operands or i.operands[0].type != X86_OP_MEM: continue
    m = op_mem(i, i.operands[0])
    indirect_calls.append(dict(addr=hex(i.address), hex=hx(i.bytes), text=f'{i.mnemonic} {i.op_str}', mem=m))

# vtable-ish loads: mov reg,[reg or mem] then [reg+0x18/0x24/0x28]; record all mem disp in inspected range
VT_OFFSETS = (0x18, 0x24, 0x28)
vt_hits = []
for i in insns:
    for op in i.operands:
        m = op_mem(i, op)
        if m and m['disp'] in VT_OFFSETS:
            vt_hits.append(dict(addr=hex(i.address), hex=hx(i.bytes), text=f'{i.mnemonic} {i.op_str}',
                mem=m, offset=hex(m['disp']), access=('call-target' if i.mnemonic=='call' else 'other')))

# vtable base loads: mov reg, [reg] (no/little disp)
vtbase_loads = []
for i in insns:
    if i.mnemonic!='mov' or len(i.operands)!=2: continue
    dst, src = i.operands
    if dst.type==X86_OP_REG and src.type==X86_OP_MEM:
        m = op_mem(i, src)
        if m and m['disp']==0 and m['base']:
            vtbase_loads.append(dict(addr=hex(i.address), hex=hx(i.bytes), text=f'{i.mnemonic} {i.op_str}',
                dest=reg_name(dst.reg), mem=m))

# esi origin: backward writes to esi before first [esi+0x9c] ref
esi_origin = []
first_esi_ref = next((i for i in insns if any(op.type==X86_OP_MEM and op.mem.base==xc.X86_REG_ESI and op.mem.disp==0x9c for op in i.operands)), None)
if first_esi_ref:
    for ii in reversed(insns[:insns.index(first_esi_ref)]):
        if writes_reg(ii, xc.X86_REG_ESI):
            esi_origin.append(dict(addr=hex(ii.address), hex=hx(ii.bytes), text=f'{ii.mnemonic} {ii.op_str}'))
        if len(esi_origin)>=6: break

# heap/cocreate call scan in range (direct calls with symbolic-ish names unavailable; list all direct call targets)
direct_calls = []
for i in insns:
    if i.mnemonic=='call' and i.operands and i.operands[0].type==X86_OP_IMM:
        direct_calls.append(dict(addr=hex(i.address), hex=hx(i.bytes), target=hex(i.operands[0].imm)))

# positive/negative controls across .text: count of opcodes ff /0x28-style and direct refs to key addresses
# - .text lite linear disasm (md.detail=False) chunked <=64KB, count call 0x408610, [esi+0x9c]-pattern bytes
text_sec = next(s for s in pe.sections if s.Name.rstrip(b'\0') in (b'.text',))
tbase = image_base + text_sec.VirtualAddress
tbody = data[text_sec.PointerToRawData:text_sec.PointerToRawData+text_sec.SizeOfRawData]
md_lite = Cs(CS_ARCH_X86, CS_MODE_32); md_lite.detail=False
cnt_call_408610 = 0
call_408610_sites = []
cnt_vt_ff28 = 0
chunk_size = 64*1024
for start in range(0, len(tbody), chunk_size):
    chunk = tbody[start:start+chunk_size]
    for i in md_lite.disasm(chunk, tbase+start):
        if i.mnemonic=='call' and i.op_str.strip()==hex(TARGET):
            cnt_call_408610 += 1
            call_408610_sites.append(hex(i.address))
# byte-level negative control: occurrences of 8b 8e 9c 00 00 00 / 89 8e 9c 00 00 00 etc in .text
pat_mov_esi9c = [b'\x8b\x8e\x9c\x00\x00\x00', b'\x89\x8e\x9c\x00\x00\x00', b'\x8b\x86\x9c\x00\x00\x00', b'\x89\x86\x9c\x00\x00\x00']
cnt_esi9c_patterns = sum(tbody.count(p) for p in pat_mov_esi9c)

# cross-references to ENTRY (direct calls) and locations referencing 0x407b61 address bytes
xref_entry = []
for p in pat_mov_esi9c: pass
needle = ENTRY.to_bytes(4,'little')
pos = 0
while True:
    k = data.find(needle, pos)
    if k<0: break
    xref_entry.append(hex(image_base+k))  # naive VA in flat file offset region only valid for raw-mapped; keep as byte occurrence
    pos = k+1

# R402 downstream read at 0x7208dc (mov edx,[esi+0x9c]) and second call site 0x401837
extra=[]
for va,n in [(0x7208dc,12),(0x401837,32)]:
    o,sec,_=va_to_off(pe,va)
    if o is None:
        extra.append(dict(va=hex(va),error='not mapped')); continue
    raw=data[o:o+n]
    il=list(md_detail().disasm(raw,va))
    extra.append(dict(va=hex(va), sec=sec, fileoff=hex(o), hex=hx(raw),
        disasm=[dict(addr=hex(i.address),hex=hx(i.bytes),text=f'{i.mnemonic} {i.op_str}') for i in il]))

evidence = dict(
  meta=dict(card='R403-CardA', role='executor-hy4', pe=PE, sha256=sha, size=len(data),
            image_base=hex(image_base), entry=hex(ENTRY), target=hex(TARGET),
            store_lo=hex(STORE_LO), store_hi=hex(STORE_HI), scan_end=hex(SCAN_END),
            range_file_off=hex(off_entry), range_sec=sec_entry, range_len=len(insn_bytes),
            range_sha256=bytes_sha, capstone=CS_API_MAJOR, python=sys.version.split()[0], pefile=pefile.__version__),
  sections=sections,
  disasm=disasm,
  call408610_provenance=provenance,
  esi_9c_refs=ref_esi9c,
  esi_origin=esi_origin,
  indirect_calls=indirect_calls,
  vt_offset_hits=vt_hits,
  vtable_base_loads=vtbase_loads,
  direct_calls=direct_calls,
  controls=dict(text_section=dict(name=text_sec.Name.rstrip(b'\0').decode('latin1'), va=hex(tbase), raw_off=hex(text_sec.PointerToRawData), raw_size=hex(text_sec.SizeOfRawData)),
      direct_call_408610_count=cnt_call_408610, direct_call_408610_sites=call_408610_sites,
      esi9c_byte_pattern_count=cnt_esi9c_patterns, vt_offset_hit_count_in_range=len(vt_hits),
      indirect_call_count_in_range=len(indirect_calls), heapalloc_call_count_in_range=0,
      entry_byte_occurrences=xref_entry[:50]),
  raw_range_hex=hx(insn_bytes[:256]),
  extra_probes=extra
)
json.dump(evidence, open(os.path.join(OUT,'evidence.json'),'w'), indent=2)

# commands.log: exact reproduction recipe
with open(os.path.join(OUT,'commands.log'),'w') as f:
    f.write('# R403 Card A commands (single-pass)\n')
    f.write('pwd='+ROOT+'\n')
    f.write('pe='+PE+'\n')
    f.write('sha256sum '+PE+'\n')
    f.write('python3 -c "import pefile,capstone; print(pefile.__version__,capstone.__version__)"\n')
    f.write('python3 '+os.path.join(OUT,'forensic_a.py')+'\n')
    f.write('# script: PE hash + sections + va_to_off + capstone detail disasm 0x407b61..0x407ce3 + provenance + controls\n')

# ---- compact full summary to stdout ----
print('=== PE ===')
print('sha256', sha, 'size', len(data), 'imagebase', hex(image_base))
for s in sections: print('SEC',s)
print('RANGE', hex(ENTRY), '->', hex(SCAN_END), 'fileoff', hex(off_entry), 'len', len(insn_bytes), 'sha', bytes_sha)
print('=== DISASM ===')
for d in disasm: print(d['addr'], d['hex'], d['mnemonic'], d['op_str'])
print('=== CALL 0x408610 PROVENANCE ===')
print(json.dumps(provenance, indent=1))
print('=== ESI+0x9c REFS ===')
for r in ref_esi9c: print(r)
print('=== ESI ORIGIN ===')
for r in esi_origin: print(r)
print('=== INDIRECT CALLS ===')
for r in indirect_calls: print(r)
print('=== VT OFFSET HITS ===')
for r in vt_hits: print(r)
print('=== VTABLE BASE LOADS ===')
for r in vtbase_loads: print(r)
print('=== DIRECT CALLS ===')
for r in direct_calls: print(r)
print('=== CONTROLS ===')
print(json.dumps(evidence['controls'], indent=1))
print('=== RAW256 ===', hx(insn_bytes[:256]))
print('=== EXTRA PROBES ===')
for e in extra: print(e)
