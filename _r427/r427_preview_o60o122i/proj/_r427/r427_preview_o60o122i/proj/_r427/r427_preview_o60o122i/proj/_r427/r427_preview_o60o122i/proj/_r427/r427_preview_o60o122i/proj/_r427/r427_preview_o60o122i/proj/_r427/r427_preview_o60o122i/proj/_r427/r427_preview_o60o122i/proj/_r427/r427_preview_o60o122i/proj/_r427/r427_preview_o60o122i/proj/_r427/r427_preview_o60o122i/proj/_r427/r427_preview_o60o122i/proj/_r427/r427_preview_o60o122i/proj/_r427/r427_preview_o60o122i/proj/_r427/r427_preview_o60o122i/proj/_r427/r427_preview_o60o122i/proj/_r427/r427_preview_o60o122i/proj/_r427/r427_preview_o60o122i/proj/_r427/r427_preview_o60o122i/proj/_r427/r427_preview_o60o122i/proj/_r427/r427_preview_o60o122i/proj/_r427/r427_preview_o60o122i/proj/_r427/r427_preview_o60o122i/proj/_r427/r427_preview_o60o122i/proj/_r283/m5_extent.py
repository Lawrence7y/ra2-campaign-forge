#!/usr/bin/env python3
# R283 main m5: exact function extents for the three install functions + guard semantics.
# Extent rule: decode from entry; stop at the first 'ret'/'ret imm' whose following 8 bytes are
# padding (90/cc/00) OR whose address+size equals a known entry. Self-test on 0x41b6a0 (177 B / 59 insns).
import sys, struct, collections, bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

TB, TVS = 0x401000, 0x3df38d
TOFF = sec_of(TB)[1]
TEXT = B[TOFF:TOFF+TVS]
lite = Cs(CS_ARCH_X86, CS_MODE_32)
det  = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True
def in_text(v): return v is not None and TB <= v < TB+TVS
def read(va, n):
    o = sec_of(va)[1]
    return None if o is None else B[o:o+n]

# --- known entry set (recomputed, same as m4)
def tdn(td):
    if td is None or dw(td) != TIVFT: return None
    o = sec_of(td+8)[1]
    if o is None: return None
    r = B[o:o+96].split(b'\x00')[0]
    try: s = r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
COLS=[]
for sec in ('.rdata','.data'):
    b,sp = raw_span(sec)
    for va in range(b, b+sp-0x13, 4):
        if dw(va)!=0: continue
        nm = tdn(dw(va+0xc))
        if nm: COLS.append((va, dw(va+4), nm, dw(va+0x10)))
CS={c[0] for c in COLS}
VT={}; VS=set()
for sec in ('.rdata','.data'):
    b,sp = raw_span(sec)
    for va in range(b, b+sp-4, 4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if in_text(nv):
                vt=va+4; VT[vt]=(v,dw(v+4),tdn(dw(v+0xc)))
                for k in range(200):
                    s=dw(vt+4*k)
                    if not in_text(s): break
                    VS.add(s)
CT=set(); pos=0; CH=0x10000
while pos < len(TEXT):
    for addr,size,mnem,op in lite.disasm_lite(TEXT[pos:pos+CH], TB+pos):
        if mnem=='call' and op.startswith('0x'):
            t=int(op,16)
            if in_text(t): CT.add(t)
    pos+=CH
ENTRIES=sorted(CT|VS|{TB})
def next_entry(v):
    i=bisect.bisect_right(ENTRIES, v)
    return ENTRIES[i] if i < len(ENTRIES) else TB+TVS

def extent(entry, cap=0x1200):
    b=read(entry, cap)
    insns=[]
    for ins in det.disasm(b, entry):
        insns.append(ins)
        if ins.mnemonic.startswith('ret'):
            # look ahead 8 bytes for padding or next entry
            nx = ins.address+ins.size
            tail = read(nx, 8) or b''
            if all(x in (0x90,0xcc,0x00) for x in tail) or nx in CT or (next_entry(entry) == nx):
                break
        if len(insns) > 900: break
    return insns

# SELF-TEST: 0x41b6a0 must be 177 bytes; allow the 0x41b760 variant discrepancy noted in R280 (45 vs 87)
st = extent(0x41b6a0)
print('SELFTEST extent(0x41b6a0): insns=%d bytes=%d  (R280 recorded 59 insns / 177 B)' %
      (len(st), st[-1].address+st[-1].size-0x41b6a0))
print('SELFTEST first insn: %s %s' % (st[0].mnemonic, st[0].op_str))

TARGETS = [(0x413d20, 0x413da2), (0x414080, 0x4140a4), (0x41b430, 0x41b4fb)]
print('\n=== extents ===')
INFO={}
for f, s in TARGETS:
    ins = extent(f)
    end = ins[-1].address + ins[-1].size
    print('\nFUNC 0x%x..0x%x  insns=%d  bytes=%d  site=0x%x at insn#%d' % (f, end, len(ins), end-f, s,
          next((k for k, i in enumerate(ins) if i.address == s), -1)))
    # verify no ret strictly between entry and site
    rets=[i.address for i in ins if i.mnemonic.startswith('ret') and i.address < s]
    print('  rets before site: %s' % [hex(x) for x in rets])
    INFO[f]=(ins, end)

print('\n=== guard semantics for 0x41b4fb ===')
ins = INFO[0x41b430][0]
for i in ins:
    if 0x41b430 <= i.address <= 0x41b520:
        m = i.mnemonic
        if m != 'jmp' and m.startswith('j') and i.operands and i.operands[-1].type == X86_OP_IMM:
            tgt = i.operands[-1].imm
            note = ''
            if tgt == 0x41b505: note = '  <== target is just after the 0x6c0 store (store skipped)'
            elif tgt < 0x41b4e1: note = '  <== loops back before the 5-view block'
            print('  0x%x %-20s %-6s 0x%x%s' % (i.address, i.bytes.hex(), m, tgt, note))
        elif m in ('cmp','test'):
            print('  0x%x %-20s %s %s' % (i.address, i.bytes.hex(), m, i.op_str))
print('\n=== view-install blocks: compare the three functions ===')
for f, s in TARGETS:
    ins = INFO[f][0]
    blk = [i for i in ins if i.mnemonic == 'mov' and len(i.operands)==2
           and i.operands[0].type == X86_OP_MEM and i.operands[1].type == X86_OP_IMM
           and i.operands[1].imm in VT]
    print('\nFUNC 0x%x: %d view stores' % (f, len(blk)))
    for i in blk:
        op=i.operands[0]; base = i.reg_name(op.mem.base) if op.mem.base else ''
        imm=i.operands[1].imm
        print('  0x%x  [%s+0x%x] <- 0x%x  mdisp=%-5s %s' % (i.address, base, op.mem.disp & 0xffffffff, imm, VT[imm][1], VT[imm][2]))
