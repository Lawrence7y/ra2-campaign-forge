#!/usr/bin/env python3
# R223 Task 1: [ebx+0x7d0 .. 0x800) state block layout enumeration (corrected)
# One-shot: raw modrm disp32 scan + disasm verification + full .text cross-check + controls
import hashlib, sys
from collections import defaultdict
import capstone, pefile

BINARY='ra2bench/gamemd.exe'
EXPECT='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
h=hashlib.sha256(open(BINARY,'rb').read()).hexdigest()
if h!=EXPECT: print('ABORT sha256 mismatch',h); sys.exit(1)
pe=pefile.PE(BINARY); IB=pe.OPTIONAL_HEADER.ImageBase; DATA=open(BINARY,'rb').read()
TEXT=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text'][0]
TEXT_VA=IB+TEXT.VirtualAddress; TEXT_OFF=TEXT.PointerToRawData
END=TEXT_OFF+TEXT.SizeOfRawData

def foff2va(fo):
    for s in pe.sections:
        if s.PointerToRawData<=fo<s.PointerToRawData+s.SizeOfRawData:
            return IB+s.VirtualAddress+(fo-s.PointerToRawData)
    return None
def va2fo(va):
    r=va-IB
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
    return None

MD=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); MD.detail=True
W={1:'byte',2:'word',4:'dword'}
A=[]
def chk(d,c):
    A.append((d,bool(c))); print(('PASS' if c else 'FAIL'),d)

# modrm patterns for [reg + disp32]: mod=10 (0x80) | rm; 32-bit addressing rm=011=ebx, 000=eax
# modrm byte value = 0x80 + rm = 0x83 (ebx) or 0x80 (eax)
MODRM={'ebx':{0x83,0x8b,0x93,0x9b,0xa3,0xab,0xb3,0xbb},'eax':{0x80,0x88,0x90,0x98,0xa0,0xa8,0xb0,0xb8}}  # all reg-field variants, no SIB

def raw_scan(fo_start,fo_end,reg):
    """Find raw occurrences of modrm (mod=10,rm=reg) followed by disp32 in [0x7d0,0x800)."""
    out=[]
    for fo in range(fo_start,fo_end-5):
        if DATA[fo] in MODRM[reg]:
            disp=int.from_bytes(DATA[fo+1:fo+5],'little')
            if 0x7d0<=disp<0x800:
                out.append((fo,disp))
    return out

def disasm_candidate(fo,reg,disp):
    """Disassemble backwards from candidate modrm to find instruction start, then forward."""
    va=foff2va(fo)
    # Try starting points from fo-8 to fo-1 (opcode prefixes)
    for back in range(8,0,-1):
        sfo=fo-back
        if sfo<TEXT_OFF: continue
        sva=foff2va(sfo)
        try:
            ins=next(MD.disasm(DATA[sfo:sfo+back+8],sva),None)
        except Exception:
            continue
        if ins and ins.address+ins.size<=foff2va(fo)+5:
            # check this insn actually references [reg+disp]
            for op in ins.operands:
                if op.type==capstone.x86.X86_OP_MEM:
                    b=op.mem.base
                    bn='ebx' if b==capstone.x86.X86_REG_EBX else ('eax' if b==capstone.x86.X86_REG_EAX else None)
                    if bn==reg and op.mem.disp==disp:
                        return ins
    # also try starting exactly at fo (sib case etc)
    try:
        ins=next(MD.disasm(DATA[fo:fo+10],va),None)
    except Exception: ins=None
    return ins

def rw_of(insn,memop):
    m=insn.mnemonic
    if m in ('cmp','test','push'): return 'R'
    ops=insn.operands
    isdst=len(ops)>0 and ops[0].type==capstone.x86.X86_OP_MEM and ops[0].mem.disp==memop.mem.disp
    rmw=m.startswith(('add','sub','or','and','xor','inc','dec','adc','sbb','neg','not','shl','shr','sar','rol','ror','lea'))
    if rmw:
        return 'RMW' if isdst or m=='lea' else 'R'
    return 'W' if isdst else 'R'

def collect(reg,fo_start=TEXT_OFF,fo_end=END):
    raws=raw_scan(fo_start,fo_end,reg)
    hits=[]
    for fo,disp in raws:
        ins=disasm_candidate(fo,reg,disp)
        if ins is None:
            hits.append(dict(va=foff2va(fo),off=disp,width='?',rw='?',mnem='??',ops='??',raw=DATA[fo-1:fo+5].hex(),unresolved=True))
            continue
        for oi,op in enumerate(ins.operands):
            if op.type==capstone.x86.X86_OP_MEM:
                b=op.mem.base
                bn='ebx' if b==capstone.x86.X86_REG_EBX else ('eax' if b==capstone.x86.X86_REG_EAX else None)
                if bn==reg and op.mem.disp==disp:
                    hits.append(dict(va=ins.address,off=disp,width=W.get(op.size,str(op.size)),
                                     rw=rw_of(ins,op),mnem=ins.mnemonic,ops=ins.op_str,
                                     raw=ins.bytes.hex(),unresolved=False))
    return hits

print('='*72)
print('R223 TASK 1 - STATE BLOCK [ebx+0x7d0,ebx+0x800)')
print('='*72)
print('sha256',h,'PASS' if h==EXPECT else 'FAIL')
print('text va',hex(TEXT_VA),'end',hex(TEXT_VA+TEXT.SizeOfRawData))

card_start=TEXT_OFF+(0x7c6000-TEXT_VA); card_end=TEXT_OFF+(0x7c8000-TEXT_VA)
ebx_card=collect('ebx',card_start,card_end)
eax_card=collect('eax',card_start,card_end)
# call-site cluster includes 0x7c24xx/0x7c2a6d (lea sites); scan whole audio cluster 0x7c2000..0x7c8000
cluster_start=TEXT_OFF+(0x7c2000-TEXT_VA); cluster_end=TEXT_OFF+(0x7c8000-TEXT_VA)
ebx_cluster=collect('ebx',cluster_start,cluster_end)
eax_cluster=collect('eax',cluster_start,cluster_end)
ebx_full=collect('ebx')
eax_full=collect('eax')

print('\n--- CARD range [0x7c6000,0x7c8000): ebx=%d eax=%d ---'%(len(ebx_card),len(eax_card)))
print('--- AUDIO cluster [0x7c2000,0x7c8000): ebx=%d eax=%d ---'%(len(ebx_cluster),len(eax_cluster)))
for x in sorted(ebx_cluster,key=lambda z:(z['off'],z['va'])):
    print('  off=0x%03x %-5s %-4s va=0x%x %-6s %-42s raw=%s%s'%(x['off'],x['width'],x['rw'],x['va'],x['mnem'],x['ops'],x['raw'],' UNRESOLVED' if x['unresolved'] else ''))
print('\n--- full .text ebx raw cand: %d ---'%len(ebx_full))
for x in sorted(ebx_full,key=lambda z:(z['off'],z['va'])):
    print('  off=0x%03x %-5s %-4s va=0x%x %-6s %-42s raw=%s'%(x['off'],x['width'],x['rw'],x['va'],x['mnem'],x['ops'],x['raw']))
print('\n--- negative control: eax cluster=%d, eax full=%d ---'%(len(eax_cluster),len(eax_full)))
for x in sorted(eax_cluster,key=lambda z:(z['off'],z['va']))[:20]:
    print('  EAX off=0x%03x va=0x%x %-6s %s'%(x['off'],x['va'],x['mnem'],x['ops']))

# dedup
seen={}
for x in ebx_cluster+ebx_full:
    k=(x['va'],x['off'],x['width'],x['rw'],x['raw'])
    seen[k]=x
allhits=list(seen.values())
print('\n--- MERGED LAYOUT TABLE ---')
print('offset | width | R/W | sites')
tbl=defaultdict(list)
for x in sorted(allhits,key=lambda z:(z['off'],z['va'])): tbl[x['off']].append(x)
for off in sorted(tbl):
    sites=['0x%x:%s:%s'%(x['va'],x['width'],x['rw']) for x in tbl[off]]
    print('0x%03x | %-5s | %s | %s'%(off,'/'.join(sorted(set(x['width'] for x in tbl[off]))),','.join(sorted(set(x['rw'] for x in tbl[off]))),' '.join(sites)))
offs=sorted(tbl); gaps=[hex(i) for i in range(0x7d0,0x800) if i not in tbl]

# ---- Derived layout: struct base = &[obj+0x7d0]; inside 0x7c7371 ebx = struct base ----
print('\n--- DERIVED LAYOUT (0x7c7371 internal ebx = &[obj+0x7d0]) ---')
derived={}
# disassemble known sync points of 0x7c7371; collect ebx-relative small disp accesses
for sync in [0x7c7371,0x7c73c3,0x7c75cc,0x7c7788,0x7c798b,0x7c7b61,0x7c7d5b,0x7c7f00,0x7c8000]:
    sfo=va2fo(sync)
    if sfo is None: continue
    for ins in MD.disasm(DATA[sfo:sfo+0x200],sync):
        if ins.mnemonic=='int3': break
        for oi,op in enumerate(ins.operands):
            if op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_EBX and 0<=op.mem.disp<=0x40:
                objoff=0x7d0+op.mem.disp
                rw=rw_of(ins,op)
                key=(objoff,ins.address,ins.mnemonic,ins.bytes.hex())
                derived[key]=(op.size,rw,ins.op_str)
for (objoff,va,mn,raw),(sz,rw,ops) in sorted(derived.items()):
    print('  objoff=0x%03x %-5s %-4s va=0x%x %-6s raw=%s %s'%(objoff,W.get(sz,str(sz)),rw,va,mn,raw,ops))
doffs=sorted(set(k[0] for k in derived))
print('  derived_offsets', ' '.join(hex(x) for x in doffs), 'count',len(doffs))
# 0x7c7350 initializer writes
print('--- 0x7c7350 initializer writes to struct base ---')
sfo=va2fo(0x7c7350)
for ins in MD.disasm(DATA[sfo:sfo+0x20],0x7c7350):
    if ins.mnemonic=='ret': break
    print('  va=0x%x %-6s raw=%s %s'%(ins.address,ins.mnemonic,ins.bytes.hex(),ins.op_str))
chk('derived: obj 0x7d0 accessed',0x7d0 in doffs)
chk('derived: obj 0x7d4 accessed',0x7d4 in doffs)
chk('derived: obj 0x7d6 accessed',0x7d6 in doffs)
chk('derived: obj 0x7da accessed',0x7da in doffs)

print('\noffset_count',len(offs),'max_offset',hex(max(offs)) if offs else 'NONE')
print('gaps_count',len(gaps),'gaps',' '.join(gaps))

chk('sha256',h==EXPECT)
chk('pos: 0x7d0 hit >=1',any(x['off']==0x7d0 for x in allhits))
chk('neg: full-scan eax count != ebx count',len(eax_full)!=len(ebx_full))
chk('neg: audio-cluster eax count != ebx count',len(eax_cluster)!=len(ebx_cluster))
chk('cluster ebx hits>0',len(ebx_cluster)>0)
chk('full ebx hits>0',len(ebx_full)>0)
chk('all in window',all(0x7d0<=x['off']<0x800 for x in allhits))
chk('gap+present==0x30',len(gaps)+len(offs)==0x30)
chk('no unresolved candidates',all(not x['unresolved'] for x in allhits))
print('assertions_total',len(A),'passed',sum(c for _,c in A),'failed',sum(not c for _,c in A))
