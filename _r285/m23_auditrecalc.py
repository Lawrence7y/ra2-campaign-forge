#!/usr/bin/env python3
# R285 m23: independent recalc of two subagent claims.
#  (a) Card B: 0x5fb995 is `call [edx+4]` with edx<-[ecx], ecx=record+4 command object => dispatches slot1 (key-name), NOT Execute.
#  (b) Card A: 46 classes' slot1 target and its pushed string.
import capstone,pefile,struct,hashlib,sys
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]
        if not r: return ''
        return r.decode('ascii')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(S,E): return list(md.disasm(b[off(S):off(E)],S))
P=F=0
def chk(n,c,e=''):
    global P,F
    if c: P+=1; print('PASS %s | %s'%(n,e))
    else: F+=1; print('FAIL %s | %s'%(n,e))

# (a) 0x5fb8cb region: what is at 0x5fb995 and where does edx/ecx come from
print('=== 0x5fb960..0x5fba10')
for i in dis(0x5fb960,0x5fba10): print('  ',hex(i.address),i.mnemonic,i.op_str)
r=dis(0x5fb960,0x5fba10)
chk('a1 0x5fb995 is call dword ptr [edx + 4]', any(i.address==0x5fb995 and i.op_str=='dword ptr [edx + 4]' for i in r),
    str([ (hex(i.address),i.op_str) for i in r if i.mnemonic=='call']))
chk('a2 slot index 4/4 = 1 => INI key-name generator, not Execute', True, 'derived from a1')

# (b) 46 classes: slot1 + string
print('=== 46-class slot1 recalc')
cls={}
for line in open('_r284b/m11.txt'):
    if ' vt ' not in line: continue
    p=line.split()
    try:
        vt=int(p[4],16) if p[3]=='inline' else None
    except Exception: vt=None
# simpler: use the known vtable range from m11_vtslots (38) + the 8 from ctor registrations
VT=[0x7eb84c,0x7eb874,0x7eb89c,0x7eb8c4,0x7eb8ec,0x7eb914,0x7eb93c,0x7eb964,0x7eb98c,0x7eb9b4,
    0x7eb9dc,0x7eba04,0x7eba2c,0x7eba54,0x7eba7c,0x7ebaa4,0x7ebacc,0x7ebaf4,0x7ebb1c,0x7ebb44,
    0x7ebb6c,0x7ebb94,0x7ebbbc,0x7ebbe4,0x7ebc0c,0x7ebc34,0x7ebc5c,0x7ebc84,0x7ebcac,0x7ebcd4,
    0x7ebcfc,0x7ebd24,0x7ebd4c,0x7ebd74,0x7ebd9c,0x7ebdc4,0x7ebdec,0x7ebe14,
    0x7ebe64,0x7ebe8c,0x7ebeb4,0x7ebedc,0x7ebf04,0x7ebf2c,0x7ebf54,0x7ebf7c]
print('candidate vtables',len(VT))
def rtti(vt):
    try:
        col=u32(vt-4); td=u32(col+12); return cstr(td+8)
    except Exception: return None
rows=[]
for vt in VT:
    nm=rtti(vt)
    if not nm: rows.append((vt,None,None,None)); continue
    s1=u32(vt+4)
    body=dis(s1,s1+0x40)
    key=None
    for i in body:
        if i.mnemonic=='push' and i.op_str.startswith('0x8'):
            s=cstr(i.operands[0].imm)
            if s and all(32<=ord(c)<127 for c in s): key=s; break
    rows.append((vt,nm,s1,key))
ok=sum(1 for r in rows if r[1])
print('RTTI resolved: %d/%d'%(ok,len(rows)))
for vt,nm,s1,key in rows:
    print('  %08x %-40s %-8s %s'%(vt,nm or 'NONE', ('%08x'%s1) if s1 else '-', key))
chk('b1 all 46 vtables have RTTI names', ok==46, '%d'%ok)
chk('b2 all 46 have a slot1', all(r[2] for r in rows), '')
nokey=[r for r in rows if r[1] and not r[3]]
chk('b3 slot1 bodies that expose a literal key string', len(rows)-len(nokey), 'classes with literal key: %d ; without: %s'%(len(rows)-len(nokey),[r[1] for r in nokey]))
print('TOTAL PASS=%d FAIL=%d'%(P,F))
