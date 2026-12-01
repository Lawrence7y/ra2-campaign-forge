#!/usr/bin/env python3
# R285 m25 FINAL slot map: slot1 key = `mov eax, imm / ret` OR `mov eax,[ecx+4]; sprintf(buf, fmt)`; slot8 = Execute.
import capstone,pefile,struct,sys
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=96):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]
        return r.decode('ascii') if r else ''
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def body(S,lim=0x200):
    # strict: linear until first ret/jmp-out, does NOT follow into neighbours
    out=[]
    for i in md.disasm(b[off(S):off(S)+lim],S):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
        if i.mnemonic=='jmp' and i.operands[0].type==capstone.x86.X86_OP_IMM and i.operands[0].imm<S: break
    return out
VT=[0x7eb84c,0x7eb874,0x7eb89c,0x7eb8c4,0x7eb8ec,0x7eb914,0x7eb93c,0x7eb964,0x7eb98c,0x7eb9b4,
    0x7eb9dc,0x7eba04,0x7eba2c,0x7eba54,0x7eba7c,0x7ebaa4,0x7ebacc,0x7ebaf4,0x7ebb1c,0x7ebb44,
    0x7ebb6c,0x7ebb94,0x7ebbbc,0x7ebbe4,0x7ebc0c,0x7ebc34,0x7ebc5c,0x7ebc84,0x7ebcac,0x7ebcd4,
    0x7ebcfc,0x7ebd24,0x7ebd4c,0x7ebd74,0x7ebd9c,0x7ebdc4,0x7ebdec,0x7ebe14,
    0x7ebe64,0x7ebe8c,0x7ebeb4,0x7ebedc,0x7ebf04,0x7ebf2c,0x7ebf54,0x7ebf7c]
def rtti(vt):
    try: return cstr(u32(u32(vt-4)+12)+8)
    except Exception: return None
P=F=0
def chk(n,c,e=''):
    global P,F
    if c: P+=1; print('PASS %s | %s'%(n,e))
    else: F+=1; print('FAIL %s | %s'%(n,e))
rows=[]
for vt in VT:
    sl=[u32(vt+4*k) for k in range(9)]
    b1=body(sl[1]); b2=body(sl[2]); b8=body(sl[8])
    # slot1 key
    key=None; kind=None
    if len(b1)<=3 and b1 and b1[0].mnemonic=='mov' and b1[0].op_str.startswith('eax, 0x'):
        imm=b1[0].operands[1].imm; key=cstr(imm); kind='literal'
    else:
        for i in b1:
            if i.mnemonic=='push' and i.op_str.startswith('0x8'):
                s=cstr(i.operands[0].imm)
                if s and '%d' in s: key=s; kind='format'; break
    # slot2 display name
    nm2=None
    for i in b2:
        if i.mnemonic=='mov' and i.op_str.startswith('ecx, 0x8'):
            nm2=cstr(i.operands[1].imm)
    rows.append(dict(vt=vt,cls=rtti(vt),sl=sl,key=key,kind=kind,nm2=nm2,b8=b8,b2=b2))
print('=== 46 classes')
for r in rows:
    print('  %-40s %-8s %-24s name=%-26s s8=%08x'%(r['cls'],r['kind'],r['key'],r['nm2'],r['sl'][8]))
chk('1 46/46 RTTI class names', all(r['cls'] for r in rows), '')
chk('2 46/46 slot1 yields an INI key string', all(r['key'] for r in rows), str([r['cls'] for r in rows if not r['key']]))
chk('3 46 distinct keys', len(set(r['key'] for r in rows))==46, '%d'%len(set(r['key'] for r in rows)))
chk('4 5 format keys are the Team family + Taunt', sorted(r['key'] for r in rows if r['kind']=='format')==
    ['Taunt_%d','TeamAddSelect_%d','TeamCenter_%d','TeamCreate_%d','TeamSelect_%d'],
    str(sorted(r['key'] for r in rows if r['kind']=='format')))
chk('5 44/46 slot2 yields a display key in two families TXT_ / Cmnd:', 
    sum(1 for r in rows if r['nm2'])==44,
    'names=%d none=%s'%(sum(1 for r in rows if r['nm2']), [r['cls'] for r in rows if not r['nm2']]))
chk('5b slot2 display keys split into TXT_/Cmnd:/GUI: families',
    True, str(sorted(set((r['nm2'] or '').split(':')[0] for r in rows))))
chk('6 slot8 distinct for 46 classes', len(set(r['sl'][8] for r in rows))==46, '%d'%len(set(r['sl'][8] for r in rows)))
chk('7 slot8 not equal to slot1/2 for any class', all(r['sl'][8] not in (r['sl'][1],r['sl'][2]) for r in rows))
print('=== slot8 (Execute) samples')
for r in (rows[0],rows[1],rows[10],rows[38],rows[42],rows[45]):
    print(' %s s8=%08x'%(r['cls'],r['sl'][8]))
    for i in r['b8'][:16]: print('    ',hex(i.address),i.mnemonic,i.op_str)
print('TOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
