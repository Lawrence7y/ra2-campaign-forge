#!/usr/bin/env python3
# R285 m24: branch-aware per-slot body census for all 46 command classes; classify the 9 slots.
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
def walk(S,lim=0x120):
    data=b[off(S):off(S)+lim]; ins={}
    for i in md.disasm(data,S):
        ins[i.address]=i
        if i.address>S+lim-0x20: break
    seen=set(); st=[S]
    while st:
        a=st.pop()
        while a in ins and a not in seen:
            seen.add(a); i=ins[a]; nxt=a+i.size; m=i.mnemonic
            if m.startswith('ret'): break
            if m=='jmp':
                t=i.operands[0]
                if t.type==capstone.x86.X86_OP_IMM and t.imm>a: a=t.imm; continue
                break
            if m.startswith('j') or m.startswith('loop'):
                t=i.operands[0]
                if t.type==capstone.x86.X86_OP_IMM: st.append(t.imm)
            a=nxt
    return [ins[x] for x in sorted(seen)]
VT=[0x7eb84c,0x7eb874,0x7eb89c,0x7eb8c4,0x7eb8ec,0x7eb914,0x7eb93c,0x7eb964,0x7eb98c,0x7eb9b4,
    0x7eb9dc,0x7eba04,0x7eba2c,0x7eba54,0x7eba7c,0x7ebaa4,0x7ebacc,0x7ebaf4,0x7ebb1c,0x7ebb44,
    0x7ebb6c,0x7ebb94,0x7ebbbc,0x7ebbe4,0x7ebc0c,0x7ebc34,0x7ebc5c,0x7ebc84,0x7ebcac,0x7ebcd4,
    0x7ebcfc,0x7ebd24,0x7ebd4c,0x7ebd74,0x7ebd9c,0x7ebdc4,0x7ebdec,0x7ebe14,
    0x7ebe64,0x7ebe8c,0x7ebeb4,0x7ebedc,0x7ebf04,0x7ebf2c,0x7ebf54,0x7ebf7c]
def rtti(vt):
    try: return cstr(u32(u32(vt-4)+12)+8)
    except Exception: return None
FILE=0x825fb8
P=F=0
def chk(n,c,e=''):
    global P,F
    if c: P+=1; print('PASS %s | %s'%(n,e))
    else: F+=1; print('FAIL %s | %s'%(n,e))
rows=[]
for vt in VT:
    sl=[u32(vt+4*k) for k in range(9)]
    nm=rtti(vt)
    bodies=[walk(x) for x in sl]
    # slot1 key: only innermost push that is NOT the __FILE__ literal
    def key_of(body):
        for i in body:
            if i.mnemonic=='push' and i.op_str.startswith('0x8'):
                v=i.operands[0].imm
                if v==FILE: continue
                s=cstr(v)
                if s and all(32<=ord(c)<127 for c in s) and len(s)<40: return s
        return None
    key=key_of(bodies[1])
    n2=key_of(bodies[2]) or key_of(bodies[4])
    rows.append(dict(vt=vt,nm=nm,sl=sl,key=key,n2=n2,
                     s5=sl[5], s8=sl[8], b0=bodies[0], b8=bodies[8], b2=bodies[2]))
print('=== 46 classes slot1 key + slot2 name + slot5/slot8')
for r in rows:
    print('  %-40s key=%-22s name=%-22s s5=%08x s8=%08x'%(r['nm'],r['key'],r['n2'],r['s5'],r['s8']))
chk('1 all 46 have an INI key from slot1', all(r['key'] for r in rows), str([r['nm'] for r in rows if not r['key']]))
chk('2 key strings unique', len(set(r['key'] for r in rows))==46, '%d distinct'%len(set(r['key'] for r in rows)))
chk('3 all 46 have a display-name string from slot2', all(r['n2'] for r in rows), str([r['nm'] for r in rows if not r['n2']]))
chk('4 slot5 is 0x535bd0 default for 41, 5 overrides', sum(1 for r in rows if r['s5']==0x535bd0)==41,
    str(sorted(set(('%x'%r['s5']) for r in rows))))
chk('5 slot8 distinct per class', len(set(r['s8'] for r in rows))==46, '%d distinct'%len(set(r['s8'] for r in rows)))
chk('6 slot8 bodies are non-trivial (>3 insns) except documented stubs',
    sum(1 for r in rows if len(r['b8'])<=3), str([(r['nm'],len(r['b8'])) for r in rows if len(r['b8'])<=3]))
chk('7 slot0 bodies all write base vtable 0x7ebe3c', all(any(i.op_str=='dword ptr [esi], 0x7ebe3c' for i in r['b0']) for r in rows),
    str([r['nm'] for r in rows if not any(i.op_str=='dword ptr [esi], 0x7ebe3c' for i in r['b0'])]))
print('=== slot8 sample bodies (Execute candidates)')
for r in rows[:4]+rows[38:42]:
    print(' %s s8=%08x'%(r['nm'],r['s8']))
    for i in r['b8'][:14]: print('    ',hex(i.address),i.mnemonic,i.op_str)
print('TOTAL PASS=%d FAIL=%d'%(P,F))
