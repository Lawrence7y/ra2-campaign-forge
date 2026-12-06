# R278 m2：25 槽元素类全部虚函数体内 [reg+0x1c] 读写站点扫描（分块，防 OOM）
import pefile, capstone, struct, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
print('SHA256', hashlib.sha256(raw).hexdigest())
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dec(a0,a1):
    out=[];a=a0
    while a<a1:
        o=va2off(a)
        if o is None: break
        got=False
        for ins in md.disasm(raw[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: break
    return out
def bound(ent,limit=0x400):
    """从 ent 线性走，遇 ret 或 0xCC 填充止"""
    ins=dec(ent,ent+limit); body=[]
    for a,s,m,o in ins:
        if m in ('ret','retf'): body.append((a,s,m,o)); return body,a+s
        if m in ('int3','nop') and not body: return [(a,s,m,o)],a
        body.append((a,s,m,o))
    return body,None
# 25 槽元素类虚表 0x7e8088，35 个代码槽
print('=== slot vtable 0x7e8088 : walk 35 slots ===')
ents=[]
for i in range(35):
    v=dw(0x7e8088+i*4)
    ok = sec_of(v) and sec_of(v)[0]=='.text'
    ents.append((i,v,ok))
    print('  slot',i,hex(v),'text' if ok else 'NON-TEXT')
print()
print('=== scan [reg+0x1c] in each slot impl body ===')
tot=0
for i,v,ok in ents:
    if not ok: continue
    body,end=bound(v)
    hits=[(a,m,o) for a,s,m,o in body if '+ 0x1c]' in o or '+0x1c]' in o]
    if hits:
        print(' SLOT',i,hex(v),'end',hex(end) if end else None,'n_ins',len(body),'HITS',len(hits))
        for h in hits: print('     ',hex(h[0]),h[1],h[2])
        tot+=len(hits)
print('TOTAL +0x1c hits in slot impls =',tot)
# positive control: +0x2d
print()
print('=== positive control: [reg+0x2d] in slot impls ===')
c2=0
for i,v,ok in ents:
    if not ok: continue
    body,end=bound(v)
    for a,s,m,o in body:
        if '+ 0x2d]' in o:
            print(' SLOT',i,hex(v),hex(a),m,o); c2+=1
print('TOTAL +0x2d hits =',c2)
# negative control: bogus offset 0x1d
print()
print('=== negative control: [reg+0x1d] ===')
c3=0
for i,v,ok in ents:
    if not ok: continue
    body,end=bound(v)
    for a,s,m,o in body:
        if '+ 0x1d]' in o: c3+=1;print(' SLOT',i,hex(v),hex(a),m,o)
print('TOTAL +0x1d hits =',c3)
