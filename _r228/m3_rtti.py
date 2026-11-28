# -*- coding: utf-8 -*-
"""R228 m3：0x7ed9bc / 0x7ed480 的 RTTI 归属（前驱 word 是否 COL）+ 两表 7 槽重叠关系 + 0x805b10/0x8055e0 解析"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def s32(v): return struct.unpack('<i',struct.pack('<I',v&0xffffffff))[0]
def cstr(a,n=400):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''

# COL 池（R213 判据：+0 sig∈{0,1,2}, +8==0, +12 pTD∈.data, +16 pCHD∈.rdata, 名 .?A..@@）
COL={}
for sn in ('.rdata','.data'):
    for n,va,vs,raw,rs in SECS:
        if n!=sn: continue
        base=va+0x400000; cnt=rs//4
        w=struct.unpack_from('<%dI'%cnt,DATA,raw)
        for k in range(cnt-4):
            if w[k] not in (0,1,2) or w[k+2]!=0: continue
            if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
            nm=cstr(w[k+3]+8,400)
            if not (nm.startswith('.?A') and nm.endswith('@@')): continue
            COL[base+4*k]=dict(addr=base+4*k,sig=w[k],mdisp=s32(w[k+1]),pTD=w[k+3],pCHD=w[k+4],name=nm)
print("COL count =",len(COL))

for vt in (0x7ed9bc,0x7ed480,0x7f6bf4,0x7f47d0):
    pre=dwh(vt-4)
    print("\n== vftable %08x 前驱 word = %08x (%s) ==" % (vt,pre,sec_of(pre)))
    if pre in COL:
        c=COL[pre]; print("   => COL %08x name=%s mdisp=%d pTD=%08x pCHD=%08x"%(c['addr'],c['name'],c['mdisp'],c['pTD'],c['pCHD']))
    else:
        print("   => 不是 COL 记录；按 dword 解释: 0x%08x  sec=%s  cstr=%r"%(pre,sec_of(pre),cstr(pre,60)))
    # 也检查 vt-8
    if vt-8>0: print("   前驱-4 = %08x (%s) cstr=%r"%(dwh(vt-8),sec_of(dwh(vt-8)),cstr(dwh(vt-8),40) if sec_of(dwh(vt-8)) in ('.rdata','.data','.text') else ''))

print("\n== A 两表 7 槽逐项对比 (0x7ed480 基 vs 0x7ed9bc 派生) ==")
B=[dwh(0x7ed480+4*i) for i in range(7)]
D=[dwh(0x7ed9bc+4*i) for i in range(7)]
same=0;ov=[]
for i in range(7):
    eq = B[i]==D[i]
    if eq: same+=1
    else: ov.append(i)
    print("  slot%d base=%08x der=%08x %s"%(i,B[i],D[i],'SHARED' if eq else 'OVERRIDE'))
print("  SHARED=%d OVERRIDE=%d ov_slots=%s"%(same,len(ov),ov))

print("\n== B 0x805b10 / 0x8055e0 / 0x805598 解析 ==")
for a in (0x805b10,0x8055e0,0x805598):
    print("  %08x : 4 dword = %s ; cstr=%r"%(a,[('%08x'%dwh(a+4*i)) for i in range(4)],cstr(a,60)))

print("\n== C 0x7ed480 的 .text 立即数引用（= 谁把它写进对象）==")
pat=struct.pack('<I',0x7ed480); tot=[]
for n,va,vs,raw,rs in SECS:
    c=DATA[raw:raw+rs].count(pat)
    if c: tot.append((n,c))
print("  0x7ed480 :",tot)
pat=struct.pack('<I',0x7ed49c); tot=[]
for n,va,vs,raw,rs in SECS:
    c=DATA[raw:raw+rs].count(pat)
    if c: tot.append((n,c))
print("  0x7ed49c :",tot)
