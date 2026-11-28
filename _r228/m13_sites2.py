# -*- coding: utf-8 -*-
"""R228 m13：+0xf2/+0xf3 站点全基址口径（核 R227「10/10」）+ vftable 归属修正"""
import sys, struct, collections, re
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def s32(v): return struct.unpack('<i',struct.pack('<I',v&0xffffffff))[0]
def cstr(a,n=400):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
ADDR=[i[0] for i in INS]; IDX={a:k for k,a in enumerate(ADDR)}
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,400)
        if not (nm.startswith('.?A') and nm.endswith('@@')): continue
        COL[base+4*k]=dict(mdisp=s32(w[k+1]),name=nm)
# vftable：COL 地址所在位置 +4 才是首槽
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text':
            VT[base+4*k+4]=w[k]
print("COL=%d vftable=%d"%(len(COL),len(VT)))
print("校验 VT: 0x7ed480->%s  0x7ed9bc->%s  0x7f47d0->%s"%(
    COL.get(VT.get(0x7ed480),{}).get('name'),COL.get(VT.get(0x7ed9bc),{}).get('name'),
    COL.get(VT.get(0x7f47d0),{}).get('name')))
print("VT 是否含 0x7f6bf4:",0x7f6bf4 in VT, COL.get(VT.get(0x7f6bf4),{}).get('name'))
REG='(?:e[a-d]x|e[sd]i|ebp|e[sb]p)'
pat={o:re.compile(r'\[(%s)\s*\+\s*0x%x\]'%(REG,o)) for o in (0xf2,0xf3)}
print("\n== A 全基址 +0xf2/+0xf3 站点 ==")
tot={0xf2:[],0xf3:[]}
for ad,sz,mn,ops in INS:
    for o in (0xf2,0xf3):
        m=pat[o].search(ops)
        if m:
            isw = mn=='mov' and ops.split(',')[0].strip().endswith(']')
            tot[o].append((ad,m.group(1),mn,ops,isw))
for o in (0xf2,0xf3):
    print("  +0x%x : %d 处  写 %d 处"%(o,len(tot[o]),len([x for x in tot[o] if x[4]])))
    for ad,r,mn,ops,isw in tot[o]:
        print("    %08x base=%-3s %-6s %-42s %s"%(ad,r,mn,ops,'WRITE' if isw else 'read'))
def fn_span(a):
    k=IDX.get(a)
    if k is None: return None,None
    s=k
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90':
            s=x+1 if x+1<len(INS) else x; break
    e=k
    while e<len(INS):
        ad,sz,mn,ops=INS[e]; e+=1
        if mn.startswith('ret') and DATA[f2o(ad+sz):f2o(ad+sz)+1]==b'\x90':
            return INS[s][0],ad+sz
    return INS[s][0],None
print("\n== B 站点所属函数 + 该函数写的 vftable（类名）==")
for o in (0xf2,0xf3):
    for ad,r,mn,ops,isw in tot[o]:
        fs,fe=fn_span(ad)
        vts=[]
        if fs is not None and fe is not None:
            k=IDX[fs]
            for x in range(k,len(INS)):
                a2,sz2,mn2,ops2=INS[x]
                if a2>=fe: break
                if mn2=='mov' and ', 0x' in ops2:
                    try: v=int(ops2.split(', ')[1],16)
                    except: continue
                    if v in VT: vts.append((hex(v),COL[VT[v]]['name']))
        print("  %08x +0x%x %-5s func=[%s,%s) vt=%s"%(ad,o,'WRITE' if isw else 'read',
              hex(fs) if fs else '?',hex(fe) if fe else '?',vts))
print("\n== C 0x6f06e0 / 0x408080 体内 vftable ==")
for fs in (0x6f06e0,0x408080,0x6f1080,0x6f1540,0x7bd685,0x7be66a):
    f2,fe=fn_span(fs)
    vts=[]
    if f2 and fe:
        k=IDX[f2]
        for x in range(k,len(INS)):
            a2,sz2,mn2,ops2=INS[x]
            if a2>=fe: break
            if mn2=='mov' and ', 0x' in ops2:
                try: v=int(ops2.split(', ')[1],16)
                except: continue
                if v in VT: vts.append((hex(v),COL[VT[v]]['name']))
    print("  func [%s,%s) vt=%s"%(hex(f2) if f2 else '?',hex(fe) if fe else '?',vts))
