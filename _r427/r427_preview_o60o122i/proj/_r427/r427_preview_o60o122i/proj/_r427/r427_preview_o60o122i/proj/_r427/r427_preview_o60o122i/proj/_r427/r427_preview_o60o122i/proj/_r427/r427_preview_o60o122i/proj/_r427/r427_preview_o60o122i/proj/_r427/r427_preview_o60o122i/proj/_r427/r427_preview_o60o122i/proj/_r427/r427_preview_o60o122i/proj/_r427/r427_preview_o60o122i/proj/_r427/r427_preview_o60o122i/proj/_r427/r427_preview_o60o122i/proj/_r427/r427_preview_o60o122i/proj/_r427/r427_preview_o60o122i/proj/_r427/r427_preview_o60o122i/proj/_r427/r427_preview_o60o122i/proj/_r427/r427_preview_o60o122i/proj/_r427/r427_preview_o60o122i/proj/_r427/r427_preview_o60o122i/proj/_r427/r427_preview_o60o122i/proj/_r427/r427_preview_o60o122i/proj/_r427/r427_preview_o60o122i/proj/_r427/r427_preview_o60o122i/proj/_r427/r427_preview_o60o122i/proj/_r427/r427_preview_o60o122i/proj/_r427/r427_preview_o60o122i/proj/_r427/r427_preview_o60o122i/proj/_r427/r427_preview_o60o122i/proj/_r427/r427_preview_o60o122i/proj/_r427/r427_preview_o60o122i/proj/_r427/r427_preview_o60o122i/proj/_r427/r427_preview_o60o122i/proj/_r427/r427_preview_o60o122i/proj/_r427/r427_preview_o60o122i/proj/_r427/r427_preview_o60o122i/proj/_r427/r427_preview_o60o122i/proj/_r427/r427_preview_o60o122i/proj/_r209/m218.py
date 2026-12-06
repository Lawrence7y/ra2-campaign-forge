# -*- coding: utf-8 -*-
"""R209-s17 m218（🔴 自错订正）：VC6 vtable 的 RTTI 指针在 vt-4 而不是 vt+0x14。
   m199/m217 用 dw(vt+0x14) 命名，实际读到的是**下一张表**的 COL ⇒ 类名整体错位一张。
   本脚本用 dw(vt-4) 重命名 77 张 TClassFactory 表并复核 1:1。"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;r2o=P.r2o;dw=P.dw
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
def named(td,m=256):
    o=r2o(td+8)
    if o is None: return None
    e=RAW.find(b'\0',o,o+m); return None if e<0 else RAW[o:e].decode('latin1')
ro=RD['rawptr']; rend=ro+RD['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
cols={}
for v in vals:
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(td) not in ('.data','.rdata') or P.where(cd)!='.rdata': continue
    nm=named(td)
    if nm and nm[:3] in ('.?A','.?V','.?U'): cols[v]=nm
ck('1 COL=1214', len(cols)==1214, str(len(cols)))
vtpos=[RLO+idx*4 for idx,v in enumerate(vals) if v in cols]
SLOT={}
for p in vtpos:
    vt=p+4; sl=[]; q=vt
    while q<RHI-4:
        f=dw(q)
        if f is None or f in cols: break
        if TLO<=f<THI: sl.append(f); q+=4
        elif f==0: q+=4
        else: break
        if len(sl)>400: break
    SLOT[vt]=sl
KEEP=[vt for vt in SLOT if SLOT[vt]]
ck('2 非空 vtable=1214', len(KEEP)==1214, str(len(KEEP)))
# --- 正确命名 ---
def name_of(vt):
    c=dw(vt-4)
    return cols.get(c),c
tcvt=[vt for vt in KEEP if (name_of(vt)[0] or '').startswith('.?AV?$TClassFactory@')]
ck('3 dw(vt-4) 口径下 TClassFactory 表=77', len(tcvt)==77, str(len(tcvt)))
ck('4 这 77 张表按 vt 升序 = 0x7f3768..0x7f3e88 连续 0x18', tcvt[0]==0x7f3768 and tcvt[-1]==0x7f3e88
   and set(tcvt[i+1]-tcvt[i] for i in range(76))=={0x18}, '%08x..%08x'%(tcvt[0],tcvt[-1]))
ck('5 每张表槽数恒 5', set(len(SLOT[vt]) for vt in tcvt)=={5}, str(dict(collections.Counter(len(SLOT[vt]) for vt in tcvt))))
# --- 与 78 个桩的对应 ---
ta=RAW[r2o(TLO):r2o(THI)]
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=ta.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',ta,j+11)[0]
    if ta[j+15]==0xc3: ctors.append((va,vt))
    j=ta.find(pat,j+1)
ck('6 桩=78', len(ctors)==78, str(len(ctors)))
ck('7 桩装入的 vt 集合 ⊇ 77 张 TClassFactory 表 + 1 个非族表 0x7f094c',
   sorted(v for a,v in ctors)==sorted(tcvt+[0x7f094c]), '%d'%len(ctors))
print('\n=== 正确类名（dw(vt-4)）与桩/CLSID 对照 ===')
rows=json.load(open('m210.json'))['rows'] if False else None
# 读取 m212/m211 的 78 段 rclsid（复用 m213 结果）
import subprocess
rs=json.load(open('m213.json'))['rclsid']
print('78 段 rclsid 数=%d'%len(rs))
lines=[]
for n,(va,vt) in enumerate(ctors):
    nm,c=name_of(vt)
    lines.append((va,vt,c,nm))
for va,vt,c,nm in lines:
    print('  ctor %08x vt=%08x COL=%08x %s'%(va,vt,c or 0,nm))
ck('8 77 张表类名互不相同', len(set(nm for va,vt,c,nm in lines if nm))==77,
   str(len(set(nm for va,vt,c,nm in lines if nm))))
json.dump([[hex(a),hex(v),hex(c) if c else None,n] for a,v,c,n in lines],open('m218.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
