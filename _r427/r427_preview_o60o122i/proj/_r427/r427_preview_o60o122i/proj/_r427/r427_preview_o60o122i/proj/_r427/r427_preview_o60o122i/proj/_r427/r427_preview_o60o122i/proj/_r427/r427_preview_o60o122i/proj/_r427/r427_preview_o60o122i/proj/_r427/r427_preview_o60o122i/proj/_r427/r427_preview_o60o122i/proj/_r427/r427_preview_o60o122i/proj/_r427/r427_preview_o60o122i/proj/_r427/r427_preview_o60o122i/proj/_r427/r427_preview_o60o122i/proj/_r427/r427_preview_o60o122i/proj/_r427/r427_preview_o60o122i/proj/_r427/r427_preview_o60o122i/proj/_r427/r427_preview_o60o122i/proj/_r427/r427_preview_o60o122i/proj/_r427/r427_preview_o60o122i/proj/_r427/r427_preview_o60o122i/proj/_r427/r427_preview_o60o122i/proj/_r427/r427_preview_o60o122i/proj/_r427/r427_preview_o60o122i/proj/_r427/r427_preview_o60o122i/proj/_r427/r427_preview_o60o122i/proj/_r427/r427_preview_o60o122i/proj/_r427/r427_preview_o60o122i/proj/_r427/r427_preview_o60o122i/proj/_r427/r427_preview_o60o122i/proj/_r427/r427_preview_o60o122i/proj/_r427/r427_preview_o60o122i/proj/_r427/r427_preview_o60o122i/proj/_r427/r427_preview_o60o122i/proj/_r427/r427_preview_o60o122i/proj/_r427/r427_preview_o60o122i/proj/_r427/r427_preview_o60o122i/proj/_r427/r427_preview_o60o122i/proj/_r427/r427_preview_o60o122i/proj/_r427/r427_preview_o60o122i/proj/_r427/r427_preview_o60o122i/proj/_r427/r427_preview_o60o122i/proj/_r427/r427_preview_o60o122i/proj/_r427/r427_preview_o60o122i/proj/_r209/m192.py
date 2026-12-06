# -*- coding: utf-8 -*-
"""R209-s17 m192（定稿）：修正 m181 系列的自错 —— capstone 无 skipdata 时遇非法字节即停止迭代，
导致 cmpsd 计数 112（真值应接近裸字节 235）。本脚本用 skipdata=True 重做：
 A 裸字节普查（F3A7/F2A7/F3A6）与 lite(skipdata=True) 计数三方对照
 B 配对普查（mov edi,imm 落 .rdata 且差 < 24B）
 C 结构起点判据：起点 c 必须满足「c-1 是终止指令(C3/CB/C2xx) 或 从 c-1 起的填充串(90/CC) 结束于 c」，
   且从 c 线性解码精确命中目标；在全部合法端点中取**最小**者（不取最大：x86 错位解码可伪造命中）
 D 与 RTTI slot0/全槽交叉
 E 77 成员同质族结构（16B 构造桩 + 0x180 间距 + 24B 间距虚表）
"""
import sys,struct,json,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32)
MDL=Cs(CS_ARCH_X86,CS_MODE_32); MDL.skipdata=True
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
PASS=[0];FAIL=[0];LOG=[]
def ck(n,c,d=''):
    if c: PASS[0]+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL[0]+=1; LOG.append('FAIL %s | %s'%(n,d))
tb=RAW[r2o(TLO):r2o(THI)]

# A 裸字节
raw={}
for pat,tag in ((b'\xf3\xa7','F3A7'),(b'\xf2\xa7','F2A7'),(b'\xf3\xa6','F3A6')):
    l=[];j=tb.find(pat)
    while j>=0: l.append(TLO+j); j=tb.find(pat,j+1)
    raw[tag]=l
print('A 裸字节: F3A7=%d F2A7=%d F3A6=%d'%(len(raw['F3A7']),len(raw['F2A7']),len(raw['F3A6'])))

# lite 扫描（skipdata=True，64KB 分块）
ins_all=0; cmpsd=[]; edis=[]; le=None; lea=None; pairs=[]
a=TLO
while a<THI:
    end=min(a+0x10000,THI); o=r2o(a); o2=r2o(end)
    blk=RAW[o:o2 if o2 is not None else len(RAW)]
    for addr,size,mn,ops in MDL.disasm_lite(blk,a):
        if addr<a: continue
        ins_all+=1
        if mn=='(bad)' or mn=='.byte': continue
        if mn=='mov' and ops.startswith('edi, 0x'):
            try: le=int(ops.split(', ')[1],16); lea=addr
            except: le=None
        if 'cmpsd' in mn:
            cmpsd.append((addr,mn))
            if le is not None and RLO<=le<RHI and addr-lea<24:
                pairs.append((addr,le,lea))
    a=end
print('A lite(skipdata) 指令数=%d cmpsd=%d 合格配对=%d'%(ins_all,len(cmpsd),len(pairs)))
ck('A1 cmpsd 计数 lite>=裸字节*0.95', len(cmpsd)>=len(raw['F3A7'])*0.95, '%d vs %d'%(len(cmpsd),len(raw['F3A7'])))
ck('A2 F3A7 地址集与 lite cmpsd 地址集一致（交集容差>=95%）',
   len(set(x for x in raw['F3A7']) & set(c for c,_ in cmpsd))>=len(raw['F3A7'])*0.95,
   '%d/%d'%(len(set(x for x in raw['F3A7']) & set(c for c,_ in cmpsd)),len(raw['F3A7'])))

# C 结构起点
def term_before(i):
    if i<1: return False
    if tb[i-1] in (0xc3,0xcb): return True
    if i>=3 and tb[i-3]==0xc2: return True
    return False
def pad_before(i):
    if i<1: return False
    k=i-1
    if tb[k] not in (0x90,0xcc): return False
    while k>=0 and tb[k] in (0x90,0xcc): k-=1
    if k<0: return True
    return tb[k] in (0xc3,0xcb) or (k>=2 and tb[k-2]==0xc2)
def dec_hits(c,t,w=1200):
    o=r2o(c)
    if o is None: return False
    for i in MD.disasm(RAW[o:o+w],c):
        if i.address==t: return True
        if i.address>t: return False
        if i.mnemonic.startswith('ret') or i.mnemonic=='int3' or i.mnemonic=='(bad)': return False
    return False
def start_of(t):
    # 升序取最小：错位解码可伪造命中（如 0x6bee40 的 16B 桩），故取最靠前者
    for c in range(t-1200,t+1):
        i=c-TLO
        if 0<=i<len(tb) and (term_before(i) or pad_before(i)) and dec_hits(c,t):
            return c
    return None
grp=collections.defaultdict(list); unres=[]
for c,e,m in pairs:
    f=start_of(c)
    if f is None: unres.append(c)
    else: grp[f].append((c,e,m))
print('C 结构起点分组=%d 未解析=%d %s'%(len(grp),len(unres),[hex(x) for x in unres][:10]))
# 自测 6 真值
SELF=[(0x410290,0x410260),(0x4142b8,0x414290),(0x4f685f,0x4f6830),(0x5125d0,0x5125a0),(0x55a9df,0x55a9b0),(0x51260e,0x5125a0)]
for t,exp in SELF:
    g=start_of(t); ck('C_self %08x -> %08x'%(t,exp), g==exp, 'got=%s'%(hex(g) if g else 'None'))
# 反控：把「最小」改成「最大」，自测必须变差
def start_of_max(t):
    best=None
    for c in range(t-1200,t+1):
        i=c-TLO
        if 0<=i<len(tb) and (term_before(i) or pad_before(i)) and dec_hits(c,t): best=c
    return best
bad=sum(1 for t,exp in SELF if start_of_max(t)!=exp)
ck('C_neg 取最大起点时自测变差（>=4 个 FAIL）', bad>=4, 'bad=%d'%bad)

# D RTTI 交叉
def named(td,m=256):
    o=P.r2o(td+8)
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
slot0={}
for vt in KEEP: slot0.setdefault(SLOT[vt][0],[]).append(vt)
allslot=set()
for vt in KEEP: allslot.update(SLOT[vt])
print('D RTTI COL=%d vtable=%d slot0唯一=%d 全槽唯一=%d'%(len(cols),len(KEEP),len(slot0),len(allslot)))
ck('D1 1214/1214/891/6692', len(cols)==1214 and len(KEEP)==1214 and len(slot0)==891 and len(allslot)==6692,
   '%d/%d/%d/%d'%(len(cols),len(KEEP),len(slot0),len(allslot)))
g0=[f for f in grp if f in slot0]; ga=[f for f in grp if f in allslot and f not in slot0]; gn=[f for f in grp if f not in allslot]
print('   分发器组: slot0=%d 其他槽=%d 不在虚表=%d 合计=%d'%(len(g0),len(ga),len(gn),len(grp)))
print('\n=== 全部分发器组 ===')
for f in sorted(grp):
    tag='slot0' if f in slot0 else ('slot' if f in allslot else '-')
    print('  %08x %-6s n=%d  %s'%(f,tag,len(grp[f]),' '.join('%08x'%e for c,e,m in grp[f])))

# E 同质族
pat=b'\x8b\xc1\xc7\x40\x04\x00\x00\x00\x00\xc7\x00'
ctors=[];j=tb.find(pat)
while j>=0:
    va=TLO+j; vt=struct.unpack_from('<I',tb,j+11)[0]
    if tb[j+15]==0xc3: ctors.append((va,vt))
    j=tb.find(pat,j+1)
print('\nE 16B 构造桩=%d'%len(ctors))
ck('E1 桩数 78', len(ctors)==78, str(len(ctors)))
fam=[c for c in ctors if c[1]>=0x7f3768 and c[1]<=0x7f3e88]
print('   0x7f3768..0x7f3e88 族=%d 个，代码间距=%s，虚表间距=%s'%(len(fam),
      sorted(set(fam[i+1][0]-fam[i][0] for i in range(len(fam)-1))),
      sorted(set(fam[i+1][1]-fam[i][1] for i in range(len(fam)-1)))))
ck('E2 族 77 个、代码间距 0x180、虚表间距 0x18', len(fam)==77
   and len(set(fam[i+1][0]-fam[i][0] for i in range(len(fam)-1)))==1
   and fam[1][0]-fam[0][0]==0x180 and fam[1][1]-fam[0][1]==0x18,
   '%d / %s / %s'%(len(fam),sorted(set(fam[i+1][0]-fam[i][0] for i in range(len(fam)-1))),
                   sorted(set(fam[i+1][1]-fam[i][1] for i in range(len(fam)-1)))))
# 每族成员 slot0 == 桩+0x10 ？
fam_slot0_ok=0
for va,vt in fam:
    if vt in SLOT and SLOT[vt] and SLOT[vt][0]==va+0x10: fam_slot0_ok+=1
ck('E3 族内 slot0 全等于 桩+0x10', fam_slot0_ok==len(fam), '%d/%d'%(fam_slot0_ok,len(fam)))
# 每张虚表槽数
sizes=collections.Counter(len(SLOT[vt]) for va,vt in fam if vt in SLOT)
print('   族内虚表槽数分布:',dict(sizes))
print('   族内分发器(桩+0x10)出现在 grp 的个数=%d'%sum(1 for va,vt in fam if (va+0x10) in grp))

json.dump({'raw':{k:len(v) for k,v in raw.items()},'ins_all':ins_all,'cmpsd':len(cmpsd),'pairs':len(pairs),
 'groups':len(grp),'unres':[hex(x) for x in unres],'slot0':len(g0),'other':len(ga),'none':len(gn),
 'ctors':len(ctors),'fam':len(fam),
 'g':{('%08x'%f):[('%08x'%c,'%08x'%e) for c,e,m in grp[f]] for f in grp}},
 open('m192.json','w'),indent=1,ensure_ascii=False)
print('\n'.join(LOG)); print('PASS=%d FAIL=%d'%(PASS[0],FAIL[0]))
