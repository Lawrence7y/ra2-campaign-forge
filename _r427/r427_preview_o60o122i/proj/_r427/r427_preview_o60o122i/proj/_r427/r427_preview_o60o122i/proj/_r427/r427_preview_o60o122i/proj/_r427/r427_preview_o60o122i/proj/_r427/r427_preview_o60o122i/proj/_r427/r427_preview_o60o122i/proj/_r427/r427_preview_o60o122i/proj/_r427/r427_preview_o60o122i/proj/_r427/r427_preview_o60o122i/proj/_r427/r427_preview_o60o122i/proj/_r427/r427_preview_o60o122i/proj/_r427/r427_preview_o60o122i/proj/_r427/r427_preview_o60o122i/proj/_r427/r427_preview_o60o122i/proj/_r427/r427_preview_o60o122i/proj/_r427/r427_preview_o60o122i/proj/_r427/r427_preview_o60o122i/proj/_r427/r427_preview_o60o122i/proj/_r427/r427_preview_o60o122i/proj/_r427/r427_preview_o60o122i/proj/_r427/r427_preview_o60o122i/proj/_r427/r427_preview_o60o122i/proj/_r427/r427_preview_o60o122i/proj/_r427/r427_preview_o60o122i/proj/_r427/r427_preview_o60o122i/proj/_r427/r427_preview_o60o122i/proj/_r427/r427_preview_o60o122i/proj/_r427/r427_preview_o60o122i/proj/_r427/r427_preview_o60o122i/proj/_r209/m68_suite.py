# -*- coding: utf-8 -*-
"""R209-s10 判据套件：容器 vtable 七槽全解 + 73B 同构族 388 + 三处口径订正。
   每条断言含正控（真值必须成立）与反控（错值必须不成立）。"""
import sys,struct,json,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
PASS=0;FAIL=0;LOG=[]
def ck(name,cond,detail=''):
    global PASS,FAIL
    if cond: PASS+=1; LOG.append('PASS %s %s'%(name,detail))
    else: FAIL+=1; LOG.append('FAIL %s %s'%(name,detail))
def inr(v,r): return r[0]<=v<r[1]
def tdn(td,pref=b'.?A'):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200)
    return n.decode('latin1') if n and n.startswith(pref) else None
CC={}
def ci(col):
    if col in CC: return CC[col]
    r=None
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        td=P.dw(col+0xc); nm=tdn(td)
        if nm: r={'col':col,'td':td,'name':nm}
    CC[col]=r;return r
def scan(pref):
    sl=[];cc={}
    for lo,hi in (RD,DA):
        o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        for off in range(o0,o1-3,4):
            v=struct.unpack_from('<I',RAW,off)[0]
            if not v or not (inr(v,RD) or inr(v,DA)) or P.dw(v)!=0: continue
            nm=tdn(P.dw(v+0xc),pref)
            if not nm: continue
            vf=lo+(off-o0)+4
            sl.append((vf,v,nm)); cc.setdefault(v,[]).append(vf)
    return sl,cc
def vt(vf):
    s=[];c=vf
    while len(s)<=400:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None

SL_AV,CC_AV=scan(b'.?AV')
SL_A ,CC_A =scan(b'.?A')
cont=[(vf,nm) for vf,v,nm in SL_AV if tmpl(nm)]
fam=json.load(open('/home/t628/projects/ra2-campaign-forge/_r209/m57.json'))['family']
FAM=set(int(x,16) for x in fam['members'])

# ---- S1 RTTI 正解 ----
NAMES={0x7e4db8:'.?AV?$VectorClass@H@@',0x7e4dd8:'.?AV?$TypeList@H@@',
       0x7eabc8:'.?AV?$TypeList@PBVAircraftTypeClass@@@@',
       0x7eabe8:'.?AV?$TypeList@PBVUnitTypeClass@@@@',
       0x7eac08:'.?AV?$TypeList@PBVInfantryTypeClass@@@@',
       0x7eac28:'.?AV?$VectorClass@PBVInfantryTypeClass@@@@',
       0x7eac48:'.?AV?$VectorClass@PBVUnitTypeClass@@@@',
       0x7eac68:'.?AV?$VectorClass@PBVAircraftTypeClass@@@@',
       0x7eac88:'.?AV?$DynamicVectorClass@PBVInfantryTypeClass@@@@',
       0x7eaca8:'.?AV?$DynamicVectorClass@PBVUnitTypeClass@@@@',
       0x7eacc8:'.?AV?$DynamicVectorClass@PBVAircraftTypeClass@@@@'}
for vf,nm in NAMES.items():
    got=tdn(P.dw(P.dw(vf-4)+0xc))
    ck('S1.%x'%vf, got==nm, 'got=%s'%got)
# 反控：0x7eac28 绝不是 SideClass 表
ck('S1.neg_not_sideclass', tdn(P.dw(P.dw(0x7eac28-4)+0xc))!='.?AVSideClass@@', '')
# 反控：这四个 SideClass 表确实存在且 numBase=10（台账 QZN8 的原文）
SC=[0x7f2ec0,0x7f2ea4,0x7f2e9c,0x7f2e94]
ck('S1.sideclass4', all(tdn(P.dw(P.dw(v-4)+0xc))=='.?AVSideClass@@' for v in SC), '')
ck('S1.sideclass_numBase10', all(P.dw(P.dw(P.dw(v-4)+0x10)+8)==10 for v in SC), '')
ck('S1.neg_sideclass_not_our2', 0x7e4db8 not in SC and 0x7e4dd8 not in SC, '')

# ---- S2 严格/放宽两种口径 ----
ck('S2.strict_slots_1216', len(SL_AV)==1216, 'got=%d'%len(SL_AV))
ck('S2.strict_distinct_col_1212', len(CC_AV)==1212, 'got=%d'%len(CC_AV))
ck('S2.loose_slots_1218', len(SL_A)==1218, 'got=%d'%len(SL_A))
ck('S2.neg_loose_ne_strict', len(SL_A)!=len(SL_AV), '')
# 两个多出的槽 = ?AUINIEntry/?AUINISection
extra=[a for a in (0x7eb730,0x7eb738)]
ck('S2.extra_two_are_AU',
   all(tdn(P.dw(P.dw(a)+0xc)) in ('.?AUINIEntry@INIClass@@','.?AUINISection@INIClass@@') for a in extra), '')
ck('S2.neg_extra_not_AV', all(not tdn(P.dw(P.dw(a)+0xc),b'.?AV') for a in extra), '')
# 重 COL 0x800040 五槽
ck('S2.dupe_col_800040', len(CC_AV.get(0x800040,[]))==5, 'got=%d'%len(CC_AV.get(0x800040,[])))

# ---- S3 容器模板 409 / 七槽 ----
ck('S3.containers_409', len(cont)==409, 'got=%d'%len(cont))
by={}
for vf,nm in cont: by[tmpl(nm)]=by.get(tmpl(nm),0)+1
ck('S3.by_template', by=={'VectorClass':200,'DynamicVectorClass':195,'TypeList':14}, str(by))
ck('S3.all_7slots', all(len(vt(vf))==7 for vf,nm in cont), '')
ck('S3.neg_not_8', not any(len(vt(vf))==8 for vf,nm in cont), '')
# 子串判据会给 417
sub=[(vf,nm) for vf,v,nm in SL_AV if '?$TypeList@' in nm or '?$VectorClass@' in nm or '?$DynamicVectorClass@' in nm]
ck('S3.substring_417', len(sub)==417, 'got=%d'%len(sub))
ck('S3.substring_8_exceptions', len([1 for vf,nm in sub if len(vt(vf))!=7])==8,
   'got=%d'%len([1 for vf,nm in sub if len(vt(vf))!=7]))
ck('S3.neg_409_ne_417', len(cont)!=len(sub), '')

# ---- S4 73B 族 388 ----
ck('S4.family_388', fam['count']==388, 'got=%d'%fam['count'])
_allvf=list(set(x[0] for x in SL_AV))
_firsts=[vt(vf)[0] for vf in _allvf if vt(vf)]
ck('S4.every_family_member_is_some_slot0', FAM.issubset(set(_firsts)), 'n_firsts=%d'%len(_firsts))
ck('S4.count_slot0_in_family', len([v for v in _firsts if v in FAM])==388,
   'got=%d'%len([v for v in _firsts if v in FAM]))
loose=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
seq=bytes.fromhex('568bf18b4604c706')
n=0;i=0
while True:
    i=loose.find(seq,i)
    if i<0: break
    n+=1;i+=1
ck('S4.loose_anchor_396', n==396, 'got=%d'%n)
ck('S4.neg_396_ne_388', n!=fam['count'], '')
# 8 字节锚多出的 8 个
ck('S4.loose_extra_8', n-fam['count']==8, '')
# 每个族成员体形状 24 条 / 73 B / 单 ret
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def bd(va,lim=400):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
bad=0
for m in list(FAM)[:40]:
    ins=bd(m)
    if not(len(ins)==24 and ins[-1].address+ins[-1].size-m==73 and ins[-1].mnemonic=='ret' and ins[-1].op_str=='4'): bad+=1
ck('S4.shape_40sample', bad==0, 'bad=%d'%bad)

# ---- S5 七槽语义 ----
SEM={0:('0x512ae0',24,['4'],'0x7eac28'),1:('0x512c40',26,['4'],None),2:('0x512c80',28,['8'],None),
     3:('0x512d30',18,[''],None),4:('0x512d60',7,['4'],None),5:('0x512da0',5,['4'],None),6:('0x5128f0',4,['4'],None)}
SLOTS=vt(0x7eac28)
for s,(va,n,ret,immw) in SEM.items():
    ins=bd(SLOTS[s])
    rr=[x.op_str for x in ins if x.mnemonic=='ret']
    ok = len(ins)==n and rr==ret and int(va,16)==SLOTS[s]
    ck('S5.slot%d'%s, ok, 'n=%d ret=%s va=%x'%(len(ins),rr,SLOTS[s]))
# slot0 写自身 vfptr；slot2 调 operator new；slot3 调 operator delete
ins0=bd(SLOTS[0]); ins2=bd(SLOTS[2]); ins3=bd(SLOTS[3])
ck('S5.slot0_selfvt', any(i.mnemonic=='mov' and i.op_str=='dword ptr [esi], 0x7eac28' for i in ins0), '')
ck('S5.slot2_new', any(i.mnemonic=='call' and i.op_str=='0x7c8e17' for i in ins2), '')
ck('S5.slot3_free', any(i.mnemonic=='call' and i.op_str=='0x7c8b3d' for i in ins3), '')
ck('S5.neg_slot4_not_free', not any(i.mnemonic=='call' for i in bd(SLOTS[4])), '')
# 7 槽指纹：VectorClass<int> 与三个 PAV 表全同
def fp(vf):
    sl=vt(vf);out=[]
    for s in sl:
        ins=bd(s);out.append((len(ins),ins[-1].address+ins[-1].size-s,tuple(x.op_str for x in ins if x.mnemonic=='ret')))
    return out
base=fp(0x7e4db8)
ck('S5.fp_vectorint', base==[(24,73,('4',)),(26,54,('4',)),(28,69,('8',)),(18,39,('',)),(7,14,('4',)),(5,12,('4',)),(4,13,('4',))], str(base))
ck('S5.fp_pav_identical', fp(0x7eac28)==base and fp(0x7eac48)==base and fp(0x7eac68)==base, '')
ck('S5.neg_typelist_differs', fp(0x7e4dd8)!=base, '')

# ---- S6 32B 步长布局 ----
order=[0x7eabc8,0x7eabe8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8]
ck('S6.stride32_all', all(b-a==32 for a,b in zip(order,order[1:])), str([b-a for a,b in zip(order,order[1:])]))
ck('S6.neg_stride_not16', all(b-a!=16 for a,b in zip(order,order[1:])), '')

# ---- S7 引用计数 ----
def imm32(t):
    b=struct.pack('<I',t);buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1];o=[];i=0
    while True:
        i=buf.find(b,i)
        if i<0: break
        o.append(TLO+i);i+=1
    return o
EXP={0x7e4db8:101,0x7e4dd8:215,0x7eac08:21,0x7eac28:20,0x7eac48:21,0x7eac68:15,0x7eac88:2,0x7eaca8:1,0x7eacc8:1}
for t,n in EXP.items():
    ck('S7.imm32_%x'%t, len(imm32(t))==n, 'got=%d'%len(imm32(t)))
# COL 值在 .text 零引用
ck('S7.col_zero_refs', all(len(imm32(c))==0 for c in (0x803108,0x803138,0x8031a0,0x803168,0x8031d8,0x803210)), '')

# ---- S8 operator new/delete 包装 ----
d3=bd(0x7c8b3d); n17=bd(0x7c8e17)
ck('S8.del_wrapper', [i.mnemonic for i in d3[:4]]==['push','call','pop','ret'] and d3[1].op_str=='0x7c93e8', '')
ck('S8.new_wrapper', [i.mnemonic for i in n17[:6]]==['push','push','call','pop','pop','ret'] and n17[2].op_str=='0x7c9442', '')
ck('S8.neg_not_same', d3[1].op_str!=n17[2].op_str, '')

# ---- S9 TD 首 dword 非零（审计指出的判据陷阱） ----
ck('S9.TD_head_nonzero', P.dw(0x8251c0)!=0 and P.dw(0x81c038)!=0,
   '%x %x'%(P.dw(0x8251c0),P.dw(0x81c038)))
ck('S9.neg_TD_head_not_zero', not (P.dw(0x8251c0)==0 or P.dw(0x81c038)==0), '')

print('\n'.join(LOG))
print('=== PASS %d  FAIL %d ==='%(PASS,FAIL))
sys.exit(0 if FAIL==0 else 1)
