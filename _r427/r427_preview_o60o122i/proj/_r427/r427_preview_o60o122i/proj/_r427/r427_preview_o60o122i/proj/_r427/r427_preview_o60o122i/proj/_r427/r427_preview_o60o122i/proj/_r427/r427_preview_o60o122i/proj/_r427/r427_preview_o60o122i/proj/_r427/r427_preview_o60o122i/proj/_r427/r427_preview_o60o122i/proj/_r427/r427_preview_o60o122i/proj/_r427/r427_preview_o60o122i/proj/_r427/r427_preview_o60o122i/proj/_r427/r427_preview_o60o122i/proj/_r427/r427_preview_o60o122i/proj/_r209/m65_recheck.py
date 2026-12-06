# -*- coding: utf-8 -*-
"""R209-s10h: 主会话复算审计员 A1/A3/A4 三处口径订正（§2.12 规则 D 强制）"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW;TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdn(td,prefix):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200)
    return n.decode('latin1') if n and n.startswith(prefix) else None
def scan(prefix):
    """返回 (槽数, distinct COL 数, {col:[vfs]})"""
    slots=[];cc={}
    for lo,hi in (RD,DA):
        o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        for off in range(o0,o1-3,4):
            v=struct.unpack_from('<I',RAW,off)[0]
            if not v or not (inr(v,RD) or inr(v,DA)): continue
            if P.dw(v)!=0: continue
            td=P.dw(v+0xc); nm=tdn(td,prefix)
            if not nm: continue
            vf=lo+(off-o0)+4
            slots.append((vf,v,nm)); cc.setdefault(v,[]).append(vf)
    return slots,cc
res={}
for pref in (b'.?A',b'.?AV'):
    sl,cc=scan(pref)
    res['prefix_'+pref.decode()]={'slots':len(sl),'distinct_col':len(cc)}
    if pref==b'.?AV':
        res['pref_av_names']={hex(vf):nm for vf,v,nm in sl}
        res['dupe_cols']={hex(k):[hex(x) for x in v] for k,v in cc.items() if len(v)>1}
# A2/A3 严格口径：RTTI 名以 .?AV?$Template@ 开头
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
sl,cc=scan(b'.?AV')
cont=[(vf,nm) for vf,v,nm in sl if tmpl(nm)]
res['A2_containers_strict']=len(cont)
res['A2_by_template']={}
for vf,nm in cont: res['A2_by_template'][tmpl(nm)]=res['A2_by_template'].get(tmpl(nm),0)+1
res['A3_slot_hist']={}
for vf,nm in cont:
    n=len(vt(vf)); res['A3_slot_hist'][n]=res['A3_slot_hist'].get(n,0)+1
res['A3_exceptions']=[(hex(vf),nm,len(vt(vf))) for vf,nm in cont if len(vt(vf))!=7]
# 子串判据的 417 / 8 例外复算
sub=[(vf,nm) for vf,v,nm in sl if 'VectorClass@' in nm or 'TypeList@' in nm or 'DynamicVectorClass@' in nm]
res['A2_substring']=len(sub)
res['A2_substring_exceptions']=[(hex(vf),nm,len(vt(vf))) for vf,nm in sub if len(vt(vf))!=7]
# A4 两种锚点
fam=json.load(open('_r209/m57.json'))['family']
res['A4_shape']={'count':fam['count'],'members':fam['members']}
seq=bytes.fromhex('568bf18b4604c706')
buf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
loose=[];i=0
while True:
    i=buf.find(seq,i)
    if i<0: break
    loose.append(TLO+i);i+=1
res['A4_loose_8byte']=len(loose)
res['A4_loose_extra']=[hex(x) for x in loose if hex(x) not in set(fam['members'])]
res['A4_loose_missing']=[x for x in fam['members'] if int(x,16) not in set(loose)]
# A1 那两个多出的槽
res['A1_extra_slots']=[]
for tgt in (0x7eb730,0x7eb738):
    nm=tdn(P.dw(tgt),b'.?A')
    res['A1_extra_slots'].append({'td':hex(tgt),'name':nm})
# TD 首 dword
res['TD_head']={'0x8251c0':hex(P.dw(0x8251c0)),'0x81c038':hex(P.dw(0x81c038))}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
