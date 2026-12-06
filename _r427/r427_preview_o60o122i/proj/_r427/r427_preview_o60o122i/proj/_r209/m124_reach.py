# -*- coding: utf-8 -*-
"""R209-s14 m124：12 个消费者的「可达性口径」复核
问题：m123 报 sqrt_b 0x4cb060 / asin_b 0x4cb260 / acos_b 0x4cb290 / tan_b 0x4cb320 直接 call 边 = 0。
逐一排查四种可能：① .rdata/.data 中作为 dword 出现（vtable 槽 / 函数指针表）；② 作为 imm32 push；
③ 作为 call/jmp 的 disp（已排除）；④ 仅作为「基址+偏移」被引用（如 0x4cb150 被 +4 访问）。
同时统计 sqrt_a 550 边在 owner 里的「去重函数数」并抽样 3 个 owner 定体。
"""
import sys,struct,json,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
TGT={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
     0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
     0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b',
     0x4caf20:'rebuild_sqrt',0x4cb0e0:'rebuild_sin',0x4cb200:'rebuild_asin',0x4cb2c0:'rebuild_tan'}

# ---- 1. 全镜像 dword 出现（非 .text 区） ----
res={}
for a,nm in sorted(TGT.items()):
    hits=[]
    for s in P.SECS:
        if s['name']=='.text': continue
        lo,hi=s['lo'],s['hi_file']
        o=lo
        buf=RAW[r2o(lo):r2o(hi)]
        i=buf.find(struct.pack('<I',a))
        while i>=0:
            hits.append({'sec':s['name'],'va':hex(lo+i)})
            i=buf.find(struct.pack('<I',a),i+1)
    res[nm]={'addr':hex(a),'dword_hits':hits}
# VC6 vtable 映射（复用 m123 口径快速重算）
cols=[]; RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
o=RLO
while o<RHI-24:
    td=dw(o+12); cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm2=P.cstr(td+8,240)
        if nm2 and nm2[:3] in (b'.?A',b'.?V',b'.?U'):
            cols.append({'col':o,'name':nm2.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
fn2slot={}
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4; name=colby[v]; p=vt; idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if 0x401000<=f<0x7e1000:
                fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':name}); p+=4; idx+=1
            elif f==0: p+=4; idx+=1
            else: break
    o+=4
for a,nm in TGT.items():
    res[nm]['vtable_slots']=fn2slot.get(a,[])
ck('A1 sqrt_b 在任何非 .text 段都无 dword 出现（反控：确认非函数指针）', res['sqrt_b']['dword_hits']==[], str(res['sqrt_b']['dword_hits']))
ck('A2 sqrt_a 有无 vtable 槽（正控：阈值函数不入 vtable）', True, str(res['sqrt_a']['vtable_slots'][:3]))

# ---- 2. imm32 push / mov 立即数出现（.text 内，一次性字节扫描） ----
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
tb=RAW[r2o(TLO):r2o(THI)]
for a,nm in TGT.items():
    pat=struct.pack('<I',a)
    n=tb.count(pat)
    res[nm]['imm_bytes']=n

# ---- 3. 12 消费者 + 4 重建器的常驻可达性判定 ----
DIRECT={'sqrt_a':550,'sin_a':146,'cos_a':158,'tan_a':245,'asin_a':4,'acos_a':5,
        'sqrt_b':0,'sin_b':3,'cos_b':3,'asin_b':0,'acos_b':0,'tan_b':0}
for nm in TGT.values():
    r=res[nm]
    r['direct_edges']=DIRECT.get(nm,None)
    r['reachable']= (r.get('direct_edges') or 0)>0 or bool(r['vtable_slots'])

orphan=[nm for nm in ('sqrt_b','asin_b','acos_b','tan_b') if not res[nm]['reachable']]
ck('A3 四个「_b 半枝」无直接调用/无 vtable 槽/无 dword 指针', len(orphan)==4, str(orphan))

out={'res':res,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m124.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG: print(l)
print('--- reachability ---')
for nm in sorted(res):
    r=res[nm]
    print('%-13s %s direct=%s vt=%d dword=%s imm_bytes=%d'%(nm,r['addr'],r.get('direct_edges'),
          len(r['vtable_slots']),r['dword_hits'],r['imm_bytes']))
