# -*- coding: utf-8 -*-
"""R209-s15 m140：slot0 语义裁决（主会话独立复算）
数据源：gamemd.exe 原始字节 + capstone disasm_lite/count=1（无整段 detail）
输出：_r209/m140.json / m140.out，断言 PASS/FAIL
"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW; r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']
MD=Cs(CS_ARCH_X86,CS_MODE_32)
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s | %s'%(n,d))

def dis1(va,count=1):
    o=r2o(va)
    if o is None: return []
    return list(MD.disasm(RAW[o:o+count*16],va,count=count))

def body(va,maxi=120):
    """线性解码，遇 ret/ret N/jmp(无条件)/int3 停；返回 (指令列表, 字节数)"""
    o=r2o(va)
    if o is None: return [],0
    out=[]
    for ins in MD.disasm(RAW[o:o+64*maxi],va):
        out.append(ins)
        if ins.mnemonic=='ret' or ins.mnemonic.startswith('ret') or ins.mnemonic=='jmp' or ins.mnemonic=='int3':
            break
        if len(out)>=maxi: break
    if not out: return [],0
    end=out[-1].address+out[-1].size
    return out,end-va

# ---------- T1: 重建 1214 vtable ----------
cols=[]
o=RLO
while o<RHI-24:
    td=dw(o+12);cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'):
            cols.append((o,nm.decode('latin1')))
    o+=4
colset={c[0]:c[1] for c in cols}
vts={}
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colset:
        vt=o+4; p=vt; idx=0; slots=[]
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI: slots.append((idx,f)); p+=4; idx+=1
            elif f==0: slots.append((idx,0)); p+=4; idx+=1
            else: break
        vts[vt]={'name':colset[v],'slots':slots}
    o+=4
ck('T1.表数==1214',len(cols)==1214,'cols=%d vtables=%d'%(len(cols),len(vts)))
vt500=None
for vt,d in vts.items():
    if 'VectorClass' in d['name'] and 'USubzoneTracking' in d['name']: vt500=vt;break
ck('T1.正控 0x7ed500 = VectorClass<USubzoneTrackingStruct>',vt500==0x7ed500,'vt=%s name=%s'%(hex(vt500) if vt500 else None, vts.get(vt500,{}).get('name')))
# 反控：VC7 口径 COL 首 dword==1
vc7=0;o=RLO
while o<RHI-4:
    if dw(o)==1 and dw(o+12) and P.where(dw(o+12)) in ('.data','.rdata') and dw(o+16) and P.where(dw(o+16))=='.rdata':
        vc7+=1
    o+=4
ck('T1.反控 VC7 口径(首dword==1)得 0 张',vc7==0,'vc7=%d'%vc7)
tot_slots=sum(len(d['slots']) for d in vts.values())
slot0=[d['slots'][0][1] if d['slots'] else None for d in vts.values()]
slot0nz=[s for s in slot0 if s]
ck('T1.槽总数==6692',tot_slots==6692,'tot=%d'%tot_slots)
ck('T1.slot0 全为 .text 地址',len(slot0nz)==len(slot0),'slot0有值=%d 表数=%d'%(len(slot0nz),len(slot0)))
uniq0=sorted(set(slot0nz))

# ---------- T2: slot0 函数体分类 ----------
def is_ret(ins):
    return ins.mnemonic in ('ret','retf') or ins.mnemonic.startswith('ret')
def retn(ins):
    if not is_ret(ins): return None
    try: return int(ins.op_str,16) if ins.op_str else 0
    except ValueError: return 0
d1=[];d2=[];d3=[];d4=[];lens=[];insns=[]
for f in uniq0:
    ins,endlen=body(f)
    if not ins: continue
    insns.append((f,len(ins),endlen))
    lens.append(endlen)
    # D1 ret N
    if retn(ins[-1]) not in (None,0): d1.append(f)
    # D2 体内有 call 且被调函数以 ret 4 结尾
    for i,x in enumerate(ins):
        if x.mnemonic=='call' and x.op_str.startswith('0x'):
            try: tgt=int(x.op_str,16)
            except ValueError: continue
            if TLO<=tgt<THI:
                b2,_=body(tgt,40)
                if b2 and retn(b2[-1])==4: d2.append(f);break
    # D3 push 1 紧跟 call
    for i in range(len(ins)-1):
        if ins[i].mnemonic=='push' and ins[i].op_str=='1' and ins[i+1].mnemonic=='call':
            d3.append(f);break
    # D4 mov eax/ecx,[esp+4]
    for x in ins:
        if x.mnemonic=='mov' and ('[esp + 4]' in x.op_str or '[esp+4]' in x.op_str):
            d4.append(f);break
ck('T2.唯一 slot0 函数数>0',len(uniq0)>0,'uniq0=%d'%len(uniq0))
def rate(l): return (len(l)/len(uniq0)) if uniq0 else 0
# 73B 家族近似
c73=[f for f,n,b in insns if b==73]
inter73=len(set(c73)&set(uniq0))
def hist(vals,bounds):
    h={}
    prev=0
    for b in bounds:
        h['%d-%d'%(prev,b)]=sum(1 for v in vals if prev<=v<b)
        prev=b
    h['%d+'%prev]=sum(1 for v in vals if v>=prev)
    return h
inshist=hist([n for f,n,b in insns],[11,21,41,81])
lenhist=hist([b for f,n,b in insns],[21,41,81,161,321])

# ---------- T3: slot0 vs 其他槽重叠 ----------
other=set()
for vt,d in vts.items():
    for idx,f in d['slots']:
        if idx>=1 and f: other.add(f)
ov=sorted(set(uniq0)&other)

RES={'t1':{'cols':len(cols),'vtables':len(vts),'slots':tot_slots,'slot0_nonzero':len(slot0nz),
           'slot0_unique':len(uniq0),'vt500':hex(vt500) if vt500 else None,
           'ctl_vc7':vc7,'names_sample':[vts[v]['name'] for v in list(vts)[:3]]},
     't2':{'uniq0':len(uniq0),'d1':len(d1),'d1_rate':round(rate(d1),4),
           'd2':len(d2),'d2_rate':round(rate(d2),4),
           'd3':len(d3),'d3_rate':round(rate(d3),4),
           'd4':len(d4),'d4_rate':round(rate(d4),4),
           'both_d1_d3':len(set(d1)&set(d3)),'both_d1_d2':len(set(d1)&set(d2)),
           'any_d1_d2_d3':len(set(d1)|set(d2)|set(d3)),
           'none':len(set(uniq0)-set(d1)-set(d2)-set(d3)),
           'insn_hist':inshist,'len_hist':lenhist,
           'len_median':sorted(lens)[len(lens)//2] if lens else None,
           'c73':len(c73),'c73_in_slot0':inter73,
           'ex_d1':[hex(x) for x in d1[:10]],'ex_d2':[hex(x) for x in d2[:10]],
           'ex_d3':[hex(x) for x in d3[:10]],'ex_d4':[hex(x) for x in d4[:10]]},
     't3':{'other_slot_funcs':len(other),'overlap':len(ov),'ex_overlap':[hex(x) for x in ov[:20]]},
     'asserts':{'pass':PASS,'fail':FAIL}}
# 样例体
d3s=d3[:3]
RES['t2']['sample_body_d3']=[[hex(x.address),x.mnemonic+' '+x.op_str] for f in d3s for x in body(f,20)[0]]
d2s=d2[:2]
RES['t2']['sample_body_d2']=[[hex(x.address),x.mnemonic+' '+x.op_str] for f in d2s for x in body(f,20)[0]]
json.dump(RES,open('/home/t628/projects/ra2-campaign-forge/_r209/m140.json','w'),ensure_ascii=False,indent=1)
print('\n'.join(LOG))
print('---')
print(json.dumps({k:v for k,v in RES.items() if k!='t2'},ensure_ascii=False)[:1500])
print('T2:',json.dumps(RES['t2'],ensure_ascii=False)[:1800])
