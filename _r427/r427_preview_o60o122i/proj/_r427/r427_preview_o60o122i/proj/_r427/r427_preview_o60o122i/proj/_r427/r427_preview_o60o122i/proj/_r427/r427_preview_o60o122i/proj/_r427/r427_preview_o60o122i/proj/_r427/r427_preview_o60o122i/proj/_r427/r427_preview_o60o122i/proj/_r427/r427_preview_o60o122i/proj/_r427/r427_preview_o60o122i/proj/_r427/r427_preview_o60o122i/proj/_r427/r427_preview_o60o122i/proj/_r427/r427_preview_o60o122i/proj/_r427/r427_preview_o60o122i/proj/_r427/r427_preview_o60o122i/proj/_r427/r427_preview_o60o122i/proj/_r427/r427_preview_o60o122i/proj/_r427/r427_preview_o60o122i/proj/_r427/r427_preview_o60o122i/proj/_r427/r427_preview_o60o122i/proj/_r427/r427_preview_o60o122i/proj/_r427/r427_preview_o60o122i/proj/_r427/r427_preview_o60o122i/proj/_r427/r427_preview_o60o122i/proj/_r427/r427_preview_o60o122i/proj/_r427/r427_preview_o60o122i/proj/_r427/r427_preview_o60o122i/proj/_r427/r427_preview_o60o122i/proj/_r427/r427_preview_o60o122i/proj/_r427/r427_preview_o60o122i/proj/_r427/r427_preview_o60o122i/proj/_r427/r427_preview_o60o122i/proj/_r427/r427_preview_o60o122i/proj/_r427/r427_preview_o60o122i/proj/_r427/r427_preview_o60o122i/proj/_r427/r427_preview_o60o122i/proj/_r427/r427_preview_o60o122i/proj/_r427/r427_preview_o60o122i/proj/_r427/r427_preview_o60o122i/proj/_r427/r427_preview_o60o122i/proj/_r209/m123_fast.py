# -*- coding: utf-8 -*-
"""R209-s14 m123：高效版（修正 m122 的 O(n^2) 归属）
- 线性扫描一次，记录全部指令起始地址（array）与 call/jmp 边
- VC6 RTTI：COL 无 signature；pTypeDescriptor@+12（.data/.rdata）、pClassDescriptor@+16；
  vtable 起点 = .rdata 中「值 == COL 地址」的那个 dword 之后
- 站点归属 = 指令地址集成员 & 最近 FS 前缀（FS = 全部 call/jmp 目标 ∪ vtable 槽）
- 抽样 8 个 owner 定体复核
"""
import sys,struct,json,array,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW
lite=Cs(CS_ARCH_X86,CS_MODE_32)
det=Cs(CS_ARCH_X86,CS_MODE_32); det.detail=True
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1;LOG.append('PASS %s %s'%(n,d))
    else: FAIL+=1;LOG.append('FAIL %s %s'%(n,d))
r2o=P.r2o; dw=P.dw
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']

# 1. 线性扫描
calls=[];jumps=[];addr=array.array('I')
CH=64*1024; pos=TLO
while pos<THI:
    cend=min(pos+CH,THI); p=pos
    while p<cend:
        last=p; got=False
        for a,sz,mn,ops in lite.disasm_lite(RAW[r2o(p):r2o(cend)],p):
            got=True; last=a+sz; addr.append(a)
            if ops.startswith('0x') and mn in ('call','jmp'):
                t=int(ops,16)
                (calls if mn=='call' else jumps).append((a,t))
        p = cend if (not got or last>=cend) else last+1
    pos=cend
ADDR=bytes(bytearray())  # 不用
addr_sorted=sorted(set(addr))
ASET=set(addr_sorted)
calls=sorted(set(calls)); jumps=sorted(set(jumps))
ck('A1 指令数>=1,390,000', len(addr_sorted)>=1390000, 'n=%d'%len(addr_sorted))
ck('A2 call 站点>=68,000', len(calls)>=68000, 'n=%d'%len(calls))
ck('A3 jmp 站点>=10,000', len(jumps)>=10000, 'n=%d'%len(jumps))
callers={}
for s,t in calls: callers.setdefault(t,[]).append(('c',s))
for s,t in jumps: callers.setdefault(t,[]).append(('j',s))

# 2. VC6 RTTI
cols=[]; o=RLO
while o<RHI-24:
    td=dw(o+12); cd=dw(o+16)
    if td and cd and P.where(td) in ('.data','.rdata') and P.where(cd)=='.rdata':
        nm=P.cstr(td+8,240)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'):
            cols.append({'col':o,'td':td,'cd':cd,'name':nm.decode('latin1')})
    o+=4
colby={c['col']:c['name'] for c in cols}
ck('C1 COL 条目>=200', len(cols)>=200, 'n=%d'%len(cols))
fn2slot={}; vt_list=[]
o=RLO
while o<RHI-4:
    v=dw(o)
    if v in colby:
        vt=o+4; name=colby[v]; vt_list.append((vt,name))
        p=vt; idx=0
        while p<RHI-4:
            f=dw(p)
            if f is None: break
            if TLO<=f<THI:
                fn2slot.setdefault(f,[]).append({'vt':hex(vt),'idx':idx,'name':name}); p+=4; idx+=1
            elif f==0: p+=4; idx+=1
            else: break
    o+=4
ck('C2 vtable 数>=200', len(vt_list)>=200, 'n=%d'%len(vt_list))
ck('C3 vtable 槽函数数>=3000', len(fn2slot)>=3000, 'n=%d'%len(fn2slot))
d500=dict(vt_list).get(0x7ed500)
ck('C4 正控 0x7ed500 类名含 VectorClass', bool(d500) and 'VectorClass' in d500, str(d500))
d4a0=dict(vt_list).get(0x7ed4a0)
ck('C5 正控 0x7ed4a0 存在', bool(d4a0), str(d4a0))
# 反控：COL 的 dword[0] 不等于 1（VC6 无 signature）
ck('C6 反控 COL 首 dword != 1', all(dw(c['col'])!=1 for c in cols),
   'sample='+str([hex(dw(c['col'])) for c in cols[:3]]))

# 3. 归属
FS=sorted(set([t for _,t in calls]+[t for _,t in jumps])|set(fn2slot))
def owner(site):
    if site not in ASET: return None,'not-insn-start'
    i=bisect.bisect_right(FS,site)-1
    if i<0: return None,'before-first-FS'
    return FS[i],'ok'

TGT12={0x4cac40:'sqrt_a',0x4cb060:'sqrt_b',0x4cacb0:'sin_a',0x4cb150:'sin_b',
       0x4cad00:'cos_a',0x4cb1a0:'cos_b',0x4cad50:'tan_a',0x4cb320:'tan_b',
       0x4cad80:'asin_a',0x4cb260:'asin_b',0x4cadb0:'acos_a',0x4cb290:'acos_b'}
rep={}
for t,nm in sorted(TGT12.items()):
    es=callers.get(t,[])
    k_c=sum(1 for k,s in es if k=='c'); k_j=len(es)-k_c
    own={}; bad={}
    for k,s in es:
        f,why=owner(s)
        if f is None: bad[why]=bad.get(why,0)+1
        else: own[f]=own.get(f,0)+1
    cls={}
    for f,c in own.items():
        if f in fn2slot:
            for sl in fn2slot[f]: cls[sl['name']]=cls.get(sl['name'],0)+c
        else: cls['<non-virtual>']=cls.get('<non-virtual>',0)+c
    rep[nm]={'addr':hex(t),'edges':len(es),'call':k_c,'jmp':k_j,'owners':len(own),'bad':bad,
             'class_hist':dict(sorted(cls.items(),key=lambda x:-x[1])[:10]),
             'top':[{'f':hex(f),'n':own[f],'cls':(fn2slot[f][0]['name'] if f in fn2slot else None),
                     'slot':(fn2slot[f][0]['idx'] if f in fn2slot else None)} for f in sorted(own,key=lambda x:-own[x])[:8]]}
ck('D1 12 消费者全部有调用边', all(v['edges']>0 for v in rep.values()), str({k:v['edges'] for k,v in rep.items()}))
ck('D2 归属失败 <= 2%', all(sum(v['bad'].values())<=max(1,v['edges']//50) for v in rep.values()),
   str({k:v['bad'] for k,v in rep.items()}))

# 4. 抽样定体复核 8 个 owner
def body(a,limit=400):
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        cur+=ins.size
    return out
samp=[]
for nm in ('sqrt_a','tan_a','sin_b','cos_b','acos_a'):
    for t_ in rep[nm]['top'][:2]:
        f=int(t_['f'],16); b=body(f)
        samp.append({'consumer':nm,'owner':t_['f'],'n_insn':len(b),'sz':sum(i.size for i in b) if b else 0,
                     'first':('%s %s'%(b[0].mnemonic,b[0].op_str) if b else None),
                     'ends_ret':bool(b) and b[-1].mnemonic.startswith('ret')})
ck('E1 抽样 owner 体均以 ret 结束', all(s['ends_ret'] for s in samp), str([(s['owner'],s['ends_ret']) for s in samp]))

out={'A':{'insn':len(addr_sorted),'call':len(calls),'jmp':len(jumps)},
     'C':{'cols':len(cols),'vtables':len(vt_list),'slot_fns':len(fn2slot),
          'sample':[(hex(v),n) for v,n in vt_list[:6]]},
     'D':rep,'E':samp,'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m123.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG:
    if l.startswith('FAIL') or l.startswith('PASS C') or l.startswith('PASS D') or l.startswith('PASS E'): print(l)
print('--- 12 consumers ---')
for k,v in rep.items():
    print(k,v['addr'],'edges=%d(c%d/j%d)'%(v['edges'],v['call'],v['jmp']),'owners=%d'%v['owners'],v['class_hist'])
    for o_ in v['top'][:6]: print('   ',o_)
print('--- E ---')
for s in samp: print(s)
