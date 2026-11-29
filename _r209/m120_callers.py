# -*- coding: utf-8 -*-
"""R209-s14 m120：四表消费者簇的上游调用链 + 所属类（vtable/RTTI）+ ftol 第二截断路径排查。
主会话独立复算。全程 disasm_lite 分块，仅命中地址单独 detail。
"""
import sys,struct,json,math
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
def r2o(a): return P.r2o(a)
def dw(a): return P.dw(a)
T=P.B['.text']; TLO,THI=T['lo'],T['hi_file']
RD=P.B['.rdata']; RLO,RHI=RD['lo'],RD['hi_file']

# ---------- 1. 全 .text 线性扫描（分块 disasm_lite），建 E8 直接调用图 ----------
calls=[]            # (site, target)
insn_at={}          # 供定体用（仅存 call 站点）
CH=64*1024
off=TLO
while off<THI:
    end=min(off+CH,THI)
    blob=RAW[r2o(off):r2o(end)]
    cur=off
    for ins in lite.disasm_lite(blob,off):
        a,mn,ops=ins[0],ins[2],ins[3]
        if mn=='call' and ops.startswith('0x'):
            t=int(ops,16)
            calls.append((a,t))
            insn_at[a]=t
    # 保守推进：块尾对齐由 disasm_lite 自身结束，下一块从 end 起（线性扫描允许块首不精确，
    # 但为消除失步，回退 16 B 重扫并以 site 去重）
    off=end-16 if end<THI else end
calls=sorted(set(calls))
ck('A1 解码 call 站点数 == 55003', len(calls)==55003, 'n=%d'%len(calls))
tgt_count={}
for s,t in calls: tgt_count[t]=tgt_count.get(t,0)+1
callers={}
for s,t in calls: callers.setdefault(t,[]).append(s)

# ---------- 2. 6 个目标函数的上游调用者 + 二级上溯 ----------
SIN,ASIN,TAN,SQ=0x84f084,0x859094,0x85d0a4,0x8650bc
CONS10=[0x4cadb0,0x4cad80,0x4cb0e0,0x4cacb0,0x4cb1a0,0x4caf20,0x4cb200,0x4cac40,0x4cb320,0x4cb2c0]
SIX=[0x4cac40,0x4cacb0,0x4cad00,0x4cad50,0x4cad80,0x4cadb0]
HALF=[0x4cb060,0x4cb150,0x4cb1a0,0x4cb320,0x4cb260,0x4cb290]
# 函数边界：从入口向后顺序定体直到 ret，或遇到已被识别为其它函数入口的地址
ENTRIES=set(SIX)|set(HALF)|{0x4caf20,0x4cb0e0,0x4cb200,0x4cb2c0,0x7c5f00}
def body(a,limit=400):
    out=[];cur=a
    for _ in range(limit):
        ins=next(det.disasm(RAW[r2o(cur):r2o(cur)+16],cur,count=1),None)
        if not ins: break
        out.append(ins)
        if ins.mnemonic.startswith('ret'): break
        cur+=ins.size
    return out
bodies={a:body(a) for a in sorted(ENTRIES)}
for a in sorted(ENTRIES):
    ck('A2 %x 定体非空'%a, len(bodies[a])>=3, 'n_insn=%d sz=%d'%(len(bodies[a]),sum(i.size for i in bodies[a])))

def owner_of(site, table):
    """返回 site 所在函数（用已知入口里最大的 <= site 者）"""
    cand=[a for a in table if a<=site]
    return max(cand) if cand else None
KNOWN=sorted(ENTRIES)

up={}
for t in (0x4cac40,0x4cacb0,0x4cad00,0x4cad50,0x4cad80,0x4cadb0,0x4cb060,0x4cb150,0x4cb1a0,0x4cb320,0x4cb260,0x4cb290):
    cs=callers.get(t,[])
    up[hex(t)]={'n':len(cs),'sites':[hex(x) for x in cs]}
# 二级：谁调用每个上游调用者
L1=set()
for t,v in up.items():
    for s in v['sites']: L1.add(int(s,16))
L2={}
for s in sorted(L1):
    fn=owner_of(s,KNOWN) or s
    cs=callers.get(fn,[])
    L2[hex(s)]={'fn':hex(fn),'callers':[hex(x) for x in cs][:40],'n':len(cs)}

# ---------- 3. 调用者是否为 vtable 槽（.rdata 中是否有 dword == 函数入口） ----------
rd_dwords={}
o=RLO
while o<RHI-4:
    v=struct.unpack_from('<I',RAW,r2o(o))[0]
    if TLO<=v<THI: rd_dwords.setdefault(v,[]).append(o-RLO+RLO)
    o+=4
def vtable_of(fn):
    """若 fn 出现在 .rdata 某 vtable 中，回溯找到 vtable 起始并解析 RTTI 名"""
    sites=rd_dwords.get(fn,[])
    out=[]
    for s in sites:
        # 向前回溯：连续 4B 均为 .text 指针或 0
        p=s
        while p-4>=RLO:
            v=struct.unpack_from('<I',RAW,r2o(p-4))[0]
            if TLO<=v<THI or v==0: p-=4
            else: break
        vt=p
        col=dw(vt-4)
        name=None;colinfo=None
        if col and P.where(col)=='.rdata':
            td=dw(col+12)
            if td and P.where(td)=='.rdata':
                nm=P.cstr(td+8,200)
                if nm: name=nm.decode('latin1')
            colinfo=hex(col)
        out.append({'slot':s,'vt':hex(vt),'idx':(s-vt)//4,'col':colinfo,'rtti':name})
    return out

# ---------- 4. ftol 第二截断路径排查 ----------
FTOL=0x7c5f00
ftol_callers=callers.get(FTOL,[])
ck('B1 ftol 调用点 = 13', len(ftol_callers)==13, 'n=%d %s'%(len(ftol_callers),[hex(x) for x in ftol_callers]))
res=[]
for s in ftol_callers:
    fn=owner_of(s,sorted(set(KNOWN)|set(ftol_callers)))
    # 该函数体内：fnstcw/fistp/fisttp/shr/and 位运算 计数
    b=body(fn) if fn else []
    mn=[i.mnemonic for i in b]
    res.append({'site':hex(s),'fn':hex(fn) if fn else None,
                'fn_sz':sum(i.size for i in b),
                'n_ftol_call':sum(1 for i in b if i.mnemonic=='call' and i.operands and i.operands[0].type==2 and i.operands[0].imm==FTOL),
                'fnstcw':mn.count('fnstcw'),'fistp':mn.count('fistp'),'fisttp':mn.count('fisttp'),
                'shr':mn.count('shr'),'sar':mn.count('sar'),'and':mn.count('and'),
                'fadd':mn.count('fadd')+mn.count('faddp'),'fsub':mn.count('fsub')+mn.count('fsubr')})
# ftol 本体确认
fb=bodies[FTOL]
ck('B2 ftol 本体 12 条 / 38 B', len(fb)==12 and sum(i.size for i in fb)==38,
   'n=%d sz=%d'%(len(fb),sum(i.size for i in fb)))
ck('B3 ftol 含 mov eax,[eax]', any(i.mnemonic=='mov' and i.op_str.replace(' ','')=='eax,dwordptr[eax]' for i in fb), ' '.join(i.mnemonic for i in fb))

out={'A_calls_total':len(calls),'A_unique_targets':len(tgt_count),
     'upstream':up,'level2':L2,
     'vtable_hits':{hex(k):vtable_of(k) for k in sorted(set([int(x,16) for x in up.values() and [s for v in up.values() for s in v['sites']]]))},
     'ftol':{'n_sites':len(ftol_callers),'detail':res,
             'fnstcw_any':any(r['fnstcw']>0 for r in res),
             'fistp_outside_ftol':any(r['fistp']>0 for r in res)},
     'PASS':PASS,'FAIL':FAIL,'log':LOG}
json.dump(out,open('/home/t628/projects/ra2-campaign-forge/_r209/m120.json','w'),indent=1)
print('PASS=%d FAIL=%d'%(PASS,FAIL))
for l in LOG:
    if l.startswith('FAIL'): print(l)
print('--- upstream (n) ---')
for k,v in sorted(up.items()): print(k,v['n'],v['sites'][:12])
print('--- ftol sites ---')
for r in res: print(r)
print('--- vtable hits ---')
for k,v in out['vtable_hits'].items():
    if v: print(k,v)
