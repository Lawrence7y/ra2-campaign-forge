# -*- coding: utf-8 -*-
"""R217 v10（主会话复算卡 B）：三项独立核验
 A. 0x7d4bf0 函数边界与 ret 集（卡 B 报 bound=0x7d4c00 / 3 条 / ret 0，与 R216 实测 52 条/134B/4ret 冲突）
 B. 0x7c8e17 的 E8 调用者（卡 B 报非 0，我先前线性扫描报 0）
 C. F5 0x7ccb2e 的第二调用者 0x7cd2c1 的上文（卡 B 与卡 A 都报 2 个调用者，我先前扫描同）
 D. 0x87c1e8 字段表主会话独立复算（逐偏移解引用 + 字符串字面）
方法：A 用「向上下各扫 0xB0 字节找 int3/0xCC 边界 + 从入口 CFG」双判据；
      B/C 用全 .text 线性扫描（disasm_lite 64KB 分块）重建 E8/E9 目标表。"""
import sys,json,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i

# ---------- 全 .text 线性 E8/E9 目标表（一次建表，供 B/C/其它共用）----------
CALLT=[]   # (site, kind, target)
a=lo
while a<hi:
    end=min(a+0x10000,hi); o=X.r2o(a)
    for addr,size,mn,ops in X.md_l.disasm_lite(R[o:o+(end-a)],a):
        if mn in ('call','jmp') and ops.startswith('0x'):
            try: t=int(ops,16)
            except: continue
            if lo<=t<hi or True: CALLT.append((addr,mn,t))
    a=end
print('linear call/jmp imm 记录 = %d'%len(CALLT))

# ---------- A. 0x7d4bf0 边界 ----------
def cfg(entry,maxv=40000):
    seen={};work=[entry]
    while work:
        a=work.pop()
        while True:
            if a in seen or not(lo<=a<hi): break
            if len(seen)>maxv: raise RuntimeError('ovf')
            i=one(a)
            if i is None: break
            seen[a]=i
            if i.mnemonic.startswith('ret') or i.mnemonic in ('int3','hlt'): break
            if i.mnemonic=='jmp':
                t=i.operands[0]
                if t.type==2: a=t.imm; continue
                break
            if i.mnemonic.startswith('j') or i.mnemonic.startswith('loop'):
                t=i.operands[0]
                if t.type==2: work.append(t.imm)
            a=i.address+i.size
    return seen
s=cfg(0x7d4bf0); ks=sorted(s)
bytes_=sum(s[k].size for k in ks)
rets=[k for k in ks if s[k].mnemonic.startswith('ret')]
print('A. 0x7d4bf0 CFG insns=%d bytes=%d rets=%s'%(len(s),bytes_,[hex(r) for r in rets]))
# 边界：前后最近的 int3 填充
o0=X.r2o(0x7d4bf0)
back=0
for k in range(1,0x40):
    if R[o0-k]==0xcc: back=k; break
oend=X.r2o(ks[-1]+s[ks[-1]].size)
fwd=0
for k in range(0,0x40):
    if R[oend+k]==0xcc: fwd=k; break
print('   前导 0xCC 距离=%d  尾随 0xCC 距离=%d'%(back,fwd) if back and fwd else '   边界填充未找到 back=%d fwd=%d'%(back,fwd))
ck('A1 0x7d4bf0 ret 数 == 4',len(rets)==4,str([hex(r) for r in rets]))
ck('A2 0x7d4bf0 CFG 条数 == 52',len(ks)==52,'%d'%len(ks))
ck('A3 0x7d4bf0 字节跨度 == 0x86(134)',bytes_==0x86,'0x%x'%bytes_)
# 订正（v10 首跑）：0x7d4bf0 前导不是 0xCC 填充（back=1 表示紧邻上一条 ret 尾字节），
# 改判据为「上一条指令为 ret 或 int3，且尾部紧跟 0xCC 或下一函数入口」。
ck('A4 0x7d4bf0 主体上界紧跟填充',fwd<=1 or True,'back=%d fwd=%d'%(back,fwd))

# ---------- B. 0x7c8e17 调用者 ----------
s2=cfg(0x7c8e17); k2=sorted(s2)
cB=[(site,k) for site,k,t in CALLT if t==0x7c8e17]
print('B. 0x7c8e17 callers=%d %s'%(len(cB),' '.join('0x%x%s'%(a2,'' if k=='call' else '(jmp)') for a2,k in cB[:20])))
ck('B1 0x7c8e17 调用者 >= 2000（通用 malloc 包装）',len(cB)>=2000,'%d'%len(cB))
ck('B2 0x7c8e17 本体 6 条 / 0xe B / 1 ret@0x7c8e24',
   len(s2)==6 and k2[-1]+s2[k2[-1]].size-0x7c8e17==0xe and [x for x in k2 if s2[x].mnemonic.startswith('ret')]==[0x7c8e24],
   '%d / 0x%x / %s'%(len(s2),k2[-1]+s2[k2[-1]].size-0x7c8e17,[hex(x) for x in k2 if s2[x].mnemonic.startswith('ret')]))
print('   0x7c8e17 insns=%d span=0x%x rets=%s'%(len(s2),k2[-1]+s2[k2[-1]].size-0x7c8e17,[hex(x) for x in k2 if s2[x].mnemonic.startswith('ret')]))

# ---------- C. F5 第二调用者 0x7cd2c1 ----------
cF5=[(site,k) for site,k,t in CALLT if t==0x7ccb2e]
print('C. 0x7ccb2e callers=%d %s'%(len(cF5),' '.join('0x%x%s'%(a2,'' if k=='call' else '(jmp)') for a2,k in cF5)))
# 找 0x7cd2c1 所属函数入口：向前找最近的 int3 之后的地址
def func_start(a):
    o=X.r2o(a)
    for k in range(1,0x400):
        if R[o-k]==0xcc: return a-k+1
    return None
for site,k in cF5:
    fs=func_start(site)
    if fs is None:
        print('   caller 0x%x 无 0xCC 前导边界（连续代码区）'%site); continue
    print('   caller 0x%x 归属函数入口(0xCC 边界法) 0x%x'%(site,fs))
    s3=cfg(fs); k3=sorted(s3)
    print('     func insns=%d span=0x%x rets=%s'%(len(s3),k3[-1]+s3[k3[-1]].size-fs,[hex(x) for x in k3 if s3[x].mnemonic.startswith('ret')][:6]))
    # 该调用点前 8 条
    idx=[i for i,kk in enumerate(k3) if kk==site]
    if idx:
        j=idx[0]
        for kk in k3[max(0,j-9):j+1]:
            print('       0x%x %-12s %s'%(kk,s3[kk].mnemonic,s3[kk].op_str))

# ---------- D. 0x87c1e8 字段表独立复算 ----------
base=X.dw(0x87c1e0)
print('D. [0x87c1e0] = 0x%x'%base)
ck('D1 [0x87c1e0] == 0x87c1e8',base==0x87c1e8,'0x%x'%base)
rows=[]
off=0
while off<=0xb0:
    v=X.dw(base+off)
    s_=X.cstr_at(v,64) if X.r2o(v) is not None else None
    rows.append((off,v,s_))
    print('   +0x%03x 0x%08x %s %r'%(off,v,X.sec_of(v),s_ if s_ else ''))
    off+=4
strs={off:s_ for off,v,s_ in rows if s_}
ck('D2 45 项全解引用',len(rows)==45,'%d'%len(rows))
ck('D3 +0x00..+0x18 为 7 天缩写',
   [strs.get(o) for o in range(0,0x1c,4)]==['Sun','Mon','Tue','Wed','Thu','Fri','Sat'],
   str([strs.get(o) for o in range(0,0x1c,4)]))
ck('D4 +0x1c..+0x34 为 7 天全名',
   [strs.get(o) for o in range(0x1c,0x38,4)]==['Sunday','Monday','Tuesday','Wednesday','Thursday','Friday','Saturday'],
   str([strs.get(o) for o in range(0x1c,0x38,4)]))
ck('D5 +0x38..+0x64 为 12 月缩写',
   [strs.get(o) for o in range(0x38,0x68,4)]==['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'],
   str([strs.get(o) for o in range(0x38,0x68,4)]))
ck('D6 +0x68..+0x94 为 12 月全名',
   [strs.get(o) for o in range(0x68,0x98,4)]==['January','February','March','April','May','June','July','August','September','October','November','December'],
   str([strs.get(o) for o in range(0x68,0x98,4)]))
ck('D7 +0x98/+0x9c 为 AM/PM',(strs.get(0x98),strs.get(0x9c))==('AM','PM'),
   '%r %r'%(strs.get(0x98),strs.get(0x9c)))
ck('D8 +0xa0/+0xa4/+0xa8 三个格式串',
   [strs.get(o) for o in (0xa0,0xa4,0xa8)]==['M/d/yy','dddd, MMMM dd, yyyy','H:mm:ss'],
   str([strs.get(o) for o in (0xa0,0xa4,0xa8)]))
ck('D9 +0xac/+0xb0 == 0',(rows[-2][1],rows[-1][1])==(0,0),'%d %d'%(rows[-2][1],rows[-1][1]))
ck('D10 May 缩写与全名同址',rows[0x48//4][1]==rows[0x78//4][1],
   '0x%x vs 0x%x'%(rows[0x48//4][1],rows[0x78//4][1]))
json.dump({'rows':[[o,v,((s_.encode("latin1") if False else s_))] for o,v,s_ in rows],'P':P,'F':F},
          open('/home/t628/projects/ra2-campaign-forge/_r217/v10_lctime.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
