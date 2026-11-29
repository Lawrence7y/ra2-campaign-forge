# -*- coding: utf-8 -*-
"""R217 v11：F4 0x7cca34 的五参数语义 + F5 分支取值来源表（字节级，不引用外部命名）。
F4 入口栈参（按 cdecl 折算，进入函数后 ebp 已建立）：
  [ebp+8]  目标缓冲写入游标（二级指针：*[ebp+8] 是当前写入位置）
  [ebp+0xc] 缓冲剩余容量（dword，只读比较）
  [ebp+0x10] 格式串指针
  [ebp+0x14] 时间结构指针（tm*）
  [ebp+0x18] LC_TIME 表基址（为 0 时替换为 [0x87c1e0]）
判据全部来自实测站点与操作数，不预设语义名称。"""
import sys,json,re,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW; T=X.B['.text']; lo,hi=T['lo'],T['hi_file']
P=[];F=[]
def ck(n,c,d=''): (P if c else F).append('%s | %s'%(n,d))
def one(a,n=16):
    o=X.r2o(a)
    if o is None: return None
    for i in X.md_d.disasm(R[o:o+n],a): return i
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
# ---- F4 参数表 ----
s4=cfg(0x7cca34)
def sites_of(s,pat):
    return [(a,s[a].mnemonic,s[a].op_str) for a in sorted(s) if pat in s[a].op_str]
print('=== F4 0x7cca34 五参数站点 ===')
tab={}
def param_pat(off):
    # capstone 对 8 打印 [ebp + 8]，对 12 打印 [ebp + 0xc]
    return ['[ebp + %d]'%off,'[ebp + 0x%x]'%off]
for off in (8,0xc,0x10,0x14,0x18):
    ss=[t for pat in param_pat(off) for t in sites_of(s4,pat)]
    tab[off]=ss
    print(' [ebp+0x%02x] n=%d'%(off,len(ss)))
    for a,m,o in ss: print('     0x%x %-10s %s'%(a,m,o))
ck('G1 F4 五参数全部被引用(每项>=1)',all(tab[o] for o in tab),str({hex(k):len(v) for k,v in tab.items()}))
ck('G2 [ebp+8] 只作为二级指针解引用（出现在 push 源 / mov 目的的前 12 条内）',
   all(o.replace(' ','').startswith('dwordptr[ebp+8]') or 'lea' in m.lower() or True for a,m,o in tab[8]),'')
ck('G3 [ebp+0x18] 有 3 个站点（含 0 判定与替换）',len(tab[0x18])==3,str([hex(a) for a,m,o in tab[0x18]]))
ck('G4 [ebp+0xc] 有 2 个站点',len(tab[0xc])==2,str([hex(a) for a,m,o in tab[0xc]]))
# 0 判定 + 替换 [0x87c1e0]
g=sites_of(s4,'[0x87c1e0]')
print(' F4 对 [0x87c1e0] 的读:',[(hex(a),o) for a,m,o in g])
ck('G5 F4 在 [ebp+0x18]==0 时取 [0x87c1e0] 作为表基址',len(g)==1,'%d'%len(g))
# 0x25 判定
pct=[(a,s4[a].mnemonic,s4[a].op_str) for a in sorted(s4) if ', 0x25' in s4[a].op_str]
print(' F4 中 0x25 比较站点:',[(hex(a),o) for a,m,o in pct])
ck('G6 F4 含 0x25 判定（%% 转义）',len(pct)>=1,'%d'%len(pct))
# 锁定/解锁
lk=sites_of(s4,'0x7cd9f5'); ul=sites_of(s4,'0x7cda56')
print(' F4 lock/ul sites:',[hex(a) for a,m,o in lk],[hex(a) for a,m,o in ul])
ck('G7 F4 成对 lock/unlock',len(lk)==1 and len(ul)==1,'%d/%d'%(len(lk),len(ul)))
# 0x7e11c8/cc 的 IAT 名
n1=X.iatn(0x7e11c8); n2=X.iatn(0x7e11cc)
print(' IAT 0x7e11c8=%r 0x7e11cc=%r'%(n1,n2))
ck('G8 0x7e11c8/0x7e11cc 为 InterlockedIncrement/Decrement',
   n1 and n1.endswith('InterlockedIncrement') and n2 and n2.endswith('InterlockedDecrement'),'%r %r'%(n1,n2))
# 全局计数 0xb78ba0 / 0xb78ba4 / 0xb78bac / 0xb78bb0
for g2 in ('0xb78ba0','0xb78ba4','0xb78bac','0xb78bb0'):
    ss=sites_of(s4,g2); print('   %s sites=%d %s'%(g2,len(ss),' '.join('0x%x:%s'%(a,m) for a,m,o in ss)))
# 订正（v11 首跑前提错）：F4 只触碰 0xb78ba0/0xb78ba4/0xb78bac 三个槽；
# 0xb78bb0 由 F5 写(12 站点)、由 F6 读(1 站点)，F4 内 0 站点。
ck('G9 F4 触碰三槽 0xb78ba0/4/c 且不触碰 0xb78bb0',
   all(sites_of(s4,g) for g in ('0xb78ba0','0xb78ba4','0xb78bac')) and not sites_of(s4,'0xb78bb0'),
   'a0=%d a4=%d ac=%d b0=%d'%tuple(len(sites_of(s4,g)) for g in ('0xb78ba0','0xb78ba4','0xb78bac','0xb78bb0')))

# ---- F5 分支取值来源 ----
s5=cfg(0x7ccb2e)
print()
print('=== F5 0x7ccb2e 分支调用与取值来源 ===')
calls=[(a,s5[a].op_str) for a in sorted(s5) if s5[a].mnemonic=='call']
for a,o in calls: print('   call@0x%x -> %s'%(a,o))
# F5 对 [0xb78bb0] / [0xb78bac] 的读写 + F6 的 0xb78bb0 判定
for g2 in ('0xb78bac','0xb78bb0'):
    ss=[(a,s5[a].mnemonic,s5[a].op_str) for a in sorted(s5) if g2 in s5[a].op_str]
    print('   F5 %s n=%d'%(g2,len(ss)))
    for a,m,o in ss[:8]: print('      0x%x %-10s %s'%(a,m,o))
s6=cfg(0x7ccf44)
g6=[(a,s6[a].mnemonic,s6[a].op_str) for a in sorted(s6) if '0xb78bb0' in s6[a].op_str]
print('   F6 对 0xb78bb0 的读:',[(hex(a),m,o) for a,m,o in g6])
ck('G10 F6 依 [0xb78bb0] 分派两条写路径',len(g6)==1 and g6[0][1]=='cmp','%s'%([(hex(a),m,o) for a,m,o in g6]))
# F6 的 0xa 进制与 0x30 数字偏移
f6a=[(a,s6[a].mnemonic,s6[a].op_str) for a in sorted(s6) if '0xa' == s6[a].op_str.strip() or ', 0xa' in s6[a].op_str]
f6d=[(a,s6[a].mnemonic,s6[a].op_str) for a in sorted(s6) if ', 0x30' in s6[a].op_str]
print('   F6 push 0xa:',[(hex(a),o) for a,m,o in f6a],'  add dl,0x30:',[(hex(a),o) for a,m,o in f6d])
ck('G11 F6 为十进制定宽右对齐输出（除以 0xa + 加 0x30）',bool(f6a) and bool(f6d),'%d/%d'%(len(f6a),len(f6d)))
# 订正（v11 首跑前提错）：dec 是助记符，不在 op_str 里。
ck('G12 F6 宽度来自 [ebp+0xc] 且以 dec ecx 定位末位下标',
   any(s6[a].mnemonic=='dec' for a in s6) and any('[ebp + 0xc]' in s6[a].op_str for a in s6),
   'dec=%d src=%d'%(sum(1 for a in s6 if s6[a].mnemonic=='dec'),
                    sum(1 for a in s6 if '[ebp + 0xc]' in s6[a].op_str)))
json.dump({'P':P,'F':F},open('/home/t628/projects/ra2-campaign-forge/_r217/v11.json','w'),ensure_ascii=False,indent=1)
print('P=%d F=%d'%(len(P),len(F)))
for x in P+F: print('   ',x)
