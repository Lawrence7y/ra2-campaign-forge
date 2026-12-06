"""R230 m4: 实参重建（回溯止于 call/栈调整）+ __except_handler3 判定 + alloca 探针 + 状态机三态。"""
import sys, struct, bisect, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L

n_ok=n_bad=0; FAILS=[]
def ck(n,c,d=''):
    global n_ok,n_bad
    if c: n_ok+=1; print('PASS %-58s %s'%(n,d))
    else: n_bad+=1; FAILS.append(n); print('FAIL %-58s %s'%(n,d))

ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends)
STARTS=set(ends.values())
def start_of(mid):
    i=bisect.bisect_right(E,mid)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=mid<e else None

def linear_from(va, maxbytes=0x400):
    """linear decode forward from va (va must be instr boundary)."""
    b=L.bytes_at(va,maxbytes)
    return [(a,sz,mn,op) for a,sz,mn,op in L.md.disasm_lite(b,va)]

def args_back(site, maxback=0x200):
    """walk back from site collecting pushes until a call / esp adjust."""
    w=maxback
    blob=L.bytes_at(site-w,w+1)
    seq=[(a,sz,mn,op) for a,sz,mn,op in L.md.disasm_lite(blob,site-w)]
    if not seq or not any(a==site for a,sz,mn,op in seq):
        return None,None
    # only consider the tail run ending just before site
    idx=[i for i,(a,sz,mn,op) in enumerate(seq) if a==site]
    i=idx[0]-1
    out=[]
    while i>=0:
        a,sz,mn,op=seq[i]
        if mn in ('call','jmp') or (mn=='ret') or mn.startswith('ret'):
            break
        if mn=='add' and op.startswith('esp,'):
            break
        if mn=='mov' and op.startswith('esp,'):
            break
        if mn=='pop':
            break
        if mn=='push':
            out.append((a,mn,op))
        i-=1
    out.reverse()
    return out,seq

SITES=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
ARGN=['Locale','dwMapFlags','lpSrcStr','cchSrc','lpDestStr','cchDest','CodePage','bGlyphFlag']
print('== 0x7d10c2 六站点实参重建（回溯止于 call / add esp / pop） ==')
alln=[]
for s in SITES:
    ps,seq=args_back(s)
    print('--- site %08x  形参个数=%s ---'%(s,len(ps) if ps else 'ERR'))
    if ps:
        for k,(a,mn,op) in enumerate(ps):
            print('   arg%-2d %-9s %08x  push %s'%(len(ps)-k, ARGN[len(ps)-k-1] if len(ps)-k-1<len(ARGN) else '?', a, op))
        alln.append(len(ps))
ck('A1 六站点形参个数全为 8', alln==[8]*6, str(alln))

# arg8 值（决定 dwFlags = 1 或 9）—— 找每个站点第 8 个 push（最外层）的前一条指令
print('\n== arg8 (bGlyphFlag) 取值 ==')
for s in SITES:
    ps,_=args_back(s)
    if not ps: continue
    a,mn,op=ps[0]
    print('   site %08x  arg8 push@%08x = %s'%(s,a,op))

# ---- 0x7cc1d4 = __except_handler3 ? ----
print('\n== 0x7cc1d4 身份核验 ==')
def imm_occ(val,lo,hi):
    blob=L.bytes_at(lo,hi-lo); pat=val.to_bytes(4,'little'); out=[]; i=0
    while True:
        j=blob.find(pat,i)
        if j<0: break
        out.append(lo+j); i=j+1
    return out
occ=imm_occ(0x7cc1d4,L.TEXT_VA0,L.TEXT_VSZ_END)
print('imm32 0x7cc1d4 全 .text 出现 %d 次'%len(occ))
bad=[o for o in occ if start_of(o) is None]
print('  落在指令边界的次数=%d, 未对齐=%d'%(len(occ)-len(bad),len(bad)))
prev_instr=[]
for o in occ[:6]:
    st=start_of(o)
    if st is None: continue
    ins=L.insn_at(st)
    # 前一条指令
    b=L.bytes_at(st-0x20,0x20)
    seq=[(a,sz,mn,op) for a,sz,mn,op in L.md.disasm_lite(b,st-0x20)]
    pre=[i for i in seq if i[0]<st][-1] if seq else None
    print('   imm@%08x start=%08x %-28s 前一条=%s'%(o,st,L.fmt(ins), ('%s %s %s'%(hex(pre[0]),pre[2],pre[3])) if pre else '?'))
ck('A2 0x7cc1d4 的 imm32 出现次数 >= 50（SEH 共享派发器）', len(occ)>=50, '%d'%len(occ))

# 每个 imm 前一条是否 push <scopetable>
push_pre=0
for o in occ:
    st=start_of(o)
    if st is None: continue
    b=L.bytes_at(st-0x20,0x20)
    seq=[(a,sz,mn,op) for a,sz,mn,op in L.md.disasm_lite(b,st-0x20)]
    pre=[i for i in seq if i[0]<st]
    if pre and pre[-1][2]=='push' and pre[-1][3].startswith('0x7f9'):
        push_pre+=1
print('   其中前一条为 push 0x7f9xxx（scopetable）的次数 = %d'%push_pre)
ck('A3 绝大多数 imm 前一条是 push 0x7f9xxx', push_pre>=len(occ)-5, '%d/%d'%(push_pre,len(occ)))

# ---- 0x7ca650 vs 0x7ca610 ----
print('\n== 栈探针两函数 ==')
for f in (0x7ca610,0x7ca650):
    e=L.extent(f)
    print('   %08x CFG=%d 首条=%s 末条=%s'%(f,e[2],L.fmt(e[3][0]),L.fmt(e[3][-1])))
    print('   rets=%s'%['%08x'%a for a,sz,mn,op in e[3] if mn.startswith('ret')])
    has1000=any('0x1000' in op for a,sz,mn,op in e[3])
    print('   含 0x1000 =',has1000)
ck('A4 0x7ca650 含 0x1000 且 0x7ca610 不含（两探针不同）',
   any('0x1000' in op for a,sz,mn,op in L.extent(0x7ca650)[3]) and
   not any('0x1000' in op for a,sz,mn,op in L.extent(0x7ca610)[3]))

# ---- 状态槽 0xb782cc 三态语义 ----
print('\n== 0xb782cc 三态 ==')
e=L.extent(0x7d10c2)
w=[(a,mn,op) for a,sz,mn,op in e[3] if '0xb782cc' in op]
for a,mn,op in w: print('   %08x  %s %s'%(a,mn,op))
ck('A5 0xb782cc 在体内 4 站点（1 读判 0 + 2 写 + 1 读分派）', len(w)==4, '%d'%len(w))
ck('A6 写入值集合 {1,2} 且由 LCMapStringW/A 成败决定',
   sorted(set(op.split(', ')[-1] for a,mn,op in w if mn=='mov' and op.startswith('dword ptr [0xb782cc]')))==['2','ebx'],
   str([op for a,mn,op in w if mn=='mov']))

print('\n== %d 断言 %d FAIL: %s =='%(n_ok+n_bad,n_bad,FAILS))
