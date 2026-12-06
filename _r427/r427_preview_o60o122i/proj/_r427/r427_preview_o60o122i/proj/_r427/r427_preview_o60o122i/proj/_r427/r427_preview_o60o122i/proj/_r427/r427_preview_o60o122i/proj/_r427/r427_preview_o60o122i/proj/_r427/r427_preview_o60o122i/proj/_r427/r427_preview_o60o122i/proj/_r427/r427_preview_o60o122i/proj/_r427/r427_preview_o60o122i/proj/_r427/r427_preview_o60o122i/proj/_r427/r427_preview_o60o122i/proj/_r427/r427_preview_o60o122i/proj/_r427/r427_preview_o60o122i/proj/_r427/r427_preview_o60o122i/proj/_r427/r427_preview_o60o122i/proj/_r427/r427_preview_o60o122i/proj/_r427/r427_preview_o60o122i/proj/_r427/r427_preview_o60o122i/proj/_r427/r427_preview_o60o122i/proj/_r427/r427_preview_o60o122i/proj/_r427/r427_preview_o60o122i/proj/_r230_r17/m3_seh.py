"""R230 m3: SEH 面 + 六个调用点实参 + 0x7ca650(堆栈探针) 语义 + 0xb782cc 三态。"""
import sys, struct, bisect, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L

n_ok=n_bad=0; FAILS=[]
def ck(n,c,d=''):
    global n_ok,n_bad
    if c: n_ok+=1; print('PASS %-56s %s'%(n,d))
    else: n_bad+=1; FAILS.append(n); print('FAIL %-56s %s'%(n,d))

ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends)
def start_of(mid):
    i=bisect.bisect_right(E,mid)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=mid<e else None

# ---- 1. scope 表两条 ----
for base in (0x7f98f0, 0x7f98fc, 0x7f9908):
    b=L.bytes_at(base,12)
    if len(b)<12: print('%08x OUT'%base); continue
    prev,filt,hand=struct.unpack('<3I',b)
    print('scope %08x: prev=%08x filter=%08x handler=%08x  raw=%s'%(base,prev,filt,hand,b.hex()))
ck('S1 0x7f98f0 = {-1,0x7d11d2,0x7d11d6}',
   struct.unpack('<3I',L.bytes_at(0x7f98f0,12))==(0xffffffff,0x7d11d2,0x7d11d6))

# ---- 2. 0x7d11d2..0x7d11e5 缺口代码 ----
print('\n== gap 0x7d11d2..0x7d11e5 (CFG 未覆盖) ==')
gap=L.bytes_at(0x7d11d2,0x7d11e5-0x7d11d2)
for a,sz,mn,op in L.md.disasm_lite(gap,0x7d11d2):
    print('   %08x  %-18s %s %s'%(a,L.bytes_at(a,sz).hex(),mn,op))
ck('S2 缺口起点恰 0x7d11d2 且 0x7d11d2 是指令边界', start_of(0x7d11d2)==0x7d11d2, '%s'%start_of(0x7d11d2))
ck('S3 缺口终点 0x7d11e5 是指令边界', start_of(0x7d11e5)==0x7d11e5)
print('\n== gap 0x7d1286..0x7d1298 ==')
gap2=L.bytes_at(0x7d1286,0x7d1298-0x7d1286)
for a,sz,mn,op in L.md.disasm_lite(gap2,0x7d1286):
    print('   %08x  %-18s %s %s'%(a,L.bytes_at(a,sz).hex(),mn,op))
ck('S4 0x7d1286 是指令边界', start_of(0x7d1286)==0x7d1286, '%s'%start_of(0x7d1286))

# ---- 3. 六个 E8 站点实参（push 计数 + 回看 30 条） ----
sites=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
print('\n== 六站点上下文 ==')
for s in sites:
    best=None
    for w in (0x100,0x80,0x40,0x28,0x18):
        blob=L.bytes_at(s-w,w+5)
        seq=[(a,sz,mn,op) for a,sz,mn,op in L.md.disasm_lite(blob,s-w)]
        ok=[i for i in seq if i[0]==s]
        if ok:
            best=(w,seq); break
    print('--- site %08x (window %s) ---'%(s, hex(best[0]) if best else 'NONE'))
    if not best: continue
    w,seq=best
    tail=[i for i in seq if i[0]<s][-14:]
    pushes=0
    for a,sz,mn,op in tail:
        if mn=='push': pushes+=1
        print('   %08x  %-18s %s %s'%(a,L.bytes_at(a,sz).hex(),mn,op))
    print('   push 数=%d ; 目标=%08x'%(pushes, L._tgt(L.insn_at(s)[3])))

# ---- 4. 0x7ca650 = __chkstk? 判定 ----
e=L.extent(0x7ca650)
ins=e[3]
txt=['%s %s'%(mn,op) for a,sz,mn,op in ins]
ck('S5 0x7ca650 含 cmp eax,0x1000', any('cmp eax, 0x1000'==t for t in txt))
ck('S6 0x7ca650 含 mov esp,ecx', any(t.startswith('mov esp, ecx') for t in txt))
ck('S7 0x7ca650 首条 push ecx 且末尾 ret（叶函数、无 call）',
   ins[0][2]=='push' and ins[0][3]=='ecx' and ins[-1][2]=='ret' and not any(mn=='call' for a,sz,mn,op in ins),
   'n=%d'%e[2])

# ---- 5. 0x7d12e6 语义 ----
e2=L.extent(0x7d12e6)
ck('S8 0x7d12e6 2 ret（0x7d130d=差 / 0x7d1310=上界 edx）',
   [a for a,sz,mn,op in e2[3] if mn.startswith('ret')]==[0x7d130d,0x7d1310])
print('\n== %d 断言 %d FAIL: %s'%(n_ok+n_bad,n_bad,FAILS))
