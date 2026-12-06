"""R230 m5: 用 endmap 逐条回退重建 6 站点实参；14 个 SEH 站点；__except_handler3 定名。"""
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
def start_of(mid):
    i=bisect.bisect_right(E,mid)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=mid<e else None

def prev_instr(cur):
    p=start_of(cur-1)
    if p is None: return None
    ins=L.insn_at(p)
    if ins is None: return None
    if p+ins[1]!=cur: return ('MISALIGN',p,ins)
    return ins

def walk_back(site, limit=40):
    out=[]; cur=site
    while len(out)<limit:
        r=prev_instr(cur)
        if r is None: break
        if isinstance(r,tuple) and r[0]=='MISALIGN':
            print('   [!] 回退错位 在 %08x->%08x'%(r[1],cur)); break
        a,sz,mn,op=r
        if mn in ('call','jmp') or mn.startswith('ret'): break
        if mn=='add' and op.startswith('esp,'): break
        if mn=='pop': break
        out.append((a,sz,mn,op)); cur=a
    out.reverse(); return out

SITES=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
ARGN=['Locale','dwMapFlags','lpSrcStr','cchSrc','lpDestStr','cchDest','CodePage','bGlyphFlag']
print('== 0x7d10c2 六站点实参（endmap 逐条回退） ==')
counts=[]
for s in SITES:
    seq=walk_back(s)
    pushes=[i for i in seq if i[2]=='push']
    counts.append(len(pushes))
    print('--- site %08x  push 数=%d ---'%(s,len(pushes)))
    for k,(a,sz,mn,op) in enumerate(pushes):
        nm=ARGN[len(pushes)-k-1] if len(pushes)-k-1<len(ARGN) else '?'
        print('   arg%-2d %-10s %08x  %-16s push %s'%(len(pushes)-k,nm,a,L.bytes_at(a,sz).hex(),op))
ck('A1 六站点形参个数全为 8', counts==[8]*6, str(counts))

print('\n== arg8 → dwFlags 映射 ==')
for s in SITES:
    pushes=[i for i in walk_back(s) if i[2]=='push']
    if len(pushes)!=8: continue
    a8=pushes[0]
    print('   site %08x arg8 push@%08x = %s'%(s,a8[0],a8[3]))

print('\n== 14 个 SEH 站点（push 0x7cc1d4） ==')
occ=[]
blob=L.bytes_at(L.TEXT_VA0,L.TEXT_VSZ_END-L.TEXT_VA0)
pat=(0x7cc1d4).to_bytes(4,'little'); i=0
while True:
    j=blob.find(pat,i)
    if j<0: break
    occ.append(L.TEXT_VA0+j); i=j+1
rows=[]
for o in occ:
    st=start_of(o)
    if st is None or st!=o-1:  # 68 imm32 => imm at start+1
        print('   [!] %08x start=%s 非 push imm32 形态'%(o,st)); continue
    pre=walk_back(st,4)
    prev3=[('%08x'%a,op) for a,sz,mn,op in pre[-2:]]
    rows.append((st,prev3))
    print('   site %08x 前两条=%s'%(st,prev3))
ck('A2 SEH 站点恰 14 个且全部为 push imm32 形态', len(rows)==14, '%d'%len(rows))
ok3=sum(1 for st,pre in rows if len(pre)==2 and pre[0][1].startswith('0x7f') and pre[1][1]=='-1')
print('   其中「前两条 = push <scopetable 0x7fxxxx> ; push -1」形态 = %d'%ok3)
ck('A3 SEH 标准序（push -1 / push scopetable / push handler）覆盖 14/14', ok3==14, '%d/%d'%(ok3,len(rows)))

print('\n== 0x7cc1d4 身份：__except_handler3 特征 ==')
e=L.extent(0x7cc1d4)
t='\n'.join('%s %s'%(mn,op) for a,sz,mn,op in e[3])
for feat,pat2 in [('test [eax+4],6 (EXCEPTION_UNWINDING|EXCEPTION_EXIT_UNWIND)','test dword ptr [eax + 4], 6'),
                  ('cmp esi,-1','cmp esi, -1'),
                  ('lea ecx,[esi+esi*2]','lea ecx, [esi + esi*2]'),
                  ('call dword ptr [edi+ecx*4+4] (FilterFunc)','call dword ptr [edi + ecx*4 + 4]'),
                  ('call dword ptr [edi+ecx*4+8] (HandlerFunc)','call dword ptr [edi + ecx*4 + 8]'),
                  ('mov dword ptr [ebx+0xc],eax (restore state)','mov dword ptr [ebx + 0xc], eax')]:
    ck('B %s'%feat, pat2 in t)
ck('B 返回值集合 {0,1} 恰（0x7cc26d mov eax,1 / 0x7cc266 mov eax,0）',
   L.bytes_at(0x7cc26d,5).hex()=='b801000000' and L.bytes_at(0x7cc266,5).hex()=='b800000000')
print('\n== %d 断言 %d FAIL: %s =='%(n_ok+n_bad,n_bad,FAILS))
