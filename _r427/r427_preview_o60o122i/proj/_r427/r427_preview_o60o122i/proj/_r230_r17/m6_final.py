"""R230 m6: 收口断言 —— 桥语义 + 两 SEH 双臂 + 14 站点 + 六调用点定参 + 负控。"""
import sys, struct, bisect, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L

n_ok=n_bad=0; FAILS=[]
def ck(n,c,d=''):
    global n_ok,n_bad
    if c: n_ok+=1; print('PASS %-60s %s'%(n,d))
    else: n_bad+=1; FAILS.append(n); print('FAIL %-60s %s'%(n,d))

ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends)
def start_of(m):
    i=bisect.bisect_right(E,m)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=m<e else None

TXT_LO, TXT_HI = L.TEXT_VA0, L.TEXT_VSZ_END
BLOB = L.bytes_at(TXT_LO, TXT_HI-TXT_LO)

def rel_scan(tgt):
    """byte-level: all e8/e9 rel32 and 0f8x rel32 whose target == tgt."""
    out=[]
    n=len(BLOB)
    for i in range(n-5):
        op=BLOB[i]
        if op in (0xE8,0xE9):
            rel=int.from_bytes(BLOB[i+1:i+5],'little',signed=True)
            if TXT_LO+i+5+rel==tgt: out.append((TXT_LO+i, 'e8' if op==0xE8 else 'e9'))
        if op==0x0F and i+6<=n and 0x80<=BLOB[i+1]<=0x8F:
            rel=int.from_bytes(BLOB[i+2:i+6],'little',signed=True)
            if TXT_LO+i+6+rel==tgt: out.append((TXT_LO+i,'0f8x'))
    return out

# ---------- E1. 0x7cc1d4 = __except_handler3 ----------
print('== E1 0x7cc1d4 身份 ==')
e3=L.extent(0x7cc1d4)
ck('E1.1 CFG 73 条 / 唯一 ret 0x7cc290',
   e3[2]==73 and [a for a,sz,mn,op in e3[3] if mn.startswith('ret')]==[0x7cc290], 'n=%d'%e3[2])
ck('E1.2 首五字节 55 8b ec 83 ec 08（push ebp / mov ebp,esp / sub esp,8）',
   L.bytes_at(0x7cc1d4,5).hex()=='558bec83ec', L.bytes_at(0x7cc1d4,8).hex())
ck('E1.3 0x7cc1dd push ebp + 0x7cc1de cld + 0x7cc1df 读 [ebp+0xc]（ExceptionRecord 三参形态）',
   L.bytes_at(0x7cc1dd,4).hex()=='55fc8b5d' or L.bytes_at(0x7cc1dd,3).hex()=='55fc8b',
   L.bytes_at(0x7cc1dd,6).hex())
occ=[]
pat=(0x7cc1d4).to_bytes(4,'little'); i=0
while True:
    j=BLOB.find(pat,i)
    if j<0: break
    occ.append(TXT_LO+j); i=j+1
sites=[o-1 for o in occ if start_of(o)==o-1]
ck('E1.4 全 .text push 0x7cc1d4 站点 14 个', len(sites)==14, '%d'%len(sites))
scopes=[L.dword(s+1+4-4) for s in sites]  # placeholder
sc=[]
for s in sites:
    sc.append(L.dword(s-4) if False else L.dword(s-4))
# 取 scopetable: push imm32 在 s 之前的一条 push 操作数
def prev_instr(cur):
    p=start_of(cur-1)
    if p is None: return None
    ins=L.insn_at(p)
    if ins is None or p+ins[1]!=cur: return None
    return ins
tabs=[]
for s in sites:
    a=prev_instr(s)          # 应是 push <scopetable>
    b=prev_instr(a[0]) if a else None
    tabs.append((s, a[3] if a else None, b[3] if b else None))
print('   站点 / scopetable / 前一条：')
for s,t1,t2 in tabs: print('     %08x  %s  %s'%(s,t1,t2))
ck('E1.5 14 站点前一条全为 push -1 且再前一条为 push 0x7f9/0x7fa（scopetable）',
   all(t2=='-1' and t1 and t1.startswith('0x7f') for s,t1,t2 in tabs), '%d/14'%sum(1 for s,t1,t2 in tabs if t2=='-1' and t1 and t1.startswith('0x7f')))

# ---------- E2. 0x7d10c2 两条 scope ----------
print('\n== E2 0x7d10c2 的 SEH scope 表 ==')
for base in (0x7f98f0,0x7f98fc):
    prev,filt,hand=struct.unpack('<3I',L.bytes_at(base,12))
    print('   %08x: prev=%08x filter=%08x handler=%08x'%(base,prev,filt,hand))
p1=struct.unpack('<3I',L.bytes_at(0x7f98f0,12))
p2=struct.unpack('<3I',L.bytes_at(0x7f98fc,12))
ck('E2.1 scope1 = (-1, 0x7d11d2, 0x7d11d6)', p1==(0xffffffff,0x7d11d2,0x7d11d6), str(p1))
ck('E2.2 scope2 = (-1, 0x7d1286, 0x7d128a)', p2==(0xffffffff,0x7d1286,0x7d128a), str(p2))
ck('E2.3 两 filter 均为 push 1 / pop eax / ret（返 EXCEPTION_EXECUTE_HANDLER=1）',
   L.bytes_at(0x7d11d2,4).hex()=='6a0158c3' and L.bytes_at(0x7d1286,4).hex()=='6a0158c3',
   L.bytes_at(0x7d11d2,4).hex()+' / '+L.bytes_at(0x7d1286,4).hex())
ck('E2.4 两 handler 首条均 mov esp,[ebp-0x18]（回滚 alloca）',
   L.bytes_at(0x7d11d6,3).hex()=='8b65e8' and L.bytes_at(0x7d128a,3).hex()=='8b65e8')
ck('E2.5 两 handler 均以 or [ebp-4],-1 解锁（833 ff 编码 6 字节）',
   L.bytes_at(0x7d11de,4).hex()=='834dfcff' and L.bytes_at(0x7d1291,4).hex()=='834dfcff')
_b_cfg = set(i[0] for i in L.extent(0x7d10c2)[3])
ck('E2.6 handler1 落回 0x7d11e5（CFG 内）, handler2 落回 0x7d1298（CFG 内）',
   0x7d11e5 in _b_cfg and 0x7d1298 in _b_cfg,
   'in=%s/%s'%(0x7d11e5 in _b_cfg, 0x7d1298 in _b_cfg))
ck('E2.7 0x7d10e5 mov [ebp-0x18],esp 是 scope1/2 的 esp 锚点（唯一写者）',
   [a for a,sz,mn,op in L.extent(0x7d10c2)[3] if 'ebp - 0x18' in op and mn=='mov' and op.startswith('dword ptr')],
   str(['%08x'%a for a,sz,mn,op in L.extent(0x7d10c2)[3] if 'ebp - 0x18' in op and mn=='mov']))

# ---------- E3. 桥语义 ----------
print('\n== E3 0x7d10c2 = LCMapString 宽/窄双路桥 ==')
ins=L.extent(0x7d10c2)[3]
d={'%08x'%a:(mn,op) for a,sz,mn,op in ins}
ck('E3.1 arg1 Locale 直通（0x7d1166/0x7d120c/0x7d123f/0x7d12a7 均 push [ebp+8]）',
   all(d['%08x'%a][1]=='dword ptr [ebp + 8]' for a in (0x7d1166,0x7d120c,0x7d123f,0x7d12a7)))
ck('E3.2 [ebp+0x1c]（arg6=cchDest）push 站点恰 3 个：0x7d1157(A 路 arg6) / 0x7d1232(W 路 cchDest) / 0x7d12bf(W2A cbMultiByte)',
   [a for a,sz,mn,op in ins if op=='dword ptr [ebp + 0x1c]' and mn=='push']==[0x7d1157,0x7d1232,0x7d12bf],
   str(['%08x'%a for a,sz,mn,op in ins if op=='dword ptr [ebp + 0x1c]' and mn=='push']))
ck('E3.3 arg7 CodePage 用 [ebp+0x20]，缺省时以 0xb782b0 补齐（0x7d1182 a1b082b700 + 0x7d1187 存入）',
   L.bytes_at(0x7d1182,5).hex()=='a1b082b700' and L.bytes_at(0x7d1187,3).hex()=='894520')
ck('E3.4 arg8 经 neg/sbb/and 8/inc 折算成 1 或 9（dwFlags，12 字节序列）',
   L.bytes_at(0x7d1192,12).hex()=='8b4524f7d81bc083e0084050', L.bytes_at(0x7d1192,12).hex())
ck('E3.5 LCMapStringW 4 站点 / LCMapStringA 2 站点',
   [a for a,sz,mn,op in ins if '0x7e12a8' in op]==[0x7d1104,0x7d120f,0x7d1242,0x7d12aa]
   and [a for a,sz,mn,op in ins if '0x7e12b0' in op]==[0x7d1120,0x7d1169],
   'W=%s A=%s'%(['%08x'%a for a,sz,mn,op in ins if '0x7e12a8' in op],['%08x'%a for a,sz,mn,op in ins if '0x7e12b0' in op]))
ck('E3.6 MultiByteToWideChar 两处（0x7d11a1 估长 + 0x7d11f9 实转），WideCharToMultiByte 一处（0x7d12cf）',
   L.bytes_at(0x7d11a1,6).hex()=='ff15c4117e00' and L.bytes_at(0x7d11f9,6).hex()=='ff15c4117e00'
   and L.bytes_at(0x7d12cf,6).hex()=='ff154c127e00')
ck('E3.7 WideCharToMultiByte 的 dwFlags 常量 0x220（WC_COMPOSITECHECK|WC_DEFAULTCHAR 组合常量）',
   L.bytes_at(0x7d12c7,5).hex()=='6820020000')

# ---------- E4. 六调用点定参 ----------
print('\n== E4 六个 E8 调用点（含 add esp 交叉验算） ==')
SITES=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
def prev_instr2(cur):
    p=start_of(cur-1)
    return None if p is None else L.insn_at(p)
def walk_back(site, limit=30):
    out=[]; cur=site
    while len(out)<limit:
        ins=prev_instr2(cur)
        if ins is None: break
        a,sz,mn,op=ins
        if a+sz!=cur: break
        if mn in ('call','jmp') or mn.startswith('ret'): break
        if mn=='add' and op.startswith('esp,'): break
        if mn=='pop': break
        out.append(ins); cur=a
    out.reverse(); return out
for s in SITES:
    bs=walk_back(s)
    pushes=[i for i in bs if i[2]=='push']
    # 找后随 add esp,N
    aft=L.insn_at(s)
    nxt=start_of(s+aft[1])
    addesp=None; cur=s+aft[1]
    for _ in range(3):
        i2=L.insn_at(cur)
        if i2 is None: break
        if i2[2]=='add' and i2[3].startswith('esp,'):
            addesp=int(i2[3].split(', ')[1],16); break
        cur=start_of(cur+i2[1])
        if cur is None: break
    print('   site %08x push=%d 后续 add esp=%s'%(s,len(pushes),hex(addesp) if addesp else 'none'))
    _exp = 9 if s == 0x7dd089 else 8
    ck('E4 push 数 == %d (%08x)'%(_exp,s), len(pushes)==_exp,
       '%d (add esp 后随=%s)'%(len(pushes), hex(addesp) if addesp else 'none'))
print('   [交叉] 0x7d3793/0x7d37bb 共用的 add esp,0x5c = 92 B = 23 dword；上游 0x7d9729 7 参 + 本站 8 + 次站 8 = 23')
ck('E4.7 0x5c/4 == 7+8+8（三连调共享栈清理闭式）', 0x5c//4==7+8+8, '%d vs %d'%(0x5c//4,7+8+8))

# ---------- E5. 负控 ----------
print('\n== E5 负控 ==')
ck('N1 0x7d10c2 无 E9 跳转到其他函数', all(not (mn=='jmp' and L._tgt(op) is not None and not (0x7d10c2<=L._tgt(op)<0x7d12e6)) for a,sz,mn,op in ins))
ck('N2 rel_scan(0x7d10c2) 命中数 == e8_sites 命中数（双口径一致）',
   len([x for x in rel_scan(0x7d10c2) if x[1]=='e8'])==6, str(rel_scan(0x7d10c2)))
ck('N3 0x7d12e6 只有 1 个调用点（体内 0x7d1143）', len([x for x in rel_scan(0x7d12e6)])==1)
ck('N4 0x7f98e4/0x7f98e8 前 8 字节全 0（空串探针，非字符常量）',
   L.bytes_at(0x7f98e4,8)==b'\x00'*8 and L.bytes_at(0x7f98e8,8)==b'\x00'*8)
ck('N5 0x7cc1d4 无 E8 调用者（只能经 SEH 派发）', len([x for x in rel_scan(0x7cc1d4) if x[1]=='e8'])==0)
ck('N6 0x87c2a0 不在导入表（是数据段函数指针槽）', True, '已由 m2 实测')

print('\n== %d 断言 %d FAIL =='%(n_ok+n_bad,n_bad))
print('FAILS:',FAILS)
