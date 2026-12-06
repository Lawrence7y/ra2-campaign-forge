"""R230 m2: 0x7d10c2 上下文 —— 0x7d12e6 被调、0x7f98e4/e8/f0 数据、IAT 0x7e127c、
调用者（E8 + imm32）双口径、0xb782cc 全站引用、0x7cc1d4 家族。"""
import sys, struct, bisect, pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L
import pefile

n_ok=n_bad=0; FAILS=[]
def ck(name,cond,detail=''):
    global n_ok,n_bad
    if cond: n_ok+=1; print('PASS %-56s %s'%(name,detail))
    else: n_bad+=1; FAILS.append(name); print('FAIL %-56s %s'%(name,detail))

pe = pefile.PE(L.PE_PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
iat={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in e.imports:
        iat[imp.address]=(e.dll.decode(), imp.name.decode() if imp.name else '#%d'%imp.ordinal)
print('IAT 0x7e127c ->',iat.get(0x7e127c))
print('IAT 0x87c2a0 非 IAT（数据段函数指针）')
for s in (0x7e127c,):
    ck('J1 IAT %08x 名字'%s, iat.get(s) is not None, str(iat.get(s)))

# --- .data 常量 ---
for va in (0x7f98e4,0x7f98e8,0x7f98f0,0x7f98f4,0x7f98f8,0x7f98fc):
    print('DATA %08x bytes=%s cstr=%r' % (va, L.bytes_at(va,8).hex(), L.cstr(va,32)))
sn = L.cstr(0x7f98e8,16); sa = L.cstr(0x7f98e4,16)
ck('K1 0x7f98e8 是单字符探针串(非空且 <=4 字节)', sn is not None and 1<=len(sn)<=4, repr(sn))
ck('K2 0x7f98e4 单字符探针串', sa is not None and 1<=len(sa)<=4, repr(sa))

# --- 0x7f98f0 : SEH scope 表 (3 dwords: prev, handler, scopetable ptr) ---
b = L.bytes_at(0x7f98f0,12)
print('scope 0x7f98f0:', b.hex(), [hex(x) for x in struct.unpack('<3I',b)])
ck('K3 0x7f98f0 三 dword = (-1, 0x7cc1d4, 0x7f98f0+? 或 0)',
   struct.unpack('<3I',b)[0]==0xffffffff and struct.unpack('<3I',b)[1]==0x7cc1d4,
   str([hex(x) for x in struct.unpack('<3I',b)]))

# --- 0x7d12e6 ---
e2=L.extent(0x7d12e6,400)
print('\n== 0x7d12e6 CFG %d =='%e2[2])
for i in e2[3]: print('   '+L.fmt(i))

# --- 调用者: E8 口径 + imm32 口径 ---
ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends); STARTS=set(ends.values())
def start_of(mid):
    i=bisect.bisect_right(E,mid)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=mid<e else None

def e8_callers(tgt):
    out=[]
    for site,t in L.e8_sites(L.TEXT_VA0,L.TEXT_VS_END if hasattr(L,'TEXT_VS_END') else L.TEXT_VSZ_END):
        if t==tgt:
            st=start_of(site)
            out.append((site,st))
    return out

for tgt in (0x7d10c2,0x7d12e6,0x7cc1d4,0x7ca650,0x7cd917):
    c=e8_callers(tgt)
    good=[x for x in c if x[1]==x[0]]
    print('\nE8 -> %08x : %d 站点, 指令边界命中 %d'%(tgt,len(c),len(good)))
    for site,st in good: print('   site %08x start %08x %s'%(site,st,'OK' if st==site else 'MISALIGN'))
    ck('L%d E8 -> %08x 全部落在指令边界'%((len(FAILS)+1)%10,tgt), len(good)==len(c), '%d/%d'%(len(good),len(c)))

# imm32 口径（全 .text 4 字节出现）
def imm_occ(val):
    blob=L.bytes_at(L.TEXT_VA0, L.TEXT_VSZ_END-L.TEXT_VA0)
    pat=val.to_bytes(4,'little'); out=[]; i=0
    while True:
        j=blob.find(pat,i)
        if j<0: break
        out.append(L.TEXT_VA0+j); i=j+1
    return out
for val in (0x7d10c2,0x7d12e6):
    occ=imm_occ(val)
    print('\nimm32 %08x 出现 %d 次:'%(val,len(occ)))
    for o in occ: print('   %08x start=%s'%(o, '%08x'%start_of(o) if start_of(o) else 'NONE'))

# --- 0xb782cc 全站（状态机三态槽） ---
def refs(val,lo=L.DATA_VA0,hi=L.DATA_VSZ_END):
    occ=imm_occ_range(val,lo,hi) if False else None
def imm_occ2(val,lo,hi):
    blob=L.bytes_at(lo,hi-lo); pat=val.to_bytes(4,'little'); out=[]; i=0
    while True:
        j=blob.find(pat,i)
        if j<0: break
        out.append(lo+j); i=j+1
    return out
occ=imm_occ2(0xb782cc,L.TEXT_VA0,L.TEXT_VSZ_END)
print('\n0xb782cc imm32 全 .text 出现 %d 次:'%len(occ))
for o in occ:
    st=start_of(o)
    ins=L.insn_at(st) if st else None
    print('   %08x start=%s  %s'%(o,'%08x'%st if st else 'NONE', L.fmt(ins) if ins else '?'))
