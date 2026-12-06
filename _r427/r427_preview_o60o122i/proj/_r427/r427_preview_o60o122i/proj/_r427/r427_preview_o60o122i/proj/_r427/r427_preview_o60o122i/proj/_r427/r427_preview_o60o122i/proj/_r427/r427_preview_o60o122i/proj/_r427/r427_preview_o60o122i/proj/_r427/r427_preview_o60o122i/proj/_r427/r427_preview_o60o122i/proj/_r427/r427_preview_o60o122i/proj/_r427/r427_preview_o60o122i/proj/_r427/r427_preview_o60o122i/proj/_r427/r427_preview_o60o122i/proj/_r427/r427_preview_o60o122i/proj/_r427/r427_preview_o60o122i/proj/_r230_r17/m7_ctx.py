"""R230 m7: 六站点宿主函数归属 + 'C' locale 记录三缓冲 + 类别表尾界。"""
import sys,struct,bisect,pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L
ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends)
def start_of(m):
    i=bisect.bisect_right(E,m)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=m<e else None

# 六站点 -> 宿主函数（用 CFG 覆盖判定 + 保守前缀扫描）
SITES=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
print('== 六站点宿主 ==')
for s in SITES:
    cands=[0x7c97d3,0x7cb063,0x7caff4,0x7d3770,0x7d3750,0x7dd077,0x7dd060,0x7d1080]
    hit=None
    for c in cands:
        ins=L.extent(c,900)[3]
        if any(a==s for a,sz,mn,op in ins): hit=c; break
    print('   site %08x 宿主(候选命中)=%s  start_of=%s'%(s, '%08x'%hit if hit else 'none', '%08x'%start_of(s)))

# 'C' 记录三缓冲：0x87c370 / 0x87c374 / 0x87c3f8 各自首 dword
print('\n== C locale 记录 ==')
for va in (0x87c370,0x87c374,0x87c378,0x87c3f8,0x87c3fc):
    d=L.dword(va)
    print('   %08x dword=%08x  bytes=%s'%(va,d,L.bytes_at(va,8).hex()))
print('   0x87c370 vs 0x87c374 差 = %d'%(0x87c374-0x87c370))
print('   0x87c3f8 vs 0x87c374 差 = %d (0x%x)'%(0x87c3f8-0x87c374,0x87c3f8-0x87c374))
print('   0x87c3f8 vs 0x87c370 差 = %d (0x%x)'%(0x87c3f8-0x87c370,0x87c3f8-0x87c370))

# 类别表尾：0x87c4c8 之后是否还有第三列
print('\n== 类别表尾 0x87c4c8 起 8 dword ==')
for i in range(8):
    va=0x87c4c8+4*i
    print('   %08x = %08x  cstr=%r'%(va,L.dword(va),L.cstr(va,20)))

# 三缓冲全站引用（imm32）
blob=L.bytes_at(L.TEXT_VA0,L.TEXT_VSZ_END-L.TEXT_VA0)
def occ(val):
    pat=val.to_bytes(4,'little'); out=[]; i=0
    while True:
        j=blob.find(pat,i)
        if j<0: break
        out.append(L.TEXT_VA0+j); i=j+1
    return out
for v in (0x87c370,0x87c374,0x87c3f8):
    o=occ(v)
    print('\n   0x%08x 全 .text imm32 出现 %d 次:'%(v,len(o)))
    for x in o[:12]:
        st=start_of(x)
        print('      %08x start=%s %s'%(x,'%08x'%st if st else 'NONE', L.fmt(L.insn_at(st)) if st else '?'))
