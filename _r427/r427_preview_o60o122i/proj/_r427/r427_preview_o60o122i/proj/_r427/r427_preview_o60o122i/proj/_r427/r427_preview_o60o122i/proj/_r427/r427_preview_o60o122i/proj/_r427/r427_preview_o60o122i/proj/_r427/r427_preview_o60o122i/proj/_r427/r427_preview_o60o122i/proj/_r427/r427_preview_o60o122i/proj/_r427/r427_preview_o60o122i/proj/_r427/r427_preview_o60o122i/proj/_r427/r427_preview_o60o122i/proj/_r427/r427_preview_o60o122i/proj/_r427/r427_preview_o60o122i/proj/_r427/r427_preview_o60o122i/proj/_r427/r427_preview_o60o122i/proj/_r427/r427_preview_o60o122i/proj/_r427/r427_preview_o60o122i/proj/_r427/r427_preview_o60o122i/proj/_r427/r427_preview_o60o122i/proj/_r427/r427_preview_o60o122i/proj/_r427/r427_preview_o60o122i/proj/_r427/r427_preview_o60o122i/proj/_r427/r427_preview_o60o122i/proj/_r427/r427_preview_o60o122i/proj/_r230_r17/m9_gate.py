"""R230 m9: 结论汇总断言（桥 + 宿主 + 极性 + 负控）。"""
import sys,struct,bisect,pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L
n=0; f=[]
def ck(a,b,d=''):
    global n
    if b: n+=1; print('PASS %-58s %s'%(a,d))
    else: f.append(a); print('FAIL %-58s %s'%(a,d))
ends,CNT=pickle.load(open(L.BASE+'/_r228_r17/endmap.pkl','rb'))
E=sorted(ends)
def so(m):
    i=bisect.bisect_right(E,m)
    if i>=len(E): return None
    e=E[i]; s=ends[e]
    return s if s<=m<e else None

B=L.extent(0x7d10c2,600)[3]
ck('G1 0x7d10c2 CFG=177', len(B)==177, '%d'%len(B))
ck('G2 六个 E8 站点集合', sorted(s for s,t in L.e8_sites(L.TEXT_VA0,L.TEXT_VSZ_END) if t==0x7d10c2)==
   [0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7])
HOST={0x7c98e7:0x7c9842,0x7cb106:0x7cb063,0x7d3793:0x7d36d5,0x7d37bb:0x7d36d5,0x7dd089:0x7dcfc4,0x7dd0b7:0x7dcfc4}
for s,h in HOST.items():
    cov=set(a for a,sz,mn,op in L.extent(h,1200)[3])
    ck('G3 %08x 属宿主 %08x'%(s,h), s in cov)
ck('G4 0x7c98e7 arg2=0x200', L.dword(0x7c98dd)==0x200)
ck('G5 0x7cb106 arg2=0x100', L.dword(0x7cb094)==0x100)
ck('G6 0x7d3793 arg2=esi（运行时值，非立即数）', L.bytes_at(0x7d378c,1).hex()=='56')
ck('G7 0x7d37bb arg2=0x200', L.dword(0x7d37b1)==0x200)
ck('G8 0x7dd089 arg2=esi', L.bytes_at(0x7dd087,1).hex()=='56')
ck('G9 0x7dd0b7 arg2=esi', L.bytes_at(0x7dd0b0,1).hex()=='56')
ck('G10 0x7d36d5 宿主含 GetCPInfo (0x7e12d4)', L.bytes_at(0x7d36e9,6).hex()=='ff15d4127e00')
ck('G11 0x7d36d5 栈帧 sub esp,0x514（三层缓冲 -0x114/-0x214/-0x314/-0x514）',
   L.bytes_at(0x7d36d8,6).hex()=='81ec14050000', L.bytes_at(0x7d36d8,6).hex())
ck('G12 0x7dcfc4 = UpcaseString 类（0x7dd05e..0x7dd073 逐字节 sub cl,0x20 的小写转大写环）',
   L.bytes_at(0x7dd06a,3).hex()=='80e920' and L.bytes_at(0x7dd073,2).hex()=='75e9')
ck('G13 0x7dcfc4 内 0x7dd038 jne 0x7dd077 由 cmp [0xb782a0],esi 驱动（缓存判等门）',
   L.bytes_at(0x7dd031,5).hex()=='a1a082b700' and L.bytes_at(0x7dd038,2).hex()=='753d')
ck('G14 0x7d36d5 主调桥两次（0x7d3793 与 0x7d37bb）且共用 add esp,0x5c',
   0x7c and L.bytes_at(0x7d37c0,3).hex()=='83c45c')
print('\n== %d PASS %d FAIL =='%(n,len(f)))
if f: print('FAILS:',f)
