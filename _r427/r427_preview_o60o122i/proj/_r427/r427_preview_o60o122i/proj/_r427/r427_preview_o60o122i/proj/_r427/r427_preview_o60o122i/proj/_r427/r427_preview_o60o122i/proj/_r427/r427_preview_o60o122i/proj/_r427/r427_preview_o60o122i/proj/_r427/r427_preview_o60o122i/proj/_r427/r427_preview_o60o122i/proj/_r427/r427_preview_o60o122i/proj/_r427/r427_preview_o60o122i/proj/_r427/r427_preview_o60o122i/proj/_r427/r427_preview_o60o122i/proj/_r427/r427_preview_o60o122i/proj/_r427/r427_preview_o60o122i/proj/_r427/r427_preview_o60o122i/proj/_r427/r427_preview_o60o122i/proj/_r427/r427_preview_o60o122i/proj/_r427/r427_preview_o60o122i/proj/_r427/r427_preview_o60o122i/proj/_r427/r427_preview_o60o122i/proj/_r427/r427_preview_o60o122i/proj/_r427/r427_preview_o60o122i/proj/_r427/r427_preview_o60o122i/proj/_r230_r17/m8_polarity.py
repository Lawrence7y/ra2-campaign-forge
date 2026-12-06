"""R230 m8: 桥语义与 R229 极性互证 —— dwMapFlags 0x100/0x200 直接落在两个折叠工人体内。"""
import sys,bisect,pickle
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
import lib_r230 as L
n=0;f=[]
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

# 宿主归属：用 CFG 从已知工人入口覆盖
W={'0x7cb063':0x7cb063,'0x7c9842':0x7c9842,'0x7caff4':0x7caff4,'0x7c97d3':0x7c97d3}
cov={}
for nm,e in W.items():
    ins=L.extent(e,900)[3]
    for a,sz,mn,op in ins: cov[a]=e
print('== 六站点宿主（CFG 覆盖口径）==')
SITES=[0x7c98e7,0x7cb106,0x7d3793,0x7d37bb,0x7dd089,0x7dd0b7]
for s in SITES:
    h=cov.get(s)
    print('   %08x -> %s'%(s,'%08x'%h if h else 'OTHER'))
ck('P1 0x7cb106 属工人 0x7cb063（tolower 工人）', cov.get(0x7cb106)==0x7cb063)
ck('P2 0x7c98e7 属工人 0x7c9842（toupper 工人）', cov.get(0x7c98e7)==0x7c9842, '%s'%cov.get(0x7c98e7))
ck('P3 0x7cb106 的 arg2(dwMapFlags)=0x100（edi 由 0x7cb093 bf00010000 置 0x100，0x7cb0ff 57 push edi）',
   L.bytes_at(0x7cb0ff,1).hex()=='57' and L.bytes_at(0x7cb093,5).hex()=='bf00010000' and L.dword(0x7cb094)==0x100,
   'imm32@0x7cb094=%08x'%L.dword(0x7cb094))
ck('P4 0x7c98e7 的 arg2(dwMapFlags) 为 0x200 LCMAP_UPPERCASE',
   L.bytes_at(0x7c98dc,5).hex()=='6800020000')
ck('P5 两站点 arg2 极性相反（0x100 vs 0x200）',
   L.dword(0x7cb094)==0x100 and L.dword(0x7c98dd)==0x200,
   'LOW=%08x UPPER=%08x'%(L.dword(0x7cb094),L.dword(0x7c98dd)))
# 两站点 dwFlags 折算：arg8 均非 0 → 9
for s,arg8 in ((0x7cb106,0x7cb0f1),(0x7c98e7,0x7c98d0)):
    b=L.bytes_at(arg8,2).hex()
    print('   %08x arg8 push@%08x bytes=%s'%(s,arg8,b))
ck('P6 两站点 arg8 分别为 esi(非零) 与 立即数 1 ⇒ dwFlags 均折算为 9',
   L.bytes_at(0x7cb0f1,1).hex()=='56' and L.bytes_at(0x7c98d0,2).hex()=='6a01',
   'args: 0x7cb0f1 push esi / 0x7c98d0 push 1')
# Bridge arg 顺序定名证据：A 路 6 参压栈序
ck('P7 A 路 6 参压栈序 = [0x1c],[0x18],[0x14],[0x10],[0xc],[8]（右到左 cdecl）',
   [L.insn_at(a)[3] for a in (0x7d1157,0x7d115a,0x7d115d,0x7d1160,0x7d1163,0x7d1166)]
   ==['dword ptr [ebp + 0x1c]','dword ptr [ebp + 0x18]','dword ptr [ebp + 0x14]','dword ptr [ebp + 0x10]','dword ptr [ebp + 0xc]','dword ptr [ebp + 8]'])
print('\n== %d 断言 %d FAIL %s =='%(n,n-len([]) and n, f) if False else '\n== %d PASS %d FAIL =='%(n,len(f)))
if f: print('FAILS:',f)
