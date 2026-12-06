"""R230 m10: 桥的 arg7(CodePage) 数据流 —— 0xb782b0 缺省补齐 + 0x7d36d5 双层代码页槽。"""
import sys,bisect,pickle; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r230_r17')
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
blob=L.bytes_at(L.TEXT_VA0,L.TEXT_VSZ_END-L.TEXT_VA0)
def occ(val):
    pat=val.to_bytes(4,'little'); out=[]; i=0
    while True:
        j=blob.find(pat,i)
        if j<0: break
        out.append(L.TEXT_VA0+j); i=j+1
    return out
for v,nm in ((0xb782b0,'0xb782b0 CodePage 缓槽'),(0xb78840,'0xb78840'),(0xb78a64,'0xb78a64')):
    o=occ(v)
    print('\n%s imm32 共 %d 次'%(nm,len(o)))
    for x in o:
        st=so(x); ins=L.insn_at(st) if st else None
        wr = ins and ins[2]=='mov' and ins[3].startswith('dword ptr [0x') and not ins[3].startswith('dword ptr [0x%x]'%0)
        print('   %08x start=%s %s'%(x,'%08x'%st if st else 'NONE', L.fmt(ins) if ins else '?'))
# 桥内 arg7 缺省补齐：0x7d1182/0x7d1187
ck('Q1 桥内 0xb782b0 仅 1 处读（0x7d1182）+ 1 处写回 [ebp+0x20]',
   [a for a,sz,mn,op in L.extent(0x7d10c2)[3] if '0xb782b0' in op]==[0x7d1182])
ck('Q2 桥 arg7 缺省 = [0xb782b0]（LC_CTYPE 代码页）', L.bytes_at(0x7d1182,5).hex()=='a1b082b700')
ck('Q3 0x7d36d5 用 GetCPInfo 的产物作 Locale/CP 实参：[ebp-0x14] 结构',
   L.bytes_at(0x7d36de,3).hex()=='8d45ec')
print('\n== %d PASS %d FAIL =='%(n,len(f)))
if f: print('FAILS:',f)
