# R287 关键判定：TabClass 主视图虚表基址到底是 0x7edfe0 还是 0x7edfb4（COL 紧邻前置律）
import pefile, struct
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return None if t is None else t[3]+(va-t[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def cstr(va):
    o=va2off(va)
    if o is None: return None
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1','replace')
T0,T1=0x401000,0x7e1000
def iscode(v): return T0<=v<T1
def colinfo(p):
    if not (0x7e1000<=p<0x811000+0x0): return None
    sig,offv,cdo,ptd,pcd=[dw(p+4*i) for i in range(5)]
    d={'col':p,'sig':sig,'offset':offv,'cdOffset':cdo,'pTD':ptd,'pCHD':pcd,'TD':cstr(ptd+8) if 0x7e1000<=ptd<0x812000+0x367be4 else None}
    if 0x7e1000<=pcd<0x811000:
        ch=[dw(pcd+4*i) for i in range(7)]
        d['CHD']=ch; d['numBase']=ch[2]
        d['CHD_sig']=ch[0]; d['CHD_attr']=ch[1]; d['pBCA']=ch[3]; d['size']=ch[4]
    return d
print('=== COL 0x805e48 (被认为属于 0x7edfac) ===')
for k,v in colinfo(0x805e48).items(): print('  ',k,hex(v) if isinstance(v,int) else v)
print('=== COL 0x805ea0 (紧跟 0x7edfac 视图虚表 1 槽之后) ===')
for k,v in colinfo(0x805ea0).items(): print('  ',k,hex(v) if isinstance(v,int) else v)
print('  => 两 COL 的 pCHD 相同?', colinfo(0x805e48)['pCHD']==colinfo(0x805ea0)['pCHD'])
print('  => 两 COL 的 pTD 相同?', colinfo(0x805e48)['pTD']==colinfo(0x805ea0)['pTD'])
print()
for cand in (0x7edfac,0x7edfb4,0x7edfe0):
    n=0
    while iscode(dw(cand+4*n)): n+=1
    print('候选基址',hex(cand),'代码槽数',n,'区间',hex(cand),hex(cand+4*n),'前一dword',hex(dw(cand-4)), '前一dword是COL?', colinfo(dw(cand-4)) is not None and colinfo(dw(cand-4)).get('TD') is not None)
print()
print('0x7edfb4 视图逐槽:')
n=0
while iscode(dw(0x7edfb4+4*n)):
    print('   slot',n,'off',hex(4*n),hex(dw(0x7edfb4+4*n)))
    n+=1
print('   slots total',n)
print('0x6d0680 在 0x7edfb4 中的槽号 =', (0x7edfdc-0x7edfb4)//4)
