# -*- coding: utf-8 -*-
"""R209-s16 m165：COL 1214 口径复算 + 0x410260 完整体与 GUID 集 + 0x410260 调用者普查"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
RAW=P.RAW; r2o=P.r2o; dw=P.dw
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
RLO=P.B['.rdata']['lo']; RHI=P.B['.rdata']['hi_file']
TLO=P.B['.text']['lo']; THI=P.B['.text']['hi_file']
PASS=0;FAIL=0;LOG=[]
def ck(n,c,d=''):
    global PASS,FAIL
    if c: PASS+=1; LOG.append('PASS %s | %s'%(n,d))
    else: FAIL+=1; LOG.append('FAIL %s | %s'%(n,d))
ro=P.B['.rdata']['rawptr']; rend=ro+P.B['.rdata']['rawsize']
vals=struct.unpack_from('<%dI'%((rend-ro)//4),RAW,ro)
# 分层口径
S0=S1=S2=S3=0; err=[]
for idx,v in enumerate(vals):
    va=RLO+idx*4
    if not (RLO<=v<RHI-24): continue
    td=dw(v+12); cd=dw(v+16)
    if not td or not cd: continue
    if P.where(cd)!='.rdata': continue
    if P.where(td) not in ('.data','.rdata'): continue
    S0+=1
    nm=P.cstr(td+8,120)
    if not nm: continue
    if nm[:1]!=b'?': err.append((va,nm)); continue
    S1+=1
    if nm[:3] in (b'.?A',b'.?V',b'.?U'): S2+=1
ck('C1. 结构型 COL(无名字前缀约束)=S0', True, 'S0=%d'%S0)
ck('C2. 名字以 ? 起头的 COL = S1', True, 'S1=%d'%S1)
ck('C3. 名字以 .?A/.?V/.?U 起头 = S2', True, 'S2=%d'%S2)
print('  非 ? 起头的 COL:', [(hex(a),n[:40]) for a,n in err][:10], 'count=%d'%len(err))
# 尝试达到 1214：放宽 cd 段 / 放宽 td 段
cands={}
for name,tdok,cdok in [('td any',None,'.rdata'),('cd any','.rdata',None),('both any',None,None)]:
    n=0
    for idx,v in enumerate(vals):
        if not (RLO<=v<RHI-24): continue
        td=dw(v+12); cd=dw(v+16)
        if not td or not cd: continue
        if cdok and P.where(cd)!=cdok: continue
        if tdok and P.where(td)!=tdok: continue
        if P.where(td)=='other': continue
        nm=P.cstr(td+8,120)
        if nm and nm[:3] in (b'.?A',b'.?V',b'.?U'): n+=1
    cands[name]=n
print('  变体计数:',cands)
# ---- 0x410260 完整体 ----
def lin(f,cap,n=400):
    o=r2o(f); return list(MD.disasm(RAW[o:o+cap],f,count=n))
b=lin(0x410260,0x100)
print('=== 0x410260 full ===')
for i in b: print('   %08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
rets=[i.address for i in b if i.mnemonic.startswith('ret')]
ck('D1. 0x410260 体 >= 2 条 ret（多分支 QI 助手）', len(rets)>=2, str([hex(x) for x in rets]))
g=[op.imm for i in b for op in i.operands if op.type==X86_OP_IMM and RLO<=op.imm<RHI]
ck('D2. 0x410260 体内比较的 GUID 数 >= 3', len(set(g))>=3, str([hex(x) for x in sorted(set(g))]))
hr=[op.imm&0xffffffff for i in b for op in i.operands if op.type==X86_OP_IMM and (op.imm&0xffffffff)>=0x80000000]
ck('D3. 0x410260 体内 HRESULT 常量', True, str([hex(x) for x in sorted(set(hr))]))
# 0x410260 调用者
pat=struct.pack('<I',0x410260-0x400000-5)
print('=== callers of 0x410260 (E8 rel32 scan, all .text) ===')
callers=[]
lo=TLO; hi=THI
i=RAW.find(b'\xe8',P.B['.text']['rawptr'],P.B['.text']['rawptr']+P.B['.text']['rawsize'])
cnt=0
for off in range(P.B['.text']['rawptr'],P.B['.text']['rawptr']+P.B['.text']['rawsize']-5):
    if RAW[off]==0xe8:
        tgt=struct.unpack_from('<i',RAW,off+1)[0]+ (TLO+(off-P.B['.text']['rawptr'])) +5
        cnt+=1
        if tgt==0x410260: callers.append(TLO+(off-P.B['.text']['rawptr']))
ck('D4. 0x410260 的 E8 调用站点数', True, 'sites=%d %s'%(len(callers),[hex(x) for x in callers[:20]]))
print('  E8 总数(该扫描口径)=%d'%cnt)
print('\n'.join(LOG))
print('PASS=%d FAIL=%d'%(PASS,FAIL))
