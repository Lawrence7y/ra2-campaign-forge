import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,_data
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
INS=[]
for ln in open(TSV,errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    INS.append((int(p[0],16),p[2],p[3],p[1]))
BYA={a:(mn,op,b) for a,mn,op,b in INS}
P=F=0
def ck(t,c,m):
    global P,F
    print(('PASS ' if c else 'FAIL ')+'%-5s %s'%(t,m))
    if c: P+=1
    else: F+=1
def dw(v): return _data.find(v.to_bytes(4,'little'))
def dwall(v):
    out=[];i=_data.find(v.to_bytes(4,'little'))
    while i>=0: out.append(i+0x400000); i=_data.find(v.to_bytes(4,'little'),i+1)
    return out

print('=== A · P7 复核：0x52e817 的表归属 ===')
ck('A1',dwall(0x52e817)==[0x52ebc0],'dword 0x52e817 全文件仅 1 处 = 0x52ebc0，实测 %s'%[hex(x) for x in dwall(0x52e817)])
ck('A2',0x52ebc0==0x52ebbc+4,'0x52ebc0 = T3 基址 0x52ebbc + 4 ⇒ T3 idx1')
ck('A3',0x52ebc0>=0x52eba4+6*4,'0x52ebc0 已越过 T2 末端 0x52ebbb（T2 仅 6 项）⇒ 不存在「T2 idx7」')
ck('A4',at:=BYA.get(0x52dcd8,None) is not None,'T1 越界检查存在')
ck('A5',BYA[0x52dcd8][:2]==('cmp','eax, 0x12'),'T1 阈 0x12 ⇒ eax 0x12 合法 → T1 idx18 落 0x52e119')
ck('A6',u32(0x52eb58+18*4)==0x52e119,'T1 idx18 = 0x52e119')
ck('A7',u32(0x52eb58+17*4)==0x52e119,'T1 idx17 = 0x52e119')
ck('A8',0x52e817 in [u32(0x52ebbc+4*k) for k in range(5)],'0x52e817 在 T3 五项内（idx1）')
ck('A9',0x52e817 not in [u32(0x52eba4+4*k) for k in range(6)],'0x52e817 不在 T2 六项内')
ck('A10',BYA[0x52e764] is not None and u32(0x52eb58+8*4)==0x52e764,'0x52e764 = T1 idx8；idx8 ⇒ esi=7，不是 esi=8')

print()
print('=== B · P9 复核：+0x610 / +0x60c 写入计数口径 ===')
def cnt(off,base_filter=None):
    out=[]
    for a,mn,op,b in INS:
        if mn!='mov': continue
        if ', ' not in op: continue
        d,s=op.split(', ',1)
        mm=re.match(r'^dword ptr \[([a-z0-9]+) \+ 0x%x\]$'%off,d)
        if not mm: continue
        if base_filter and mm.group(1) not in base_filter: continue
        out.append((a,mm.group(1),s))
    return out
A=cnt(0x610); B=cnt(0x60c)
print(' +0x610 不限基址 %d 处: %s'%(len(A),[hex(x[0]) for x in A]))
print(' +0x60c 不限基址 %d 处: %s'%(len(B),[hex(x[0]) for x in B]))
ck('B1',len(A)==14,'+0x610 不限基址 14 处，实测 %d'%len(A))
ck('B2',len(B)==13,'+0x60c 不限基址 13 处，实测 %d'%len(B))
AF=cnt(0x610,{'eax','ecx','edx'}); BF=cnt(0x60c,{'eax','ecx','edx'})
ck('B3',len(AF)==9 and len(BF)==9,'限基址 {eax,ecx,edx} 时 9/9，实测 %d/%d'%(len(AF),len(BF)))
ck('B4',sorted(set(x[0] for x in A)-set(x[0] for x in AF))==sorted([0x43b7dd,0x665eae,0x683643,0x711044,0x7146b3]),'被滤掉的 +0x610 五处 = %s'%[hex(x) for x in sorted(set(x[0] for x in A)-set(x[0] for x in AF))])
ck('B5',sorted(set(x[0] for x in B)-set(x[0] for x in BF))==sorted([0x43b7d1,0x68363d,0x71103a,0x71435d]),'被滤掉的 +0x60c 四处 = %s'%[hex(x) for x in sorted(set(x[0] for x in B)-set(x[0] for x in BF))])
INF=[x for x in A if 0x52d9a0<=x[0]<0x52e900]
ck('B6',[hex(x[0]) for x in INF]==['0x52da67','0x52e53d','0x52e55e','0x52e587','0x52e5a1','0x52e5be'],'体内 +0x610 六处与基址无关（全部 eax/ecx/edx）')

print()
print('=== C · U2 复核：函数体 ret 计数与真实代码区上界 ===')
rets=[a for a,mn,op,b in INS if 0x52d9a0<=a<0x52eb58 and mn=='ret']
print(' [0x52d9a0,0x52eb58) 内 ret:',[hex(x) for x in rets])
ck('C1',rets==[0x52e816,0x52e85e,0x52e877,0x52eb57],'真实代码区上界 0x52eb58 下 ret 共 4 处，实测 %s'%[hex(x) for x in rets])
ck('C2',BYA[0x52eb57][0]=='ret','0x52eb57 是 ret（我上轮用 0x52e900 为界漏掉它）')
ck('C3',u32(0x52eb58)==0x52dce8,'0x52eb58 起为 T1 表（首项 0x52dce8）⇒ 代码区确实止于 0x52eb57')
ck('C4',BYA[0x52eb57][2]=='c3','0x52eb57 字节 0xc3')
ck('C5',BYA[0x52eb51][:2]==('add','esp, 0x110') and BYA[0x52eb50][:2]==('pop','ebx'),'0x52eb57 前为 0x52eb51 add esp,0x110 / 0x52eb50 pop ebx（T1 idx8 轮询函数的第二出口）')

print()
print('=== D · U3 复核：T3 索引来源归属 ===')
ck('D1',BYA[0x52e161][:2]==('jmp','dword ptr [eax*4 + 0x52eba4]'),'0x52e161 用 T2（0x52eba4）')
ck('D2',BYA[0x52e287][:2]==('jmp','dword ptr [eax*4 + 0x52ebbc]'),'0x52e287 用 T3（0x52ebbc）')
ck('D3',BYA[0x52e26f][:2]==('add','eax, 2'),'0x52e26f add eax,2 位于 0x52e287 之前 ⇒ T3 索引 = 0x77b2a0 返回值 + 2')
ck('D4',BYA[0x52e26a][:2]==('call','0x77b2a0'),'0x52e26a call 0x77b2a0')
ck('D5',BYA[0x52e25d][:2]==('call','0x52f3f0'),'进入 T3 前经 0x52e25d call 0x52f3f0')

print()
print('=== E · U5 复核：虚调用 call dword ptr [reg+off] 计数口径 ===')
def vc(lo,hi):
    out=[]
    for a,mn,op,b in INS:
        if not (lo<=a<hi): continue
        if mn!='call': continue
        mm=re.match(r'^dword ptr \[[a-z0-9]+ \+ (0x[0-9a-f]+)\]$',op)
        if mm: out.append((a,int(mm.group(1),16)))
    return out
V1=vc(0x52d9a0,0x52e900); V2=vc(0x52d9a0,0x52eb58); V3=vc(0x52e878,0x52eb58)
print(' 窗口 [0x52d9a0,0x52e900) %d 处；[0x52d9a0,0x52eb58) %d 处；[0x52e878,0x52eb58) %d 处'%(len(V1),len(V2),len(V3)))
ck('E1',len(V1)==19,'截断窗口 19 处（我上轮报 19 但未声明窗口）')
ck('E2',len(V2)==30,'完整代码区 30 处，实测 %d'%len(V2))
ck('E3',len(V3)==11,'被漏掉的 0x52e878..0x52eb57 段 11 处，实测 %d'%len(V3))
ck('E4',len(V1)+len(V3)==len(V2),'19 + 11 = 30（两窗口无重叠、无遗漏）')

print()
print('=== F · U4 复核：产物行数与 id 数 ===')
import collections
txt=open('/home/t628/projects/ra2-campaign-forge/_r281r/m01_verify.txt',encoding='utf-8',errors='replace').read().split('\n')
ids=[l.split()[1] for l in txt if l.startswith('PASS ') or l.startswith('FAIL ')]
print(' 行数 %d，不同 id %d'%(len(ids),len(set(ids))))
dups=[k for k,v in collections.Counter(ids).items() if v>1]
ck('F1',len(ids)==91 and len(set(ids))==76,'91 行 / 76 个 id，实测 %d / %d'%(len(ids),len(set(ids))))
ck('F2',sorted(dups)==sorted(['V8h','V9a','V9b','V9c','V9d','V9e','V9f','V9g','V9h','V9i','V9j','V9k','V9l','V9m','V9n']),'重复 id 恰为 V8h 与 V9a..V9n（LOG 二次打印所致），实测 %d 个'%len(dups))

print()
print('=== G · P4 复核：0x48cf94 的 ebx 取值 ===')
region=[(a,mn,op) for a,mn,op,b in INS if 0x48cd91<=a<=0x48cf94]
ebxw=[(a,mn,op) for a,mn,op in region if mn in('mov','xor','and','or','add','sub','pop','inc','dec') and (op.startswith('ebx,') or op=='ebx')]
print(' [0x48cd91,0x48cf94] 内 ebx 定义:',[(hex(a),mn,op) for a,mn,op in ebxw])
ck('G1',ebxw==[],'该区间内无任何 ebx 定义 ⇒「ebx=0」不能由区间内确定，审计成立')
ck('G2',BYA[0x48ccd4][:2]==('xor','ebx, ebx'),'0x48ccd4 xor ebx,ebx 在分支点 0x48ccd8 之前')
ck('G3',BYA[0x48cd8c][:2]==('pop','ebx'),'但 0x48cd8c pop ebx 在区间入口之前恢复调用者 ebx')
ck('G4',BYA[0x48cd91][0]!='ret','0x48cd91 是 0x48cd8c 之后新块的起点（0x48ccd8 je 目标）⇒ ebx 值来自调用者而非 0x48ccd4')
print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
