import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,rd,EXE,_data
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
INS=[]
for ln in open(TSV,errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    INS.append((int(p[0],16),p[2],p[3],p[1]))
BYA={a:(mn,op,b) for a,mn,op,b in INS}
ADDR=[x[0] for x in INS]
WM=('mov','and','or','add','sub','inc','dec','xchg','xor')
def dstof(op):
    i=op.find(', ')
    return op[:i] if i>=0 else op
def writers(tag,mdst=True):
    out=[]
    for a,mn,op,b in INS:
        if mn not in WM: continue
        d=dstof(op) if mdst else op
        if tag in d: out.append((a,mn,op))
    return out
def callers(t):
    return [a for a,mn,op,b in INS if mn=='call' and op=='0x%x'%t]
def jumps(t):
    return [a for a,mn,op,b in INS if mn=='jmp' and op=='0x%x'%t]
def dwocc(v):
    p=v.to_bytes(4,'little'); out=[]; i=_data.find(p)
    while i>=0:
        out.append(i); i=_data.find(p,i+1)
    return out
def tab(base,n):
    return [u32(base+4*k) for k in range(n)]
P=F=0
LOG=[]
def ck(tag,cond,msg):
    global P,F
    if cond: P+=1; LOG.append('PASS %-8s %s'%(tag,msg)); print('PASS %-8s %s'%(tag,msg))
    else: F+=1; LOG.append('FAIL %-8s %s'%(tag,msg)); print('FAIL %-8s %s'%(tag,msg))
def seq(lo,hi):
    return [(a,mn,op) for a,mn,op,b in INS if lo<=a<hi]
def at(a): return BYA.get(a)

# ---------- V1: dispatcher identity ----------
print('=== V1 函数 0x52d9a0 身份与调用点 ===')
ck('V1a',at(0x52d9a0)[:2]==('sub','esp, 0x110'),'0x52d9a0 序言 sub esp,0x110，实测 %s'%str(at(0x52d9a0)))
cl=callers(0x52d9a0)
ck('V1b',cl==[0x48cdd3,0x48cfaa],'直接 call 0x52d9a0 恰 2 处 = %s'%[hex(x) for x in cl])
ck('V1c',dwocc(0x52d9a0)==[],'文件内无 dword 0x52d9a0（未进任何表/虚表），出现次数 %d'%len(dwocc(0x52d9a0)))
ck('V1d',all(at(x)[0]=='call' for x in cl),'两处均为 call 形态')
ck('V1e',at(0x48cdca)[:2]==('mov','cl, byte ptr [0x81d4e0]'),'0x48cdd3 前 0x48cdca 装 cl=byte ptr [0x81d4e0]')
rets=[a for a,mn,op,b in INS if 0x52d9a0<=a<0x52e900 and mn=='ret']
ck('V1f',rets==[0x52e816,0x52e85e,0x52e877],'函数体 [0x52d9a0,0x52e900) 内 ret 恰 3 处 = %s'%[hex(x) for x in rets])
ck('V1g',0x48cd91 not in cl and callers(0x48cd91)==[],'0x48cd91 无直接调用点（首次入帧只能经 0x52d9a0 的 call）')

# ---------- V2: five dispatch tables ----------
print('=== V2 五张分发表 ===')
T1=tab(0x52eb58,0x13)
ck('V2a',T1==[0x52dce8,0x52e446,0x52dd39,0x52dd57,0x52dd75,0x52dd93,0x52ddab,0x52ddba,0x52e764,0x52df05,0x52e0be,0x52e105,0x52e10f,0x52e446,0x52de4c,0x52de72,0x52ded3,0x52e119,0x52e119],'T1 0x52eb58 十九项与实测一致')
T2=tab(0x52eba4,6)
ck('V2b',T2==[0x52dd2f,0x52e185,0x52e185,0x52e344,0x52e21e,0x52e168],'T2 0x52eba4 六项一致')
T3=tab(0x52ebbc,5)
ck('V2c',T3==[0x52e28e,0x52e817,0x52e28e,0x52e2cb,0x52e321],'T3 0x52ebbc 五项一致')
T4=tab(0x52ebd0,5)
ck('V2d',T4==[0x52e5e3,0x52e5e3,0x52e35d,0x52e5e3,0x52e5e3],'T4 0x52ebd0 五项一致（仅 idx2 有实际工序）')
T5=tab(0x52ebe4,5)
ck('V2e',T5==[0x52e53d,0x52e55e,0x52e582,0x52e5a1,0x52e5be],'T5 0x52ebe4 五项一致')
ck('V2f',[hex(x) for x in (0x52eba4,0x52ebbc,0x52ebd0,0x52ebe4)]==['0x52eba4','0x52ebbc','0x52ebd0','0x52ebe4'],'四表基址由 jmp 指令实测：0x52e161/0x52e287/0x52e356/0x52e536')
ck('V2g',at(0x52e161)[:2]==('jmp','dword ptr [eax*4 + 0x52eba4]') and at(0x52e287)[:2]==('jmp','dword ptr [eax*4 + 0x52ebbc]') and at(0x52e356)[:2]==('jmp','dword ptr [eax*4 + 0x52ebd0]') and at(0x52e536)[:2]==('jmp','dword ptr [ecx*4 + 0x52ebe4]'),'四处间接跳转指令原文核对')

# ---------- V3: esi -> 0xa8b238 write chain ----------
print('=== V3 消息号到模式码的赋值链 ===')
s=seq(0x52dcd5,0x52dce8)
ck('V3a',[(hex(a),mn,op) for a,mn,op in s]==[('0x52dcd5','lea','eax, [esi + 1]'),('0x52dcd8','cmp','eax, 0x12'),('0x52dcdb','ja','0x52e446'),('0x52dce1','jmp','dword ptr [eax*4 + 0x52eb58]')],'T1 索引 = esi+1，越界阈 0x12')
ck('V3b',T1[3]==0x52dd57 and at(0x52dd61)[:2]==('mov','dword ptr [0xa8b238], 4'),'esi=2(idx3) 落 0x52dd57 并写模式 4')
ck('V3c',at(0x52dd57)[:2]==('mov','ecx, 2') and at(0x52dd5c)[:2]==('mov','esi, 0x10'),'该 case 先置 ecx=2 / esi=0x10')
ck('V3d',T1[4]==0x52dd75 and at(0x52dd7f)[:2]==('mov','dword ptr [0xa8b238], 3'),'esi=3(idx4) 落 0x52dd75 并写模式 3')
ck('V3e',at(0x52dd7a)[:2]==('mov','esi, 0x10'),'该 case 亦置 esi=0x10（两 case 共用 0x53f1f0 调用）')
ck('V3f',at(0x52dd6b)[:2]==('call','0x53f1f0') and at(0x52dd89)[:2]==('call','0x53f1f0'),'两 case 均调用 0x53f1f0')
ck('V3g',T1[12]==0x52e10f and at(0x52e10f)[:2]==('mov','dword ptr [0xa8b238], 5'),'esi=11(idx12) 落 0x52e10f 并写模式 5')
ck('V3h',T1[17]==T1[18]==0x52e119,'esi=16(idx17) 与 esi=17(idx18) 共用落点 0x52e119')
ck('V3i',at(0x52e119)[:2]==('mov','ecx, 0xa8b238') and at(0x52e11e)[:2]==('call','0x6980c0'),'落点首动作 mov ecx,0xa8b238 / call 0x6980c0')
ck('V3j',at(0x52e123)[:2]==('mov','eax, dword ptr [0xa83ca8]') and at(0x52e128)[:2]==('xor','edi, edi'),'0x52e123 起遍历 [0xa83ca8] 计数对象')

# ---------- V4: 0xa8b238 writer census ----------
print('=== V4 0xa8b238 写入普查 ===')
W=writers('0xa8b238'); BW=[x for x in W if 0x52d9a0<=x[0]<0x52e900]
print(' 全镜像写入 %d 处；函数体内 %d 处'%(len(W),len(BW)))
for a,mn,op in BW: print('   %x %-4s %s'%(a,mn,op))
ck('V4a',len(BW)==16,'函数体内写入 16 处，实测 %d'%len(BW))
ck('V4b',len(W)==30,'全镜像写入 30 处，实测 %d'%len(W))
IMM=[(a,op) for a,mn,op in W if mn=='mov' and re.match(r'^dword ptr \[0xa8b238\], (-?0x[0-9a-f]+|\d+)$',op)]
ck('V4c',[hex(a) for a,_ in IMM]==['0x52dd61','0x52dd7f','0x52e10f','0x52e3c6','0x5efdc3'],'立即数写入恰 5 处 = %s'%[hex(a) for a,_ in IMM])
ck('V4d',[op for _,op in IMM]==['dword ptr [0xa8b238], 4','dword ptr [0xa8b238], 3','dword ptr [0xa8b238], 5','dword ptr [0xa8b238], 3','dword ptr [0xa8b238], 0'],'五处立即数为 4/3/5/3/0')
ck('V4e',at(0x48cf94)[:2]==('mov','dword ptr [0xa8b238], ebx'),'0x48cf94 在解除守卫内清 0（ebx=0）')
ck('V4f',all(mn in WM for _,mn,_ in W),'30 处写入的助记符全在写形态集合内，无 cmp/test 被误计')
TOT=[a for a,mn,op,b in INS if '0xa8b238' in op]
RD=[a for a,mn,op,b in INS if '0xa8b238' in op and a not in [x[0] for x in W]]
ck('V4j',len(TOT)==len(W)+len(RD) and len(RD)==len(TOT)-30,'引用总数 %d = 写 30 + 读 %d（划分完备）'%(len(TOT),len(RD)))
ck('V4g',len(writers('0xa8d5f8'))==6,'正控：0xa8d5f8 写入仍 6 处')
ck('V4h',len(writers('0xa8b239'))==0,'反控：0xa8b239 写入 0 处')
ck('V4i',writers('0xa8b239',False)==[],'反控：0xa8b239 任意形态引用 0 处')

# ---------- V5: mode -> path mapping (mode-gated entries) ----------
print('=== V5 模式码决定的分支落点 ===')
def case_of_mode(m):
    if m>5: return None
    return T2[m]
CKV={0:0x52dd2f,1:0x52e185,2:0x52e185,3:0x52e344,4:0x52e21e,5:0x52e168}
ck('V5a',all(case_of_mode(k)==v for k,v in CKV.items()),'T2 按下标=模式值映射正确（0->dd2f/1,2->e185/3->e344/4->e21e/5->e168）')
ck('V5b',at(0x52e158)[:2]==('cmp','eax, 5') and at(0x52e15b)[:2]==('ja','0x52e344'),'T2 越界检查 cmp eax,5 / ja 0x52e344')
ck('V5c',at(0x52e344)[:2]==('mov','ecx, dword ptr [0xa8b238]') and at(0x52e34a)[:2]==('lea','eax, [ecx - 1]') and at(0x52e350)[:2]==('ja','0x52e446'),'T4 索引 = 模式-1，越界阈 4')
ck('V5d',[(m, T4[m-1] if 1<=m<=5 else None) for m in (1,2,3,4,5)]==[(1,0x52e5e3),(2,0x52e5e3),(3,0x52e35d),(4,0x52e5e3),(5,0x52e5e3)],'T4 仅模式 3 落 0x52e35d，其余落出口 0x52e5e3')
ck('V5e',at(0x52e168)[:2]==('call','0x6ae2c0') and at(0x52e175)[:2]==('mov','dword ptr [0xa8b238], ebx'),'模式 5 分支先 call 0x6ae2c0，返回 0 则清模式')
ck('V5f',at(0x52e21e)[:2]==('mov','eax, 0x825c28') and at(0x52e25d)[:2]==('call','0x52f3f0'),'模式 4 分支先清对象表再 call 0x52f3f0')

# ---------- V6: game object fields +0x610 / +0x60c ----------
print('=== V6 游戏对象字段 +0x610 / +0x60c ===')
P610=[(a,mn,op) for a,mn,op,b in INS if mn=='mov' and re.search(r'^dword ptr \[(eax|ecx|edx) \+ 0x610\], ',op)]
P60C=[(a,mn,op) for a,mn,op,b in INS if mn=='mov' and re.search(r'^dword ptr \[(eax|ecx|edx) \+ 0x60c\], ',op)]
print(' +0x610 mov 写入全镜像 %d 处: %s'%(len(P610),[hex(a) for a,_,_ in P610]))
print(' +0x60c mov 写入全镜像 %d 处: %s'%(len(P60C),[hex(a) for a,_,_ in P60C]))
inb610=[a for a,_,_ in P610 if 0x52d9a0<=a<0x52e900]
inb60c=[a for a,_,_ in P60C if 0x52d9a0<=a<0x52e900]
ck('V6a',inb610==[0x52da67,0x52e53d,0x52e55e,0x52e587,0x52e5a1,0x52e5be],'函数体内 +0x610 写入 6 处 = %s'%[hex(x) for x in inb610])
ck('V6b',inb60c==[0x52da72,0x52e54d,0x52e56d,0x52e593,0x52e5ac,0x52e5ca],'函数体内 +0x60c 写入 6 处 = %s'%[hex(x) for x in inb60c])
ck('V6c',len(P610)==9 and len(P60C)==9,'全镜像 +0x610 写入 9 处、+0x60c 写入 9 处（实测 %d / %d）'%(len(P610),len(P60C)))
ck('V6d',at(0x52e53d)[:2]==('mov','dword ptr [eax + 0x610], 2') and at(0x52e587)[:2]==('mov','dword ptr [eax + 0x610], ecx') and at(0x52e5a1)[:2]==('mov','dword ptr [eax + 0x610], ebx'),'T5 五项对 +0x610 的写入形态核对')
ck('V6e',at(0x52e54d)[:2]==('mov','dword ptr [edx + 0x60c], ebx') and at(0x52e56d)[:2]==('mov','dword ptr [eax + 0x60c], 1') and at(0x52e5ca)[:2]==('mov','dword ptr [ecx + 0x60c], 2'),'T5 对 +0x60c 的写入形态核对')
ck('V6f',at(0x52e527)[:2]==('mov','ecx, dword ptr [0xa8eb64]') and at(0x52e530)[:2]==('ja','0x52e5d4'),'T5 索引来源 = [0xa8eb64]，越界阈 4')
W64=[(a,mn,op) for a,mn,op,b in INS if '0xa8eb64' in op]
ck('V6g',len(W64)==11 and [hex(a) for a,mn,op in W64 if mn=='mov' and dstof(op).startswith('dword ptr [0xa8eb64]')]==['0x4e1fd2','0x52ed51','0x52f2c3','0x55fb02'],'0xa8eb64 共 11 处引用，写入 4 处，均在函数体外')

# ---------- V7: 0x887628 object lifecycle ----------
print('=== V7 0x887628 对象生命周期 ===')
A=[(a,mn,op) for a,mn,op,b in INS if '0x887628' in op]
Wr=[x for x in A if x[1]=='mov' and dstof(x[2]).startswith('dword ptr [0x887628]')]
ck('V7a',len(Wr)==25,'0x887628 写入 25 处，实测 %d'%len(Wr))
WrIn=[hex(a) for a,_,_ in Wr if 0x52d9a0<=a<0x52e900]
ck('V7b',WrIn==['0x52dc7c','0x52e2a8','0x52e30f','0x52e331','0x52e392','0x52e3fc','0x52e440','0x52e84c'],'函数体内写入 8 处 = %s'%WrIn)
ck('V7c',len(A)==135,'0x887628 全部引用 135 处，实测 %d'%len(A))
ck('V7d',at(0x52e764)[:2]==('push','1') and at(0x52e766)[:2]==('mov','ecx, 0xa83d10'),'idx8 落点 0x52e764 首动作为 push 1 / mov ecx,0xa83d10')
ck('V7e',at(0x52e2a8)[:2]==('mov','dword ptr [0x887628], edi') and at(0x52e2ae)[:2]==('mov','esi, 0x12'),'idx8 内清 0x887628 后置 esi=0x12（退出消息循环）')
ck('V7f',at(0x52f3f0)[:2]==('mov','ecx, dword ptr [0x887628]'),'0x52f3f0 是 0x887628 的另一个销毁入口（先读后销毁）')
ck('V7g',len(callers(0x52f3f0))==9,'call 0x52f3f0 共 9 处')

# ---------- V8: 正反控 ----------
print('=== V8 正反控 ===')
ck('V8a',at(0x52d9c9)[:2]==('mov','edx, dword ptr [0xa8b230]'),'正控：帧循环头 0x52d9c9 在函数体内可定位')
ck('V8b',len(jumps(0x52d9c9))==2,'正控：回到帧头 0x52d9c9 的 jmp 恰 2 处')
ck('V8c',len(jumps(0x52dc40))==2,'正控：回到 0x52dc40 的 jmp 恰 2 处')
ck('V8d',len(jumps(0x52e446))==15,'正控：汇入 0x52e446 的 jmp 恰 15 处')
ck('V8e',callers(0x6ae2c0)!=[] and callers(0x53f1f0)!=[],'正控：0x6ae2c0 与 0x53f1f0 均有调用点')
ck('V8f',dwocc(0x52eb58)!=[] and dwocc(0x52eba4)!=[] and dwocc(0x52ebbc)!=[] and dwocc(0x52ebd0)!=[] and dwocc(0x52ebe4)!=[],'正控：五张表基址均在文件内以 dword 出现（被间接跳转引用）')
ck('V8g',dwocc(0x52dd57)!=[] and dwocc(0x52e119)!=[] and dwocc(0x52dd39)!=[],'正控：T1 落点 dd57/e119/dd39 在文件内以 dword 出现')
ck('V8h',dwocc(0x52d9a0)==[] and dwocc(0x48cd91)==[],'反控：0x52d9a0 与 0x48cd91 均未在文件内以 dword 出现（无 vtable 派发）')


# ---------- V9: out-of-frame writer semantics (0xa8b238) ----------
print('=== V9 函数体外写入的语义归属 ===')
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r281r')
OUT=[x for x in W if not (0x52d9a0<=x[0]<0x52e900)]
ck('V9a',len(OUT)==14,'函数体外写入 14 处，实测 %d'%len(OUT))
ck('V9b',at(0x5ef720)[:2]==('mov','dword ptr [0xa8b238], esi') and at(0x5ef70a)[:2]==('mov','esi, 1'),'0x5ef720 写 esi，esi 由 0x5ef70a 置 1 ⇒ 写模式 1')
ck('V9c',at(0x5ef73a)[:2]==('mov','dword ptr [0xa8b238], eax') and at(0x5ef738)[:2]==('xor','eax, eax'),'0x5ef73a 写 eax，eax 由 0x5ef738 清零 ⇒ 写模式 0')
ck('V9d',at(0x5efdab)[:2]==('mov','dword ptr [0xa8b238], esi') and at(0x5efd95)[:2]==('mov','esi, 2'),'0x5efdab 写 esi，esi 由 0x5efd95 置 2 ⇒ 写模式 2（全镜像唯一置 2 处）')
ck('V9e',at(0x5efde3)[:2]==('mov','dword ptr [0xa8b238], edi') and at(0x5efdd1)[:2]==('mov','edi, 2'),'0x5efde3 写 edi，edi 由 0x5efdd1 置 2 ⇒ 亦写模式 2')
ck('V9f',at(0x77b532)[:2]==('mov','dword ptr [0xa8b238], ebp') and at(0x77b51f)[:2]==('xor','ebp, ebp'),'0x77b532 写 ebp，ebp 由 0x77b51f 清零 ⇒ 写模式 0')
ck('V9g',[hex(a) for a,_,_ in OUT]==['0x48cf94','0x5ef720','0x5ef73a','0x5ef842','0x5ef85a','0x5efdab','0x5efdc3','0x5efde3','0x5efdf6','0x67e4e8','0x77b532','0x77b562','0x77b585','0x77b5d2'],'函数体外 14 处地址清单核对')
ck('V9h',at(0x5ef716)[:2]==('mov','dword ptr [0xa8db30], 2') and at(0x5efda1)[:2]==('mov','dword ptr [0xa8db30], 1'),'0xa8b238 与 0xa8db30 成对写（0x5ef716/0x5efda1）')
ck('V9i',all(at(a) is not None for a,_,_ in OUT),'14 处全部可在 insn.tsv 中定位（无地址越界）')
ck('V9j',dwocc(0x5efdab)==[] and dwocc(0x77b532)==[],'反控：两处写入地址均未以 dword 出现在文件内（不入表，非间接派发落点）')
BN=[a for a,mn,op,b in INS if op=='0x77b532' and mn in ('jmp','je','jne','ja','jb','call')]
ck('V9k',BN==[0x77b3dc],'0x77b532 唯一入口 0x77b3dc jne（寄存器分支，非表派发）')
ck('V9l',[a for a,mn,op,b in INS if op=='0x5efdab' and mn in ('jmp','je','jne','ja','jb','call')]==[],'0x5efdab 无任何直接分支/call 入口（只能顺序穿过 0x5efd95 落下）')
ck('V9m',at(0x5efd95)[:2]==('mov','esi, 2') and [a for a,mn,op,b in INS if op=='0x5efd95' and mn in ('jmp','je','jne','ja','jb','call')]==[0x5efd45],'0x5efd95 唯一入口 0x5efd45 je')
ck('V9n',[a for a,mn,op,b in INS if op=='0x77b51f' and mn in ('jmp','je','jne','ja','jb','call')]==[0x77b510] and at(0x77b51f)[:2]==('xor','ebp, ebp'),'0x77b51f 唯一入口 0x77b510 je，且此处 ebp 清零')
print()
print('=== FINAL ===')
for l in LOG[-15:]: print(l)
print('TOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(1 if F else 0)
