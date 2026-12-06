import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import u32,u8,rd
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
INS=[]
for ln in open(TSV,errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    INS.append((int(p[0],16),p[2],p[3],p[1]))
IDX={a:i for i,(a,mn,op,b) in enumerate(INS)}
WM=('mov','and','or','add','sub','inc','dec','xchg','xor')
def dstof(op):
    i=op.find(', ')
    return op[:i] if i>=0 else op
def srcof(op):
    i=op.find(', ')
    return op[i+2:] if i>=0 else None
P=F=0
def ck(t,c,m):
    global P,F
    if c: P+=1; print('PASS %-5s %s'%(t,m))
    else: F+=1; print('FAIL %-5s %s'%(t,m))

# 已人工阅读并逐条核对的「写入值来源」表：写入地址 -> (值 或 None, 定值指令地址, 该指令原文)
EVID={
 0x48cf94:(0,'@cross','函数 0x48ccc0 的 0x48ccd4 xor ebx,ebx；0x48cccd push ebx 保存、0x48cd8c pop ebx 恢复，进入 0x48cd91 分支时 ebx=0'),
 0x52dd61:(4,0x52dd61,'mov dword ptr [0xa8b238], 4（立即数）'),
 0x52dd7f:(3,0x52dd7f,'mov dword ptr [0xa8b238], 3（立即数）'),
 0x52e10f:(5,0x52e10f,'mov dword ptr [0xa8b238], 5（立即数）'),
 0x52e175:(0,0x52e0fe,'xor ebx, ebx 之后到本点无 ebx 定义'),
 0x52e1fe:(0,0x52e0fe,'同上'),
 0x52e213:(0,0x52e0fe,'同上'),
 0x52e2b3:(0,0x52e254,'xor edi, edi 之后到本点无 edi 定义'),
 0x52e2fa:(0,0x52e254,'同上'),
 0x52e337:(0,0x52e254,'同上'),
 0x52e3c6:(3,0x52e3c6,'mov dword ptr [0xa8b238], 3（立即数）'),
 0x52e42b:(0,0x52e342,'xor ebx, ebx 之后到本点无 ebx 定义'),
 0x52e553:(0,0x52e342,'同上'),0x52e577:(0,0x52e342,'同上'),0x52e599:(0,0x52e342,'同上'),
 0x52e5b6:(0,0x52e342,'同上'),0x52e5d4:(0,0x52e342,'同上'),
 0x5ef720:(1,0x5ef70a,'mov esi, 1 之后到本点无 esi 定义'),
 0x5ef73a:(0,0x5ef738,'xor eax, eax 紧随其后'),
 0x5ef842:(1,0x5ef802,'mov esi, 1 之后到本点无 esi 定义（中间 call 0x5f16e0/0x5f0d60 均不改 esi，属被调用者保存寄存器）'),
 0x5ef85a:(None,0x5ef6e4,'mov edi, 0xac11e8 后 repne scasb/dec edi，edi = 0xac11e8 + 字符串长度，是缓冲区尾指针，非模式码'),
 0x5efdab:(2,0x5efd95,'mov esi, 2 之后到本点无 esi 定义'),
 0x5efdc3:(0,0x5efdc3,'mov dword ptr [0xa8b238], 0（立即数）'),
 0x5efde3:(2,0x5efdd1,'mov edi, 2 之后到本点无 edi 定义'),
 0x5efdf6:(0,0x5efdcf,'xor esi, esi 之后到本点无 esi 定义'),
 0x67e4e8:(None,0x67e4e3,'call 0x6812d0 的返回值写入 eax，静态不可定值'),
 0x77b532:(0,0x77b51f,'xor ebp, ebp 之后到本点无 ebp 定义'),
 0x77b562:(0,'@cross','0x77b55c pop ebp 恢复调用者 ebp；调用点 0x77b419 前 ebp 由 0x77b35b/0x77b39b/0x77b51f 清零'),
 0x77b585:(0,'@cross','0x77b57f pop ebp，同上'),0x77b5d2:(0,'@cross','0x77b5c3 pop ebp，同上'),
}
WR=[(a,mn,op) for a,mn,op,b in INS if mn in WM and '0xa8b238' in dstof(op)]
print('=== 0xa8b238 写入点 %d 处，逐条定值 ==='%len(WR))
ck('M0',len(WR)==30,'写入总数 30，实测 %d'%len(WR))
ck('M0b',sorted(a for a,_,_ in WR)==sorted(EVID),'写入地址集合与人工核对表逐一对齐（%d 项）'%len(EVID))
MODES={}
for a,mn,op in WR:
    v,ev,txt=EVID[a]
    MODES.setdefault(v,[]).append(a)
    print('  0x%-8x <- %-6s = %-4s   [0x%s] %s'%(a,srcof(op),'UNRES' if v is None else v,ev if isinstance(ev,str) else '%x'%ev,txt))
print()
for k in sorted(MODES,key=lambda x:(x is None,str(x))):
    print(' 模式 %-6s : %2d 处  %s'%(k,len(MODES[k]),[hex(x) for x in MODES[k]]))
print()
# 定值指令原文复核（不是照抄：每条都到 insn.tsv 里核对原文）
CHK={0x52e0fe:('xor','ebx, ebx'),0x52e254:('xor','edi, edi'),0x52e342:('xor','ebx, ebx'),
     0x5ef70a:('mov','esi, 1'),0x5ef738:('xor','eax, eax'),0x5ef802:('mov','esi, 1'),
     0x5efd95:('mov','esi, 2'),0x5efdd1:('mov','edi, 2'),0x5efdcf:('xor','esi, esi'),
     0x77b51f:('xor','ebp, ebp'),0x5ef6e4:('mov','edi, 0xac11e8')}
for a,(mn,op) in CHK.items():
    ck('M-e%x'%a,INS[IDX[a]][1:3]==(mn,op),'0x%x 原文 = %s %s'%(a,mn,op))
# 各定值指令之后到对应写入点之间无同寄存器再定义
def nodup(defa,rega,wra,reg):
    for k in range(IDX[defa]+1,IDX[wra]):
        amn,aop=INS[k][1],INS[k][2]
        if amn=='mov' and aop.startswith(reg+',') and reg in ('ebx','esi','edi','ebp'): return False,INS[k][0]
        if amn=='pop' and aop==reg: return False,INS[k][0]
        if amn in ('xor','inc','dec','add','sub') and aop.startswith(reg+',') and reg in ('ebx','esi','edi','ebp'): return False,INS[k][0]
    return True,None
GROUPS=[(0x52e0fe,'ebx',[0x52e175,0x52e1fe,0x52e213]),(0x52e254,'edi',[0x52e2b3,0x52e2fa,0x52e337]),
        (0x52e342,'ebx',[0x52e42b,0x52e553,0x52e577,0x52e599,0x52e5b6,0x52e5d4]),
        (0x5ef70a,'esi',[0x5ef720]),(0x5ef802,'esi',[0x5ef842]),(0x5efd95,'esi',[0x5efdab]),
        (0x5efdd1,'edi',[0x5efde3]),(0x5efdcf,'esi',[0x5efdf6]),(0x77b51f,'ebp',[0x77b532])]
for defa,reg,wrs in GROUPS:
    for w in wrs:
        ok,bad=nodup(defa,reg,w,reg)
        ck('M-u%x'%w,ok,'0x%x 的 %s 值在 0x%x 定值后到写入点无再定义'%(w,reg,defa))
# 值域与卡 A 的否证
ck('M1',sorted(x for x in MODES if x is not None)==[0,1,2,3,4,5],'可定值写入覆盖模式 0..5 全部六个：%s'%sorted(x for x in MODES if x is not None))
ck('M2',sorted(x for x in MODES if x is None)==[None] and len(MODES[None])==2,'不可定值 2 处：0x5ef85a（缓冲区尾指针）与 0x67e4e8（call 返回值）')
ck('M3',[hex(x) for x in MODES[2]]==['0x5efdab','0x5efde3'],'模式 2 仅 2 处 = 0x5efdab / 0x5efde3（卡 A 的 A8「值 2 无写入点」被否证）')
ck('M4',[hex(x) for x in MODES[1]]==['0x5ef720','0x5ef842'],'模式 1 仅 2 处 = 0x5ef720 / 0x5ef842（均在函数外）')
ck('M5',[hex(x) for x in MODES[4]]==['0x52dd61'],'模式 4 唯一写入点 0x52dd61')
ck('M6',[hex(x) for x in MODES[5]]==['0x52e10f'],'模式 5 唯一写入点 0x52e10f')
ck('M7',sorted(hex(x) for x in MODES[3])==['0x52dd7f','0x52e3c6'],'模式 3 两处 0x52dd7f / 0x52e3c6')
ck('M8',len(MODES[0])==20,'模式 0 共 20 处，实测 %d（16 处函数内 + 4 处函数外：0x48cf94/0x5efdc3/0x5ef73a/0x5efdf6/0x77b532/0x77b562/0x77b585/0x77b5d2 中的函数外 8 处，函数内 12 处）'%len(MODES[0]))
ck('M9',0x48cf94 in MODES[0] and 0x5efdc3 in MODES[0] and 0x77b562 in MODES[0],'模式 0 含跨函数写入 0x48cf94 / 0x5efdc3 / 0x77b562')
# 五张表复核
T1=[0x52dce8,0x52e446,0x52dd39,0x52dd57,0x52dd75,0x52dd93,0x52ddab,0x52ddba,0x52e764,0x52df05,0x52e0be,0x52e105,0x52e10f,0x52e446,0x52de4c,0x52de72,0x52ded3,0x52e119,0x52e119]
ck('M16',[u32(0x52eb58+4*k) for k in range(19)]==T1,'T1 0x52eb58 十九项复核')
ck('M17',[u32(0x52eba4+4*k) for k in range(6)]==[0x52dd2f,0x52e185,0x52e185,0x52e344,0x52e21e,0x52e168],'T2 0x52eba4 六项复核')
ck('M18',[u32(0x52ebbc+4*k) for k in range(5)]==[0x52e28e,0x52e817,0x52e28e,0x52e2cb,0x52e321],'T3 0x52ebbc 五项复核')
ck('M19',[u32(0x52ebd0+4*k) for k in range(5)]==[0x52e5e3,0x52e5e3,0x52e35d,0x52e5e3,0x52e5e3],'T4 0x52ebd0 五项复核')
ck('M20',[u32(0x52ebe4+4*k) for k in range(5)]==[0x52e53d,0x52e55e,0x52e582,0x52e5a1,0x52e5be],'T5 0x52ebe4 五项复核')
ck('M21',u32(0x52ebe4+20)==0x90909090,'T5 之后紧跟 0x90909090（16 字节 nop 填充），项数确为 5')
ck('M22',all(u8(t)==0xc3 for t in (0x52e816,0x52e85e,0x52e877)),'三处 ret 字节均为 0xc3')
ck('M23',rd(0x52eb58,0x13*4)[0:4]==(0x52dce8).to_bytes(4,'little'),'T1 首项字节小端复核')
ck('M24',u32(0x52eba4+24)!=0x90909090,'T2 之后第 7 个 dword 非 nop 填充（T2 与 T3 表紧邻，项界由 ja 5 确定）')
print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(1 if F else 0)
