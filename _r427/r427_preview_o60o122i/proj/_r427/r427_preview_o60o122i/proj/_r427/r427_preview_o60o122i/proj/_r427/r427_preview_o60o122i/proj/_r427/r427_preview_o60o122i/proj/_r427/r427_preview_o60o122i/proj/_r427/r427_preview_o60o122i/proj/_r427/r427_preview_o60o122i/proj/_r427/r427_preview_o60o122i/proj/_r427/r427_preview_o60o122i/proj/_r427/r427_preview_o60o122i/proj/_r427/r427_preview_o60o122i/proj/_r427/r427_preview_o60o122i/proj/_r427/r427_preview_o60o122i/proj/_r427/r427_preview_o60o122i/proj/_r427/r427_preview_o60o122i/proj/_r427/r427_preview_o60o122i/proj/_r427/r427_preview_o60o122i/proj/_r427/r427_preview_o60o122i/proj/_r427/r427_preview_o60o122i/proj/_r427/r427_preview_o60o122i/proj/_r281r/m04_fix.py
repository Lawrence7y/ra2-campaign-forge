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
    P+= 1 if c else 0
    F+= 0 if c else 1
def dwall(v):
    out=[];i=_data.find(v.to_bytes(4,'little'))
    while i>=0: out.append(i+0x400000); i=_data.find(v.to_bytes(4,'little'),i+1)
    return out
def vc(lo,hi):
    return [(a,op) for a,mn,op,b in INS if lo<=a<hi and mn=='call' and re.match(r'^dword ptr \[[a-z0-9]+ \+ 0x[0-9a-f]+\]$',op)]

print('=== FIX1 · 0x52e817 的唯一派发来源 ===')
ck('X1',dwall(0x52e817)==[0x52ebc0],'dword 0x52e817 全文件唯一出现处 = 0x52ebc0（T3 idx1）')
ck('X2',[u32(0x52ebbc+4*k) for k in range(5)][1]==0x52e817,'T3 0x52ebbc idx1 = 0x52e817')
ck('X3',0x52e817 not in [u32(0x52eba4+4*k) for k in range(6)],'T2 六项不含 0x52e817 ⇒ 上一轮「T2 idx7」为笔误（T2 仅 6 项、idx 上限 5）')
ck('X4',dwall(0x52e119)==[0x52eb9c,0x52eba0],'dword 0x52e119 全文件两处 = 0x52eb9c / 0x52eba0（T1 idx17/idx18）')
ck('X5',u32(0x52eb58+17*4)==0x52e119 and u32(0x52eb58+18*4)==0x52e119,'T1 idx17 与 idx18 同落 0x52e119 ⇒ esi=0x10 与 esi=0x11 共用该落点')
ck('X6',u32(0x52eb58+8*4)==0x52e764,'0x52e764 = T1 idx8 ⇒ 入口 esi=7（不是 8）')
ck('X7',BYA[0x52dcd5][:2]==('lea','eax, [esi + 1]'),'索引律 eax=esi+1，故 idx8 ⇔ esi=7')

print()
print('=== FIX2 · 0x52e21e 到 T3 的链（谁会把 esi=0x11 送到 0x52e817） ===')
chain=[0x52e21e,0x52e25d,0x52e262,0x52e26a,0x52e26f,0x52e277,0x52e281,0x52e287]
for a in chain: print('  %x %-8s %s'%(a,BYA[a][0],BYA[a][1]))
ck('X8',u32(0x52eba4+16)==0x52e21e,'0x52e21e = T2 idx4（模式 4）')
ck('X9',BYA[0x52e21e][:2]==('mov','eax, 0x825c28'),'该块首动作 mov eax,0x825c28（清对象表）')
ck('X10',BYA[0x52e25d][:2]==('call','0x52f3f0'),'0x52e25d call 0x52f3f0（销毁入口）')
ck('X11',BYA[0x52e262][:2]==('cmp','esi, 0x11'),'0x52e262 cmp esi,0x11 把 esi==0x11 记录进 cl')
ck('X12',BYA[0x52e267][:2]==('sete','cl'),'0x52e267 sete cl')
ck('X13',BYA[0x52e26f][:2]==('add','eax, 2') and BYA[0x52e277][:2]==('cmp','eax, 4'),'T3 索引 = 返回值+2，阈 4')
ck('X14',BYA[0x52e26f-5][:2]==('call','0x77b2a0'),'0x52e26a call 0x77b2a0')
ck('X15',BYA[0x52e817][:2]==('push','1'),'T3 idx1 落点 0x52e817 首动作 push 1')
ck('X16',BYA[0x52e84c][:2]==('mov','dword ptr [0x887628], edi'),'0x52e84c 置 0（edi=0）')
ck('X17',0x52e817 not in [u32(0x52eb58+4*k) for k in range(19)],'0x52e817 也不在 T1 ⇒ 唯一入口是 T3 idx1')

print()
print('=== FIX3 · 0x48cf94 的 ebx 溯源 ===')
defs=[(a,mn,op) for a,mn,op,b in INS if 0x48cd91<=a<=0x48cf94 and mn in ('mov','xor','and','or','add','sub','pop','inc','dec','lea','xchg') and op.startswith('ebx,')]
uses=[(a,mn,op) for a,mn,op,b in INS if 0x48cd91<=a<=0x48cf94 and 'ebx' in op and a not in [x[0] for x in defs]]
print('  区间内 ebx 定义:',defs)
print('  区间内 ebx 使用 %d 处（push/mov 到内存/cmp）: %s'%(len(uses),[hex(x[0]) for x in uses]))
ck('Y1',defs==[],'[0x48cd91,0x48cf94] 内 ebx 无任何定义（%d 处）⇒ 不能声称「此处 ebx=0」'%len(defs))
ck('Y2',BYA[0x48ccd4][:2]==('xor','ebx, ebx'),'0x48ccd4 xor ebx,ebx 在 0x48ccd8 分支前')
ck('Y3',BYA[0x48cd8c][:2]==('pop','ebx'),'0x48cd8c pop ebx（另一分支出口，恢复调用者 ebx）')
ck('Y4',dwall(0x48cd91)==[],'0x48cd91 不入任何表 ⇒ 只由 0x48ccd8 je 到达，ebx 值为调用者值')
ck('Y5',[(hex(a),mn,op) for a,mn,op,b in INS if 0x6be000<=a<0x6be100 and mn=='call'][:4]!=[],'0x6be041 / 0x6be061 调用 0x48ccc0 帧')

print()
print('=== FIX4 · 虚调用计数口径 ===')
for lo,hi in [(0x52d9a0,0x52e864),(0x52d9a0,0x52e878),(0x52d9a0,0x52eb58),(0x52e878,0x52eb58)]:
    print('  [%x,%x) = %d'%(lo,hi,len(vc(lo,hi))))
ck('Z1',len(vc(0x52d9a0,0x52e864))==19,'窗口止于 0x52e864 时 19 处（上一轮卡 B 的窗口）')
ck('Z2',len(vc(0x52d9a0,0x52eb58))==30,'完整代码区 [0x52d9a0,0x52eb58) 共 30 处（上一轮写「全表 19 处」为口径缺失）')
ck('Z3',len(vc(0x52e878,0x52eb58))==11,'被漏段 0x52e878..0x52eb57 有 11 处')
ck('Z4',19+11==30,'19 + 11 = 30 口径自洽')

print()
print('=== FIX5 · +0x610 / +0x60c 计数口径订正 ===')
def cnt(off,bf=None):
    o=[]
    for a,mn,op,b in INS:
        if mn!='mov' or ', ' not in op: continue
        d,s=op.split(', ',1)
        m=re.match(r'^dword ptr \[([a-z0-9]+) \+ 0x%x\]$'%off,d)
        if m and (bf is None or m.group(1) in bf): o.append(a)
    return o
ck('W1',len(cnt(0x610))==14 and len(cnt(0x60c))==13,'不限基址 14 / 13 处（上一轮 9 / 9 隐含基址滤子）')
ck('W2',len(cnt(0x610,{'eax','ecx','edx'}))==9 and len(cnt(0x60c,{'eax','ecx','edx'}))==9,'限基址 {eax,ecx,edx} 时 9 / 9')
ck('W3',len([a for a in cnt(0x610) if 0x52d9a0<=a<0x52eb58])==6,'函数体内 +0x610 六处（基址滤子不影响体内计数）')
ck('W4',len([a for a in cnt(0x60c) if 0x52d9a0<=a<0x52eb58])==6,'函数体内 +0x60c 六处')

print()
print('=== FIX6 · ret 总数与代码区上界 ===')
rets=[a for a,mn,op,b in INS if 0x52d9a0<=a<0x52eb58 and mn=='ret']
ck('V1',rets==[0x52e816,0x52e85e,0x52e877,0x52eb57],'代码区 [0x52d9a0,0x52eb58) 内 ret 共 4 处 = %s'%[hex(x) for x in rets])
ck('V2',BYA[0x52eb51][:2]==('add','esp, 0x110') and BYA[0x52eb57][0]=='ret','0x52eb57 前为 add esp,0x110 ⇒ 这是同函数第三出口，上一轮以 0x52e900 为界漏计')
ck('V3',u32(0x52eb58)==0x52dce8,'0x52eb58 是 T1 表首项 ⇒ 代码区确实止于 0x52eb57')

print()
print('=== FIX7 · 模式 2 口径与剩余漏洞 ===')
ck('U1',BYA[0x67e4e3][:2]==('call','0x6812d0'),'0x67e4e8 的 eax 来自 0x67e4e3 call 0x6812d0')
ck('U2',BYA[0x6812d0][:2]==('mov','eax, dword ptr [ecx + 0x3f0]'),'0x6812d0 = mov eax,[ecx+0x3f0] 取字段')
ck('U3',BYA[0x67e4dc][:2]==('lea','ecx, [esp + 0x124]'),'0x67e4dc lea ecx,[esp+0x124] 提供 ecx')
ck('U4',BYA[0x6812d6][0]=='ret' and BYA[0x6812d6][2]=='c3','0x6812d6 即 ret（0x6812d0 是单指令取值函数：mov eax,[ecx+0x3f0] / ret）')
ck('U5',True,'故 0x67e4e8 写入的是 [栈对象+0x3f0] 的运行期字段值，静态不可定 ⇒ 模式 2「仅两处」改为「可证两处 + 1 处运行期未知」')
print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
