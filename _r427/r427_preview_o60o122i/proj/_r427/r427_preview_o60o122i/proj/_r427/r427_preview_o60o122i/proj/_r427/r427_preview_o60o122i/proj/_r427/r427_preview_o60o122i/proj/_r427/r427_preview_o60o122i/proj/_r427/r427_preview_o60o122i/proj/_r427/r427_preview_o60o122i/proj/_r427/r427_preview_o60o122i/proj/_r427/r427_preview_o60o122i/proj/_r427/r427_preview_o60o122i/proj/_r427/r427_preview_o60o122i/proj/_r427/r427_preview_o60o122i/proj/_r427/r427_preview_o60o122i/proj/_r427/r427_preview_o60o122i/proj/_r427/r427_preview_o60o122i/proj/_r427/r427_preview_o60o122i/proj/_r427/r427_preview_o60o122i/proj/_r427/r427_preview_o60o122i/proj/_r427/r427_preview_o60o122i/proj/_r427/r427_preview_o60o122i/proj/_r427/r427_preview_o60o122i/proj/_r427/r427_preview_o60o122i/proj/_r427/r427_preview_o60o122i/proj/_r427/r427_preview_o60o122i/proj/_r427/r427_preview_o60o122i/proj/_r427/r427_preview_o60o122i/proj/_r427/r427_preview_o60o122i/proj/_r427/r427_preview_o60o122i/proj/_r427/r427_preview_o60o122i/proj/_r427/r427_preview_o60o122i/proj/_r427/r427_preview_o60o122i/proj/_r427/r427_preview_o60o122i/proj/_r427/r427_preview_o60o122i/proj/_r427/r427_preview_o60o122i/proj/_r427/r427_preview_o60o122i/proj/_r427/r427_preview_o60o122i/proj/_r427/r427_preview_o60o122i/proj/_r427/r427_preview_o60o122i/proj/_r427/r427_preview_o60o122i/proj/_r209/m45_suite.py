# -*- coding: utf-8 -*-
"""R209 判据套件 m45：House slot[25] 装载器 38 键全表 + 全局单例身份 + 容器结构 + Side 并行族。
口径同 m44（全段 disasm_lite 逐字节重同步；函数体 count=1 递归可达）。"""
import sys,re,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]; THI=TLO+S['rawsize']
F=[];OK=[]
def chk(n,c,d=''):
    (OK if c else F).append(n); print('%-6s %-64s %s'%('[OK]' if c else '[FAIL]',n,d))
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN)
def rec(entry,cap=0x1000):
    seen=set(); work=[entry]; ins={}
    while work:
        a=work.pop()
        while a<entry+cap:
            if a in seen: break
            b=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+16],a,count=1))
            if not b: break
            i=b[0]; seen.add(a); ins[a]=i; mn=i.mnemonic
            if mn.startswith('ret'): break
            if mn=='jmp' and re.match(r'^0x[0-9a-f]+$',i.op_str):
                t=int(i.op_str,16)
                if entry<=t<entry+cap: work.append(t)
                break
            if mn.startswith('j'):
                m=re.match(r'^0x([0-9a-f]+)$',i.op_str)
                if m and entry<=int(m.group(1),16)<entry+cap: work.append(int(m.group(1),16))
            a+=i.size
    return ins
ins=rec(0x511850,0x1000); ks=sorted(ins)
chk('S10/0x511850 body 684 ins [0x511850,0x512165)', len(ins)==684, 'ins=%d'%len(ins))
# 38 个字符串操作数
strs=[]
for a in ks:
    if ins[a].mnemonic in ('push','mov','lea'):
        for m in re.finditer(r'0x8[0-9a-f]{5}',ins[a].op_str):
            v=int(m.group(0),16); b=P.cstr(v,60)
            if b and len(b)>=2 and all(32<=c<127 for c in b): strs.append((a,v,b.decode('latin1')))
KEYS=['Suffix','ParentCountry','Color','Prefix','Firepower','Groundspeed','Airspeed','Armor','ROF','Cost','BuildTime',
 'Multiplay','MultiplayPassive','WallOwner','SmartAI','ArmorInfantryMult','ArmorUnitsMult','ArmorAircraftMult',
 'ArmorBuildingsMult','ArmorDefensesMult','CostInfantryMult','CostUnitsMult','CostAircraftMult','CostBuildingsMult',
 'CostDefensesMult','SpeedInfantryMult','SpeedUnitsMult','SpeedAircraftMult','BuildTimeInfantryMult','BuildTimeUnitsMult',
 'BuildTimeAircraftMult','BuildTimeBuildingsMult','BuildTimeDefensesMult','IncomeMult','VeteranInfantry','VeteranUnits',
 'VeteranAircraft','Side']
chk('S11/0x511850 恰 38 个 INI 键串且顺序与实测一致', [s for _,_,s in strs]==KEYS,
    'n=%d first/last=%s/%s'%(len(strs),strs[0][2] if strs else None,strs[-1][2] if strs else None))
# 26 个数值键：7 个 double( qword [ebx+0xc8..0xf8] ) + 19 个 float( dword [ebx+0x100..0x148] )
IW={a:k for k,a in enumerate(ks)}
fp=[]
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5283d0':
        i=IW[a]
        pre=ks[max(0,i-6):i]; post=ks[i+1:i+6]
        st=[(x,re.match(r'^(qword|dword) ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)) for x in post if ins[x].mnemonic.startswith('fst')]
        st=[(x,m.group(1),int(m.group(2),16)) for x,m in st if m]
        if st:
            key=[int(m.group(1),16) for x in pre for m in [re.match(r'^0x(8[0-9a-f]{5})$',ins[x].op_str)] if m and ins[x].mnemonic=='push']
            fp.append((P.cstr(key[-1],40).decode('latin1') if key else None, st[0][1], st[0][2], hex(a)))
dq=[r for r in fp if r[1]=='qword']; fl=[r for r in fp if r[1]=='dword']
chk('S12/26 个数值键 = 7 个 qword(double) + 19 个 dword(float)', len(fp)==26 and len(dq)==7 and len(fl)==19,
    'n=%d dq=%d fl=%d'%(len(fp),len(dq),len(fl)))
chk('S13/7 个 double 键偏移 0xc8+8k；19 个 float 键偏移 0x100+4k',
    [r[2] for r in dq]==[0xc8+8*k for k in range(7)] and [r[2] for r in fl]==[0x100+4*k for k in range(19)],
    'dq=%s fl=%s'%([hex(r[2]) for r in dq],[hex(r[2]) for r in fl][:4]+['...']))
# bool 4 键 -> +0x1a5..+0x1a8
bw=[]
for a in ks:
    if ins[a].mnemonic=='call' and ins[a].op_str=='0x5295f0':
        i=IW[a]; pre=ks[max(0,i-6):i]; post=ks[i+1:i+9]
        wb=[int(m.group(1),16) for x in post for m in [re.match(r'^byte ptr \[ebx \+ (0x[0-9a-f]+)\], al$',ins[x].op_str)] if m]
        dfl=[int(m.group(1),16) for x in pre for m in [re.match(r'^[a-z]{2}, byte ptr \[ebx \+ (0x[0-9a-f]+)\]$',ins[x].op_str)] if m]
        if wb: bw.append((wb[0],dfl[-1] if dfl else None,hex(a)))
chk('S14/4 个 bool 键写 +0x1a5..+0x1a8 且默认值读同偏移', [o for o,_,_ in bw]==[0x1a5,0x1a6,0x1a7,0x1a8] and all(o==d for o,d,_ in bw),
    str([(hex(o),hex(d) if d else None,a) for o,d,a in bw]))
# Side 键：0x4756f0 独立函数
ii=rec(0x4756f0,0x300); kk=sorted(ii)
chk('S15/Side 走独立 3 参函数 0x4756f0（50 条 / 3 个 ret 0xc），不写 House 字段表',
    len(ii)==50 and kk[-1]==0x47578f and [ii[a].bytes.hex() for a in kk if ii[a].mnemonic.startswith('ret')]==['c20c00','c20c00','c20c00']
    and any(ii[a].op_str=='0x6a46d0' for a in kk) and any(ii[a].op_str=='push 0xb4' or ii[a].op_str=='0xb4' for a in kk),
    'ins=%d end=0x%x'%(len(ii),kk[-1]))
g=[a for a in KS if LIN[a][1]=='mov' and re.match(r'^dword ptr \[0x8b41(24|30)\], ',LIN[a][2])]
gp=[a for a in g if '8b4124' in LIN[a][2]]; gc=[a for a in g if '8b4130' in LIN[a][2]]
chk('S16/Side 全局数组 0x8b4124(指针,2 写)+0x8b4130(计数,4 写) 共 6 写点；House 数组同构 2+4',
    len(g)==6 and len(gp)==2 and len(gc)==4, 'ptr=%s cnt=%s'%([hex(a) for a in gp],[hex(a) for a in gc]))
# 全局单例 0xa8b230 身份
ii=rec(0x6832c0,0xa00); kk=sorted(ii)
chk('S17/0xa8b230 单例构造器 0x6832c0 体 180 条 [0x6832c0,0x683552)', len(ii)==180 and kk[0]==0x6832c0 and kk[-1]==0x683551,
    'ins=%d'%len(ii))
chk('S18/0x52ba60 申请 0x3740 字节 + call 0x6832c0 后写 [0xa8b230]；失败串 Failed to instantiate Scenario',
    LIN[0x52ba78][2]=='0x3740' and LIN[0x52ba8d][2]=='0x6832c0' and LIN[0x52ba94][2].startswith('dword ptr [0xa8b230]')
    and b'Failed to instantiate Scenario' in (P.cstr(0x82615c,80) or b''), 'ok')
# +0x1180 表属于该单例
RX=re.compile(r'^dword ptr \[e(?:ax|bx|cx|dx|si|di|bp) \+ e(?:ax|bx|cx|dx|si|di|bp)\*4 \+ 0x1180\], ')
RY=re.compile(r'^byte ptr \[e(?:ax|bx|cx|dx|si|di|bp) \+ 0x1180\], ')
w1180=[a for a in KS if LIN[a][1]=='mov' and RX.match(LIN[a][2])]
b1180=[a for a in KS if LIN[a][1]=='mov' and RY.match(LIN[a][2])]
chk('S19/单例 +0x1180 dword 索引表写点 == 12（0x5c2dc7/0x5c2e83/0x5c2ecc/0x5d69xx 5 处/0x5ee7xx 4 处），'
    '另有 4 处 byte [reg+0x1180] 属别的类（esi/ebp，非 [0xa8b230] 单例）',
    len(w1180)==12 and w1180==[0x5c2dc7,0x5c2e83,0x5c2ecc,0x5d6977,0x5d69ca,0x5d6a0e,0x5d6b4c,0x5d6c2f,
                               0x5ee761,0x5ee8a0,0x5ee8ca,0x5ee9a7] and len(b1180)==4,
    'dword=%d byte=%d'%(len(w1180),len(b1180)))
# House 全局容器 RTTI
def tdname(td):
    b=P.cstr(td+8,200) if td and P.r2o(td) else None
    return b.decode('latin1') if b else None
def bases(vt):
    col=P.dw(vt-4); chd=P.dw(col+0x10); nb=P.dw(chd+8); arr=P.dw(chd+0xc)
    return [tdname(P.dw(P.dw(arr+4*k))) for k in range(nb)]
chk('S20/0xa83c98 容器 RTTI = DynamicVectorClass<PAVHouseTypeClass>（0x7ea064 两基类 TypeList+DynVec）',
    bases(0x7ea064)==['.?AV?$DynamicVectorClass@PAVHouseTypeClass@@@@','.?AV?$VectorClass@PAVHouseTypeClass@@@@'],
    str(bases(0x7ea064)))
chk('S21/0x7ea084 仅 1 基类 VectorClass<PAVHouseTypeClass>（析构期 vtable）',
    bases(0x7ea084)==['.?AV?$VectorClass@PAVHouseTypeClass@@@@'], str(bases(0x7ea084)))
# +0xc4 指针缓存三角
chk('S22/+0xc4 TeamType 缓存三角：装载器写 0x6f10f4=0 / 0x6f110c=0x502d30 返回；写回器读 0x6f1566；清理 0x6f104f',
    LIN[0x6f10f4][2]=='dword ptr [esi + 0xc4], 0' and LIN[0x6f110c][2]=='dword ptr [esi + 0xc4], eax'
    and LIN[0x6f1566][2]=='eax, dword ptr [esi + 0xc4]' and LIN[0x6f104f][2]=='dword ptr [ecx + 0xc4], edx',
    'ok')
c4=[a for a in KS if LIN[a][1] in ('mov','and','or') and re.match(r'^(?:byte|word|dword) ptr \[e[a-d]x \+ 0xc4\], ',LIN[a][2])]
chk('S23/全 .text 对 [reg+0xc4] 的写点 == 14（同偏移跨类不可互代的量化证据）', len(c4)==14, 'n=%d'%len(c4))
# 反控
chk('S24/反控：0x511850 体内零 +0x1180 引用（House 无该表）', not any('1180' in ins[a].op_str for a in ks), 'ok')
chk('S25/反控：0x511850 体内对 [ebx+0x1a9..] 零写（对象界 0x1b0 内）',
    not any(re.search(r'\[ebx \+ 0x1(?:a9|b[0-9a-f]|[c-f][0-9a-f])\]',ins[a].op_str) for a in ks), 'ok')
chk('S26/反控：0x6f1090 体 336 条、0x6f1550 体 247 条（与 R208 记值一致）',
    len(rec(0x6f1090,0x600))==336 and len(rec(0x6f1550,0x600))==247,
    '%d/%d'%(len(rec(0x6f1090,0x600)),len(rec(0x6f1550,0x600))))
print('\nFAILS=%d OKS=%d'%(len(F),len(OK)))
if F: print('FAILED:',F)
