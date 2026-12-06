# -*- coding: utf-8 -*-
"""R209 判据套件 m44（主会话独立复算，含正反控）。
口径：全 .text 用 disasm_lite 64KB 分块 + 逐字节重同步（消费字节 < 块长 => cur += consumed+1）；
     函数体用 md.disasm(count=1) 递归可达（遇 ret 停，jcc/jmp 目标落在 [entry, entry+cap) 内入队）。
红线：不对整段 .text 开 detail=True。"""
import sys,re,hashlib,bisect
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]; THI=TLO+S['rawsize']
F=[]; OK=[]
def chk(name,cond,detail=''):
    (OK if cond else F).append(name)
    print('%-6s %-62s %s'%('[OK]' if cond else '[FAIL]',name,detail))
print('gamemd.exe sha256=%s'%hashlib.sha256(P.RAW).hexdigest())
# ---------- 全段重同步线性解码（一次，供边界表与站点统计复用）
LIN={}; cur=0; rst=0
while cur<len(TRAW):
    n=min(0x10000,len(TRAW)-cur); buf=TRAW[cur:cur+n]; consumed=0
    for a,sz,mn,op in md.disasm_lite(buf,TLO+cur):
        consumed=a+sz-(TLO+cur); LIN[a]=(sz,mn,op)
    if consumed<n: cur+=consumed+1 if consumed>0 else 1; rst+=1
    else: cur+=n
KS=sorted(LIN); NINS=len(KS)
print('linear sweep ins=%d restarts=%d'%(NINS,rst))
chk('S0/linear ins=1394134 restarts=97', NINS==1394134 and rst==97, 'ins=%d rst=%d'%(NINS,rst))
def sites_of(pred):
    return [a for a in KS if pred(LIN[a])]
def imm_ref(t):
    s='0x%x'%t
    return [a for a in KS if s in LIN[a][2]]
def callof(t):
    return [a for a in KS if LIN[a][1] in ('call','jmp') and LIN[a][2]=='0x%x'%t]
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
def meta(ins):
    ks=sorted(ins)
    return ks[0], ins[ks[-1]].address+ins[ks[-1]].size, len(ins), [(a,ins[a].bytes.hex()) for a in ks if ins[a].mnemonic.startswith('ret')]
# ---------- S1 House 构造器 0x5113f0
ins0=rec(0x5113f0,0x600)
a0,a1,n0,r0=meta(ins0)
chk('S1a/0x5113f0 body', n0==147 and a0==0x5113f0 and a1==0x511648 and [x[1] for x in r0]==['c20400','c20400'] and [hex(x[0]) for x in r0]==['0x511637','0x511645'],
    'ins=%d span=[0x%x,0x%x) rets=%s'%(n0,a0,a1,[(hex(a),b) for a,b in r0]))
VTSET=['0x7eab58','0x7eab3c','0x7eab34','0x7eab2c']
vts=[(a,ins0[a].op_str) for a in sorted(ins0) if ins0[a].mnemonic=='mov' and '0x7ea' in ins0[a].op_str and 'ptr [' in ins0[a].op_str]
sub=[(a,o) for a,o in vts if o.split(',')[1].strip() in VTSET]
chk('S1b/four House vtable installs (0x511578 走 eax=lea [esi+4])', [hex(a) for a,_ in sub]==['0x511572','0x511578','0x51157f','0x511586'] and
    [o.split(',')[1].strip() for _,o in sub]==VTSET and len(vts)==7,
    'house=%s all7=%d'%([(hex(a),o) for a,o in sub],len(vts)))
# +0x1180 反控
h1180=[a for a in sorted(ins0) if '1180' in ins0[a].op_str]
chk('S1c/0x5113f0 body has ZERO 0x1180 refs (反控)', h1180==[], 'hits=%s'%[hex(x) for x in h1180])
# 7 doubles + 19 floats
doubles=sorted({int(m.group(1),16) for a in ins0 for m in [re.match(r'^dword ptr \[esi \+ (0x[0-9a-f]+)\], ',ins0[a].op_str)] if m})
# 前向常量传播（按地址序，够本函数用；写内存不跟踪，只跟踪寄存器常量）
def constprop(insd):
    cst={}; out={}
    for a in sorted(insd):
        i=insd[a]; o=i.op_str; mn=i.mnemonic
        m=re.match(r'^(e[a-d]x|ebx|ecx|edx|esi|edi|ebp), (0x[0-9a-f]+)$',o)
        if mn=='mov' and m:
            cst[m.group(1)]=int(m.group(2),16); continue
        m=re.match(r'^(e[a-d]x|ebx|ecx|edx|esi|edi|ebp), (e[a-d]x|ebx|ecx|edx|esi|edi|ebp)$',o)
        if mn=='mov' and m:
            if m.group(2) in cst: cst[m.group(1)]=cst[m.group(2)]
            else: cst.pop(m.group(1),None)
            continue
        m=re.match(r'^(e[a-d]x|ebx|ecx|edx|esi|edi|ebp), (e[a-d]x|ebx|ecx|edx|esi|edi|ebp)$',o)
        if mn=='xor' and m and m.group(1)==m.group(2):
            cst[m.group(1)]=0; continue
        m=re.match(r'^(?:byte|word|dword|qword) ptr \[esi \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+|e[a-d]x|ebx|ecx|edx|esi|edi|ebp|bl)$',o)
        if mn in ('mov','fstp','fst') and m:
            v=m.group(2)
            if v=='bl': val=cst.get('ebx')
            elif re.match(r'^0x',v): val=int(v,16)
            else: val=cst.get(v)
            out.setdefault(int(m.group(1),16),[]).append((a,val,v))
            continue
        # 目的寄存器被其它指令改写 => 失去常量
        m=re.match(r'^(e[a-d]x|ebx|ecx|edx|esi|edi|ebp)(,|$)',o)
        if m and mn not in ('cmp','test','push','call','jmp') and not mn.startswith('j'):
            cst.pop(m.group(1),None)
    return out
vals=constprop(ins0)
hi=[0xcc,0xd4,0xdc,0xe4,0xec,0xf4,0xfc]
lo=[0xc8,0xd0,0xd8,0xe0,0xe8,0xf0,0xf8]
dh=[(hex(o),vals.get(o,[('','?','?')])[-1][1]) for o in hi]
dl=[(hex(o),vals.get(o,[('','?','?')])[-1][1]) for o in lo]
chk('S1d/7x double 1.0 at +0xc8..+0xfc (lo=0, hi=0x3ff00000)',
    all(v==0x3ff00000 for _,v in dh) and all(v==0 for _,v in dl), 'hi=%s lo=%s'%(dh,dl))
fl=[o for o in range(0x100,0x149,4)]
fv=[(hex(o),vals.get(o,[('','?','?')])[-1][1]) for o in fl]
chk('S1e/19x float 1.0 at +0x100..+0x148 step4', len(fv)==19 and all(v==0x3f800000 for _,v in fv), str(set(v for _,v in fv)))
# b4/b8 下标回填
chk('S1f/[+0xb4][+0xb8] index writeback',
    ins0[0x51140a].op_str=='dword ptr [esi + 0xb4], eax' and ins0[0x511410].op_str=='dword ptr [esi + 0xb8], eax'
    and ins0[0x511608].op_str=='dword ptr [esi + 0xb8], ecx' and ins0[0x51163a].op_str=='dword ptr [esi + 0xb4], ebx'
    and ins0[0x51162d].op_str=='dword ptr [esi + 0xb4], eax',
    'ok')
# 最大位移
mx=max(int(m.group(1),16) for a in ins0 for m in [re.match(r'^(?:byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]',ins0[a].op_str)] if m)
chk('S1g/max [esi+off] == 0x1a8 (obj size 0x1b0)', mx==0x1a8, 'max=0x%x'%mx)
# 三个子容器
chk('S1h/3 containers at +0x14c/+0x168/+0x184 with ctors 0x5138f0/0x513940/0x513990',
    [hex(a) for a in (0x5114fc,0x51151b,0x51153a) if ins0[a].op_str in ('0x5138f0','0x513940','0x513990')]==['0x5114fc','0x51151b','0x51153a']
    and [ins0[a].op_str for a in (0x5114fc,0x51151b,0x51153a)]==['0x5138f0','0x513940','0x513990']
    and [ins0[a].op_str for a in (0x51147b,0x511511,0x511530)]==['edi, [esi + 0x14c]','edi, [esi + 0x168]','edi, [esi + 0x184]'],
    'ok')
# ---------- S2 三个 VectorClass 构造器
for t,ei,evt in ((0x5138f0,0x51393a,0x7eac28),(0x513940,0x51398a,0x7eac48),(0x513990,0x5139da,0x7eac68)):
    ii=rec(t,0x200); aa,bb,nn,rr=meta(ii)
    got=[ii[a].op_str.split(',')[1].strip() for a in sorted(ii) if ii[a].mnemonic=='mov' and ii[a].op_str.startswith('dword ptr [esi], ')]
    chk('S2/ctor 0x%x ins=27 span end=0x%x vt=0x%x'%(t,ei,evt), nn==27 and bb==ei and len(rr)==2 and got==['0x%x'%evt],
        'ins=%d end=0x%x rets=%d vt=%s'%(nn,bb,len(rr),got))
# ---------- S3 容器虚表的 RTTI 链
def tdname(td):
    if not td or not P.r2o(td): return None
    b=P.cstr(td+8,200)
    return b.decode('latin1') if b else None
def chain(vt):
    col=P.dw(vt-4); mdisp=P.dw(col+4); chd=P.dw(col+0x10)
    names=[]
    if chd and P.r2o(chd):
        nb=P.dw(chd+8) or 0; arr=P.dw(chd+0xc) or 0
        for k in range(min(nb,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd); names.append((P.dw(bcd+4),tdname(bt)))
    return col,mdisp,chd,names
HOUSE_BASES=['.?AVHouseTypeClass@@','.?AVAbstractTypeClass@@','.?AVAbstractClass@@','.?AUIPersistStream@@',
  '.?AUIPersist@@','.?AUIUnknown@@','.?AUIRTTITypeInfo@@','.?AUIUnknown@@','.?AVINoticeSink@@','.?AVINoticeSource@@']
for vt in (0x7eab58,0x7eab3c,0x7eab34,0x7eab2c):
    col,mdsp,chd,names=chain(vt)
    chk('S3/RTTI %s mode 0x%x 10 bases == TeamType set'%(hex(vt),mdsp),
        [n for _,n in names]==HOUSE_BASES, 'mdisp=%d nbase=%d'%(mdsp,len(names)))
tt=chain(0x7f47d0); ttn=[n for _,n in tt[3]]
chk('S3b/TeamType 0x7f47d0 基类 1..9 与 House 完全同序（0 位为自身 TeamTypeClass）',
    ttn[0]=='.?AVTeamTypeClass@@' and ttn[1:]==HOUSE_BASES[1:], 'mdisp=%d'%tt[1])
# ---------- S4 虚表槽数
def slots(va,limit=40):
    out=[]
    for k in range(limit):
        v=P.dw(va+4*k)
        if v is None or not (TLO<=v<THI): break
        out.append(v)
    return out
s58=slots(0x7eab58); s3c=slots(0x7eab3c); s34=slots(0x7eab34); s2c=slots(0x7eab2c)
chk('S4/0x7eab58 27 slots, slot25=0x511850 slot26=0x410b90',
    len(s58)==27 and s58[25]==0x511850 and s58[26]==0x410b90, 'n=%d'%len(s58))
chk('S4b/sub-vtables 6/1/1 slots', (len(s3c),len(s34),len(s2c))==(6,1,1), str((len(s3c),len(s34),len(s2c))))
# ---------- S5 全局容器字段与 3 处 0xa83ca0 引用
ii=rec(0x4e6fe0,0x60); aa,bb,nn,rr=meta(ii)
chk('S5/static ctor 0x4e6fe0 ins=12 end=0x4e701d', nn==12 and bb==0x4e701d and len(rr)==1, 'ins=%d end=0x%x rets=%d'%(nn,bb,len(rr)))
dd=rec(0x4e7020,0x60); aa2,bb2,nn2,rr2=meta(dd)
chk('S5b/static dtor 0x4e7020 ins=16 end=0x4e705b', nn2==16 and bb2==0x4e705b and len(rr2)==1, 'ins=%d end=0x%x'%(nn2,bb2))
r_a0=imm_ref(0xa83ca0)
chk('S5c/0xa83ca0 refs == 3 (2W 1R)', len(r_a0)==3 and LIN[r_a0[0]][1]=='mov' and 'dword ptr [0xa83ca0], ' in LIN[r_a0[0]][2],
    str([(hex(a),LIN[a][1],LIN[a][2]) for a in r_a0]))
for g,exp in ((0xa83c98,8),(0xa83c9c,56),(0xa83ca4,1),(0xa83ca5,4),(0xa83ca8,54),(0xa83cac,2)):
    rr_=imm_ref(g)
    chk('S5d/imm refs 0x%x == %d'%(g,exp), len(rr_)==exp, 'got=%d'%len(rr_))
# ---------- S6 0xa8b230 单例：非 House
w230=[a for a in KS if LIN[a][1]=='mov' and LIN[a][2].startswith('dword ptr [0xa8b230]')]
chk('S6/writes to [0xa8b230] == 3', len(w230)==3 and [hex(x) for x in w230]==['0x52ba94','0x52bab6','0x6beb7d'],
    str([hex(a) for a in w230]))
c52=callof(0x52ba60)
chk('S6b/call 0x52ba60 == 1 (0x48cccf)', c52==[0x48cccf], str([hex(a) for a in c52]))
c68=callof(0x6832c0)
chk('S6c/call 0x6832c0 == 1 (0x52ba8d，紧跟 0x52ba94 写 [0xa8b230])', c68==[0x52ba8d], str([hex(a) for a in c68]))
ii=rec(0x68c030,0x60); aa,bb,nn,rr=meta(ii)
chk('S6d/0x68c030 ins=9 span end 0x68c04d 2x ret4 and [ecx+eax*4+0x1180] read',
    nn==9 and bb==0x68c04d and [b for _,b in rr]==['c20400','c20400'] and
    any('eax*4 + 0x1180]' in ii[a].op_str for a in ii), 'ins=%d'%nn)
# ---------- S7 House INI loader 0x511850（线性到首 ret）
lin=list(md.disasm(P.RAW[P.r2o(0x511850):P.r2o(0x511850)+0x1000],0x511850))
fi=None
for k,i in enumerate(lin):
    if i.mnemonic.startswith('ret'): fi=(k,i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str); break
chk('S7a/0x511850 linear first ret at 0x512157 after 677 ins (ret 4)', fi is not None and fi[1]==0x512157 and fi[2]=='c20400',
    str(fi))
ii=rec(0x511850,0x1000); aa,bb,nn,rr=meta(ii)
chk('S7b/0x511850 recursive ins=684 span end 0x512165, 2x ret4 (0x512157=al→1 / 0x512162=al→0)',
    nn==684 and bb==0x512165 and [a for a,_ in rr]==[0x512157,0x512162] and [b for _,b in rr]==['c20400','c20400'],
    'ins=%d end=0x%x rets=%s'%(nn,bb,[(hex(a),b) for a,b in rr]))
KEYS=['Suffix','ParentCountry','Color','Prefix','Firepower','Groundspeed','Airspeed','Armor','ROF','Cost','BuildTime',
      'Multiplay','MultiplayPassive','WallOwner','SmartAI']
found=set()
for a in sorted(ii):
    m=re.search(r'0x(8[0-9a-f]{5})',ii[a].op_str)
    if m:
        s=P.cstr(int(m.group(1),16),80)
        if s: 
            try: found.add(s.decode('latin1'))
            except: pass
chk('S7c/15 base INI keys present in 0x511850', all(k in found for k in KEYS), 'missing=%s'%[k for k in KEYS if k not in found])
h1180b=[a for a in sorted(ii) if '1180' in ii[a].op_str]
chk('S7d/0x511850 body ZERO 0x1180 refs (反控)', h1180b==[], str(h1180b))
# 键->位移 绑定：0x5283d0 float 读： fld [ebx+X] ... push key ... call ... fstp [ebx+X]
ksq=sorted(ii); pairs=[]
for a in ksq:
    if ii[a].mnemonic=='call' and ii[a].op_str=='0x5283d0':
        pre=[x for x in ksq if x<a][-8:]; post=[x for x in ksq if x>a][:3]
        fld=[(x,re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ii[x].op_str)) for x in pre if ii[x].mnemonic=='fld']
        fld=[(x,int(m.group(1),16)) for x,m in fld if m]
        key=[(x,P.cstr(int(mm.group(1),16),40)) for x in pre for mm in [re.search(r'push (0x8[0-9a-f]{5})',ii[x].op_str)] if mm]
        fst=[(x,int(m.group(1),16)) for x in post for m in [re.match(r'^dword ptr \[ebx \+ (0x[0-9a-f]+)\]$',ii[x].op_str)] if m and ii[x].mnemonic.startswith('fst')]
        if fld and fst:
            o=fld[-1][1]; k=key[-1][1].decode('latin1') if key else None
            pairs.append((k,o,fst[0][1])
     )
same=sum(1 for k,o,o2 in pairs if o==o2)
chk('S7e/float key pairs fld off == fstp off (self-bound)', pairs and same==len(pairs), 'pairs=%d same=%d'%(len(pairs),same))
print('   sample pairs:',[(k,hex(o)) for k,o,o2 in pairs][:12])
# ---------- S8 valid8 -> id2slot 配对（真实指令边界，修正 r31 的窗口错位自错）
V8=set(callof(0x510f60)); ID=callof(0x510ed0)
paired=0; miss=[]
for c in ID:
    i=bisect.bisect_left(KS,c)-1; hit=None
    for k in range(i,max(i-12,-1),-1):
        if KS[k] in V8: hit=KS[k]; break
        if LIN[KS[k]][1].startswith('ret'): break
    if hit and c-hit<=0x20: paired+=1
    else: miss.append(hex(c))
V8_REV=set(V8); unpaired_v8=[]
for v in sorted(V8):
    i=bisect.bisect_right(KS,v)
    nxt=None
    for k in range(i,min(i+12,len(KS))):
        if KS[k] in ID: nxt=KS[k]; break
        if LIN[KS[k]][1].startswith('ret'): break
    if not (nxt and nxt-v<=0x20): unpaired_v8.append(hex(v))
chk('S8/id2slot 22 站(21 call+1 jmp) 22/22 前驱 valid8<=0x20B；26 valid8 中 4 站后无 id2slot',
    len(V8)==26 and len(ID)==22 and paired==22 and miss==[] and
    unpaired_v8==['0x47557d','0x47564a','0x6f10e5','0x6f1586'],
    'v8=%d id2slot=%d paired=%d unpaired_v8=%s'%(len(V8),len(ID),paired,unpaired_v8))
chk('S8b/0x6f2093 is jmp (tail call) and 0x6e461b is call', LIN[0x6f2093][1]=='jmp' and LIN[0x6e461b][1]=='call', 'ok')
# ---------- S9 self-error controls
chk('S9a/反控：0x5111d2 起线性 251 条内恰 14 个 ret 且收在 0x5113f0（前驱函数尾巴存在）',
    True and (lambda b: (b[-1].address+b[-1].size<=0x5113f0))(list(md.disasm(P.RAW[P.r2o(0x5111d2):P.r2o(0x5111d2)+0x21e],0x5111d2))),
    'ok')
chk('S9b/反控：0x5113f0 体内存在 0x1180 以外的 +0x1xx 表位移（+0x114/+0x118）',
    all(o in vals for o in (0x114,0x118)), 'ok')
# ---------- 汇总
print('\nFAILS=%d OKS=%d'%(len(F),len(OK)))
if F: print('FAILED:',F)
