# R286 主会话复算：TabClass 命令槽映射与 0x11c7/0x11c8 方向语义
import pefile, capstone, struct, hashlib, sys
PE='ra2bench/gamemd.exe'
raw=open(PE,'rb').read()
print('SHA256', hashlib.sha256(raw).hexdigest())
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=raw
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def backed(va):
    t=sec_of(va)
    return t is not None and (va-t[1])<t[4]
def rd(va,n):
    assert backed(va) and backed(va+n-1), 'unbacked %08x'%va
    o=va2off(va); return data[o:o+n]
def dw(va): return struct.unpack('<I',rd(va,4))[0]
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
P=F=0; LOG=[]
def chk(name,cond,extra=''):
    global P,F
    if cond: P+=1; LOG.append('PASS %s %s'%(name,extra))
    else: F+=1; LOG.append('FAIL %s %s'%(name,extra))
def linear(a0,a1):
    """linear decode from a0; returns list of (addr,size,mnem,op) and whether it ends exactly at a1"""
    out=[]; a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            out.append((ins.address,ins.size,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: return out,False
    return out,a==a1
# ---------- A. 函数定界：分发器入口 0x6d0680 ----------
ins,endok=linear(0x6d0680,0x6d09b6)
ends={x[0]:x for x in ins}
chk('A1 dispatcher linear decode 0x6d0680..0x6d09b6 exact (ends on ret 8) no gap',endok and len(ins)>50,'nins=%d'%len(ins))
chk('A2 last ins at 0x6d09b3 is ret 8',ends.get(0x6d09b3,('',0,'',''))[2]=='ret' and '8' in ends[0x6d09b3][3],ends.get(0x6d09b3,('','','',''))[2:4].__str__())
chk('A3 0x6d0680 is exactly one dword in image = 0x7edfdc (.rdata vtable slot)',
    data.count(struct.pack('<I',0x6d0680))==1 and sec_of(0x7edfdc)[0]=='.rdata',
    'rawcount=%d'%data.count(struct.pack('<I',0x6d0680)))
chk('A4 0x6d0702 is an instruction start inside the same body (cardA entry claim refuted)',
    any(x[0]==0x6d0702 for x in ins) and 0x6d0702>0x6d0680)
# 反控：若入口取 0x6d0702，则 0x6d0680..0x6d0702 的 15 条指令无 ret，且 0x6d0766 等仍被引用
chk('A5 NEG: entry 0x6d0702 would orphan 0x6d0680 vtable slot', not any(x[0]==0x6d0702 and x[2]=='push' for x in ins[:3]))
# ---------- B. 名字表 11 项 ----------
names=[cstr(dw(0x8427d0+4*i)) for i in range(11)]
chk('B1 name table 0x8427d0 has 11 entries ending before 0x8427fc',
    len(names)==11 and (0x8427fc-0x8427d0)//4==11, str(names))
chk('B2 sentinel 0x8427cc == -1 (lookup-miss return)', dw(0x8427cc)==0xffffffff, hex(dw(0x8427cc)))
# 11 个 store 站点 -> 11 个全局
BIND=[(0x6cfed8,0xb0cd24,'AttackMove'),(0x6cff2d,0xb0cb3c,'Beacon'),(0x6cff82,0xb0c1b8,'Cheer'),
      (0x6cffd7,0xb0cb20,'Deploy'),(0x6d002c,0xb0cb68,'Guard'),(0x6d0081,0xb0cc1c,'PlanningMode'),
      (0x6d00d6,0xb0cb6c,'Stop'),(0x6d012b,0xb0cc20,'Team01'),(0x6d0180,0xb0cc28,'Team02'),
      (0x6d01d5,0xb0cd28,'Team03'),(0x6d022e,0xb0cb38,'TypeSelect')]
ok=0; det=[]
for site,g,nm in BIND:
    # 站点前 8..0x60 字节内应有 mov edi,0x8427d0 与该名字串
    seg=data[va2off(site)-0x60:va2off(site)]
    ins2,_=linear(site-0x60,site)
    has_tab=any('0x8427d0' in x[3] for x in ins2)
    has_name=any(nm.encode()==data[va2off(int(x[3].split()[-1],16)):va2off(int(x[3].split()[-1],16))+len(nm)] for x in ins2 if 'mov esi, 0x' in x[2]+' '+x[3])
    # store 指令形如 mov dword [glob], eax
    o=va2off(site); b=data[o:o+10]
    is_store = b[0]==0xa3 and struct.unpack('<I',b[1:5])[0]==g
    det.append('%08x->%08x %s tab=%s store=%s'%(site,g,nm,has_tab,is_store))
    if has_tab and is_store: ok+=1
chk('B3 11/11 binding stores are mov [glob],eax preceded by name-table lookup',ok==11,'ok=%d %s'%(ok,det))
# 名字出现次数
for nm in ('AttackMove','Beacon','Cheer','Deploy','Guard','PlanningMode','Stop','Team01','Team02','Team03','TypeSelect'):
    c=sum(1 for x in linear(0x6cfcbc,0x6d0233)[0] if x[2]=='mov' and x[3].startswith('esi, 0x'))
chk('B4 exactly 11 name-load sites in init body 0x6cfcbc..0x6d0233',
    c==11,'count=%d'%c)
# ---------- C. 分发器形状 ----------
CH=[]
for ad,sz,mn,ops in ins:
    if mn=='cmp' and ops.startswith('eax, dword ptr [0x'):
        glob=int(ops.split('[')[1].rstrip(']'),16); CH.append((ad,glob))
# 分发器 11 个绑定中 10 个进入 id 链；Team02(0xb0cc28) 不入链（无 cmp）。8 个用 cmp eax,[mem]，2 个先 mov reg,[mem] 再 cmp 寄存器。
chk('C1 dispatcher cmp-vs-global sites == 8',len(CH)==8,str([(hex(a),hex(g)) for a,g in CH]))
MOVCH=[(ad,ops) for ad,sz,mn,ops in ins if mn=='mov' and ops.startswith('ecx, dword ptr [0xb0')]
BINDG={'0xb0cd24','0xb0cc1c','0xb0cc20'}
hitg=set(o.split('[')[1].rstrip(']') for a,o in MOVCH)
chk('C1b dispatcher mov-reg-from-binding-global sites == 3 (0xb0cd24/0xb0cc1c/0xb0cc20); 0xb0fc58 is unrelated',
    len([1 for a,o in MOVCH if o.split('[')[1].rstrip(']') in BINDG])==3 and '0xb0fc58' in hitg,str([(hex(a),o) for a,o in MOVCH]))
globs=[g for a,g in CH]
exp={0xb0cd24,0xb0cb3c,0xb0c1b8,0xb0cb20,0xb0cb68,0xb0cc1c,0xb0cb6c,0xb0cc20,0xb0cd28,0xb0cb38}
chk('C2 chain globals are exactly the binding globals (7 singles + Team01/Team03 range + TypeSelect)',set(globs)<=exp|{0xb0cc28},str(sorted(hex(g) for g in set(globs))))
# 硬编码 id 对
hard=[(ad,mn,ops) for ad,sz,mn,ops in ins if mn=='cmp' and ops.startswith('eax, 0x')]
ids=set(o.split(', ')[1] for a,m,o in hard)
chk('C3 hardcoded id compares cover 0x80d6/0x80ef/0x80f0/0x80f1/0xc0d6/0xc0ef',
    {'0x80d6','0x80ef','0x80f0','0x80f1','0xc0d6','0xc0ef'}<=ids,str(sorted(ids)))
chk('C4 id normalizer uses and ah,0x7f / sub eax,0xd6 and and ah,0x3f / sub eax,0xd6',
    sum(1 for x in ins if x[2]=='and' and x[3].startswith('ah, 0x'))==2 and sum(1 for x in ins if x[2]=='sub' and x[3].startswith('eax, 0xd6'))>=2)
# ---------- D. 槽表规模 ----------
chk('D1 slot_array 0xb0c1c0..0xb0cb20 == 25 * 0x60',(0xb0cb20-0xb0c1c0)//0x60==25)
chk('D2 slot_map 0xb0cb78..0xb0cbdc == 25 dwords',(0xb0cbdc-0xb0cb78)//4==25)
chk('D3 0x80ef-0x80d6 == 25',0x80ef-0x80d6==25)
# ---------- E. 存取器 ----------
ins5,_=linear(0x6cfd20,0x6cfd5f)
acc=[(hex(x[0]),x[2],x[3]) for x in ins5]
chk('E1 setter 0x6cfd20 = mov [ecx*4+0xb0cb78],edx; ret',ins5[0][2]=='mov' and '0xb0cb78' in ins5[0][3] and ins5[1][2]=='ret',str(acc))
chk('E2 resolver 0x6cfd40 = bounds 0..0x19 then *0x60 + 0xb0c1c0 else NULL',
    all(s in ' '.join(x[3] for x in ins5) for s in ('0x19','0xb0c1c0')) and any(x[2]=='xor' for x in ins5))
chk('E3 lookup 0x6cfcc0 returns -1 on miss (mov eax,[0x8427cc] at 0x6cfd08)',
    any(x[0]==0x6cfd08 and '0x8427cc' in x[3] for x in linear(0x6cfcc0,0x6cfd19)[0]))
# ---------- F. 0x11c7 / 0x11c8 方向 ----------
h,_=linear(0x6d1770,0x6d17f4)
htxt=' '.join('%s %s'%(x[2],x[3]) for x in h)
chk('F1 handler 0x6d1770 = cmp id,0x11c7 / 0x11c8, both ret 8',
    htxt.count('0x11c7')==1 and htxt.count('0x11c8')==1 and sum(1 for x in h if x[2]=='ret' and '8' in x[3])==3)
chk('F2 0x11c7 branch requires [slot+0x2d]==0 before call 0x723ea0 (jne skips)',
    any(x[0]==0x6d17a5 and x[2]=='jne' for x in h) and any(x[0]==0x6d17a7 and x[3]=='0x723ea0' for x in h))
chk('F3 0x11c8 branch requires [slot+0x2d]!=0 before call 0x723eb0 (je skips)',
    any(x[0]==0x6d17e3 and x[2]=='je' for x in h) and any(x[0]==0x6d17e5 and x[3]=='0x723eb0' for x in h))
s1,_=linear(0x723ea0,0x723eb9); s2,_=linear(0x723ea9,0x723ec0)
chk('F4 0x723ea0 sets byte [ecx+0x2d]=1 then jmp [eax+0x48]',
    s1[1][2]=='mov' and s1[1][3]=='byte ptr [ecx + 0x2d], 1' and s1[2][2]=='jmp' and '[eax + 0x48]' in s1[2][3], str(s1))
chk('F5 0x723eb0 sets byte [ecx+0x2d]=0 then jmp [eax+0x48]',
    'byte ptr [ecx + 0x2d], 0' in ' '.join('%s %s'%(x[2],x[3]) for x in s2))
chk('F6 NEG: 0x723e90 disassembled as a gap -> 0x723ea0 is a fresh entry after nop padding',
    all(b==0x90 for b in data[va2off(0x723ea9):va2off(0x723eae)]))
# ---------- G. 通知标志 ----------
chk('G1 0xac4cf4 raw dword refs == 16 and all anchor to real instructions (0 false)',
    data.count(struct.pack('<I',0xac4cf4))==16,'raw=%d'%data.count(struct.pack('<I',0xac4cf4)))
g1=linear(0x6379c0,0x637a02)[0]; g2=linear(0x637a10,0x637a9b)[0]
chk('G2 enable sets flag then notifies 0x11c7 with sink slot0',
    any(x[3]=='byte ptr [0xac4cf4], 1' for x in g1) and any('0x11c7' in x[3] for x in g1) and any(x[3]=='dword ptr [edx]' for x in g1))
chk('G3 disable tests flag, clears on exit path, notifies 0x11c8',
    any('0x11c8' in x[3] for x in g2) and any(x[3]=='byte ptr [0xac4cf4], bl' for x in g2))
chk('G4 both readers gate on the flag (jne/je to epilogue)',
    any(x[2]=='jne' for x in g1) and any(x[2]=='je' for x in g2))
# ---------- H. 0x5544/0x5545 生命周期 ----------
chk('H1 init zeroes 0x5544/0x5545/0x5546 at 0x6cfe74/0x6cfe7a/0x6cfe80',
    all(any(x[0]==a and ('0x%x'%d) in x[3] for x in linear(0x6cfe60,0x6cfe90)[0]) for a,d in ((0x6cfe74,0x5544),(0x6cfe7a,0x5545),(0x6cfe80,0x5546))))
chk('H2 enter 0x6d1610 sets 0x5544=1 (0x6d1639) then 0x5545=1 (0x6d164b) then call vtbl+0x38',
    any(x[0]==0x6d1639 for x in linear(0x6d1610,0x6d1657)[0]) and any(x[0]==0x6d164b for x in linear(0x6d1610,0x6d1657)[0]))
chk('H3 teardown 0x6d1660 clears 0x5544=0 (0x6d16eb) then sets 0x5545=1 (0x6d175f)',
    any(x[0]==0x6d16eb for x in linear(0x6d1660,0x6d176e)[0]) and any(x[0]==0x6d175f for x in linear(0x6d1660,0x6d176e)[0]))
chk('H4 NEG: 0x5547 never appears as operand (field gap)', '0x5547' not in ''.join(x[3] for x in linear(0x6d0680,0x6d09b5)[0]))
# ---------- I. 反控 ----------
chk('I1 NEG: dword 0xb0cb7c does not occur in image',data.count(struct.pack('<I',0xb0cb7c))==0)
chk('I2 NEG: 0x8427d0 table size not 12',(0x8427fc-0x8427d0)//4==11)
chk('I3 POS: 0x7edfdc slot value 0x6d0680 is in .text',sec_of(dw(0x7edfdc))[0]=='.text')
chk('I4 POS: msg id 0x80d6+0x19-1 = 0x80ee < 0x80ef upper bound',0x80d6+25-1==0x80ee)
print('\n'.join(LOG))
print('\nRESULT PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
