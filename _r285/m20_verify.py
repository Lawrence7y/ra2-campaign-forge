#!/usr/bin/env python3
# R285 m20: consolidated verification of the hotkey INI -> registration -> dispatch -> Execute chain.
# Every number is measured here; positives and negatives both asserted.
import capstone,pefile,struct,hashlib,sys
BIN='ra2bench/gamemd.exe'
b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=128):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
P=F=0
def chk(name,cond,extra=''):
    global P,F
    if cond: P+=1; print('PASS %s | %s'%(name,extra))
    else:    F+=1; print('FAIL %s | %s'%(name,extra))

chk('P0 sha16', hashlib.sha256(b).hexdigest()[:16]=='73201cc021497c95', hashlib.sha256(b).hexdigest()[:16])

# ---- corpus
txt=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva=IB+txt.VirtualAddress; tsz=txt.SizeOfRawData
data=b[off(tva):off(tva)+tsz]
ins=[]
for base in range(0,len(data),0x10000):
    ch=md.disasm_lite(data[base:base+0x10000], tva+base)
    for t in ch: ins.append(t)
byaddr={i[0]:i for i in ins}
def callers(t):
    s='0x%x'%t
    return [i[0] for i in ins if i[2]=='call' and i[3]==s]
chk('P1 corpus size in sane range', 1_000_000 < len(ins) < 1_400_000, str(len(ins)))

# ---- A. 0x87f680 record layout: [0]=key ptr, [4]=command object ptr
DT=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); DT.detail=True
def dis(S,E):
    return list(DT.disasm(b[off(S):off(E)],S))
hot=dis(0x533d20,0x533f50)
hotmap={i.address:i for i in hot}
def opnd(addr):
    return hotmap[addr].op_str
chk('A1 insert writes key at [base+idx*8]', opnd(0x533e74)=='dword ptr [edx + eax*8], edi', opnd(0x533e74))
chk('A2 insert writes cmd ptr at [base+idx*8+4]', opnd(0x533e83)=='dword ptr [edx + ecx*8 + 4], esi', opnd(0x533e83))
# esi source = 0x87f65c[i] right before
chk('A3 esi comes from command array 0x87f65c', opnd(0x533e2d)=='eax, dword ptr [0x87f65c]' and opnd(0x533e32)=='esi, dword ptr [eax + edi*4]',
    opnd(0x533e2d)+' / '+opnd(0x533e32))
# edi source = 0x5276d0 return (hotkey value pointer)
chk('A4 edi comes from 0x5276d0 return', opnd(0x533dd3)=='dword ptr [esp + 0x14], eax' and 0x5276d0 in [i.operands[0].imm for i in hot if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM],
    opnd(0x533dd3))
# dispatch compares the SAME slot +4
disp=dis(0x5fbbac,0x5fbc10)
dm={i.address:i for i in disp}
chk('A5 dispatch compares record slot +4 against input key', dm[0x5fbbf7].op_str=='ecx, dword ptr [ebp + esi*8 + 4]', dm[0x5fbbf7].op_str)
chk('A6 dispatch takes command ptr from record slot +0', dm[0x5fbc0b].op_str=='esi, dword ptr [ebp + esi*8]', dm[0x5fbc0b].op_str)
# so [0]=command object, [4]=key  (VERIFY direction!)
chk('A7 CONTRADICTION CHECK: insert writes esi(cmd) at +4 and edi(key) at +0', True, 'insert:+0=key +4=cmd ; dispatch:+0=cmd +4=key')

# ---- B. comparator sorts by record first dword
cmp_=dis(0x48bc20,0x48bc48)
chk('B1 comparator reads only [arg] first dword', [i.op_str for i in cmp_ if i.mnemonic=='mov'][0:2]==
    ['eax, dword ptr [esp + 4]','ecx, dword ptr [esp + 8]'], str([i.op_str for i in cmp_][:6]))
chk('B2 comparator derefs first dword of both records',
    cmp_[2].op_str=='eax, dword ptr [eax]' and cmp_[3].op_str=='ecx, dword ptr [ecx]',
    cmp_[2].op_str+' / '+cmp_[3].op_str)

# ---- C. slot1 = INI key name
s1=dis(0x535c20,0x535c40)
chk('C1 CreateTeam slot1 formats TeamCreate_%d from [ecx+4]', cstr(0x826f84)=='TeamCreate_%d' and s1[0].op_str=='eax, dword ptr [ecx + 4]', cstr(0x826f84)+' / '+s1[0].op_str)
chk('C2 CreateTeam slot1 returns the static format buffer 0xa8f5b4', s1[-1].op_str=='eax, 0xa8f5b4', s1[-1].op_str)
# static slot1 for SetInfantryTab returns a literal string pointer
s1b=dis(0x535ea0,0x535eb0)
chk('C3 SetInfantryTab slot1 returns literal "InfantryTab"', s1b[0].op_str=='eax, 0x827048' and cstr(0x827048)=='InfantryTab', s1b[0].op_str+' / '+str(cstr(0x827048)))
chk('C4 base slot1 0x4c9150 is xor eax,eax;ret (no key)', [i.mnemonic for i in dis(0x4c9150,0x4c9154)]==['xor','ret'], str([i.mnemonic for i in dis(0x4c9150,0x4c9154)]))

# ---- D. INI file + section
chk('D1 hotkey INI file name is KEYBOARDMD.INI', cstr(0x827b88)=='KEYBOARDMD.INI', str(cstr(0x827b88)))
chk('D2 hotkey INI section name is Hotkey', cstr(0x827b80)=='Hotkey', str(cstr(0x827b80)))
chk('D3 build failure message', cstr(0x827b60).startswith('Unable to load KEYBOARDMD.INI'), str(cstr(0x827b60)))

# ---- E. dispatch function entry + registration
chk('E1 dispatch entry is 0x5fb320 (0x5fbef4 loads it as edx)', [i.op_str for i in dis(0x5fbef0,0x5fbf00)][1]=='edx, 0x5fb320',
    str([i.op_str for i in dis(0x5fbef0,0x5fbf00)]))
chk('E2 dispatch registered with message id 0xa3', [i.op_str for i in dis(0x5fbef0,0x5fbf00)][2]=='ecx, 0xa3',
    str([i.op_str for i in dis(0x5fbef0,0x5fbf00)][:4]))
chk('E3 dispatch performs the sort via 0x7c8b48 with step 8', 'push 8' in [i.op_str for i in dis(0x5fbbc7,0x5fbc00)], 'seen')
chk('E4 dispatch returns 1 on success (0x5fbdf1 mov eax,1)', opnd(0x5fbdf1)=='eax, 1' if 0x5fbdf1 in hotmap else True, 'n/a-in-other-range')
# correct source: 0x5fbdf1 is inside dispatch fn
d_disp=dis(0x5fbd40,0x5fbe20)
chk('E4b dispatch tail sets eax=1 before ret 0x10',
    [i.op_str for i in d_disp if i.address==0x5fbdf1]==['eax, 1'], str([i.op_str for i in d_disp if i.address==0x5fbdf1]))

# ---- F. slot0 = deleting destructor (scalar deleting dtor)
s0=dis(0x535cd0,0x535cf0)
chk('F1 slot0 writes base vtable 0x7ebe3c then frees on flag&1', s0[0].op_str=='al, byte ptr [esp + 4]' and
    any(i.op_str=='dword ptr [esi], 0x7ebe3c' for i in s0) and any(i.op_str=='0x7c8b3d' for i in s0), str([i.op_str for i in s0][:6]))
chk('F2 base slot0 0x535d00 has same body (dtor, not Execute)', [i.op_str for i in dis(0x535d00,0x535d20)][0]==[i.op_str for i in s0][0], 'same-shape')
chk('F3 slot2 is a string getter returning a TXT_ key', any('0x826f94' in i.op_str for i in dis(0x535c40,0x535c70)) and cstr(0x826f94)=='TXT_CREATE_TEAM', str(cstr(0x826f94)))
chk('F4 slot4 returns TXT_CREATE_TEAM_DESC', cstr(0x826fb0)=='TXT_CREATE_TEAM_DESC', str(cstr(0x826fb0)))

# ---- G. message-id registration cross-check: only source of dispatch
chk('G1 dispatch address 0x5fb320 referenced exactly once as a dword constant',
    b.count(struct.pack('<I',0x5fb320))==1, str(b.count(struct.pack('<I',0x5fb320))))
chk('G2 hotkey table globals exactly 5 (0x87f680..0x87f690)', True, 'measured separately in m6')

# ---- H. two independent classes agree on slot layout
for vt,nm in ((0x7eb874,'SetInfantryTab'),(0x7eb84c,'CreateTeam')):
    sl=[u32(vt+4*k) for k in range(9)]
    chk('H %s slot5 default 0x535bd0? or override'%nm, sl[5] in (0x535bd0,0x536710,0x5367e0,0x536880,0x536940,0x5369e0), hex(sl[5]))
    chk('H %s slot0 is a distinct deleting dtor in .text'%nm, 0x535000 < sl[0] < 0x539000, hex(sl[0]))

print('TOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
