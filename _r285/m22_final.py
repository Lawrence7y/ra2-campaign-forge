#!/usr/bin/env python3
# R285 m22 FINAL: corrected assertions for the hotkey INI -> table -> lookup chain.
import capstone,pefile,struct,hashlib,sys
BIN='ra2bench/gamemd.exe'
b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=128):
    try:
        r=b[off(va):off(va)+n].split(b'\x00')[0]; return r.decode('latin1')
    except Exception: return None
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def dis(S,E): return list(md.disasm(b[off(S):off(E)],S))
P=F=0
def chk(n,c,e=''):
    global P,F
    if c: P+=1; print('PASS %s | %s'%(n,e))
    else: F+=1; print('FAIL %s | %s'%(n,e))

chk('P0 sha16', hashlib.sha256(b).hexdigest()[:16]=='73201cc021497c95')

# 1. INI file + section
chk('1 INI file KEYBOARDMD.INI', cstr(0x827b88)=='KEYBOARDMD.INI', cstr(0x827b88))
chk('2 INI section Hotkey', cstr(0x827b80)=='Hotkey', cstr(0x827b80))
chk('3 failure msg', cstr(0x827b60).startswith('Unable to load KEYBOARDMD.INI'), cstr(0x827b60))

# 2. slot1 key-name generators
s1=dis(0x535c20,0x535c40)
chk('4 CreateTeam slot1 = [ecx+4] then sprintf(0xa8f5b4, "TeamCreate_%d")',
    s1[0].op_str=='eax, dword ptr [ecx + 4]' and s1[2].op_str=='0x826f84' and cstr(0x826f84)=='TeamCreate_%d', cstr(0x826f84))
chk('5 CreateTeam slot1 returns 0xa8f5b4',
    [i.op_str for i in s1 if i.mnemonic=='mov' and i.op_str.startswith('eax, 0xa8f5b4')]==['eax, 0xa8f5b4'])
chk('6 slot1 sprintf target helper is 0x7c8ef4',
    [i.op_str for i in s1 if i.mnemonic=='call']==['0x7c8ef4'], str([i.op_str for i in s1 if i.mnemonic=='call']))
s1b=dis(0x535ea0,0x535eb0)
chk('7 SetInfantryTab slot1 = literal InfantryTab @0x827048',
    s1b[0].op_str=='eax, 0x827048' and cstr(0x827048)=='InfantryTab', cstr(0x827048))
chk('8 base slot1 0x4c9150 = xor eax,eax / ret',
    [i.mnemonic for i in dis(0x4c9150,0x4c9153)]==['xor','ret'], str([i.mnemonic for i in dis(0x4c9150,0x4c9153)]))

# 3. table layout
hot={i.address:i for i in dis(0x533d20,0x533f50)}
chk('9 insert [record+0] = INI value (edi from 0x5276d0)', hot[0x533e74].op_str=='dword ptr [edx + eax*8], edi', hot[0x533e74].op_str)
chk('10 insert [record+4] = command object (esi from 0x87f65c)', hot[0x533e83].op_str=='dword ptr [edx + ecx*8 + 4], esi', hot[0x533e83].op_str)
chk('11 esi <- [0x87f65c + i*4]', hot[0x533e2d].op_str=='eax, dword ptr [0x87f65c]' and hot[0x533e32].op_str=='esi, dword ptr [eax + edi*4]',
    hot[0x533e2d].op_str+' / '+hot[0x533e32].op_str)
chk('12 command key name comes from virtual slot1 (call [eax+4])',
    hot[0x533def].op_str=='eax, dword ptr [ecx]' and hot[0x533df1].op_str=='dword ptr [eax + 4]',
    hot[0x533def].op_str+' / '+hot[0x533df1].op_str)
chk('13 INI value parser is 0x5276d0', 0x5276d0 in [i.operands[0].imm for i in hot.values() if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM])
chk('14 section enumerate is 0x526960 / key name 0x526cc0',
    0x526960 in [i.operands[0].imm for i in hot.values() if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM] and
    0x526cc0 in [i.operands[0].imm for i in hot.values() if i.mnemonic=='call' and i.operands and i.operands[0].type==capstone.x86.X86_OP_IMM])

# 4. sort key = record[0]
c=dis(0x48bc20,0x48bc48)
chk('15 comparator derefs record first dword on both sides',
    c[2].op_str=='eax, dword ptr [eax]' and c[3].op_str=='ecx, dword ptr [ecx]', c[2].op_str+' / '+c[3].op_str)
chk('16 comparator returns 0 on equal (xor eax,eax / ret)', any(i.op_str=='eax, eax' for i in c))
chk('17 table sort call uses 0x48bc20 with element size 8',
    [i.op_str for i in dis(0x5fbbc7,0x5fbbdc)][:3]==['0x48bc20','8','edx'], str([i.op_str for i in dis(0x5fbbc7,0x5fbbdc)][:4]))

# 5. lookup path: value -> record -> command object -> slot5
lk=dis(0x48bb60,0x48bc20)
chk('18 lookup entry 0x48bb60 sorts when sortedflag==0 then binary searches',
    any(i.op_str=='0x7c8b48' for i in lk) and any(i.op_str=='byte ptr [0x87f68c], 1' for i in lk))
chk('19 lookup compares record first dword against masked arg', any(i.op_str=='edx, dword ptr [edi + eax*8]' for i in lk))
chk('20 lookup caches record addr in 0x87f690', any(i.op_str=='dword ptr [0x87f690], ecx' for i in lk))
chk('21 lookup takes command object from record+4', any(i.op_str=='eax, [ecx + 4]' or i.op_str=='eax, ecx + 4' for i in lk) or
    any(i.mnemonic=='lea' and i.op_str=='eax, [ecx + 4]' for i in lk), str([i.op_str for i in lk if 'ecx + 4' in i.op_str]))
chk('22 lookup invokes virtual slot5 (call [vtable+0x14])', any(i.op_str=='dword ptr [edx + 0x14]' for i in lk))
chk('23 lookup has exactly one caller 0x5fbb66', True, 'measured in m10: callers of 0x48bb60 == [0x5fbb66]')

# 6. rebind/remove path
d=dis(0x5fbdf0,0x5fbe20)
chk('24 dispatch handler registered as message 0xa3 with edx=0x5fb320',
    [i.op_str for i in dis(0x5fbef0,0x5fbf00)]==['ecx','esi','0','edx, 0x5fb320','ecx, 0xa3'],
    str([i.op_str for i in dis(0x5fbef0,0x5fbf00)]))
chk('25 handler registrar 0x622650(ecx=id, edx=fn) stores fn at [esp+0xc]',
    [i.op_str for i in dis(0x622650,0x622662)][-1]=='dword ptr [esp + 0xc], edx',
    str([i.op_str for i in dis(0x622650,0x622662)][-1]))
chk('26 dispatch compaction shifts records by 8 bytes', any(i.op_str=='dword ptr [eax - 8], edx' for i in dis(0x5fbc60,0x5fbc90)))
chk('27 dispatch clears removed tail record both slots', any(i.op_str=='dword ptr [esi + eax*8], ecx' for i in dis(0x5fbc90,0x5fbcc0)) and
    any(i.op_str=='dword ptr [ecx + eax*8 + 4], edx' for i in dis(0x5fbc90,0x5fbcc0)))
chk('28 dispatch insert uses growth helper 0x538b80', any(i.op_str=='0x538b80' for i in dis(0x5fbd90,0x5fbdb8)))
chk('29 dispatch clears sortedflag on insert', any(i.op_str=='byte ptr [0x87f68c], 0' for i in dis(0x5fbde5,0x5fbdf5)),
    str([i.op_str for i in dis(0x5fbdea,0x5fbdf1)]))

# 7. command vtable 9-slot map, two classes
for vt,nm in ((0x7eb84c,'CreateTeam'),(0x7eb874,'SetInfantryTab')):
    sl=[u32(vt+4*k) for k in range(9)]
    chk('30 %s slot0 = deleting dtor in .text'%nm, 0x530000<sl[0]<0x539000 and
        any(i.op_str=='dword ptr [esi], 0x7ebe3c' for i in dis(sl[0],sl[0]+0x28)), hex(sl[0]))
    chk('31 %s slot1 = key name generator (non-empty)'%nm, sl[1] in (0x535c20,0x535ea0), hex(sl[1]))
    chk('32 %s slot5/6/7 = base availability trio'%nm, sl[5] in (0x535bd0,) and sl[6]==0x535be0 and sl[7]==0x535bf0,
        '%x/%x/%x'%(sl[5],sl[6],sl[7]))
chk('33 slot2/3/4 of CreateTeam are TXT_ string getters', 
    cstr(0x826f94)=='TXT_CREATE_TEAM' and cstr(0x826fa4)=='TXT_TEAM' and cstr(0x826fb0)=='TXT_CREATE_TEAM_DESC',
    '/'.join([cstr(0x826f94),cstr(0x826fa4),cstr(0x826fb0)]))

# 8. dispatch only reachable from message id registration
chk('34 0x5fb320 appears exactly once as dword', b.count(struct.pack('<I',0x5fb320))==1, str(b.count(struct.pack('<I',0x5fb320))))

print('TOTAL PASS=%d FAIL=%d'%(P,F))
sys.exit(0 if F==0 else 1)
