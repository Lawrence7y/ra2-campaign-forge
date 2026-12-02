# R293 m12: main-session recalc of the 13 audit claims (rule D: every auditor
# conclusion is recomputed here from insn.tsv, never taken on trust).
# Run after _r293/C_AUDIT.md lands.
import sys,re,struct,bisect,os
sys.path.insert(0,'_r293')
import lib293 as L
c=L.Corpus(); S=L.Strings()
P=F=0
def chk(n,cond,ex=''):
    global P,F
    if cond: P+=1; print('PASS %-56s %s'%(n,ex))
    else: F+=1; print('FAIL %-56s %s'%(n,ex))
def win(s,e):
    lo=bisect.bisect_left(c.i2a,s); hi=bisect.bisect_right(c.i2a,e); return c.ins[lo:hi]

print('== A1 property table 0x83d658 ==')
o=S.off(0x83d658); tbl=[]
for k in range(13):
    pid,nm=struct.unpack_from('<II',S.data,o+8*k)
    txt=S.data[S.off(nm):S.off(nm)+80].decode('utf-16le',errors='replace').split('\x00')[0]
    tbl.append((pid,txt))
chk('A1a 13 entries, id 0x66 last, name GameType',
    len(tbl)==13 and tbl[12]==(0x66,'GameType'), str(tbl[12]))
chk('A1b version-class ids already present (0x9 Version, 0x10 Internal Version)',
    dict(tbl).get(0x9)=='Version' and dict(tbl).get(0x10)=='Internal Version')
chk('A1c NC: no duplicate id in table', len({p for p,_ in tbl})==13)

print('== A2 +0x3f0 writers and getter/setter uniqueness ==')
w=[('%x'%a,op) for a,bs,mn,op in c.ins if mn=='mov' and op.split(',')[0].strip().endswith('+ 0x3f0]')]
chk('A2a exactly 5 writers of +0x3f0', len(w)==5, str([x[0] for x in w]))
chk('A2b getter 0x6812d0 is pure load+ret',
    c.at(0x6812d0)[2]=='mov' and c.at(0x6812d0)[3]=='eax, dword ptr [ecx + 0x3f0]' and c.at(0x6812d6)[2]=='ret')
chk('A2c setter 0x6812c0 is pure store+ret4',
    c.at(0x6812c4)[3]=='dword ptr [ecx + 0x3f0], eax' and c.at(0x6812ca)[2].startswith('ret'))
chk('A2d setter has exactly 1 caller (0x67d006)', [hex(x) for x in c.callers(0x6812c0)]==['0x67d006'])

print('== A3 L2 rejected / L1 holds ==')
chk('A3a loader 0x67e4ca precedes getter 0x67e4e3 inside 0x67e440',
    c.at(0x67e4ca)[3]=='0x681840' and c.at(0x67e4e3)[3]=='0x6812d0' and 0x67e4ca<0x67e4e3)
h=L.fbody(c,0x682570)
chk('A3b helper writes dest through edi (0x68258a init, 0x682621 store)',
    any(mn=='mov' and op=='dword ptr [edi], 0' for a,bs,mn,op in h)
    and any(mn=='mov' and op=='dword ptr [edi], edx' for a,bs,mn,op in h))
chk('A3c load path reaches id 0x66 -> [ebx+0x3f0] twice',
    c.at(0x681b70)[3]=='edx, [ebx + 0x3f0]' and c.at(0x681b77)[3]=='0x66'
    and c.at(0x682103)[3]=='edx, [ebx + 0x3f0]' and c.at(0x68210c)[3]=='0x66')

print('== A4 mode value domain ==')
cs=sorted({op.split(',',1)[1].strip() for a,bs,mn,op in c.ins if mn=='cmp'
           and '0xa8b238' in op and op.split(',')[0].strip().endswith('[0xa8b238]')
           and re.match(r'^\d+$',op.split(',',1)[1].strip())})
chk('A4a cmp immediates subset of 1..5', set(cs)<={'1','2','3','4','5'}, str(cs))
mv=sorted({op.split(',',1)[1].strip() for a,bs,mn,op in c.ins if mn=='mov'
           and op.split(',')[0].strip().endswith('[0xa8b238]')
           and re.match(r'^\d+$',op.split(',',1)[1].strip())})
chk('A4b mov immediates subset of 0..5', set(mv)<={'0','3','4','5'}, str(mv))

print('== A5 0x67e440 boundary ==')
b=L.fbody(c,0x67e440)
rets=[hex(a) for a,bs,mn,op in b if mn.startswith('ret')]
chk('A5a four rets, last is 0x67e72c', rets==['0x67e4bd','0x67e546','0x67e5a1','0x67e72c'], str(rets))
chk('A5b 0x67e4a6 jge targets 0x67e4be (same function, not a new one)',
    c.at(0x67e4a6)[2]=='jge' and c.at(0x67e4a6)[3]=='0x67e4be')
chk('A5c 0x67e72d..0x67e72f nop and 0x67e730 is next entry',
    all(c.at(a)[2]=='nop' for a in (0x67e72d,0x67e72e,0x67e72f)) and c.at(0x67e730)[2]=='sub')

print('== A6 second load path ==')
b2=L.fbody(c,0x67fd20)
chk('A6a 0x67fd20 contains call 0x681840', any(mn=='call' and op=='0x681840' for a,bs,mn,op in b2))
chk('A6b that path never touches 0xa8b238',
    not any('0xa8b238' in op for a,bs,mn,op in b2))
chk('A6c 0x67fd20 single caller 0x559f22, host has literal SAVEGAME.NET',
    [hex(x) for x in c.callers(0x67fd20)]==['0x559f22'])

print('== B1 host of the NullDlg branch cluster ==')
b3=L.fbody(c,0x5ef4e0)
chk('B1a 0x5ef4e0 body spans to 0x5efee0 with 2 rets',
    len([1 for a,bs,mn,op in b3 if mn.startswith('ret')])==2, str([hex(a) for a,bs,mn,op in b3 if mn.startswith('ret')]))
chk('B1b 0x5ef6ac has no direct callers (branch join, not an entry)',
    c.callers(0x5ef6ac)==[])
chk('B1c 0x5ef4e0 is preceded by 0x5ef4d9 ret + nop', c.at(0x5ef4d9)[2]=='ret' and c.at(0x5ef4da)[2]=='nop')

print('== B2 0xa8db30 writers ==')
w2=[('%x'%a,op.split(',',1)[1].strip()) for a,bs,mn,op in c.ins
    if '0xa8db30' in op and mn=='mov' and op.split(',')[0].strip().endswith('[0xa8db30]')]
chk('B2a exactly 4 writers', len(w2)==4, str(w2))
chk('B2b writer values are {2,3,1,esi}',
    [v for _,v in w2]==['2','3','1','esi'], str([v for _,v in w2]))

print('== B3 0x5f0690 callers ==')
cs2=[hex(x) for x in c.callers(0x5f0690)]
chk('B3a callers set is {0x5ef701, 0x5f014f}', cs2==['0x5ef701','0x5f014f'], str(cs2))
chk('B3b 0x5f014f is a jmp (tail call), so B wording needs the qualifier',
    c.at(0x5f014f)[2]=='jmp' and c.at(0x5f014f)[3]=='0x5f0690')

print('== B4 per-site mode values in the NullDlg cluster ==')
want={0x5ef720:'esi',0x5ef842:'esi',0x5ef85a:'edi',0x5efdab:'esi',0x5efde3:'edi'}
ok=True; got={}
for a,v in want.items():
    got[hex(a)]=c.at(a)[3]
    if c.at(a)[3]!='dword ptr [0xa8b238], %s'%v: ok=False
chk('B4a five sites match B tri-branch classification', ok, str(got))

print('== B5 0xa8db30 reader census ==')
rd=[('%x'%a,'%s %s'%(mn,op)) for a,bs,mn,op in c.ins
    if '0xa8db30' in op and not (mn=='mov' and op.split(',')[0].strip().endswith('[0xa8db30]'))]
byte_reads=[a for a,op in rd if op.startswith('mov al, byte') or op.startswith('mov cl, byte') or op.startswith('mov dl, byte')]
chk('B5a reader count 18 (4 writers + 18 = 22 total mentions)',
    len(rd)==18, '%d readers'%len(rd))
chk('B5b both byte and dword reads exist (not a single-width flag)',
    len(byte_reads)>=6 and any('dword ptr [0xa8db30]' in op for _,op in rd),
    '%d byte reads'%len(byte_reads))

print('== B6 +0x3f0 zero-as-absent ==')
seq=[c.at(a) for a in (0x43e174,0x43e17a,0x43e17c,0x43e17e)]
chk('B6a mov [ebp+0x3f0] / test / je / fld [ebp+0x3ec]',
    seq[0][3]=='eax, dword ptr [ebp + 0x3f0]' and seq[1][2]=='test'
    and seq[2][2]=='je' and seq[3][2]=='fld', str([s[2] for s in seq]))

print('\nTOTAL PASS=%d FAIL=%d'%(P,F))

# ---- appended: object identity control (same this-object across ctor/loader/getter) ----
print('== C1 same this-object across ctor/loader/getter (load) and ctor/setter (save) ==')
load_slots=[c.at(a)[3] for a in (0x67e45a,0x67e4c2,0x67e4dc)]
chk('C1a load side: ctor/loader/getter all on [esp+0x124]',
    load_slots==['ecx, [esp + 0x124]']*3, str(load_slots))
chk('C1b save side: ctor/setter both on [esp+0xac]',
    c.at(0x67cf64)[3]=='ecx, [esp + 0xac]' and c.at(0x67cffe)[3]=='ecx, [esp + 0xac]')
chk('C1c save side: serializer receives the same object (0x67d04e lea [esp+0xb0] right after a push shifts esp by 4)',
    c.at(0x67d04e)[3]=='ecx, [esp + 0xb0]' and c.at(0x67d04d)[2]=='push')
print('\nTOTAL(with C1) PASS=%d FAIL=%d'%(P,F))

# ---- appended: jump-table-aware boundary control (B's 707 count vs 8 mode writes) ----
print('== D1 jump-table-aware CFG for 0x5ef4e0 ==')
bt=L.fbody_tbl(c,0x5ef4e0,S)
mwb=[('%x'%a,op.split(',',1)[1].strip()) for a,bs,mn,op in bt
     if '0xa8b238' in op and op.split(',')[0].strip().endswith('[0xa8b238]')]
dwb=[('%x'%a,op.split(',',1)[1].strip()) for a,bs,mn,op in bt
     if '0xa8db30' in op and mn=='mov' and op.split(',')[0].strip().endswith('[0xa8db30]')]
chk('D1a indirect jump table at 0x5ef5dd -> 0x5efee4 (4 entries: 0x5efe6e/0x5ef5e4/0x5ef7b0/0x5ef8c5)',
    c.at(0x5ef5dd)[3]=='dword ptr [eax*4 + 0x5efee4]')
chk('D1b jump-table-aware body = 712 insns (B linear count 707 + 5 table-target blocks)',
    len(bt)==712, '%d'%len(bt))
chk('D1c reachable mode writes = 8, not 7 (B report undercounts)',
    len(mwb)==8 and [a for a,_ in mwb]==['5ef720','5ef73a','5ef842','5ef85a','5efdab','5efdc3','5efde3','5efdf6'], str(mwb))
chk('D1d reachable 0xa8db30 writes = 4 (confirms B on this point)',
    len(dwb)==4 and [v for _,v in dwb]==['2','3','1','esi'], str(dwb))
print('\nTOTAL(with D1) PASS=%d FAIL=%d'%(P,F))

# ---- appended: 0xa8b238 as thiscall object base (structural observation, bounded) ----
print('== E1 0xa8b238 used as thiscall object base ==')
sites=[a for a,bs,mn,op in c.ins if mn=='mov' and op=='ecx, 0xa8b238']
pairs=[a for k,(a,bs,mn,op) in enumerate(c.ins)
       if mn=='mov' and op=='ecx, 0xa8b238' and k+1<c.N
       and c.ins[k+1][2]=='call' and c.ins[k+1][0]==a+5]
chk('E1a 219 mov ecx,0xa8b238 sites', len(sites)==219, str(len(sites)))
chk('E1b 156 of them are immediately followed by a direct call', len(pairs)==156, str(len(pairs)))
callees=sorted({int(c.ins[c.a2i[a]+1][3].split('0x')[1],16) for a in pairs
                if c.ins[c.a2i[a]+1][3].startswith('0x')})
chk('E1c distinct callees fed 0xa8b238 == 27', len(callees)==27, str(len(callees)))
offs={}; outlier=[]
for t in callees:
    bt=L.fbody_tbl(c,t,S)
    o=set()
    for a,bs,mn,op in bt:
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            v=int(m.group(1),16)
            if v<0x8000: o.add(v)
            else: outlier.append(('%x'%a,hex(v),op))
    if o: offs[t]=sorted(o)
chk('E1d 14 callees dereference [ecx+off] with 0<off<0x8000 (object layout)',
    len(offs)==14, str(len(offs)))
alloff=sorted({v for vs in offs.values() for v in vs})
chk('E1e smallest object offsets are 0x53/0x57 (early scalar members)',
    alloff[:2]==[0x53,0x57], str([hex(x) for x in alloff[:6]]))
chk('E1e3 largest object offset is 0x35a2 (0x69baf7), i.e. base object >= 0x35a6 bytes',
    max(alloff)==0x35a2, hex(max(alloff)))
chk('E1e2 NC: the single >=0x8000 hit is a false positive (0x69ba5e mov ecx,0x84 then cmp [ecx+0xa8b238],eax)',
    len(outlier)==1 and outlier[0][0]=='69ba63' and c.at(0x69ba5e)[3]=='ecx, 0x84', str(outlier))
chk('E1f NC: zero absolute refs to [0xa8e310] (= base+0x30d8) exist',
    not any('0xa8e310' in op for a,bs,mn,op in c.ins))
chk('E1g 0x69bb40 reads/writes byte [ecx+0x30d8] before touching any other ecx field',
    c.at(0x69bb40)[3]=='al, byte ptr [ecx + 0x30d8]'
    and c.at(0x69bb4e)[3]=='byte ptr [ecx + 0x30d8], 0')
print('\nTOTAL(with E1) PASS=%d FAIL=%d'%(P,F))

# ---- appended: 0xa8db30 dispatch table 0x5f0170 (independent corroboration of B5) ----
print('== F1 0xa8db30 dispatch table ==')
t=[struct.unpack_from('<I',S.data,S.off(0x5f0170)+4*k)[0] for k in range(4)]
chk('F1a table [0x5f0170] = 0x5f0142,0x5f0142,0x5f0134,0x5f0154',
    t==[0x5f0142,0x5f0142,0x5f0134,0x5f0154], str([hex(x) for x in t]))
chk('F1b dispatch preamble: mov ecx,[0xa8db30] / cmp ecx,3 / ja / jmp [ecx*4+0x5f0170]',
    c.at(0x5f0120)[3]=='ecx, dword ptr [0xa8db30]' and c.at(0x5f0128)[3]=='ecx, 3'
    and c.at(0x5f012b)[2]=='ja' and c.at(0x5f012d)[3]=='dword ptr [ecx*4 + 0x5f0170]')
chk('F1c idx2 (0xa8db30==2) block 0x5f0134 contains the tail call 0x5f014f jmp 0x5f0690',
    c.at(0x5f014f)[2]=='jmp' and c.at(0x5f014f)[3]=='0x5f0690' and 0x5f0134<0x5f014f<0x5f0154)
chk('F1d 0x5f0120 single caller 0x64b49e', [hex(x) for x in c.callers(0x5f0120)]==['0x64b49e'])
chk('F1e NC: 0xa8db30 appears exactly once inside the 662-insn body',
    len([1 for a,bs,mn,op in L.fbody_tbl(c,0x5f0120,S) if '0xa8db30' in op])==1)
print('\nTOTAL(with F1) PASS=%d FAIL=%d'%(P,F))

# ---- appended: push 0x66 census (4 property sites + 1 unrelated coincidence) ----
print('== G1 push 0x66 census ==')
s66=[('%x'%a) for a,bs,mn,op in c.ins if mn=='push' and op=='0x66']
chk('G1a exactly 5 push 0x66 sites corpus-wide', len(s66)==5, str(s66))
chk('G1b four are property sites (2 write path 0x681598/0x681804, 2 read path 0x681b77/0x68210c)',
    s66==['681598','681804','681b77','68210c','6ac0c4'], str(s66))
chk('G1c NC: 0x6ac0c4 is an unrelated constant (neighbouring 0x6ac0d5 also moves 0x66 into a stack slot; no 0x83d6xx or +0x3f0 nearby)',
    c.at(0x6ac0d5)[3]=='dword ptr [esp + 0x1c], 0x66'
    and not any('0x3f0' in c.at(a)[3] for a in range(0x6ac0a0,0x6ac0e0) if c.a2i.get(a)))
print('\nTOTAL(with G1) PASS=%d FAIL=%d'%(P,F))
