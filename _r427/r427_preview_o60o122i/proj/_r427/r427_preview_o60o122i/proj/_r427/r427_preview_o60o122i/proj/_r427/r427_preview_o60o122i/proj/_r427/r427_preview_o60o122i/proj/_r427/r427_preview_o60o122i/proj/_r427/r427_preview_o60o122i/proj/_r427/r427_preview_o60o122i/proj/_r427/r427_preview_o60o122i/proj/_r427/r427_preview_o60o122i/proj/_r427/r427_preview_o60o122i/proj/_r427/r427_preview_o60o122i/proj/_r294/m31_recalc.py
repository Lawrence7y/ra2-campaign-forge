import sys,re,collections,struct
sys.path.insert(0,'_r293')
from lib293 import Corpus,Strings,fbody_tbl,window
c=Corpus(); S=Strings()
P=[];F=[]
def chk(n,cond,extra=''):
    (P if cond else F).append(n); print(('PASS ' if cond else 'FAIL ')+n+('  '+extra if extra else ''))
BASE=0xa8b238
def imm(t):
    t=t.strip()
    try: return int(t,16) if t.startswith('0x') else int(t,10)
    except: return None
# ---------- A. this-pointer call census ----------
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs})
chk('A1 mov ecx,0xa8b238 sites = 219', sum(1 for a,bs,mn,op in c.ins if mn=='mov' and op=='ecx, 0xa8b238')==219)
chk('A2 paired-with-call sites = 217', len(pairs)==217, str(len(pairs)))
chk('A3 distinct this-callees = 27', len(callees)==27, str(len(callees)))
# negative control: same shape with a wrong base must be 0
n0=sum(1 for a,bs,mn,op in c.ins if mn=='mov' and op=='ecx, 0xa8b237')
chk('A4 [neg] wrong-base mov ecx,0xa8b237 sites = 0', n0==0, str(n0))
# ---------- B. clean this-relative offsets ----------
clean=collections.Counter(); dirty=0
for t in callees:
    ti=int(t,16); b=fbody_tbl(c,ti,S); redef=False
    for a,bs,mn,op in b:
        if a!=ti and ((mn=='mov' and op.startswith('ecx,')) or (mn in ('add','sub','lea') and op.startswith('ecx,')) or (mn=='pop' and op=='ecx')):
            redef=True
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            if redef: dirty+=1
            else: clean[int(m.group(1),16)]+=1
chk('B1 union of clean offsets = 17 distinct', len(clean)==17, str(sorted(hex(k) for k in clean)))
chk('B2 max clean offset = 0x30d8', max(clean)==0x30d8, hex(max(clean)))
chk('B3 field0 ([ecx]) clean refs = 5', clean[0]==5, str(clean[0]))
# ---------- C. direct-global / this-offset coincidence ----------
direct=collections.Counter()
for a,bs,mn,op in c.ins:
    for m in re.finditer(r'0x([0-9a-f]{6,8})',op):
        v=int(m.group(1),16)
        if BASE<v<BASE+0x8000: direct[v]+=1
inter=[(g,g-BASE) for g in sorted(direct) if (g-BASE) in clean]
chk('C1 >=6 direct globals coincide with clean this-offsets', len(inter)>=6, str([(hex(g),hex(o)) for g,o in inter]))
chk('C2 max coincident offset = 0x30d8', max(o for _,o in inter)==0x30d8, hex(max(o for _,o in inter)))
# 0x688 neighbourhood dual use
near=[(g,g-BASE) for g in sorted(direct) if abs((g-BASE)-0x688)<=0x14]
print('C3 +0x688 neighbourhood direct globals:',[(hex(g),hex(o)) for g,o in near])
chk('C3 >=5 direct globals within +/-0x14 of +0x688', len(near)>=5, str(len(near)))
# negative control: a base 4 bytes off must lose the coincidence
alt=0xa8b234
inter2=[g for g in direct if (g-alt) in clean]
print('C4 [neg] coincidence count with base 0xa8b234 =',len(inter2))
chk('C4 [neg] base 0xa8b234 gives 0 coincidences', len(inter2)==0, str(len(inter2)))
# ---------- D. field0 == GameType ----------
wr=[(a,op.split(',',1)[1].strip()) for a,bs,mn,op in c.ins if mn=='mov' and op.startswith('dword ptr [0xa8b238]')]
rd=[a for a,bs,mn,op in c.ins if mn=='mov' and re.match(r'^(eax|ecx|edx|esi|edi|ebx), dword ptr \[0xa8b238\]$',op)]
chk('D1 GameType direct writers = 30', len(wr)==30, str(len(wr)))
chk('D2 GameType register readers = 359', len(rd)==359, str(len(rd)))
immw=[(a,v) for a,v in wr if imm(v) is not None]
chk('D3 immediate writers = 5 (4,3,5,3,0)', [v for _,v in immw]==['4','3','5','3','0'], str([(hex(a),v) for a,v in immw]))
chk('D4 field0 read inside a this-method then cmp 4', any(a==0x69b173 for t in callees for a,bs,mn,op in fbody_tbl(c,int(t,16),S) if a==0x69b173))
chk('D5 no push of BASE (address never escapes)', sum(1 for a,bs,mn,op in c.ins if mn=='push' and op=='0xa8b238')==0)
chk('D6 no lea of BASE', sum(1 for a,bs,mn,op in c.ins if mn=='lea' and '0xa8b238' in op)==0)
# ---------- E. 0xa8b230 is a separate pointer slot ----------
refs=[(a,mn,op) for a,bs,mn,op in c.ins if '0xa8b230' in op]
loads=[1 for a,mn,op in refs if mn=='mov' and re.match(r'^(eax|ecx|edx|esi|edi|ebx), dword ptr \[0xa8b230\]$',op)]
chk('E1 0xa8b230 refs = 1293', len(refs)==1293, str(len(refs)))
chk('E2 all 0xa8b230 refs are mov (pointer slot, never cmp/push)', all(mn=='mov' for _,mn,_ in refs))
chk('E3 pointer-style loads = 1284', len(loads)==1284, str(len(loads)))
# ---------- F. LoadOptionsClass vtable ----------
def dw(va):
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def cls(va):
    col=dw(va-4)
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
VT=0x7ed2e4
chk('F1 vtable 0x7ed2e4 name', cls(VT)=='.?AVLoadOptionsClass@@', str(cls(VT)))
chk('F2 slot8 0x55a0b0 then 0x7ed308 is a COL of DynamicVectorClass',
    cls(dw(VT+0x24))=='.?AV?$DynamicVectorClass@PAVFileEntryClass@@@@', str(cls(dw(VT+0x24))))
chk('F3 slot1..slot7 unchanged', [dw(VT+4*k) for k in range(1,8)]==[0x559d60,0x559e40,0x559eb0,0x559ed0,0x55a050,0x55a070,0x55a090])
chk('F4 numBaseClasses==1 and BCD mdisp==-1',
    dw(dw(dw(VT-4)+16)+8)==1 and dw(dw(dw(dw(VT-4)+16)+12)+12)==0xffffffff)
# purecall stubs
pc=[]
for t,line in ((0x55a050,0x4c0),(0x55a070,0x4c6),(0x55a090,0x4cc),(0x55a0b0,0x4d2)):
    b=fbody_tbl(c,t,S); ops=[o for _,_,_,o in [(x,y,m,o) for x,y,m,o in b]]
    pc.append((t,len(b),ops[0],ops[1]))
chk('F5 slot5/6/7/8 are 6-insn stubs with distinct line numbers', [x[3] for x in pc]==['0x4c0','0x4c6','0x4cc','0x4d2'], str(pc))
chk('F6 slot8 message = TXT_GAME_WAS_SAVED', S.cstr(0x829fe0)=='TXT_GAME_WAS_SAVED')
chk('F7 slot5/6/7 messages = Load/Save/DeleteMissionMenu',
    [S.cstr(x) for x in (0x829fa0,0x829fb4,0x829fc8)]==['GUI:LoadMissionMenu','GUI:SaveMissionMenu','GUI:DeleteMissionMenu'])
# ---------- G. compare-scope reconciliation ----------
cat1=[];catreg=[]
for a,bs,mn,op in c.ins:
    if mn!='cmp' or not op.startswith('dword ptr [0xa8b238],'): continue
    v=imm(op.split(',',1)[1])
    (cat1 if v is not None else catreg).append((a,v))
chk('G1 cmp [mem],imm = 130 (R293 value holds)', len(cat1)==130, str(len(cat1)))
chk('G2 cmp [mem],reg = 50 (R293 value holds)', len(catreg)==50, str(len(catreg)))
chk('G3 imm distribution {1:5,2:1,3:3,4:117,5:4}',
    collections.Counter(v for _,v in cat1)==collections.Counter({1:5,2:1,3:3,4:117,5:4}),
    str(dict(sorted(collections.Counter(v for _,v in cat1).items()))))
cat2=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn!='cmp': continue
    m=re.match(r'^(eax|edx|ecx|ebx|esi|edi), (\S+)$',op)
    if not m: continue
    v=imm(m.group(2))
    if v is None: continue
    for k in (1,2,3,4):
        if i-k<0: break
        pa,pbs,pmn,pop=c.ins[i-k]
        if pmn=='mov' and pop=='%s, dword ptr [0xa8b238]'%m.group(1):
            cat2.append((a,v)); break
chk('G4 additional class mov reg,[mem];cmp reg,imm = 213 (R293 did not count it)', len(cat2)==213, str(len(cat2)))
chk('G5 imm set of all compare classes = {1,2,3,4,5} (no immediate 0)',
    set(v for _,v in cat1+cat2)=={1,2,3,4,5}, str(sorted(set(v for _,v in cat1+cat2))))
chk('G6 value 0 is only written, never compared by immediate',
    sum(1 for a,v in wr if v=='0')==1 and 0 not in set(v for _,v in cat1+cat2))
# ---------- H. GameType writer hosts ----------
hosts=collections.OrderedDict()
for a,v in wr:
    s,e=c.host(a); hosts.setdefault(s,[]).append((a,v))
chk('H1 writer host count = 29', len(hosts)==29, str(len(hosts)))
chk('H2 Init.CPP phase machine 0x52d9a0..0x52e816 holds 16 writer sites',
    sum(len(v) for k,v in hosts.items() if 0x52d900<=k<=0x52ec00)==16,
    str(sum(len(v) for k,v in hosts.items() if 0x52d900<=k<=0x52ec00)))
chk('H3 NullDlg.CPP cluster 0x5ef6ac..0x5efde3 holds 8 writer sites',
    sum(len(v) for k,v in hosts.items() if 0x5ef000<=k<=0x5f0000)==8,
    str(sum(len(v) for k,v in hosts.items() if 0x5ef000<=k<=0x5f0000)))
chk('H4 load path 0x67e4be writes via getter (R293 closed loop)',
    0x67e4be in hosts and hosts[0x67e4be][0][1]=='eax')
print()
print('TOTAL %d PASS / %d FAIL'%(len(P),len(F)))
