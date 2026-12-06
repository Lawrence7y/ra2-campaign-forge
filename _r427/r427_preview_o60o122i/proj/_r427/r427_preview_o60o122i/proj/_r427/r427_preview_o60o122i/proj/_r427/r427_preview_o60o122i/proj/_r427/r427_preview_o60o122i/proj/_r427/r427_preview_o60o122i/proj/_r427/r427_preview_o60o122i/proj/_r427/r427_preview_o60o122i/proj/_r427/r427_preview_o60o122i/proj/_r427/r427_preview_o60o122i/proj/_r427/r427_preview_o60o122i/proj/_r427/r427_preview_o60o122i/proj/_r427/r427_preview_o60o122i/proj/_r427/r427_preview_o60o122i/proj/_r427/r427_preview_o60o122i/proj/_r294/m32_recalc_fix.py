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
def dw(va):
    o=S.off(va)
    return struct.unpack_from('<I',S.data,o)[0] if o is not None else None
def cls(va):
    col=dw(va-4)
    if not col: return None
    td=dw(col+12)
    return S.cstr(td+8) if td else None
# --- offsets, now including bare [ecx] ---
pairs=[]
for i,(a,bs,mn,op) in enumerate(c.ins):
    if mn=='mov' and op=='ecx, 0xa8b238':
        for k in range(1,8):
            if i+k>=c.N: break
            na,nbs,nmn,nop=c.ins[i+k]
            if nmn=='call': pairs.append((a,na,nop)); break
            if nmn.startswith('j') or nmn in ('ret','jmp'): break
callees=sorted({t for _,_,t in pairs})
clean=collections.Counter(); dirty=0
for t in callees:
    ti=int(t,16); b=fbody_tbl(c,ti,S); redef=False
    for a,bs,mn,op in b:
        if a!=ti and ((mn=='mov' and op.startswith('ecx,')) or (mn in ('add','sub','lea') and op.startswith('ecx,')) or (mn=='pop' and op=='ecx')):
            redef=True
        if re.search(r'\[ecx\]',op):
            if redef: dirty+=1
            else: clean[0]+=1
        for m in re.finditer(r'\[ecx \+ (0x[0-9a-f]+)\]',op):
            if redef: dirty+=1
            else: clean[int(m.group(1),16)]+=1
print("clean offsets:",{hex(k):v for k,v in sorted(clean.items())},"dirty=",dirty)
chk('B1 clean this-offsets = 11 distinct (incl. field0)', len(clean)==11, str(len(clean)))
chk('B2 max clean offset = 0x30d8', max(clean)==0x30d8, hex(max(clean)))
chk('B3 field0 clean refs = 5', clean[0]==5, str(clean[0]))
nonzero=[k for k in clean if k]
chk('B4 non-zero clean offsets = 10', len(nonzero)==10, str(sorted(hex(k) for k in nonzero)))
# --- coincidence ---
direct=collections.Counter()
for a,bs,mn,op in c.ins:
    for m in re.finditer(r'0x([0-9a-f]{6,8})',op):
        v=int(m.group(1),16)
        if BASE<v<BASE+0x8000: direct[v]+=1
inter=[(g,g-BASE) for g in sorted(direct) if (g-BASE) in clean]
chk('C1 6 direct globals coincide with clean this-offsets', len(inter)==6, str([(hex(g),hex(o)) for g,o in inter]))
chk('C2 max coincident offset = 0x3074 (0x30d8 never directly addressed)', max(o for _,o in inter)==0x3074, hex(max(o for _,o in inter)))
print('C2b 0xa8e310 (=BASE+0x30d8) direct refs =', sum(1 for a,bs,mn,op in c.ins if '0xa8e310' in op))
# proper negative control: same test against a same-size window that is NOT the object
CTRL=0x812000
cd=collections.Counter()
for a,bs,mn,op in c.ins:
    for m in re.finditer(r'0x([0-9a-f]{6,8})',op):
        v=int(m.group(1),16)
        if CTRL<v<CTRL+0x8000: cd[v]+=1
inter3=[(g,g-CTRL) for g in sorted(cd) if (g-CTRL) in clean]
print('C4 [neg] window 0x812000..0x81a000 coincidences =',len(inter3))
chk('C4 [neg] control window yields 0 coincidences', len(inter3)==0, str(len(inter3)))
# --- RTTI of LoadOptionsClass ---
VT=0x7ed2e4
COL=dw(VT-4); TD=dw(COL+12); CHD=dw(COL+16)
print("VT=%x COL=%x TD=%x CHD=%x"%(VT,COL,TD,CHD))
print("COL:",[hex(dw(COL+4*k)) for k in range(5)])
print("CHD:",[hex(dw(CHD+4*k)) for k in range(4)])
BCA=dw(CHD+12); BCD=dw(BCA)
print("BCA=%x BCD=%x BCD fields:"%(BCA,BCD),[hex(dw(BCD+4*k)) for k in range(6)])
chk('F2 vtable 0x7ed30c is the next one and is DynamicVectorClass',
    cls(0x7ed30c)=='.?AV?$DynamicVectorClass@PAVFileEntryClass@@@@', str(cls(0x7ed30c)))
chk('F4 CHD.numBaseClasses=1 and BCD.mdisp=-1',
    dw(CHD+8)==1 and dw(BCD+12)==0xffffffff, "%d %s"%(dw(CHD+8),hex(dw(BCD+12))))
chk('F4b BCD.pTypeDescriptor == TD', dw(BCD)==TD, "%s %s"%(hex(dw(BCD)),hex(TD)))
# purecall stubs: line numbers are the FIRST push operand
rows=[]
for t in (0x55a050,0x55a070,0x55a090,0x55a0b0):
    b=fbody_tbl(c,t,S)
    rows.append((t,len(b),b[0][3],b[1][3]))
print("stub rows:",[(hex(t),n,d,src) for t,n,d,src in rows])
chk('F5 slot5/6/7/8 = 4 six-insn stubs with distinct source lines',
    [n for _,n,_,_ in rows]==[6,6,6,6] and [d for _,_,d,_ in rows]==['0x4c0','0x4c6','0x4cc','0x4d2'], str(rows))
chk('F5b all four stubs cite LoadDlg.CPP', all(S.cstr(0x829f5c)=='D:\\ra2mdpost\\LoadDlg.CPP' for _ in rows))
# --- field0 === GameType ---
wr=[(a,op.split(',',1)[1].strip()) for a,bs,mn,op in c.ins if mn=='mov' and op.startswith('dword ptr [0xa8b238]')]
chk('D1 GameType writers = 30', len(wr)==30, str(len(wr)))
chk('D3 immediate writers = 5', [v for _,v in wr if imm(v) is not None]==['4','3','5','3','0'])
# --- summary ---
print()
print('TOTAL %d PASS / %d FAIL'%(len(P),len(F)))
