# R266 m7 authoritative combined evidence (single pass over cached asm + raw bytes)
import re,struct,hashlib,collections,pefile
ASM='_r265/work_A/full_text.asm'
EXE='ra2bench/gamemd.exe'
rawsha=hashlib.sha256(open(EXE,'rb').read()).hexdigest()
asmsha=hashlib.sha256(open(ASM,'rb').read()).hexdigest()
pe=pefile.PE(EXE,fast_load=True); data=pe.__data__
TVA,TPR,TRS=0x401000,0x1000,0x3e0000
text=data[TPR:TPR+TRS]
def bva(o): return TVA+o
A=[]
for l in open(ASM,errors='replace'):
    m=re.match(r'^\s+([0-9a-f]{6,}):\t(.*)$',l)
    if m: A.append((int(m.group(1),16),m.group(2).split('\t')[-1].rstrip()))
print('bin_sha256=%s'%rawsha)
print('asm_sha256=%s insn=%d'%(asmsha,len(A)))
SLOTS=[0x87e73c+4*i for i in range(8)]; SI={s:i for i,s in enumerate(SLOTS)}
# ---- 1 raw-byte ctor scan (window 40 B) ----
OBJ=[0x87e2c0,0x87e4e0,0x87e578,0x87e450,0x87e340,0x87e6a0,0x87e5f8,0x87e3c0,0x87e1b8]
ctor=[]
for i in range(len(text)-48):
    if text[i]!=0xb9: continue
    imm=struct.unpack_from('<I',text,i+1)[0]
    if imm not in OBJ: continue
    for j in range(i+5,i+40):
        if text[j]==0xe8 and bva(j+5)+struct.unpack_from('<i',text,j+1)[0]==0x401000:
            ctor.append((bva(i),imm,bva(j),j-(i+5))); break
print('== 1 raw-byte ctor sites (b9 imm32 .. e8->0x401000, window<=40) ==')
for c in ctor: print('   mov=%08x imm=%08x call=%08x gap=%d'%c)
neg=[o+0x1000 for o in OBJ]
n=sum(1 for i in range(len(text)-48) if text[i]==0xb9 and struct.unpack_from('<I',text,i+1)[0] in neg for j in range(i+5,i+40) if text[j]==0xe8 and bva(j+5)+struct.unpack_from('<i',text,j+1)[0]==0x401000)
print('   NEG imm+0x1000 =',n)
n2=sum(1 for i in range(len(text)-48) if text[i]==0xb9 and struct.unpack_from('<I',text,i+1)[0] in OBJ for j in range(i+5,i+40) if text[j]==0xe8 and bva(j+5)+struct.unpack_from('<i',text,j+1)[0]==0x401001)
print('   NEG call target 0x401001 =',n2)
# ---- 2 slot writes raw ----
wr=[]
for i in range(len(text)-10):
    if text[i]==0xc7 and text[i+1]==0x05:
        d=struct.unpack_from('<I',text,i+2)[0]
        if d in SI: wr.append((bva(i),'c705',d,struct.unpack_from('<I',text,i+6)[0]))
    if text[i]==0xa3:
        d=struct.unpack_from('<I',text,i+1)[0]
        if d in SI: wr.append((bva(i),'a3',d,None))
print('== 2 raw-byte slot write sites ==')
for w in wr: print('   %08x %-5s dst=%08x imm=%s'%(w[0],w[1],w[2],('%08x'%w[3]) if w[3] else '-'))
print('   total=%d  per-slot: %s'%(len(wr),{i:sum(1 for w in wr if w[2]==SLOTS[i]) for i in range(8)}))
print('   NEG dst+0x1000 =',sum(1 for i in range(len(text)-10) if text[i]==0xc7 and text[i+1]==0x05 and struct.unpack_from('<I',text,i+2)[0] in {s+0x1000 for s in SLOTS}))
# ---- 3 permutation ----
perm={SI[w[2]]:w[3] for w in wr if w[1]=='c705'}
print('== 3 slot->object ==')
print('   '+' '.join('%d:%08x'%(i,perm[i]) for i in range(8)))
print('   identity=%s distinct=%d'%(perm=={i:SLOTS[i] for i in range(8)},len(set(perm.values()))))
inv={v:k for k,v in perm.items()}
print('   ctor order -> slot idx:',[inv.get(c[1],'NONE') for c in ctor])
# ---- 4 reader families ----
FS=[];prev=True
for v,mn in A:
    if prev: FS.append(v); prev=False
    if mn.startswith('ret'): prev=True
import bisect
def fs(v):
    i=bisect.bisect_right(FS,v)-1; return FS[i] if i>=0 else 0
use=collections.defaultdict(set); kind=collections.defaultdict(lambda: collections.Counter())
for v,mn in A:
    for m in re.finditer(r'0x(87e7[0-9a-f]{2})',mn):
        t=int(m.group(1),16)
        if t not in SI: continue
        k='W' if (mn.startswith('mov    DWORD PTR ds:') or mn.startswith('mov    ds:')) else 'R'
        use[fs(v)].add(SI[t]); kind[SI[t]][k]+=1
print('== 4 slot reader/writer per slot ==')
for i in range(8): print('   idx %d writes=%d reads=%d'%(i,kind[i]['W'],kind[i]['R']))
print('   functions touching slots=%d'%len(use))
pairs=collections.Counter()
for f,s in use.items():
    if len(s)==2: pairs[tuple(sorted(s))]+=1
print('   exactly-2-slot pairs:',dict(pairs))
print('   gap4=%d gap2=%d gap1=%d'%(sum(c for p,c in pairs.items() if p[1]-p[0]==4),sum(c for p,c in pairs.items() if p[1]-p[0]==2),sum(c for p,c in pairs.items() if p[1]-p[0]==1)))
# ---- 5 object size / capacity ----
print('== 5 ctor capacity passes (0x401000) ==')
for v,mn in A:
    if 0x401000<=v<0x401075 and re.search(r'mov    edx,0x|call   0x407(100|1a0|150)',mn): print('   %08x %s'%(v,mn))
print('== 6 pair destination fields (0x407b40 -> +0x94, 0x407b50 -> +0x9c) ==')
for v,mn in A:
    if 0x407b40<=v<0x407b5a: print('   %08x %s'%(v,mn))
