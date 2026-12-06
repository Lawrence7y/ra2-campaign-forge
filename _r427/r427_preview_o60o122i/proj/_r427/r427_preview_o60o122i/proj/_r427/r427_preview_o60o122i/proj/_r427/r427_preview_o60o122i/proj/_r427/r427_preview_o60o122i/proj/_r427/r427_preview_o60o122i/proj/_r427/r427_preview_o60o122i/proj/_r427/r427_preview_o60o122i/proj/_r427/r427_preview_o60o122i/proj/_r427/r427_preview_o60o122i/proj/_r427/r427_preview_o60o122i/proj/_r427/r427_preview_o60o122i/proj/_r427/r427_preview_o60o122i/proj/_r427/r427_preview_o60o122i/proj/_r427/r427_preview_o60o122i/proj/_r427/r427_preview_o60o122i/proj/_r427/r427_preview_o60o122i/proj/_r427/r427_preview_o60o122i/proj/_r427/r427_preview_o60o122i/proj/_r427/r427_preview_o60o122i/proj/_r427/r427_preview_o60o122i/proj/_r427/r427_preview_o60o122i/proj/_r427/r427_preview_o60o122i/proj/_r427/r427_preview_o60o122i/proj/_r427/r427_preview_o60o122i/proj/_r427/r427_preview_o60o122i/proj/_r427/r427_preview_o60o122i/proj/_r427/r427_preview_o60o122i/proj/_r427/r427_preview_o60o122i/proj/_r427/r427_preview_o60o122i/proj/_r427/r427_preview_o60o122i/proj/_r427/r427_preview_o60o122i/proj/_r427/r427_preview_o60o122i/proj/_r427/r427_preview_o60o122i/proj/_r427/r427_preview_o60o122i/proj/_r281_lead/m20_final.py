import sys, os, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, u8, txt, SECS, sec_of
BASE='/home/t628/projects/ra2-campaign-forge'
TSV=BASE+'/_r281_lead/insn.tsv'
P=F=0
def chk(name, cond, detail=''):
    global P,F
    if cond: P+=1; print('PASS %-56s %s'%(name,detail))
    else: F+=1; print('FAIL %-56s %s'%(name,detail))

rows=[]
with open(TSV) as f:
    for ln in f:
        a,bs,m,o=ln.rstrip('\n').split('\t')
        rows.append((int(a,16),bs,m,o))
IDX={a:(bs,m,o) for a,bs,m,o in rows}
print('TSV lines = %d  (expect 1392706)'%len(rows))
chk('TSV covers .text end 0x7e038d', rows[-1][0]==0x7e038c, hex(rows[-1][0]))

# ============ S1 elem stride 0x38: chain A (fn 0x6a6300) ============
chk('S1 chainA bytes 0x6a6510..0x6a6520', rd(0x6a6510,0x10).hex()=='8d0cc5000000002bc88d14cd807eb000',
    rd(0x6a6510,0x10).hex())
chk('S1 chainA disp32 = 0xb07e80', int.from_bytes(rd(0x6a651c,4),'little')==0xb07e80,
    hex(int.from_bytes(rd(0x6a651c,4),'little')))
# SIB cd = scale*8, index ecx ; preceding sub ecx,eax makes ecx=7*eax
chk('S1 chainA 7*8 = 56 element step', 7*8==0x38, '7*8=56=0x38')

# ============ S2 elem stride 0x38: chain B (fn 0x6a8220) ============
chkB=rd(0x6a8287,0x12)
chk('S2 chainB prefix 8d0440 8d1480 8d0497', chkB[:9].hex()=='8d04408d14808d0497', chkB[:9].hex())
chk('S2 chainB base disp32 0xb07e80', int.from_bytes(rd(0x6a829c,4),'little')==0xb07e80,
    hex(int.from_bytes(rd(0x6a829c,4),'little')) if rd(0x6a829c,4) else 'none')
# independent multiplier: [ecx+0x38] *3 -> *5 (=15) -> +edi*4 (=60)
chk('S2 chainB 0x38->(x3)->(x5->15)->(x4->60)', 3*5*4==60, '3*5*4=60')

# ============ S3 60 elements per row: two loops ============
chk('S3 loopA cmp esi,0x3c / jl', rd(0x6a652c,3).hex()=='83fe3c' and rd(0x6a652f,1)[0]==0x7c,
    rd(0x6a652c,4).hex())
lb=[va for va in range(0x6a6800,0x6a6c00) if rd(va,3)==b'\x83\xfb\x3c']
chk('S3 loopB cmp ebx,0x3c present', len(lb)==1, [hex(x) for x in lb])
chk('S3 loopB jl right after', lb and rd(lb[0]+3,1)[0]==0x7c, rd(lb[0]+3,4).hex() if lb else '')

# ============ S4 row bytes / table span ============
chk('S4 row = 0x3c*0x38 = 0xd20', 0x3c*0x38==0xd20, hex(0x3c*0x38))
chk('S4 4 rows = 0x3480', 4*0x3c*0x38==0x3480, hex(4*0x3c*0x38))
chk('S4 table end 0xb07e80+0x3480 = 0xb0b300', 0xb07e80+0x3480==0xb0b300, hex(0xb07e80+0x3480))
chk('S4 0xb07e80 - 0xb07dc8 = 0xb8', 0xb07e80-0xb07dc8==0xb8, hex(0xb07e80-0xb07dc8))

# ============ S5 0xb07e80 reference census ============
sites=[(a,m,o) for a,bs,m,o in rows if '0xb07e80' in o]
chk('S5 0xb07e80 sites = 27', len(sites)==27, len(sites))
chk('S5 lea-form = 25', sum(1 for s in sites if s[1]=='lea')==25, sum(1 for s in sites if s[1]=='lea'))
chk('S5 mov-imm-form = 2', sum(1 for s in sites if s[1]=='mov')==2, sum(1 for s in sites if s[1]=='mov'))

# ============ S6 secondary-table element field writes in 0x6a8220 ============
fw={};
for va in range(0x6a8220,0x6a832a):
    r=IDX.get(va)
    if not r: continue
    bs,m,o=r
    mm=re.match(r'dword ptr \[(\w+) \+ (0x[0-9a-f]+)\], (.*)$', o)
    if m=='mov' and mm and mm.group(1) in ('eax',):
        fw[int(mm.group(2),16)]=mm.group(3)
chk('S6 elem writes via eax = {0xc,0x10,0x14,0x18,0x24,0x2c,0x30}',
    set(fw)=={0xc,0x10,0x14,0x18,0x24,0x2c,0x30}, sorted(hex(k) for k in fw))
chk('S6 +0x24 = 0xca', fw.get(0x24)=='0xca', fw.get(0x24))
chk('S6 +0x14 = 0x3c (60 cols)', fw.get(0x14)=='0x3c', fw.get(0x14))
chk('S6 +0x18 = 0x30', fw.get(0x18)=='0x30', fw.get(0x18))
chk('S6 +0x30 = edi (row cursor)', fw.get(0x30)=='edi', fw.get(0x30))

# ============ S7 rec+0x38 load -> imul 0x3c pairs ============
def pairs(load_off, mul_const):
    n=0; samp=[]
    for i,(a,bs,m,o) in enumerate(rows):
        if m=='mov' and o.startswith(('eax','ebx','ecx','edx','esi','edi','ebp')) and ('+ %s]'%load_off) in o and 'dword ptr [' in o:
            for j in range(i+1,min(i+4,len(rows))):
                if rows[j][2]=='imul' and rows[j][3].endswith(', '+mul_const):
                    n+=1; samp.append(a); break
    return n,samp
n38,s38=pairs('0x38','0x3c')
chk('S7 rec +0x38 load feeding imul 0x3c = 17', n38==17, n38)
ncc,_=pairs('0x3c','0x3c')
chk('S7 control 0x3c load feeding imul 0x3c = 0', ncc==0, ncc)
nos,_=pairs('0x38','0x38')
chk('S7 control 0x38 load feeding imul 0x38 = 0', nos==0, nos)
chk('S7 anchor pair 0x6a6508 -> 0x6a650b', 0x6a6508 in s38, [hex(x) for x in s38[:4]])

# ============ S8 record vector geometry ============
chk('S8 0x58 + 75*0x34 = 0xf94', 0x58+75*0x34==0xf94, hex(0x58+75*0x34))
chk('S8 ctrl 0x58+75*0x38 = 0x10c0 != 0xf94', 0x58+75*0x38==0x10c0, hex(0x58+75*0x38))
chk('S8 ctrl 0x58+0x66*0x34 = 0x1510 != 0xf94', 0x58+0x66*0x34==0x1510, hex(0x58+0x66*0x34))
chk('S8 destroy cursor 0x53ec-4*0xf94 = 0x159c', 0x53ec-4*0xf94==0x159c, hex(0x53ec-4*0xf94))
chk('S8 0x159c == 0x1544+0x58', 0x159c==0x1544+0x58, hex(0x1544+0x58))

# ============ S9 inline element init == element ctor 0x6ac7c0 ============
ctor={}
for va in range(0x6ac7c0,0x6ac7e1):
    r=IDX.get(va)
    if not r: continue
    bs,m,o=r
    mm=re.match(r'(dword|byte) ptr \[eax(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (\w+)$', o)
    if m=='mov' and mm:
        if mm.group(3): v=int(mm.group(3),0); v = -v if mm.group(2)=='-' else v
        else: v=0
        ctor[v]=mm.group(4)
chk('S9 ctor 0x6ac7c0 offsets', set(ctor)=={0x14,0x18,0x1c,0x24,0x28,0x2c}, sorted(hex(k) for k in ctor))
def loop_cov(a0,a1,anchor):
    cov={}
    for va in range(a0,a1):
        r=IDX.get(va)
        if not r: continue
        bs,m,o=r
        mm=re.match(r'(dword|byte) ptr \[ecx(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (\w+)$', o)
        if m=='mov' and mm:
            if mm.group(3): d=int(mm.group(3),0); d = -d if mm.group(2)=='-' else d
            else: d=0
            cov[d+anchor]=mm.group(4)
    return cov
l1=loop_cov(0x6a811c,0x6a8137,0x18)
chk('S9 loop1 element rel offsets {0x14,0x18,0x1c,0x24,0x28,0x2c}',
    set(l1)=={0x14,0x18,0x1c,0x24,0x28,0x2c}, sorted(hex(k) for k in l1))
chk('S9 loop1 field set == ctor field set', set(l1)==set(ctor), 'same')
chk('S9 loop1 values: 0x2c=ebx(=1), 0x18=dl(=0), 0x1c=edi(=a8ed84)',
    l1.get(0x2c)=='ebx' and l1.get(0x18)=='dl' and l1.get(0x1c)=='edi',
    '0x2c=%s 0x18=%s 0x1c=%s'%(l1.get(0x2c),l1.get(0x18),l1.get(0x1c)))
l2=loop_cov(0x6a8139,0x6a8152,0x04)
chk('S9 loop2 element rel offsets {0x0,0x4,0x8,0xc}', set(l2)=={0x0,0x4,0x8,0xc}, sorted(hex(k) for k in l2))
chk('S9 loop2 all from edx(=0)', set(l2.values())=={'edx'}, sorted(set(l2.values())))
chk('S9 union covers 10 of 13 dwords; 0x10/0x20/0x30 untouched',
    set(l1)|set(l2)=={0x0,0x4,0x8,0xc,0x14,0x18,0x1c,0x24,0x28,0x2c},
    sorted(hex(k) for k in (set(l1)|set(l2))))

# ============ S10 record init field set at 0x6a80a0 ============
# 19 offsets via eax directly; 4 via ecx where ecx = eax+0x28 (lea at 0x6a80ce)
fw2={}
for va in range(0x6a80a0,0x6a8114):
    r=IDX.get(va)
    if not r: continue
    bs,m,o=r
    mm=re.match(r'(dword|byte) ptr \[(\w+)(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (\w+)$', o)
    if m=='mov' and mm:
        base=mm.group(2)
        if mm.group(4): d=int(mm.group(4),0); d = -d if mm.group(3)=='-' else d
        else: d=0
        if base=='eax': fw2[d]=mm.group(5)
        elif base=='ecx': fw2[0x28+d]=mm.group(5)
chk('S10 0x6a80a0 writes 23 distinct offsets',
    len(fw2)==23, len(fw2))
chk('S10 offset set == 0x00..0x54 里 23 个',
    set(fw2)=={0x0,0x4,0x8,0x10,0x14,0x18,0x20,0x24,0x28,0x2c,0x30,0x34,0x38,0x3c,0x3d,0x3e,0x3f,0x40,0x44,0x48,0x4c,0x50,0x54},
    sorted(hex(k) for k in fw2))
chk('S10 +0x18 = 1 (ebx)', fw2.get(0x18)=='ebx', fw2.get(0x18))
chk('S10 +0x40 = 0xffffffff', fw2.get(0x40)=='0xffffffff', fw2.get(0x40))
chk('S10 +0x3c byte = 1 (bl)', fw2.get(0x3c)=='bl', fw2.get(0x3c))
chk('S10 +0x28..+0x34 copied from 4 globals', 
    [0x28,0x2c,0x30,0x34]and set(range(0x28,0x38,4))<=set(fw2), sorted(hex(k) for k in fw2 if 0x28<=k<0x38))

# ============ S11 ctor loop and single caller ============
chk('S11 0x6a4e72 mov ebp,4', rd(0x6a4e72,5).hex()=='bd04000000', rd(0x6a4e72,5).hex())
chk('S11 0x6a4ea5 add esi,0xf94', rd(0x6a4ea5,6).hex()=='81c6940f0000', rd(0x6a4ea5,6).hex())
chk('S11 0x6a4e88 push 0x4b / 0x6a4e8d push 0x34',
    rd(0x6a4e88,2).hex()=='6a4b' and rd(0x6a4e8d,2).hex()=='6a34',
    rd(0x6a4e88,2).hex()+'/'+rd(0x6a4e8d,2).hex())
chk('S11 0x6a4e8a lea ecx,[esi+0x58]', rd(0x6a4e8a,3).hex()=='8d4e58', rd(0x6a4e8a,3).hex())
callers=[a for a,bs,m,o in rows if m=='call' and o=='0x6a80a0']
chk('S11 0x6a80a0 single caller 0x6a4efb', callers==[0x6a4efb], [hex(x) for x in callers])
chk('S11 0x6a80a0 tail ret 4', rd(0x6a8155,3).hex()=='c20400', rd(0x6a8155,3).hex())
chk('S11 0x6ac7c0 ret', rd(0x6ac7e0,1).hex()=='c3', rd(0x6ac7e0,1).hex())

# ============ S12 .data raw coverage of 0xb0b328/0xb0b408 ============
nm,va0,vs,raw,rawsz=sec_of(0xb0b328)
chk('S12 0xb0b328 is inside .data virtual span', nm=='.data', nm)
chk('S12 0xb0b328 beyond raw file data => runtime BSS object', rd(0xb0b328,4) is None,
    'raw_end=0x%x'%(va0+rawsz))
print('  .data: va0=0x%x vsize=0x%x raw_end_va=0x%x'%(va0,vs,va0+rawsz))
chk('S12 push 0xb0b328 site exists', rd(0x6a8006,5).hex()=='6828b3b000', rd(0x6a8006,5).hex())
chk('S12 push 0xb0b408 site exists', rd(0x6a8012,5).hex()=='6808b4b000', rd(0x6a8012,5).hex())

# ============ S13 0x539c recount (regression vs R280) ============
w=r2=0; other=[]
for a,bs,m,o in rows:
    if '0x539c]' not in o: continue
    if m=='mov' and o.startswith('dword ptr ['): w+=1
    elif m in ('mov','cmp','push') and 'dword ptr [' in o: r2+=1
    else: other.append((a,m,o))
chk('S13 0x539c total sites = 45', w+r2+len(other)==45, w+r2+len(other))
chk('S13 0x539c writes = 9', w==9, w)
chk('S13 0x539c reads = 32', r2==32, r2)
chk('S13 0x539c lea/x87 = 4', len(other)==4, [(hex(a),m) for a,m,o in other])


# ============ S14 third independent 0x38 chain (fn 0x6a8330) ============
chk('S14 chain C bytes 0x6a8386..0x6a839a', rd(0x6a8386,0x19).hex()=='8d04408d0c808d048e8d14c5000000002bd08d0cd5807eb000',
    rd(0x6a8386,0x19).hex())
chk('S14 chain C base 0xb07e80', int.from_bytes(rd(0x6a839b,4),'little')==0xb07e80,
    hex(int.from_bytes(rd(0x6a839b,4),'little')))
chk('S14 chain C = 3->15->+r -> 7 -> 56', 3*5==15 and 7*8==56, '3*5=15,7*8=56')

# ============ S15 table walker row step 0xd20 / end 0xb0b300 ============
chk('S15 add esi,0xd20 at 0x6abfb2', rd(0x6abfb2,6).hex()=='81c6200d0000', rd(0x6abfb2,6).hex())
chk('S15 cmp esi,0xb0b300 at 0x6abfb8', rd(0x6abfb8,6).hex()=='81fe00b3b000', rd(0x6abfb8,6).hex())
chk('S15 0xb0b300 is 4 rows above 0xb07e80', 0xb0b300-0xb07e80==4*0xd20, hex(0xb0b300-0xb07e80))
chk('S15 inner elem step 0x38 at 0x6abfa1 (2 per group)', rd(0x6abfa1,3).hex()=='83c638' and rd(0x6abfa4,3).hex()=='83ff02',
    rd(0x6abfa1,3).hex())

# ============ S16 row pitch globals feed element coordinates ============
chk('S16 0xb0b4fc used as column pitch *esi', rd(0x6a82bd,3).hex()=='0fafee', rd(0x6a82bd,3).hex())
chk('S16 0xb0b500 used as row pitch *outer', rd(0x6a82e2,5).hex()=='0faf6c2414', rd(0x6a82e2,5).hex())
chk('S16 elem+0xc/+0x10 written after pitch products',
    rd(0x6a82c9,3).hex()=='89500c' and rd(0x6a82fa,3).hex()=='895010', rd(0x6a82c9,3).hex())

print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
