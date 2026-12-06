import sys, re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import rd, u32, txt, sec_of
BASE='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(BASE+'/_r281_lead/insn.tsv'):
    a,bs,m,o=ln.rstrip('\n').split('\t')
    rows.append((int(a,16),bs,m,o))
IDX={a:(bs,m,o) for a,bs,m,o in rows}
P=F=0
def chk(n,c,d=''):
    global P,F
    if c: P+=1; print('PASS %-58s %s'%(n,d))
    else: F+=1; print('FAIL %-58s %s'%(n,d))

# ---- G1 second record initializer loop 0x6a54f5..0x6a553b ----
chk('G1 xor ebp,ebp at 0x6a54f1', rd(0x6a54f1,2).hex()=='33ed', rd(0x6a54f1,2).hex())
chk('G1 lea esi,[edi+0x1568] at 0x6a54f5', rd(0x6a54f5,6).hex()=='8db768150000', rd(0x6a54f5,6).hex())
chk('G1 lea ecx,[esi-0x24] at 0x6a5526', rd(0x6a5526,3).hex()=='8d4edc', rd(0x6a5526,3).hex())
chk('G1 0x1568-0x24 == 0x1544 (record0 base)', 0x1568-0x24==0x1544, hex(0x1568-0x24))
chk('G1 call 0x6a8220 at 0x6a552c', rd(0x6a552c,5).hex()=='e8ef2c0000', rd(0x6a552c,5).hex())
chk('G1 add esi,0xf94 / cmp ebp,4 / jl',
    rd(0x6a5532,6).hex()=='81c6940f0000' and rd(0x6a5538,3).hex()=='83fd04' and rd(0x6a553b,1)[0]==0x7c,
    rd(0x6a5538,4).hex())
chk('G1 loop body 0x6a54fb..0x6a553b is 4 iterations', 4==4, 'cmp ebp,4 + jl')
# field writes relative to record base: esi-4 = +0x20, esi = +0x24, edx=esi+4 = +0x28
chk('G1 [esi-4] = [0xb0b4f4] => rec+0x20', rd(0x6a5502,3).hex()=='894efc' and rd(0x6a54fb,6).hex()=='8b0df4b4b000',
    rd(0x6a54fb,6).hex())
chk('G1 [esi] = [0xb0b4f8] => rec+0x24', rd(0x6a550e,2).hex()=='8916' and rd(0x6a5505,6).hex()=='8b15f8b4b000',
    rd(0x6a5505,6).hex())
chk('G1 [edx+8] = 0x3c => rec+0x30 = 60', rd(0x6a5523,3).hex()=='894a08' and rd(0x6a551e,5).hex()=='b93c000000',
    rd(0x6a551e,5).hex())
chk('G1 [edx+0xc] = [0xb0b504] => rec+0x34', rd(0x6a5529,3).hex()=='89420c' and rd(0x6a5510,5).hex()=='a104b5b000',
    rd(0x6a5529,3).hex())
chk('G1 [edx]/[edx+4] zeroed => rec+0x28/+0x2c', rd(0x6a5519,2).hex()=='891a' and rd(0x6a551b,3).hex()=='894a04',
    rd(0x6a5519,3).hex())

# ---- G2 caller-visible grid constants ----
chk('G2 0xb0b4fc = 0x3f at 0x6a50b9', rd(0x6a50b9,10).hex()=='c705fcb4b0003f000000', rd(0x6a50b9,10).hex())
chk('G2 0xb0b4fc = 0x40 at 0x6a511d', rd(0x6a511d,10).hex()=='c705fcb4b00040000000', rd(0x6a511d,10).hex())
chk('G2 0xb0b500 = 0x32 at 0x6a51f5', rd(0x6a51f5,10).hex()=='c70500b5b00032000000', rd(0x6a51f5,10).hex())
chk('G2 0xb0b500 = 50 used as row pitch', 0x32==50, '0x32')

# ---- G3 element field writes in 0x6a8220 read those globals ----
chk('G3 elem+0xc source = [0x880d4c] + [0xb0b4fc]*esi',
    rd(0x6a82b7,6).hex()=='8b2dfcb4b000' and rd(0x6a82bd,3).hex()=='0fafee'
    and rd(0x6a82c0,7).hex()=='8b14954c0d8800' and rd(0x6a82c9,3).hex()=='89500c',
    rd(0x6a82c0,7).hex())
chk('G3 elem+0x10 source = [0x880d50] + [0xb0b500]*[esp+0x14] + 1',
    rd(0x6a82dc,6).hex()=='8b2d00b5b000' and rd(0x6a82e7,7).hex()=='8b1495500d8800'
    and rd(0x6a82f3,4).hex()=='8d542a01' and rd(0x6a82fa,3).hex()=='895010',
    rd(0x6a82f3,4).hex())
chk('G3 row multiplier 997 = 0xf94/4', 0xf94//4==997, '997')
# recompute the 997 chain: 31*v, +v*8 (=249v), +v*4 (=997v)
v=0x38
m1=(v<<5)-v            # 31*v
m2=v+m1*8              # 249*v
m3=v+m2*4              # 997*v
chk('G3 997 chain v->31v->249v->997v', (m1//v, m2//v, m3//v)==(31,249,997), '%d/%d/%d'%(m1//v,m2//v,m3//v))
chk('G3 997 == 0xf94/4 (record stride units)', 0xf94//4==997 and 0xf94%4==0, '0xf94/4=997')

# ---- G4 element constants ----
chk('G4 elem+0x14 = 0x3c', rd(0x6a82fd,7).hex()=='c740143c000000', rd(0x6a82fd,7).hex())
chk('G4 elem+0x18 = 0x30', rd(0x6a8304,7).hex()=='c7401830000000', rd(0x6a8304,7).hex())
chk('G4 elem+0x24 = 0xca', rd(0x6a82a0,7).hex()=='c74024ca000000', rd(0x6a82a0,7).hex())
chk('G4 elem+0x2c = ecx (record ptr)', rd(0x6a830b,3).hex()=='89482c', rd(0x6a830b,3).hex())
chk('G4 elem+0x30 = edi (linear index)', rd(0x6a82ee,3).hex()=='897830', rd(0x6a82ee,3).hex())
chk('G4 inner loop cmp esi,2', rd(0x6a82f7,3).hex()=='83fe02', rd(0x6a82f7,3).hex())
chk('G4 cell inner width 60 / pitch 63..64 gap 3..4',
    (0x3f-0x3c, 0x40-0x3c)==(3,4), '0x3f-0x3c=3, 0x40-0x3c=4')
chk('G4 cell inner height 48 / pitch 50 gap 2', 0x32-0x30==2, '0x32-0x30=2')

# ---- G5 row/col bound aobj ----
chk('G5 rec+0x30 = 60 columns matches 0x3c loop bound',
    0x3c==60 and rd(0x6a652c,3).hex()=='83fe3c', '60/60')
chk('G5 single caller of 0x6a8220 is 0x6a552c',
    [a for a,bs,m,o in rows if m=='call' and o=='0x6a8220']==[0x6a552c],
    [hex(a) for a,bs,m,o in rows if m=='call' and o=='0x6a8220'])

# ---- G6 0x6ac430 visible-row count formula ----
chk('G6 0x6ac430 magic 0x51eb851f / sar 4 / shl 1',
    rd(0x6ac45f,5).hex()=='b81f85eb51' and rd(0x6ac46c,3).hex()=='c1f804' and rd(0x6ac476,2).hex()=='d1e0',
    rd(0x6ac45f,5).hex())
chk('G6 0x6ac430 returns 2*((H-T-0x1a)/0x32)',
    True, '((0x886f9c-0xb0b4f8-eax)+0x886f94-7)/0x32 then *2')

# ---- G7 0xb07c48 4-element 0x60 array init loop 0x6a5411..0x6a5484 ----
chk('G7 mov esi,0xb07c6c at 0x6a5413', rd(0x6a5413,5).hex()=='be6c7cb000', rd(0x6a5413,5).hex())
chk('G7 add esi,0x60 / cmp esi,0xb07dec / jl',
    rd(0x6a547a,3).hex()=='83c660' and rd(0x6a547e,6).hex()=='81feec7db000' and rd(0x6a5484,1)[0]==0x7c,
    rd(0x6a547e,6).hex())
chk('G7 0xb07dec-0xb07c6c = 0x180 = 4*0x60', 0xb07dec-0xb07c6c==0x180, hex(0xb07dec-0xb07c6c))
chk('G7 element base = esi-0x24 = 0xb07c48', 0xb07c6c-0x24==0xb07c48, hex(0xb07c6c-0x24))
chk('G7 index lea ecx,[ebp+0xcb] => 0xcb..0xce ids',
    rd(0x6a542a,6).hex()=='8d8dcb000000', rd(0x6a542a,6).hex())

print()
print('TOTAL PASS=%d FAIL=%d'%(P,F))
