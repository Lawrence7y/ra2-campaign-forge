import sys, struct, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== V1 boundary check: every cited addr must be an instruction start ===")
cited=[0x500b40,0x500b95,0x500b9b,0x500ba0,0x500ba6,0x500bae,0x500bb4,0x500bb9,0x500bbc,
       0x500bbe,0x500bc8,0x500bd0,0x500bd6,0x500bdb,0x500bdd,0x500be5,0x500bea,0x500c51,
       0x500c57,0x6880ad,0x6881b1,0x68810f,0x68ad0c,0x68ad18,0x50b6f0,0x50b6f9,0x50b703,
       0x50b70d,0x50b710,0x50b716,0x50b71e,0x50a5f4,0x50a5fb,0x64c9f4,0x4f56e5,0x4f56eb,
       0x4f56f1,0x5295f0,0x5276d0,0x4f54a0,0x687f10,0x689e90]
missing=[hex(a) for a in cited if a not in INS]
chk('V1 all %d cited addresses are instruction starts'%len(cited), not missing, str(missing))
print()
print("=== V2 bytes ===")
chk('V2.1 0x500b40 prologue 55 8bec 83e4f8', rd(0x500b40,6).hex()=='558bec83e4f8')
chk('V2.2 0x500bbe push 0x824e28 == 68 28 4e 82 00', rd(0x500bbe,5).hex()=='68284e8200')
chk('V2.3 0x500bd6 call 0x5295f0 rel32', rd(0x500bd6,5).hex()=='e8158a0200' and INS[0x500bd6][1]=='0x5295f0')
chk('V2.4 0x500bdd mov byte [ebx+0x1ed],al == 88 83 ed 01 00 00',
    rd(0x500bdd,6).hex()=='8883ed010000')
chk('V2.5 0x500bdb test al,al + 0x500be3 je = 84c0 / 0f84', rd(0x500bdb,2).hex()=='84c0')
chk('V2.6 0x6880ad mov byte [ebp+0x1ec],1 == c6 85 ec 01 00 00 01',
    rd(0x6880ad,7).hex()=='c685ec010000 01'.replace(' ',''))
chk('V2.7 0x6881b1 mov byte [ebp+0x1ec],0 == c6 85 ec 01 00 00 00',
    rd(0x6881b1,7).hex()=='c685ec01000000')
chk('V2.8 0x68810f mov byte [ebp+0x1ed],1 == c6 85 ed 01 00 00 01',
    rd(0x68810f,7).hex()=='c685ed01000001')
chk('V2.9 0x68ad0c mov byte [edx+0x1ec],1 == c6 82 ec 01 00 00 01',
    rd(0x68ad0c,7).hex()=='c682ec01000001')
chk('V2.10 0x68ad18 mov byte [eax+0x1ed],1 == c6 80 ed 01 00 00 01',
    rd(0x68ad18,7).hex()=='c680ed01000001')
chk('V2.11 0x50a5f4 / 0x50a5fb both clear (ec 01 / ed 01)',
    rd(0x50a5f4,7).hex()=='c685ec01000000' and rd(0x50a5fb,7).hex()=='c685ed01000000')
chk('V2.12 0x64c9f4 clears +0x1ec on esi', rd(0x64c9f4,7).hex()=='c686ec01000000')
chk('V2.13 ctor 0x4f54a0 clears all three via bl(=0): 88 9d ec/ed/ee 01 00 00',
    rd(0x4f56e5,6).hex()=='889dec010000' and rd(0x4f56eb,6).hex()=='889ded010000'
    and rd(0x4f56f1,6).hex()=='889dee010000')
print()
print("=== V3 string literals ===")
chk('V3.1 0x824e28 == PlayerControl', cs(0x824e28)=='PlayerControl', cs(0x824e28))
chk('V3.2 0x824e38 == Credits', cs(0x824e38)=='Credits', cs(0x824e38))
chk('V3.3 0x824e40 == TechLevel', cs(0x824e40)=='TechLevel', cs(0x824e40))
chk('V3.4 0x824724 == path containing House.CPP', 'House.CPP' in cs(0x824724,64), cs(0x824724,64))
print()
print("=== V4 ordering: which key precedes the 0x1ed store ===")
seq=[k for k in ks if 0x500b80<=k<=0x500bf0]
for k in seq: print("  %08x %s %s"%(k,INS[k][0],INS[k][1]))
lit=[ (hex(k),cs(int(INS[k][1],16))) for k in seq if INS[k][0]=='push' and INS[k][1].startswith('0x') and 0x800000<=int(INS[k][1],16)<0x900000 ]
chk('V4.1 only PlayerControl literal is pushed before 0x500bd6', lit==[('0x500bbe','PlayerControl')], str(lit))
print()
print("=== V5 0x500b40 callers ===")
cal=[a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x500b40']
chk('V5.1 exactly 3 direct callers', len(cal)==3, ' '.join('%x'%a for a in cal))
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
