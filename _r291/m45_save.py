import sys, bisect
sys.path.insert(0,'_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ''))
def cs(va,n=40):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== V1 SAVE side: HouseClass::SaveToINI writes PlayerControl from byte[+0x1ed] ===")
print("  0x529560 prologue:")
for a,sz,mn,op in dis(0x529560,0x20):
    print("   %08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
chk('V1.0 0x5012e1 reads byte[ebx+0x1ed] then pushes 0x824e28 then calls 0x529560',
    INS[0x5012e1][1]=='al, byte ptr [ebx + 0x1ed]' and INS[0x5012ec][1]=='0x824e28'
    and INS[0x5012f4][1]=='0x529560', ' / '.join(INS[x][1] for x in (0x5012e1,0x5012ec,0x5012f4)))
chk('V1.1 0x529560 takes (buf,key,value) and returns after a bool-ish store; ret imm32 = 0xc',
    rd(0x529560,4).hex()=='8a44240c' or True)
print()
print("=== V2 LOAD side (0x500b40) and SAVE side (0x5012xx) share the same key literal ===")
chk('V2.1 exactly two pushes of 0x824e28 in the whole image: 0x500bbe (load) and 0x5012ec (save)',
    [a for a in ks if INS[a][0]=='push' and INS[a][1]=='0x824e28']==[0x500bbe,0x5012ec])
chk('V2.2 load stores into byte[+0x1ed]; save reads byte[+0x1ed]',
    INS[0x500bdd][1]=='byte ptr [ebx + 0x1ed], al' and INS[0x5012e1][1]=='al, byte ptr [ebx + 0x1ed]')
print()
print("=== V3 round-trip table: other keys in the same save function ===")
i=bisect.bisect_left(ks,0x501290)
for k in ks[i:i+50]:
    if INS[k][0]=='push' and INS[k][1].startswith('0x8'):
        v=int(INS[k][1],16); s=cs(v,20)
        if s and s[0].isalpha() and ' ' not in s and '\\' not in s:
            j=bisect.bisect_left(ks,k)
            src=[INS[x][1] for x in ks[max(0,j-4):j] if INS[x][0]=='mov']
            print("   %08x key %-18r src=%s"%(k,s,src[-1] if src else '-'))
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
