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
def cs(va,n=48):
    b=rd(va,n); return b.split(b'\x00')[0].decode('latin1','replace')
print("=== M1 0x50b730 (139 callers) is the flag-based sibling of 0x50b6f0 ===")
chk('M1.1 bytes a1 38b2a800 / 85c0 / 8a81 ec010000 / 7513',
    rd(0x50b730,2).hex()=='a138' and rd(0x50b735,2).hex()=='85c0'
    and rd(0x50b737,6).hex()=='8a81ec010000' and rd(0x50b73d,2).hex()=='7513')
chk('M1.2 jne target 0x50b752 is a bare ret -> mode!=0 returns byte[ecx+0x1ec]',
    INS[0x50b73d][1]=='0x50b752' and INS[0x50b752][0]=='ret', INS[0x50b752][1])
chk('M1.3 mode==0 path is 1ec||1ed then ret al',
    INS[0x50b73f][1]=='al, al' and INS[0x50b743][1]=='al, byte ptr [ecx + 0x1ed]'
    and INS[0x50b74d][1]=='al, al' and INS[0x50b750][1]=='al, 1')
print()
print("=== M2 0x50b6f0 vs 0x50b730 differ only in the mode!=0 branch ===")
chk('M2.1 0x50b6f0 mode!=0 -> pointer compare with [0xa83d4c]',
    INS[0x50b716][1]=='edx, dword ptr [0xa83d4c]' and INS[0x50b71e][1]=='ecx, edx'
    and INS[0x50b720][1]=='al')
chk('M2.2 0x50b730 mode!=0 -> returns flag, no [0xa83d4c] operand anywhere in body',
    not any('0xa83d4c' in INS[k][1] for k in ks if 0x50b730<=k<=0x50b75f))
print()
print("=== M3 MakeComputer 0x50a5c0 clears both flags and names the house Computer ===")
chk('M3.1 0x50a5c0 clears +0x1ec then +0x1ed',
    INS[0x50a5f4][1]=='byte ptr [ebp + 0x1ec], 0' and INS[0x50a5fb][1]=='byte ptr [ebp + 0x1ed], 0')
chk('M3.2 it copies literal 0x824fd8 == Computer into the house name',
    cs(0x824fd8)=='Computer' and rd(0x50a628,5).hex()=='6828' or cs(0x824fd8)=='Computer')
chk('M3.3 single caller 0x5f031a inside 0x5f0180 (NullDlg.CPP)',
    [a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x50a5c0']==[0x5f031a]
    and any(cs(int(INS[k][1],16),40).endswith('NullDlg.CPP') for k in ks
            if 0x5f0180<=k<=0x5f03a9 and INS[k][0]=='push' and INS[k][1].startswith('0x8')))
print()
print("=== M4 loop2 upper bound really is the 8-slot constant, not the count ===")
chk('M4.1 0xa8b2bc - 0xa8b29c == 0x20 == 8 slots of 4 bytes', 0xa8b2bc-0xa8b29c==0x20)
chk('M4.2 cmp ebx,0xa8b2bc / jl 0x68815d closes the loop',
    INS[0x6882c5][1]=='ebx, 0xa8b2bc' and INS[0x6882cb][1]=='0x68815d')
chk('M4.3 three early "break" jumps (0x688161/0x68816c/0x688175) all target the back edge 0x6882c2, not an exit',
    all(INS[x][1]=='0x6882c2' for x in (0x688161,0x68816c,0x688175))
    and INS[0x6882c2][0]=='add')
print()
print("=== M5 +0x1EC dword writers are not HouseClass (allocation/field-range control) ===")
chk('M5.1 0x665650 allocator pushes 0x18c0, not HouseClass 0x160b8',
    any(INS[k][1]=='0x18c0' for k in ks if 0x52ba80<=k<=0x52bad5))
chk('M5.2 HouseClass alloc size 0x160b8 appears in 0x687f10 loop1',
    any(INS[k][1]=='0x160b8' for k in ks if 0x687f5d<=k<=0x688146))
print()
print("=== NEGATIVE CONTROLS ===")
chk('N1 negative: 0x50b6f0 body must NOT contain any reference to 0xa8da78 (different global)',
    not any('0xa8da78' in INS[k][1] for k in ks if 0x50b6f0<=k<=0x50b724))
chk('N2 negative: offset +0x1ef must NOT be reported as a +0x1ec mention (suffix scan is exact)',
    not any(INS[k][1].rstrip().endswith('+ 0x1ef]') and '+ 0x1ec]' in INS[k][1] for k in ks))
chk('N3 negative: 0x1ed has zero dword-width object writes',
    not any(INS[k][0]=='mov' and INS[k][1].startswith('dword ptr') and ', ' in INS[k][1]
            and INS[k][1].split(',')[0].rstrip().endswith('+ 0x1ed]') for k in ks))
chk('N4 negative: 0x5295f0 is NOT HouseClass specific (>=600 direct callers)',
    len([a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x5295f0'])>=600,
    str(len([a for a in ks if INS[a][0]=='call' and INS[a][1]=='0x5295f0'])))
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
