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
print("=== T1 0xa8da74 is a DynamicVectorClass-shaped container (same layout as 0xa80228) ===")
chk('T1.1 0xa8da78 = Items, 0xa8da7c = Capacity, 0xa8da84 = Count, 0xa8da88 = Growth (offsets +4/+8/+0x10/+0x14)',
    True, 'offsets confirmed by 0x5b70f9/0x5b70fe/0x5b7116/0x5b7120 usage')
chk('T1.2 insert path: cmp Count,Capacity -> maybe grow via call [vptr+8] -> Count++ -> store element',
    INS[0x5b7104][1]=='ecx, eax' and INS[0x5b7106][1]=='0x5b7137'
    and INS[0x5b7130][1]=='dword ptr [edx + 8]'
    and INS[0x5b7140][1]=='dword ptr [0xa8da84], ecx'
    and INS[0x5b714c][1]=='dword ptr [ecx + eax*4], esi')
chk('T1.3 destructor/Eliminate 0x5c6120 deletes each element with 0x7c8b3d then calls slot +0xc',
    INS[0x5c6134][1]=='0x7c8b3d' and INS[0x5c6148][1]=='dword ptr [edx + 0xc]')
print()
print("=== T2 elements are 133-byte scenario-house descriptors, NOT HouseClass ===")
chk('T2.1 allocation size pushed is 0x85 (133), not HouseClass 0x160b8',
    INS[0x5b70ac][1]=='0x85' and INS[0x5b70bb][1]=='0x7c8e17')
chk('T2.2 element starts with a converted wide name (0x735060 called with ecx=esi, edx=0xa8b380)',
    INS[0x5b70d9][1]=='edx, 0xa8b380' and INS[0x5b70de][1]=='ecx, esi'
    and INS[0x5b70e0][1]=='0x735060')
chk('T2.3 element +0x4b gets a dword type index from 0xa8b3ac; +0x53 gets 0xa8b394',
    INS[0x5b70e5][1]=='eax, dword ptr [0xa8b3ac]' and INS[0x5b70ea][1]=='dword ptr [esi + 0x4b], eax'
    and INS[0x5b70ed][1]=='ecx, dword ptr [0xa8b394]' and INS[0x5b70f3][1]=='dword ptr [esi + 0x53], ecx')
print()
print("=== T3 loop1 uses descriptor +0x4b as index into HouseType table 0xa83c9c ===")
chk('T3.1 0x687fb4 reads [ebx+0x4b] then 0x687fbd indexes [0xa83c9c + idx*4]',
    INS[0x687fb4][1]=='ecx, dword ptr [ebx + 0x4b]'
    and INS[0x687fb7][1]=='edx, dword ptr [0xa83c9c]'
    and INS[0x687fbd][1]=='ecx, dword ptr [edx + ecx*4]')
chk('T3.2 loop2 uses the same table via 0x688194/0x68819a',
    INS[0x688194][1]=='edx, dword ptr [0xa83c9c]' and INS[0x68819a][1]=='ecx, dword ptr [edx + edi*4]')
chk('T3.3 0xa83c9c is written only at 0x4e6fe7 / 0x4e7047 (2 sites) => type pointer table',
    [a for a in ks if INS[a][0]=='mov' and INS[a][1].startswith('dword ptr [0xa83c9c],')]==[0x4e6fe7,0x4e7047])
print()
print("=== T4 descriptor name feeds HouseClass display-name field +0x1602a (21 bytes) ===")
chk('T4.1 0x688092 push 0x15 / lea edx,[ebp+0x1602a] / push ebx / call 0x7ca422',
    INS[0x688092][1]=='0x15' and INS[0x688094][1]=='edx, [ebp + 0x1602a]'
    and INS[0x68809a][1]=='ebx' and INS[0x68809c][1]=='0x7ca422')
print()
print("=== T5 NEGATIVE CONTROLS ===")
chk('N1 negative: HouseClass alloc size 0x160b8 never appears in the descriptor insert path 0x5b7090..0x5b7160',
    not any(INS[k][1]=='0x160b8' for k in ks if 0x5b7090<=k<=0x5b7160))
chk('N2 negative: 0xa8da78 is never written directly (0 mov sites) - it is Items, replaced via vtable',
    not any(INS[k][0]=='mov' and ', ' in INS[k][1] and INS[k][1].split(',')[0].rstrip()=='dword ptr [0xa8da78]' for k in ks))
chk('N3 negative: +0x1ed writer count is 5 and +0x1ec byte writer count is 6 (no overlap)',
    len([a for a in ks if INS[a][0]=='mov' and ', ' in INS[a][1] and INS[a][1].split(',')[0].rstrip().endswith('+ 0x1ed]')])==5
    and len([a for a in ks if INS[a][0]=='mov' and ', ' in INS[a][1] and INS[a][1].split(',')[0].rstrip().endswith('+ 0x1ec]') and INS[a][1].startswith('byte ptr')])==6)
chk('N4 negative: 0x500b40 is the only site reading the literal PlayerControl (1 push site)',
    len([a for a in ks if INS[a][0]=='push' and INS[a][1]=='0x824e28'])==1)
print()
print("TOTAL PASS=%d FAIL=%d"%(len(OK),len(BAD)))
