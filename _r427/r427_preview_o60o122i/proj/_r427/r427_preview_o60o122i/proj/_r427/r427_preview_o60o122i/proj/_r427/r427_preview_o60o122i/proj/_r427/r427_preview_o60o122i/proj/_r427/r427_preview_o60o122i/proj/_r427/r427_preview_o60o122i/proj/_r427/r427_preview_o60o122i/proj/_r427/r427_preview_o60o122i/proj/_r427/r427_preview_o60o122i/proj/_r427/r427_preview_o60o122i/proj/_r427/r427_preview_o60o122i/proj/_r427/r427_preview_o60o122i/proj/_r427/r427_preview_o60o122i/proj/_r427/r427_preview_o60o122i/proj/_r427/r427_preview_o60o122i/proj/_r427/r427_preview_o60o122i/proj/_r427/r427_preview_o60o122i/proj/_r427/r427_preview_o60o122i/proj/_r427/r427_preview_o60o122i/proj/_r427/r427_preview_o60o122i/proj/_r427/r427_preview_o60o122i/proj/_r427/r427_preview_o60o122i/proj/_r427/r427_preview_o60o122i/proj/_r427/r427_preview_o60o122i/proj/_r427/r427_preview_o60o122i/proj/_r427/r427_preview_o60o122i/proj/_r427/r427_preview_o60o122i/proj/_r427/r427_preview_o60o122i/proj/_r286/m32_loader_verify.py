import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=open(PE,'rb').read()
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def lin(a0,a1):
    out=[]; a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            out.append((ins.address,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: a+=1
    return out
L=lin(0x674660,0x674720); T=' | '.join('%s %s'%(m,o) for a,m,o in L)
P=F=0
def chk(n,c,e=''):
    global P,F
    print(('PASS ' if c else 'FAIL ')+n+' '+e); P+=c; F+=(not c)
chk('L1 loader first fills all 25 map entries with -1 (loop 0x67468b..0x67469c, cmp esi,0x19)',
    'mov edx, dword ptr [0x8427cc]' in T and 'cmp esi, 0x19' in T)
chk('L2 loader parses comma-separated string (push 0x817f70 == ",") then strtok-like 0x7c9cc2',
    'push 0x817f70' in T and T.count('0x7c9cc2')>=2)
chk('L3 map direction: map[name_index]=slot -> at 0x6746eb mov edx,esi (slot) / mov ecx,eax (name idx) before call 0x6cfd20',
    any(a==0x6746eb and m=='mov' and o=='edx, esi' for a,m,o in L) and any(a==0x6746ed and m=='mov' and o=='ecx, eax' for a,m,o in L))
chk('L4 loader skips unknown names (cmp eax,[0x8427cc]; je skip setter)',
    any(a==0x6746e3 and m=='cmp' and '0x8427cc' in o for a,m,o in L))
chk('L5 buffer size 0x200 and ini writer 0x528a10 (GetPrivateProfileString pattern)',
    'push 0x200' in T and 'call 0x528a10' in T)
chk('L6 slot count 25 == map 25 == id range 25 == ctor loop count 0x19',
    (0xb0cb20-0xb0c1c0)//0x60==25 and (0xb0cbdc-0xb0cb78)//4==25 and 0x80ef-0x80d6==25 and
    any(a==0x6cfba7 and m=='mov' and o=='edi, 0x19' for a,m,o in lin(0x6cfba0,0x6cfbc9)))
chk('L7 NEG: map has no 26th entry (0xb0cbdc is loop end, not a slot)',
    any(a==0x6d0621 and m=='cmp' and o=='edi, 0xb0cbdc' for a,m,o in lin(0x6d05c0,0x6d064d)))
chk('L8 NEG: 0x8427fc is the name-table end (loop cmp), 0x8427cc is the -1 sentinel',
    any(m=='cmp' and o=='edi, 0x8427fc' for a,m,o in lin(0x6cfcc0,0x6cfd19)))
print('RESULT PASS=%d FAIL=%d'%(P,F))
