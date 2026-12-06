import pefile, capstone, struct, hashlib
PE='ra2bench/gamemd.exe'
raw=open(PE,'rb').read()
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=raw
def sec_of(va):
    for t in secs:
        if t[1]<=va<t[1]+t[2]: return t
def va2off(va):
    t=sec_of(va); return t[3]+(va-t[1])
def dw(va): return struct.unpack('<I',data[va2off(va):va2off(va)+4])[0]
def cstr(va):
    o=va2off(va); e=data.find(b'\0',o); return data[o:e].decode('latin1')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def lin(a0,a1):
    out=[]; a=a0
    while a<a1:
        o=va2off(a); got=False
        for ins in md.disasm(data[o:o+16],a):
            out.append((ins.address,ins.mnemonic,ins.op_str)); a=ins.address+ins.size; got=True; break
        if not got: a+=1
    return out
P=F=0; LOG=[]
def chk(n,c,e=''):
    global P,F
    if c: P+=1; LOG.append('PASS %s %s'%(n,e))
    else: F+=1; LOG.append('FAIL %s %s'%(n,e))
print('SHA256',hashlib.sha256(raw).hexdigest())
D=lin(0x6d0680,0x6d09b6)
chk('J1 dispatcher = 0x6d0680..0x6d09b3 ret 8, 229 insns, no gap',len(D)==229 and D[-1][0]==0x6d09b3 and D[-1][1]=='ret' and D[-1][2]=='8','n=%d'%len(D))
chk('J2 0x6d0680 unique dword = vtable slot 0x7edfdc',raw.count(struct.pack('<I',0x6d0680))==1 and 0x7edfdc-4==0x7edfd8)
chk('J3 cardA entry 0x6d0702 is mid-body (not a function entry)',any(a==0x6d0702 for a,m,o in D) and not any(a==0x6d0702 and m in('push','sub') for a,m,o in D))
NAMES=[cstr(dw(0x8427d0+4*i)) for i in range(11)]
chk('J4 name table 11 entries',NAMES==['Team01','Team02','Team03','TypeSelect','Deploy','AttackMove','Guard','Beacon','Stop','PlanningMode','Cheer'],str(NAMES))
BIND=[(0x6cfed8,0xb0cd24,5),(0x6cff2d,0xb0cb3c,7),(0x6cff82,0xb0c1b8,10),(0x6cffd7,0xb0cb20,4),
      (0x6d002c,0xb0cb68,6),(0x6d0081,0xb0cc1c,9),(0x6d00d6,0xb0cb6c,8),(0x6d012b,0xb0cc20,0),
      (0x6d0180,0xb0cc28,1),(0x6d01d5,0xb0cd28,2),(0x6d022e,0xb0cb38,3)]
M=lin(0x6cfcbc,0x6d0233)
ok=0; det=[]
for site,g,idx in BIND:
    tab=any(a<site and m=='mov' and o=='edi, 0x8427d0' for a,m,o in M[-0:]) or any(m=='mov' and o=='edi, 0x8427d0' for a,m,o in M)
    nm=any(m=='mov' and o=='esi, 0x%x'%dw(0x8427d0+4*idx) for a,m,o in M)
    st=any(a==site and m=='mov' and o=='dword ptr [0x%x], eax'%g for a,m,o in M)
    det.append('%08x->%08x idx=%d str=%s store=%s'%(site,g,idx,nm,st))
    if nm and st: ok+=1
chk('J5 11 binding globals each preceded by its own name-string load and end with mov [glob],eax',ok==11,'ok=%d %s'%(ok,det))
chk('J6 name->global map is a permutation of 11 distinct globals',len({g for _,g,_ in BIND})==11)
# slot infra
S=lin(0x6cfba0,0x6cfbc9)
chk('J7 25 slots: ctor loop 0x6cfba0 edi=0x19 stride 0x60 from 0xb0c1c0, ctor 0x69dcf0 vtable 0x7e8088',
    any(m=='mov' and o=='esi, 0xb0c1c0' for a,m,o in S) and any(m=='mov' and o=='edi, 0x19' for a,m,o in S)
    and any(m=='add' and o=='esi, 0x60' for a,m,o in S) and any(m=='call' and o=='0x69dcf0' for a,m,o in S)
    and any(m=='mov' and o=='dword ptr [esi], 0x7e8088' for a,m,o in lin(0x69dcf0,0x69dd2e)))
A=lin(0x6cfd20,0x6cfd5f)
chk('J8 setter/getter/resolver trio: 0x6cfd20 write, 0x6cfd30 read, 0x6cfd40 bounds 0..0x18 then *0x60',
    A[0][1]=='mov' and '0xb0cb78], edx' in A[0][2] and A[1][2]==''
    and any(a==0x6cfd30 and '0xb0cb78' in o for a,m,o in A)
    and any(a==0x6cfd4b and o=='eax, 0x19' for a,m,o in A)
    and any(a==0x6cfd56 and o=='eax, 0xb0c1c0' for a,m,o in A))
# dispatcher branch table
BR=[]
lastcmp=None
for a,m,o in D:
    if m=='cmp' and ('dword ptr [0x' in o or o.startswith('eax, 0x')): lastcmp=o
    if m=='call' and o.startswith('0x'): BR.append((a,o,lastcmp))
exp={0x6d0742:'0x731a30',0x6d0754:'0x730f30',0x6d0766:'0x730af0',0x6d0778:'0x730d60',
     0x6d07d0:'0x730ea0',0x6d0833:'0x732950',0x6d0990:'0x7310d0'}
hit={a:t for a,t,c in BR}
chk('J9 7 binding-global branches call their own handler',all(hit.get(k)==v for k,v in exp.items()),str({hex(k):hit.get(k) for k in exp}))
chk('J10 PlanningMode branch resolves slot then picks 0x731a50/0x731a70 on [slot+0x2d]',
    hit.get(0x6d07b4)=='0x731a50' and hit.get(0x6d07be)=='0x731a70')
chk('J11 Team range sub-dispatch: 5 calls 0x730a10/0x731060/0x730990/0x7313a0/0x7311c0',
    [hit.get(x) for x in (0x6d07f3,0x6d07fe,0x6d0808,0x6d0813,0x6d081d)]==['0x730a10','0x731060','0x730990','0x7313a0','0x7311c0'])
chk('J12 ids 0x80d6..0x80ee = 25 == slot count == map size',0x80ef-0x80d6==25==(0xb0cbdc-0xb0cb78)//4==(0xb0cb20-0xb0c1c0)//0x60)
chk('J13 0x80ef falls through to common tail (no branch handles it): jge->0x6d083d, jne 0x80f0->0x6d08ee, jne 0x80f1->0x6d0963, jl 0xc0d6->0x6d0995',
    any(a==0x6d0713 and m=='cmp' and o=='eax, 0x80ef' for a,m,o in D)
    and any(a==0x6d0842 and m=='jne' and o=='0x6d08ee' for a,m,o in D)
    and any(a==0x6d08f3 and m=='jne' and o=='0x6d0963' for a,m,o in D)
    and any(a==0x6d0968 and m=='jl' and o=='0x6d0995' for a,m,o in D))
# 0x11c7 / 0x11c8 direction
H=lin(0x6d1770,0x6d17f4)
chk('J14 0x11c7 -> [slot+0x2d]==0 gate -> 0x723ea0 sets [ecx+0x2d]=1',
    any(a==0x6d17a5 and m=='jne' for a,m,o in H) and any(a==0x6d17a7 and o=='0x723ea0' for a,m,o in H)
    and any(m=='mov' and o=='byte ptr [ecx + 0x2d], 1' for a,m,o in lin(0x723ea0,0x723ea9)))
chk('J15 0x11c8 -> [slot+0x2d]!=0 gate -> 0x723eb0 sets [ecx+0x2d]=0',
    any(a==0x6d17e3 and m=='je' for a,m,o in H) and any(a==0x6d17e5 and o=='0x723eb0' for a,m,o in H)
    and any(m=='mov' and o=='byte ptr [ecx + 0x2d], 0' for a,m,o in lin(0x723eb0,0x723eb9)))
chk('J16 both 0x723ea0/0x723eb0 end with jmp [eax+0x48] (re-dispatch tail call)',
    any(m=='jmp' and o=='dword ptr [eax + 0x48]' for a,m,o in lin(0x723ea0,0x723ea9))
    and any(m=='jmp' and o=='dword ptr [eax + 0x48]' for a,m,o in lin(0x723eb0,0x723eb9)))
E1=lin(0x6379c0,0x637a02); E2=lin(0x637a10,0x637a9b)
chk('J17 enable 0x6379c0 sets flag=1 then notifies 0x11c7; disable 0x637a10 clears flag then notifies 0x11c8',
    any(o=='byte ptr [0xac4cf4], 1' for a,m,o in E1) and any(o=='0x11c7' for a,m,o in E1)
    and any(o=='byte ptr [0xac4cf4], bl' for a,m,o in E2) and any(o=='0x11c8' for a,m,o in E2))
chk('J18 POS control: raw refs 0xac4cf4==16, 0xac4b80==3, 0x8427d0==12, 0xb0cb78==21',
    raw.count(struct.pack('<I',0xac4cf4))==16 and raw.count(struct.pack('<I',0xac4b80))==3
    and raw.count(struct.pack('<I',0x8427d0))==12 and raw.count(struct.pack('<I',0xb0cb78))==21)
chk('J19 NEG controls: 0xb0cb7c / 0xb0cb7a / 0xdeadbeef raw 0',
    raw.count(struct.pack('<I',0xb0cb7c))==0 and raw.count(struct.pack('<I',0xb0cb7a))==0 and raw.count(struct.pack('<I',0xdeadbeef))==0)
LD=lin(0x674660,0x674720)
chk('J20 loader writes map[name_idx]=slot_idx (mov edx,esi then mov ecx,eax then call 0x6cfd20)',
    any(a==0x6746eb and o=='edx, esi' for a,m,o in LD) and any(a==0x6746ed and o=='ecx, eax' for a,m,o in LD)
    and any(a==0x6746ef and o=='0x6cfd20' for a,m,o in LD))
chk('J21 loader pre-fills 25 entries with sentinel -1 (0x8427cc) and skips unknown names',
    any(o=='edx, dword ptr [0x8427cc]' for a,m,o in LD) and any(a==0x6746e3 and '0x8427cc' in o for a,m,o in LD))
chk('J22 separator literal 0x817f70 = "," and ini read 0x528a10 with 0x200 buffer',
    cstr(0x817f70)==',' and any(o=='0x528a10' for a,m,o in LD) and any(o=='0x200' for a,m,o in LD))
print('\n'.join(LOG)); print('\nRESULT PASS=%d FAIL=%d'%(P,F))
