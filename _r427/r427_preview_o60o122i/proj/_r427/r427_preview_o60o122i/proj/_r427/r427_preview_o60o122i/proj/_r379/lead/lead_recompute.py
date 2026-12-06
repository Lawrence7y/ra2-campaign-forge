import hashlib,struct,json,pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
p='ra2bench/gamemd.exe'; b=open(p,'rb').read(); pe=pefile.PE(p); ib=pe.OPTIONAL_HEADER.ImageBase
secs={}
for s in pe.sections:
    n=s.Name.decode().rstrip('\0'); secs[n]=(s.VirtualAddress+ib,s.VirtualAddress+ib+s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData)
def raw(va,n=16):
    for lo,hi,ro,rs in secs.values():
        if lo<=va<hi:
            o=va-lo+ro
            return b[o:o+n] if o<ro+rs else None
    return None
def dword_at(va):
    r=raw(va,4); return struct.unpack('<I',r)[0] if r else None
C=[]
def ck(n,a,e): C.append((n,a==e,a,e))
ck('sha256',hashlib.sha256(b).hexdigest(),'73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('imagebase',hex(ib),'0x400000')
ck('text_layout',(hex(secs['.text'][0]),hex(secs['.text'][1])),('0x401000','0x7e038d'))
ck('data_layout',(hex(secs['.data'][0]),hex(secs['.data'][1])),('0x812000','0xb79be4'))
ck('data_raw_end',hex(secs['.data'][0]+secs['.data'][3]),'0x87e000')
for va in [0xb78bac,0xb78bb0,0xb78280,0xb78238,0xb78268]: ck('bss_no_raw_'+hex(va),raw(va),None)
for va,exp in [(0x7cbeca,'6a0de8851b000059'),(0x7cbe8b,'e843000000595968dc'),(0x7cbed3,'568b7424083b74240c'),(0x815dc0,'00000000e5b37c0091577d00'),(0x815dd4,'00000000bd9f7d00000000'),(0x87c2a8,'000000003882b70000000000000000')]:
    ck('bytes@'+hex(va),raw(va,len(exp)//2).hex(),exp)
slots=[dword_at(0x87c2a8+i*4) for i in range(40)]
ck('nonzero_slots',{i:hex(v) for i,v in enumerate(slots) if v},{1:'0xb78238',9:'0xb78268',13:'0xb78280',17:'0xb78250'})
imps={}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    for im in e.imports:
        if im.address: imps[im.address]=(e.dll.decode(),im.name.decode() if im.name else 'ord'+str(im.ordinal))
ck('iat_leave_7e11ec',imps.get(0x7e11ec),('KERNEL32.dll','LeaveCriticalSection'))
ck('iat_init_7e11f4',imps.get(0x7e11f4),('KERNEL32.dll','InitializeCriticalSection'))
md=Cs(CS_ARCH_X86,CS_MODE_32)
ins=list(md.disasm(raw(0x7cda56,64),0x7cda56,7))
txt='; '.join((i.mnemonic+' '+i.op_str).strip() for i in ins)
ck('helper_decode',txt,'push ebp; mov ebp, esp; mov eax, dword ptr [ebp + 8]; push dword ptr [eax*4 + 0x87c2a8]; call dword ptr [0x7e11ec]; pop ebp; ret')
init='; '.join((i.mnemonic+' '+i.op_str).strip() for i in md.disasm(raw(0x7cd9f5,80),0x7cd9f5,14))
ck('lazy_init_cmp_slot0','cmp dword ptr [eax*4 + 0x87c2a8], 0' in init,True)
ck('lazy_init_alloc_0x18','push 0x18' in init,True)
ck('special_init_slots',[hex(dword_at(a)) for a in [0x87c2ec,0x87c2dc,0x87c2cc,0x87c2ac]],['0xb78250','0xb78280','0xb78268','0xb78238'])
ck('teardown_bound_bytes',bytes(raw(0x7cd9ca,6)).hex(),'81fe68c38700')
ck('teardown_bound_value',hex(dword_at(0x7cd9cc)),'0x87c368')
lo,hi,tro,trs=secs['.text']; tb=b[tro:tro+trs]
callers={0x7cbed3:[],0x7cda56:[]}
for i in range(len(tb)-5):
    if tb[i]==0xe8:
        t=lo+i+5+struct.unpack_from('<i',tb,i+1)[0]
        if t in callers: callers[t].append(lo+i)
ck('walker_callers',[hex(x) for x in callers[0x7cbed3]],['0x7cbdc4','0x7cbdd3','0x7cbe8b','0x7cbe9c'])
ck('leave_caller_count',len(callers[0x7cda56]),71)
ck('fabricated_symbol_zero',json.dumps(json.load(open('out/reverse/symbols.json'))).count('__R379_FABRICATED_NEVER_EXISTS_7c31__'),0)
for n,ok,a,e in C: print(('PASS' if ok else 'FAIL'),n,'=',repr(a),('' if ok else ' exp '+repr(e)))
np=sum(1 for _,ok,_,_ in C if ok)
print('TOTAL',np,'/',len(C))
assert np==len(C)
