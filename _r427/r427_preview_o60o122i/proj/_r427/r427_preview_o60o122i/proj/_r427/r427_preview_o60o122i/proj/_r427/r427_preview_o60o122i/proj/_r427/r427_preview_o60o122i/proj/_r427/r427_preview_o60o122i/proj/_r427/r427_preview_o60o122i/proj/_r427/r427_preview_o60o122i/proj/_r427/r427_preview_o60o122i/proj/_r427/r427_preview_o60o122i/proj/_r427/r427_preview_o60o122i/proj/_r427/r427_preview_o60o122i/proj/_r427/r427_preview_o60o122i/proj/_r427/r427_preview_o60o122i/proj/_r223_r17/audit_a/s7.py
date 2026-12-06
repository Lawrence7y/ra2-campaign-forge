import sys, re, json, os
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *
import pefile

def dis(lo,hi,label,ext=True):
    print(f"--- {label} {lo:#x}..{hi:#x}")
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None:
            print(f"  {a:08x} BAD {bytes_at(a,8).hex()}"); a+=1; continue
        e=""
        if ext and i.mnemonic in ("call","jmp") and "ptr [" in i.op_str:
            mm=re.search(r"ptr \[(0x[0-9a-f]+)\]", i.op_str)
            if mm:
                slot=int(mm.group(1),16); e=f"   ; slot {slot:#x}"
        print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<22} {i.mnemonic} {i.op_str}{e}")
        a=i.address+i.size
    print()

print("static .data vars:")
for va,n in ((0xb78230,4),(0x87c2a4,4),(0xb78204,4),(0xb78500,4),(0xb781ec,8),(0xb78200,4)):
    print(f"  {va:#x} = {dword(va):#010x} bytes={bytes_at(va,n).hex()}")

pe = pefile.PE(PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT={}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        IAT[imp.address]=(d.dll.decode(), imp.name.decode() if imp.name else f"ord{imp.ordinal}")
print("IAT subset:", {hex(k):v for k,v in IAT.items() if k in (0x7e11a4,0x7e11b0,0x7e1214,0x7e11e4,0x7e11f4,0x7e124c,0x7e11d8,0x7e11dc)})

print("=== C18 tail/name check")
dis(0x7cbe20,0x7cbe40,"C18 gating",ext=True)
dis(0x7cbea3,0x7cbed2,"C18 exit+helpers")
print("=== C20 region 0x7d4687..0x7d4692")
dis(0x7d4687,0x7d4692,"C20 fail path")
print("bytes 0x7d461e..0x7d4692:", bytes_at(0x7d461e,0x74).hex())
print("=== closure of 0x7d461e")
ins=cfg(0x7d461e)
print("  insns",len(ins),"span",ins[-1].address+ins[-1].size-0x7d461e,"rets",[hex(i.address) for i in ins if i.mnemonic=='ret'])
print("  call targets:", [(hex(i.address), i.op_str) for i in ins if i.mnemonic in ('call','jmp')])
print("=== E8 target scan inside 0x7d461e..0x7d4692")
a=0x7d461e
while a<0x7d4692:
    i=L._insn(a)
    if i is None: a+=1; continue
    if i.mnemonic=="call" and i.op_str.startswith("0x"):
        print(f"  {i.address:#x} E8->{i.op_str}  raw={bytes_at(i.address,5).hex()}")
    a=i.address+i.size
print("=== callee heads")
dis(0x7c9430,0x7c944c,"0x7c9430 (malloc?)",ext=True)
dis(0x7c93e8,0x7c9404,"0x7c93e8 (free?)",ext=True)
dis(0x7da9cd,0x7da9f0,"0x7da9cd (putenv core?)",ext=True)
print("=== lib cfg stats for these")
for e in (0x7c9430,0x7c93e8,0x7da9cd):
    s=stats(e); print(f"  {e:#x}: insns={s['insns']} span={s['bytes']} ret={s['ret']} last={s['last']}")
print("=== symbols.json probe")
sp="/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json"
print("exists", os.path.exists(sp), os.path.getsize(sp) if os.path.exists(sp) else 0)
