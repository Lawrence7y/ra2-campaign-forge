import hashlib, struct, sys
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_IMM
EXE=Path('ra2bench/gamemd.exe')
data=EXE.read_bytes()
sha=hashlib.sha256(data).hexdigest()
pe=pefile.PE(data=data, fast_load=True)
ib=pe.OPTIONAL_HEADER.ImageBase
sec=next(s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text')
va0=ib+sec.VirtualAddress
raw0=sec.PointerToRawData
size=sec.SizeOfRawData
print('sha',sha)
print('imagebase',hex(ib),'.text',hex(va0),hex(va0+size-1),'raw',hex(raw0),hex(raw0+size-1),'size',hex(size))
CHUNK=0x10000
md=Cs(CS_ARCH_X86,CS_MODE_32)
md.detail=False
target=0x7D0A20
linear=[]
for off in range(0,size,CHUNK):
    n=min(CHUNK,size-off)
    code=data[raw0+off:raw0+off+n]
    for ins in md.disasm(code,va0+off):
        if ins.mnemonic=='call' and ins.op_str.startswith('0x'):
            tv=int(ins.op_str,16)
            if tv==target:
                linear.append((ins.address,ins.bytes.hex()))
        elif ins.bytes and ins.bytes[0]==0xE8 and len(ins.bytes)==5:
            pass
print('linear_E8_to_target',len(linear),[hex(a) for a,b in linear])
raw=[]
needle=b'\xE8'+struct.pack('<i',target-(va0+5))
start=0
while True:
    i=data.find(needle,start,raw0+size)
    if i<0: break
    off=i-raw0
    raw.append((va0+off,needle.hex()))
    start=i+1
print('raw_E8_rel32_to_target',len(raw),[hex(a) for a,b in raw])
print('sets_equal',set(a for a,b in linear)==set(a for a,b in raw))
wrongneedle=b'\xE8'+struct.pack('<i',(target+1)-(va0+5))
randomneedle=b'\xE8'+struct.pack('<i',(target+2)-(va0+5))
for label,needle in [('wrong_0x7D0A21',wrongneedle),('random_0x7D0A22',randomneedle)]:
    c=0;start=0
    while True:
        i=data.find(needle,start,raw0+size)
        if i<0: break
        c+=1;start=i+1
    print(label,c)
ok_entry=data[raw0+(target-va0):raw0+(target-va0)+15].hex()=='558bec57568b750c8b4d108b7d088bc1'
print('entry_bytes',data[raw0+(target-va0):raw0+(target-va0)+15].hex(),'match',ok_entry)
expected={'0x7c9549','0x7c9660','0x7cc8da','0x7cdddb','0x7cde0c','0x7ce014','0x7ce02c','0x7d0fcf','0x7d1013','0x7d48b1','0x7d5edc'}
got={hex(a) for a,b in linear}
print('expected_equal',got==expected,'missing',sorted(expected-got),'extra',sorted(got-expected))
