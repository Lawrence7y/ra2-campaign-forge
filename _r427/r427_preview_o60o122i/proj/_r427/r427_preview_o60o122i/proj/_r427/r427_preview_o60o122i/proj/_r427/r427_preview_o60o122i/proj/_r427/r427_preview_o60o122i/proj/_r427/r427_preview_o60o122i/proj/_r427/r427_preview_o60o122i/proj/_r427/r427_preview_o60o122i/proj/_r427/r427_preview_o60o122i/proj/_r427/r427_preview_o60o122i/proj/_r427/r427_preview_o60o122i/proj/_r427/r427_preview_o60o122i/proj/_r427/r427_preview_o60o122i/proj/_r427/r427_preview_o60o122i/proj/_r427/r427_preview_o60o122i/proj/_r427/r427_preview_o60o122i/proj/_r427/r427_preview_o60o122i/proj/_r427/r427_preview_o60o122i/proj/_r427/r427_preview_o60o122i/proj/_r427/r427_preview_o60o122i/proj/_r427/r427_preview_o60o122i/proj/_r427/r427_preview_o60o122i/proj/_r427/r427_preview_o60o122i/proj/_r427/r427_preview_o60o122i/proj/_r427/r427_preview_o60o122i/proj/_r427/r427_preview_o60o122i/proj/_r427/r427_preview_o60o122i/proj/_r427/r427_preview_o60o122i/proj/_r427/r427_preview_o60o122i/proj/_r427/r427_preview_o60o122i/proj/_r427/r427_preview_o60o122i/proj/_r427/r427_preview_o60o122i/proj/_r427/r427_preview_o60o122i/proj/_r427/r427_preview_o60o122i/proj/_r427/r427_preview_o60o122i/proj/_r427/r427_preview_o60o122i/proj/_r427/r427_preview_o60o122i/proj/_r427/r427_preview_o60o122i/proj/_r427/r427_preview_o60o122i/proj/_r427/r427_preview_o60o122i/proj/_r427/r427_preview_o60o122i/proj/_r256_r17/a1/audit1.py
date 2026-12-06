import json,struct,random,sys
import pefile,capstone
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
secs={}
for s in pe.sections:
    nm=s.Name.rstrip(b'\x00').decode()
    secs[nm]=(IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
    print(f'SEC {nm} VA={IB+s.VirtualAddress:#x} vsz={s.Misc_VirtualSize:#x} raw={s.PointerToRawData:#x} rawsz={s.SizeOfRawData:#x}')
tva,tvsz,traw,_=secs['.text']
tx=data[traw:traw+tvsz]
def rd(va,n):
    for nm,(va0,vsz,praw,rsz) in secs.items():
        if va0<=va<va0+vsz: return data[praw+va-va0:praw+va-va0+n]
    return b''
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
md.detail=True
CH=0x10000
pos=0; ninstr=0; stores=[]
text_lo,text_hi=tva,tva+tvsz
def is_text(x): return text_lo<=x<text_hi
while pos<len(tx):
    buf=tx[pos:pos+CH]
    base=tva+pos
    last_end=-1
    for ins in md.disasm(buf,base):
        ninstr+=1
        # store detection
        ops=ins.operands
        if ins.mnemonic=='mov' and len(ops)==2 and ops[0].type==capstone.x86.X86_OP_MEM and ops[1].type==capstone.x86.X86_OP_IMM and ops[0].size==4:
            m=ops[0].mem
            stores.append((ins.address,m.base,m.index,m.disp&0xffffffff,ops[1].imm&0xffffffff,ins.bytes.hex(' '),ins.op_str))
        last_end=ins.address+ins.size
    if last_end<0 or last_end>=base+len(buf):
        # no instruction fully inside -> avoid infinite loop
        if last_end<base: break
        pos=last_end-base
    else:
        pos=last_end-base
print('NINSTR',ninstr,'STORES(mov imm32,4B)',len(stores))
json.dump({'ninstr':ninstr,'stores':[[s[0],s[1],s[2],s[3],s[4],s[5],s[6]] for s in stores]},open('_r256_r17/a1/a1_raw.json','w'))
