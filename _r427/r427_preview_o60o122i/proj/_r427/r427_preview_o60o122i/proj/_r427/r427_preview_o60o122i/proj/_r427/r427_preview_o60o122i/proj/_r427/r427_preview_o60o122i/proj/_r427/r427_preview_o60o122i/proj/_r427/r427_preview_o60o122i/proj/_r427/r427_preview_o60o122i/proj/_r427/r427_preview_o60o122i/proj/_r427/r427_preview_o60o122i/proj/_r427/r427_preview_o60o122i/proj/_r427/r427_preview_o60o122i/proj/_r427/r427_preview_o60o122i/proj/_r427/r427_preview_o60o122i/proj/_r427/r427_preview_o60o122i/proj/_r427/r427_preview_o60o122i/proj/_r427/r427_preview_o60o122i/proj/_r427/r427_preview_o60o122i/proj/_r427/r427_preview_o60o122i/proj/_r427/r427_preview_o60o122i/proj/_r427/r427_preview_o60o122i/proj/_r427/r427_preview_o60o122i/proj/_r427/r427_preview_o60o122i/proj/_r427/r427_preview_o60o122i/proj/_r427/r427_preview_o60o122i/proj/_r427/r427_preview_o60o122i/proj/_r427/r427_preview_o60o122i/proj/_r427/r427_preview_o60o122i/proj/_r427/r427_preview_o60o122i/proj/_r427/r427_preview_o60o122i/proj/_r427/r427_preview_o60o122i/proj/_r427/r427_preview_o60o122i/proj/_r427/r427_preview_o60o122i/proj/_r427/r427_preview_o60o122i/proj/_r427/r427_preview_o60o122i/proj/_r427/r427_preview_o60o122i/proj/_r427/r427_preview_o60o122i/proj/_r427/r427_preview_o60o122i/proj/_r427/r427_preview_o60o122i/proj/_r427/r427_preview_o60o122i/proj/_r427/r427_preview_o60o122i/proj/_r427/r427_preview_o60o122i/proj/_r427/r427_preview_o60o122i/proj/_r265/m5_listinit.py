import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
md=Cs(CS_ARCH_X86, CS_MODE_32); md.detail=True
def rd(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+vs and va-rva<rs:
            o=pr+(va-rva); return data[o:o+n]
    return b''
def sites(tgt):
    out=[]
    for i in range(len(raw)-4):
        if raw[i]==0xE8:
            if TB+i+5+struct.unpack_from('<i',raw,i+1)[0]==tgt: out.append(TB+i)
    return out
def ecx_before(site, window=40):
    # disassemble backward-search: disasm from a window start, keep last write to ecx before site
    start=site-window
    code=rd(start,window+5)
    val=None; how=None; last=None
    for ins in md.disasm(code, start):
        if ins.address>=site: break
        last=ins
        if ins.mnemonic in ('mov','lea') and ins.op_str.startswith('ecx, '):
            val=ins.op_str; how='%08x: %s %s'%(ins.address,ins.mnemonic,ins.op_str)
        elif ins.mnemonic=='push' and ins.op_str.startswith('0x'):
            pass
        elif ins.mnemonic in ('call','jmp'):
            val=None; how='clobbered by %08x %s'%(ins.address, ins.mnemonic)
    return val,how,last
for tgt in (0x4072c0,0x4072d0):
    S=sites(tgt)
    print('=== 0x%08x call sites: %d ==='%(tgt,len(S)))
    for s in S:
        v,h,last=ecx_before(s)
        print(' site %08x  ecx-set: %-28s  prev-insn %s %s'%(s, str(v), last.mnemonic if last else '-', last.op_str if last else '-'))
