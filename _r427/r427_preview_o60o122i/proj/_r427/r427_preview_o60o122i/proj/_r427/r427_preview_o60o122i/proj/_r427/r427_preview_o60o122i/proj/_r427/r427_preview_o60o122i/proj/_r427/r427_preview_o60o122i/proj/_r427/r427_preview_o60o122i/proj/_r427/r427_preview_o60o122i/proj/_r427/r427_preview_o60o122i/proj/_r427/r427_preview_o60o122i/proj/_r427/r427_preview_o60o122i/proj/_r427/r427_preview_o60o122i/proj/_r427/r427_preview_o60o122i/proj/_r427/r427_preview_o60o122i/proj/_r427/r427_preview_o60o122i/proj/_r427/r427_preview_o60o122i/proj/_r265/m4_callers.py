import struct, pefile
EXE='../ra2bench/gamemd.exe'
pe=pefile.PE(EXE, fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase; data=pe.__data__
secs=[(s.Name.rstrip(b'\0').decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
TB,TN,TP,TR=secs[0][1],secs[0][2],secs[0][3],secs[0][4]
raw=data[TP:TP+TR]
def scan_callee(tgt):
    out=[]
    for i in range(len(raw)-4):
        if raw[i] in (0xE8,0xE9):
            rel=struct.unpack_from('<i',raw,i+1)[0]
            if TB+i+5+rel==tgt: out.append((TB+i, 'call' if raw[i]==0xE8 else 'jmp'))
    return out
def scan_abs(tgt):
    pat=struct.pack('<I',tgt); out=[];i=0
    while True:
        i=raw.find(pat,i)
        if i<0: break
        out.append(TB+i); i+=1
    return out
for t in (0x403ed0,0x403fa0,0x401000,0x401080,0x4072c0,0x4074d0,0x4068e0):
    print('CALLEE %08x rel32: %s'%(t,' '.join('%08x%s'%(a,'(j)' if k=='jmp' else '') for a,k in scan_callee(t)) or 'none'))
    print('CALLEE %08x absimm: %s'%(t,' '.join('%08x'%a for a in scan_abs(t)) or 'none'))
print('--- readers of 0x87e2a4 (init-success flag) ---')
for a in scan_abs(0x87e2a4): print(' %08x'%a)
