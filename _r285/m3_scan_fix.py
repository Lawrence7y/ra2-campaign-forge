import pefile, capstone, struct
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
S={s.Name.rstrip(b'\0').decode():s for s in pe.sections}
data=open(PE,'rb').read()
T=S['.text']; tva=base+T.VirtualAddress; tsz=T.Misc_VirtualSize; tpr=T.PointerToRawData
blob=data[tpr:tpr+tsz]
print('.text va=%08x size=%08x raw_ptr=%08x'%(tva,tsz,tpr))
# A) plain lite (no skipdata): where does it stop?
mdl=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
last=0; n=0
for a,sz,mn,ops in mdl.disasm_lite(blob,tva):
    last=a; n+=1
print('A) lite no-skipdata: insns=%d last=%08x coverage=%.1f%%'%(n,last,100.0*(last-tva)/tsz))
# B) lite with skipdata
mds=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
mds.skipdata=True
nb=0; lastb=0; cnt551c=0; hits=[]
for a,sz,mn,ops in mds.disasm_lite(blob,tva):
    nb+=1; lastb=a
    if not mn.startswith('.'):
        for k in ('0x551c','0x552c','0x5538','0x5540','0x5544','0x5545','0x5546','0x5518'):
            if k in ops:
                hits.append((a,mn,ops,k)); break
print('B) lite skipdata: insns=%d last=%08x coverage=%.1f%%'%(nb,lastb,100.0*(lastb-tva)/tsz))
print('   disp-hits=%d'%len(hits))
for h in hits: print('   %08x %-7s %-28s [%s]'%(h[0],h[1],h[2],h[3]))
