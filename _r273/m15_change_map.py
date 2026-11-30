import struct,hashlib
def load(p):
    d=open(p,'rb').read()
    el=struct.unpack_from('<I',d,0x3c)[0]; opt=el+24
    ns=struct.unpack_from('<H',d,el+6)[0]; optsz=struct.unpack_from('<H',d,el+20)[0]
    ib=struct.unpack_from('<I',d,opt+28)[0]
    secs=[]
    for i in range(ns):
        o=opt+optsz+40*i
        nm=d[o:o+8].rstrip(b'\0').decode('latin1'); vs,va,rs,pr=struct.unpack_from('<IIII',d,o+8)
        secs.append((nm,va+ib,vs,pr,rs))
    return d,el,opt,ib,secs
print("== exactly which PE-header bytes differ from a stock 4-section / vanilla-import layout ==")
for p in ('ra2bench/gamemd.exe','ra2bench/game.exe'):
    d,el,opt,ib,secs=load(p)
    print("\n --- %s"%p)
    # SectionAlignment/FileAlignment
    print("   FileAlignment %#x SectionAlignment %#x"%(struct.unpack_from('<I',d,opt+36)[0],struct.unpack_from('<I',d,opt+32)[0]))
    print("   SizeOfCode %#x SizeOfInitializedData %#x SizeOfUninitializedData %#x"%(
        struct.unpack_from('<I',d,opt+4)[0],struct.unpack_from('<I',d,opt+8)[0],struct.unpack_from('<I',d,opt+12)[0]))
    print("   sum(vsz) %#x   sum(rawsz) %#x"%(
        sum(s[2] for s in secs), sum(s[4] for s in secs)))
    print("      SizeOfImage %#x  SizeOfHeaders %#x  CheckSum %#x"%(
        struct.unpack_from('<I',d,opt+56)[0],struct.unpack_from('<I',d,opt+60)[0],struct.unpack_from('<I',d,opt+64)[0]))
    # the last section's raw region beyond vsz
    D=secs[-1]
    tail=d[D[3]+D[2]:D[3]+D[4]]
    print("   .detour raw tail beyond vsz: %d bytes, all zero? %s"%(len(tail),all(b==0 for b in tail)))
    # is file length exactly raw_end of last section?
    print("   file size %d ; last section raw end %d ; equal? %s"%(len(d),D[3]+D[4],len(d)==D[3]+D[4]))
    # Section headers 4 vs 5 and the stale table
    print("   header page 0x148: 5 live entries ending %#x ; bytes 0x210..0x228:"%(0x148+5*40), d[0x210:0x228].hex())
    print("   header page 0x228: 3-entry STALE table ending %#x ; bytes 0x2a0..0x400 nonzero:"%(0x228+3*40),
          sum(1 for b in d[0x2a0:0x400] if b))
print("\n== interpretation ==")
print("  A stock gamemd.exe has 4 sections and an import table inside .rdata.")
print("  The tool (1) appended a 5th section .detour, (2) re-pointed DD[1] into it,")
print("  (3) kept the ORIGINAL import table intact at 0x80f0e0 and recorded its RVA in f4,")
print("  (4) left the old 3-entry section-header remnants at 0x228..0x298 as garbage,")
print("  (5) left EP and all .text bytes untouched.")
