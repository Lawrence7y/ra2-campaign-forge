import capstone,re,struct
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
TEXT_LO,TEXT_HI=0x401000,0x7e1000
TGTS=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230,0x7bea80,0x7befe0,0x7be940]
print("== A: pure-byte rel32 scan (no disassembler) ==")
txt=data[f2o(TEXT_LO):f2o(TEXT_HI)]
W={t:[] for t in TGTS}
for off in range(len(txt)-5):
    b=txt[off]
    if b in (0xe8,0xe9,0x0f):
        if b in (0xe8,0xe9):
            rel=struct.unpack('<i',txt[off+1:off+5])[0]
            src=TEXT_LO+off; dst=src+5+rel
            if dst in W: W[dst].append((src,b))
        else:
            if txt[off+1] in (0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f):
                rel=struct.unpack('<i',txt[off+2:off+6])[0]
                src=TEXT_LO+off; dst=src+6+rel
                if dst in W: W[dst].append((src,b))
for t in TGTS:
    print("  target %08x  rel32 refs=%d  %s"%(t,len(W[t]),['%08x'%s for s,_ in W[t]][:12]))
print()
print("== B: imm32 byte-pattern (all 4 bytes, no disasm) for each target ==")
for t in TGTS:
    pat=struct.pack('<I',t)
    idx=[m.start() for m in re.finditer(re.escape(pat),txt)]
    print("  target %08x  raw dword occurrences in .text: %d  at %s"%(t,len(idx),['%08x'%(TEXT_LO+k) for k in idx][:12]))
print()
print("== C: same dword in .rdata/.data (for slot-table possibility) ==")
import pefile
pe=pefile.PE(P,fast_load=True)
sects=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+0x400000,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
print("  sections:",[(n,hex(v),hex(o),hex(sz)) for n,v,o,sz in sects])
for t in TGTS:
    pat=struct.pack('<I',t)
    hits=[]
    for n,va,off,sz in sects:
        raw=data[off:off+sz]
        for m in re.finditer(re.escape(pat),raw):
            hits.append((n,'%08x'%(va+m.start())))
    print("  target %08x  dword occurrences across all sections: %d %s"%(t,len(hits),hits[:14]))
