#!/usr/bin/env python3
# R285 m5: callers of the four 0x87f680 container members + the INI section helpers.
import capstone,pefile,struct,hashlib
BIN='ra2bench/gamemd.exe'; b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
print('sha16',hashlib.sha256(b).hexdigest()[:16])
text=[s for s in pe.sections if s.Name.startswith(b'.text')][0]
tva=IB+text.VirtualAddress; tsz=text.SizeOfRawData
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
md.detail=False
targets={0x5387d0:'insert8',0x5388a0:'sortedfind',0x538980:'find4',0x538b80:'grow8',0x526960:'ini_count',0x526cc0:'ini_keyname',0x5276d0:'ini_value',0x4739f0:'ini_load',0x4741f0:'ini_enum',0x533d20:'hotkey_build'}
hits={k:[] for k in targets}
# single streaming pass, lite, chunked
data=b[off(tva):off(tva)+tsz]
CH=0x10000
for base in range(0,len(data),CH):
    chunk=data[base:base+CH]
    for i in md.disasm_lite(chunk, tva+base):
        a,m,op=i[0],i[1],i[2]
        if m=='call':
            try: t=int(op,16)
            except: continue
            if t in hits: hits[t].append(a)
for t,n in sorted(targets.items()):
    print('%-12s %s n=%d %s'%(n,hex(t),len(hits[t]),[hex(x) for x in hits[t]]))
