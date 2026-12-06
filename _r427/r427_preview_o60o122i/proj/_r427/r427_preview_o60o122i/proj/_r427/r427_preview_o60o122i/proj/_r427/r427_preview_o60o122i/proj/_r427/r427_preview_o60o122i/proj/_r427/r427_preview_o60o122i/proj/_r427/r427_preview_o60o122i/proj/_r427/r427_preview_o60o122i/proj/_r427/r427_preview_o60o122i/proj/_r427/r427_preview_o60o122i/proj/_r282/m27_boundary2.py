#!/usr/bin/env python3
# R282 main: settle the "is each of the 5731 sites a real instruction start" question WITHOUT a
# global boundary bitmap (which desyncs in data regions). Method: for each site, scan back up to
# 0x180 bytes for the largest offset b such that linear decode from (site-b) lands exactly on the
# site. If such b exists the site is a consistent instruction start under some aligned window.
# Self-caught defect #6: m26 flagged 1024 sites using a chunked bitmap; direct anchored decode shows
# 0x470c04 is a genuine instruction (mov [eax],0x7e4ab8 with eax=ecx at 0x470c00 after 8 nops).
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
tb=sec_of(0x401000)[1]; N=0x3df38d; text=B[tb:tb+N]
INFO={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        td=dw(va+0xc)
        if td is None or dw(td)!=TIVFT: continue
        INFO[va]=dw(va+4)
VT={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in INFO:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+N: VT[va+4]=v
sites=[]; i=0
while True:
    i=text.find(b'\xc7',i)
    if i<0: break
    if i+7<=len(text):
        modrm=text[i+1]; mod=modrm>>6; reg=(modrm>>3)&7; rm=modrm&7
        if reg==0 and mod!=3:
            p=i+2
            if rm==4: p+=1
            if mod==0 and rm==5: p+=4
            elif mod==1: p+=1
            elif mod==2: p+=4
            if p+4<=len(text) and struct.unpack_from('<i',text,p)[0] in VT:
                sites.append(i)
    i+=1
print('sites %d'%len(sites))
def anchored(off, maxb=0x180):
    for b in range(maxb, 7, -1):
        st=off-b
        if st<0: continue
        try:
            for ins in md.disasm(text[st:off+16], 0x401000+st):
                if ins.address==0x401000+off: return b
                if ins.address>0x401000+off: break
        except Exception: pass
    return None
bad=[]; okd=0
for off in sites:
    b=anchored(off)
    if b is None: bad.append(hex(0x401000+off))
    else: okd+=1
print('anchored-start OK %d ; NOT anchored %d'%(okd,len(bad)))
print('not-anchored list (first 40):', bad[:40])
# positive control: a site we proved by hand
print('POS 0x470c04 anchored offset:', anchored(0x470c04-0x401000))
print('NEG 0x535a60 anchored offset:', anchored(0x535a60-0x401000))
# 0x535a60 sits inside a jump table of small-int entries (bytes 00 56 53 / 00 49 56 ...) that the
# linear sweep decodes as data.  Correct the rule: a site must be anchored in a window whose FIRST
# instruction is at a function/padding boundary.  Re-run with that restriction.
def anchored_strict(off, maxb=0x180):
    for b in range(maxb, 7, -1):
        st=off-b
        if st<8: continue
        if text[st-8:st] not in (b'\x90'*8, b'\xcc'*8) and text[st-6:st] not in (b'\x90'*6, b'\xcc'*6):
            continue
        try:
            for ins in md.disasm(text[st:off+16], 0x401000+st):
                if ins.address==0x401000+off: return b
                if ins.address>0x401000+off: break
        except Exception: pass
    return None
strict_bad=[hex(0x401000+o) for o in sites if anchored_strict(o) is None]
print('STRICT (anchored from a padding boundary): NOT anchored %d %s'%(len(strict_bad), strict_bad[:12]))
print('CONTROL: 0x4105a9 strict anchored =', anchored_strict(0x4105a9-0x401000))
