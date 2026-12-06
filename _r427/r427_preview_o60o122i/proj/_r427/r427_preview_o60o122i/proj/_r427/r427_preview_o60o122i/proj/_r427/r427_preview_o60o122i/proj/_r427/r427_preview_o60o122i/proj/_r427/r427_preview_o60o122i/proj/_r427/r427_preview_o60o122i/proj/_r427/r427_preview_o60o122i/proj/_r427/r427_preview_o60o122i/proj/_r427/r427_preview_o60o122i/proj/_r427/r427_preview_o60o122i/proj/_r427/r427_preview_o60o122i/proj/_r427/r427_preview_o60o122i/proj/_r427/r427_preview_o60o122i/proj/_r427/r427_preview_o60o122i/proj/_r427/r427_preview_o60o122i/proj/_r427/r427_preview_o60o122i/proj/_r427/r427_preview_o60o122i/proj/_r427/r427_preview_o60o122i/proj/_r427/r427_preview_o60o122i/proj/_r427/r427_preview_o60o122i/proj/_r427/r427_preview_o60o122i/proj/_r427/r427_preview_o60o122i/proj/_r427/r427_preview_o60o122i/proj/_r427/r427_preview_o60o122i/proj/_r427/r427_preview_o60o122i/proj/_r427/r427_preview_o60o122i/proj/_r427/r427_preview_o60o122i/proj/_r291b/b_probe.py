#!/usr/bin/env python3
# B card probe: one-pass evidence collection for R291 card B.
import sys, os, hashlib, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r287b')
import lib

TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE='/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
GLOBALS=[0xa8da78,0xa8da84,0xa8b274,0xa8b29c,0xa8b25c,0xa8b27c,0xa8b2bc]
EXTRA=[0xa83d4c,0xa83c9c]
D={g:('0x%x'%g) for g in GLOBALS}
E={g:('0x%x'%g) for g in EXTRA}

print('=== SECTION TABLE ===')
for n,v,sz,pr in lib.SECS:
    print('%s VA=%08x..%08x rawptr=%08x'%(n,0x400000+v,0x400000+v+sz,pr))

print('\n=== FILE IMAGE INITIAL VALUES / SECTION OF GLOBALS ===')
pe=pefile.PE(PE,fast_load=True)
for g in GLOBALS:
    rva=g-0x400000
    info=None
    for s in pe.sections:
        sv=s.VirtualAddress; vs=max(s.Misc_VirtualSize,s.SizeOfRawData)
        if sv<=rva<sv+vs:
            off=s.PointerToRawData+(rva-sv)
            inraw=(rva-sv)<s.SizeOfRawData
            raw=open(PE,'rb').read()[off:off+8] if inraw else b''
            info=(s.Name.rstrip(b'\x00').decode(),s.SizeOfRawData,off,inraw,raw.hex())
            break
    print('%08x sec=%s rawsize=%08x off=%08x in_raw=%s bytes=%s'%(g,info[0],info[1],info[2],info[3],info[4]) if info else '%08x NO SECTION'%g)

# one streaming pass over TSV
func=[]                 # 0x687f00..0x688400
ctor=[]                 # 0x4f54a0..0x4f5650
refs={g:[] for g in GLOBALS}
erefs={g:[] for g in EXTRA}
offrefs=[]
writecnt={g:0 for g in GLOBALS}
nlines=0
lo,hi=0x687f00,0x688400
with open(TSV,errors='replace') as f:
    for line in f:
        nlines+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        try: a=int(p[0],16)
        except ValueError: continue
        op=p[3].lower()
        if lo<=a<hi: func.append((a,p[1],p[2],p[3]))
        if 0x4f54a0<=a<0x4f5650: ctor.append((a,p[1],p[2],p[3]))
        for g in GLOBALS:
            s=D[g]
            if s in op or ('0x%08x'%g) in op:
                refs[g].append((a,p[1],p[2],p[3]))
                if p[2].lower().startswith('mov') and '[' in p[3] and p[3].lower().find('[')<p[3].lower().find(s):
                    writecnt[g]+=1
        for g in EXTRA:
            s=E[g]
            if s in op or ('0x%08x'%g) in op:
                if len(erefs[g])<300: erefs[g].append((a,p[1],p[2],p[3]))
        if '0x1ec' in op or '0x1ed' in op:
            if len(offrefs)<400: offrefs.append((a,p[1],p[2],p[3]))

print('\n=== TSV TOTAL LINES: %d ==='%nlines)
print('\n=== FUNCTION 0x687f10 BODY (TSV 0x687f00..0x688400) ===')
for a,b,m,o in func:
    print('%08x  %-14s %-8s %s'%(a,b,m,o))

print('\n=== GLOBAL REFERENCE SUMMARY (all sites, TSV) ===')
for g in GLOBALS:
    L=refs[g]
    print('\n-- %08x refs=%d heuristic_mov_write=%d --'%(g,len(L),writecnt[g]))
    for a,b,m,o in L:
        print('  %08x %-14s %-8s %s'%(a,b,m,o))

print('\n=== EXTRA GLOBAL REFS (capped 300) ===')
for g in EXTRA:
    print('\n-- %08x shown=%d --'%(g,len(erefs[g])))
    for a,b,m,o in erefs[g]:
        print('  %08x %-14s %-8s %s'%(a,b,m,o))

print('\n=== +0x1EC/+0x1ED REFS (capped 400, whole TSV) ===')
for a,b,m,o in offrefs:
    print('  %08x %-14s %-8s %s'%(a,b,m,o))

print('\n=== TARGETED RAW BYTES ===')
for a,n in [(0x6880ad,8),(0x6881b1,8),(0x6880f8,24),(0x687fa8,32),(0x687fc3,16)]:
    print('%08x: %s'%(a,lib.rd(a,n).hex(' ')))

print('\n=== DISASM 0x6880f0..0x688118 (gate) ===')
for a,sz,m,o in lib.dis(0x6880f0,0x30):
    print('%08x: %-18s %s %s'%(a,lib.rd(a,sz).hex(' '),m,o))

print('\n=== DISASM 0x4f54a0 (first 0x180 bytes) ===')
for a,sz,m,o in lib.dis(0x4f54a0,0x180):
    print('%08x: %-18s %s %s'%(a,lib.rd(a,sz).hex(' '),m,o))

print('\n=== TSV 0x4f54a0..0x4f5650 ===')
for a,b,m,o in ctor: print('%08x %-14s %-8s %s'%(a,b,m,o))
