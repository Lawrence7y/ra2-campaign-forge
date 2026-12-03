#!/usr/bin/env python3
# R293BB Lead independent recalculation (Rule D) for cards R293AZ/BA.
# One pass, no backticks, no whole-section capstone detail.
import os, sys, struct, hashlib, json, bisect, re
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, '_r293/r293bb/lead_recalc.txt')
os.makedirs(os.path.dirname(OUT), exist_ok=True)

def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for c in iter(lambda:f.read(1<<20),b''): h.update(c)
    return h.hexdigest()

lines=[]
def out(s=''):
    lines.append(str(s)); print(s)

pe=pefile.PE(EXE); d=open(EXE,'rb').read(); base=pe.OPTIONAL_HEADER.ImageBase
def off(va):
    for s in pe.sections:
        st=base+s.VirtualAddress
        if st<=va<st+max(s.Misc_VirtualSize,s.SizeOfRawData):
            o=s.PointerToRawData+(va-st)
            if 0<=o<len(d): return o
    return None
def u32(va):
    o=off(va)
    return struct.unpack_from('<I',d,o)[0] if o is not None and o+4<=len(d) else None
def u8(va):
    o=off(va); return d[o] if o is not None else None

out('=== R293BB Lead independent recalculation ===')
out('exe sha='+sha(EXE))
out('tsv sha='+sha(TSV))
out('sym sha='+sha(SYM))
out('ImageBase=%#x'%base)
chk_pass=0; chk_fail=0
def chk(n,cond,extra=''):
    global chk_pass,chk_fail
    if cond: chk_pass+=1; out('PASS %-48s %s'%(n,extra))
    else: chk_fail+=1; out('FAIL %-48s %s'%(n,extra))

# D1: table 55 slots, stop outside .text
text_start=0x401000; text_end=0x401000+pe.sections[0].Misc_VirtualSize
tbl=[]
for i in range(80):
    va=0x7e1964+4*i; v=u32(va)
    if v is not None and 0x401000<=v<text_end: tbl.append((va,v))
    else: break
out('D1 table_count=%d first=%#x last_va=%#x last=%#x stop_va=%#x stop=%s'%(
    len(tbl),tbl[0][1],tbl[-1][0],tbl[-1][1],0x7e1964+4*len(tbl),hex(u32(0x7e1964+4*len(tbl)) or 0)))
chk('D1 table=55',len(tbl)==55,str(len(tbl)))
chk('D1 slot0x48=0x5bda80',u32(0x7e19ac)==0x5bda80,hex(u32(0x7e19ac)))
chk('D1 slot0x60=0x565bc0',u32(0x7e19c4)==0x565bc0,hex(u32(0x7e19c4)))

# D2: independent RTTI check: locate TD name bytes, then find dword pointing to TD, then COL
# Approach different from card B: search raw image for exact name literal, derive TD VA from location,
# then scan for COL-like records pointing to that TD, then find dword referencing COL preceding 0x7e1964.
needle=b'.?AVMouseClass@@\0'
td_hits=[]
for s in pe.sections:
    data=d[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    st=0
    while True:
        k=data.find(needle,st)
        if k<0: break
        td_va=base+s.VirtualAddress+(s.PointerToRawData+k - s.PointerToRawData) # name VA, TD = name-8
        td_hits.append((td_va-8, td_va, s.Name.decode(errors='replace')))
        st=k+1
out('D2 name literal occurrences: '+repr([(hex(a),hex(b),c) for a,b,c in td_hits]))
TD_VFT=0x7f9594
col_cands=[]
for tdva,nameva,sec in td_hits:
    if u32(tdva)!=TD_VFT: continue
    # find all aligned dwords in image whose value == tdva (these are pTypeDescriptor in COL)
    sdata=d
    for s2 in pe.sections:
        lo=s2.PointerToRawData; hi=lo+s2.SizeOfRawData
        for o in range(lo,hi-3,4):
            if struct.unpack_from('<I',d,o)[0]==tdva:
                refva=base+s2.VirtualAddress+(o-lo)
                # COL structure begins at refva-0xc (pTypeDescriptor field offset 0xc)
                colva=refva-0xc
                sig=u32(colva); coff=u32(colva+4); cd=u32(colva+8); pchd=u32(colva+0x10)
                if sig==0 and pchd is not None and 0x400000<=pchd<0x900000:
                    col_cands.append((colva,tdva,coff,cd,pchd))
out('D2 COL candidates via TD xref: '+repr([(hex(a),hex(b),hex(c),hex(e)) for a,b,c,_,e in col_cands]))
# find dword == each COL va, compute pVFTable=ref+4
exact=[]
for colva,tdva,coff,cd,pchd in col_cands:
    for s2 in pe.sections:
        lo=s2.PointerToRawData; hi=lo+s2.SizeOfRawData
        for o in range(lo,hi-3,4):
            if struct.unpack_from('<I',d,o)[0]==colva:
                refva=base+s2.VirtualAddress+(o-lo)
                if refva+4==0x7e1964:
                    exact.append((colva,refva,tdva,coff,cd,pchd))
out('D2 exact COL->0x7e1964: '+repr([(hex(a),hex(b),hex(c),hex(e),hex(f)) for a,b,c,_,e,f in exact]))
chk('D2 RTTI names 0x7e1964 as MouseClass',len(exact)==1 and any(c[2] in [x[0] for x in td_hits] for c in exact),str(len(exact)))
chk('D2 COL VA 0x7fab38',any(c[0]==0x7fab38 for c in exact),repr([hex(c[0]) for c in exact]))

# D3: symbols.json exact match
sym=json.load(open(SYM))
classes=sym['classes'] if isinstance(sym,dict) and isinstance(sym.get('classes'),dict) else []
matches=[]
if isinstance(classes,dict):
    iterable=[(k,v) for k,v in classes.items()]
else:
    iterable=[(v.get('name'),v) for v in classes]
for name,c in iterable:
    if isinstance(c,dict):
        v=c.get('vtable_va')
        if isinstance(v,str):
            try: v=int(v,16)
            except: v=None
        if v==0x7e1964: matches.append((name or c.get('name'),c.get('vfunc_count')))
out('D3 symbols.json exact vtable_va 0x7e1964 matches: '+repr(matches))
chk('D3 symbols MouseClass vfunc_count=55',any(n=='MouseClass' and k==55 for n,k in matches),repr(matches))

# D4: imm32 writes to 0x7e1964 - scan raw for 64 19 7e 00 and validate C7 store at preceding site
pat=b'\x64\x19\x7e\x00'
raws=[]
for s in pe.sections:
    if s.Name.decode(errors='replace').strip('\0')!='.text': continue
    lo=s.PointerToRawData; hi=lo+s.SizeOfRawData; data=d[lo:hi]
    st=0
    while True:
        k=data.find(pat,st)
        if k<0: break
        va=base+s.VirtualAddress+k
        raws.append(va); st=k+1
out('D4 raw occurrences imm32 0x7e1964: '+repr([hex(x) for x in raws]))
chk('D4 raw writes=4',len(raws)==4,str(len(raws)))
# check instruction bytes at known sites
sites=[0x40d1b2,0x40d295,0x5bda4a,0x5be0ad]
for va in sites:
    o=off(va); b=d[o:o+8].hex()
    out('D4 site %#x bytes=%s'%(va,b))
chk('D4 all 4 known sites present',all(any(abs(r-(v+3))<=5 for r in raws) for v in sites),str([hex(v) for v in sites]))

# D5: large-displacement write at 0x5bda62 and 0x5bda68
o=off(0x5bda62); b5=d[o:o+6]; o=off(0x5bda68); b6=d[o:o+10]
out('D5 0x5bda62 bytes='+b5.hex()+' 0x5bda68 bytes='+b6.hex())
chk('D5 [esi+0x5568] write',b5==bytes.fromhex('898668550000'),b5.hex())
chk('D5 [esi+0x5518]=0x7e195c',b6==bytes.fromhex('c786185500005c197e00'),b6.hex())

# D6: insn.tsv independent indirect call count for offsets 0x48/0x58/0x60/0x70
cnt=0; groups={}
with open(TSV) as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        if p[2]!='call': continue
        ops=p[3]
        m=re.search(r'\[(?:eax|ebx|ecx|edx|esi|edi|ebp|esp)\s*\+\s*0x(48|58|60|70)\]',ops,re.I)
        if m:
            cnt+=1; k='0x'+m.group(1); groups[k]=groups.get(k,0)+1
out('D6 indirect call counts by offset: '+repr(groups)+' total='+str(cnt))
chk('D6 total=1342',cnt==1342,str(cnt))

out('SELF_CHECK total PASS=%d FAIL=%d'%(chk_pass,chk_fail))
open(OUT,'w').write('\n'.join(lines)+'\n')
