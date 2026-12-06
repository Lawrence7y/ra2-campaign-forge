import re,json,struct,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+ib,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va): 
    b=rdva(va,4); return struct.unpack('<I',b)[0] if b else None
# .data image size (BSS) per section header
dvirt=0x367be4; dstart=0x812000
LO,HI=0xabefc0,0xabf018
# ---- parse objdump dump: capture instructions (merge byte-continuation lines)
linepat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
contpat=re.compile(r'^\s+([0-9a-f]{5,8}):\t([0-9a-f ]+)\s*$')
insns=[]
prev=None
for ln in open('/tmp/text_r262_a.txt','r',errors='replace'):
    m=linepat.match(ln)
    if m:
        insns.append((int(m.group(1),16), m.group(3).strip())); continue
    c=contpat.match(ln)
    if c:
        a=int(c.group(1),16)
        if insns and a>=insns[-1][0]:
            insns[-1]=(insns[-1][0], insns[-1][1]+' '+c.group(2).strip())
print('insns',len(insns))
# ---- imm reg loaders pointing into cluster window
movreg=re.compile(r'^(mov|lea)\s+(e[a-z]{2}),\s*(0x[0-9a-f]+|ds:0x[0-9a-f]+)$')
# also "mov eax,ds:0xXXXX" is a LOAD of the slot value, not address load; handle separately
addr_load=[]
for a,t in insns:
    m=movreg.match(t)
    if m:
        reg=m.group(2); imm=m.group(3)
        if imm.startswith('ds:'): continue
        v=int(imm,16)
        if LO<=v<=HI: addr_load.append((a,t))
print('addr loads into window regs:',len(addr_load))
for a,t in addr_load[:20]: print('  %08x %s'%(a,t))
# ---- does any reg-based access use base+disp after such load? scan within same function window
# ---- slot access census with base-register forms is impossible textually; do absolute forms
slots={}
for a,t in insns:
    for mm in re.finditer(r'0x([0-9a-f]{4,8})',t):
        s=mm.group(1)
        v=int(s,16)
        if LO<=v<=HI:
            slots.setdefault(v,[]).append((a,t))
print('abs-form slots',len(slots))
json.dump({'addr_load':[[ '%08x'%a,t] for a,t in addr_load]},open('_r263/m2_addrload.json','w'),indent=1)
# ---- is window a this-pointer anywhere? mov ecx,imm<pool>
pool=[]
for a,t in insns:
    m=re.match(r'^mov\s+ecx,(0x[0-9a-f]+)$',t)
    if m:
        v=int(m.group(1),16)
        if LO<=v<=HI: pool.append((a,t))
print('mov ecx,<window> sites',len(pool),pool[:5])
