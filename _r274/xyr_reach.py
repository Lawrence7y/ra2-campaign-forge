import pefile,struct
d=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=d,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
text=pe.sections[0]; tb=d[text.PointerToRawData:text.PointerToRawData+text.SizeOfRawData]; base=ib+text.VirtualAddress
# find function start (int3/cc block before) for a VA
def fstart(va):
    o=pe.get_offset_from_rva(va-ib)
    i=o
    while i>0:
        if d[i-1]==0xcc and d[i-2]==0xcc:
            return base+(i-0)
        i-=1
    return None
for target in (0x10001c94,):
    s=fstart(target)
    print('site %#x function start %s'%(target,hex(s) if s else '?'))
# count callers: for each candidate function start found, look for e8 rel32 landing there
def callers(fva):
    res=[]
    for i in range(len(tb)-5):
        if tb[i]==0xe8:
            rel=struct.unpack_from('<i',tb,i+1)[0]
            dest=base+i+5+rel
            if dest==fva: res.append(base+i)
    return res
# scan for all e8 with dest in a set: first enumerate function entry targets
ent=set()
for i in range(len(tb)-5):
    if tb[i]==0xe8:
        rel=struct.unpack_from('<i',tb,i+1)[0]
        ent.add(base+i+5+rel)
print('distinct e8 targets:',len(ent))
for t in (0x10001c94,):
    pass
# site's enclosing function: find largest ent <= target with cc pad
cand=[e for e in ent if e<=0x10001c94]
cand.sort()
fn=cand[-1] if cand else None
print('nearest e8 target <=site:',hex(fn) if fn else None)
if fn:
    print('callers of %#x:'%fn,[hex(x) for x in callers(fn)])
# also xrefs (imm32 push of fn) not needed
# WSAStartup sites' enclosing functions
for site in (0x1000118f,0x10007d56):
    cs=[e for e in ent if e<=site]; cs.sort(); f=cs[-1] if cs else None
    print('WSAStartup site %#x in fn %s callers=%s'%(site,hex(f) if f else '?',[hex(x) for x in callers(f)] if f else '?'))
