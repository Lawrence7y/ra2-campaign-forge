import re,json,struct,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            o=pr+(va-rva); return data[o:o+n]
def U(va):
    b=rdva(va,4); return struct.unpack('<I',b)[0]
def D(va):
    b=rdva(va,8); return struct.unpack('<d',b)[0]
for a in (0x7e1708,0x7e1710,0x7e1718,0x7edc80,0x7e1738):
    print('const %08x dbl=%.17g  bytes=%s'%(a,D(a),rdva(a,8).hex()))
    print('        u32 pair', ['%08x'%U(a+4*i) for i in range(2)])
def F(va):
    b=rdva(va,4); return struct.unpack('<f',b)[0]
print('float 0x7e1738 = %.9g'%F(0x7e1738))
# startup table
t1a,t1b=0x812004,0x815da0
t1=struct.unpack('<%dI'%((t1b-t1a)//4),rdva(t1a,t1b-t1a))
t2=struct.unpack('<4I',rdva(0x815dac,16))
T=set(t1)|set(t2)
print('startup entries',len(T))
# callers by e8 rel32 to given targets
targets=[0x5b2b90,0x5b2bc0,0x5b2be0,0x5b2d00,0x5b2d30,0x5b2d40,0x5b2d60,0x5b2cf0,
         0x5b3a00,0x5b3a10,0x5b3a20,0x5b3a50,0x5b3a60,0x5b3aa0,0x5b3ac0,0x5b3b10,
         0x5b3c00,0x5b3c20,0x5b3e90,0x5b4080,0x5b4310,0x5b4350,0x5b46e0,0x5b2d20]
tgt=set(targets); callers={t:[] for t in targets}
# scan raw .text bytes for e8/e9 rel32
base=0x401000; size=0x3df38d
raw=data[secs[0][3]:secs[0][3]+size]
print('text bytes',len(raw))
for i in range(len(raw)-4):
    op=raw[i]
    if op in (0xe8,0xe9):
        rel=struct.unpack_from('<i',raw,i+1)[0]
        tgtva=base+i+5+rel
        if tgtva in tgt:
            callers[tgtva].append(base+i)
for t in targets:
    print('target %08x inStartup=%-5s callers=%d %s'%(t, t in T, len(callers[t]), ['%08x'%c for c in callers[t][:6]]))
json.dump({'%08x'%t:['%08x'%c for c in v] for t,v in callers.items()},open('_r263/m3_callers.json','w'),indent=1)
