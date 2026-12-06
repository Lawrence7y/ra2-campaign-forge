import re,json,struct,pefile,sys
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TXT=[s for s in secs if s[0]=='.text'][0]
TBASE,TVS,TPR,TRS=TXT[1],TXT[2],TXT[3],TXT[4]
raw=data[TPR:TPR+TRS]
out={}
def callers_of(target):
    r=[]
    for i in range(len(raw)-4):
        if raw[i]==0xe8:
            rel=struct.unpack_from('<i',raw,i+1)[0]
            if TBASE+i+5+rel==target: r.append(TBASE+i)
    return r
def imm_refs(v):
    b=struct.pack('<I',v); r=[]
    i=raw.find(b)
    while i>=0:
        r.append(TBASE+i); i=raw.find(b,i+1)
    return r
TAN=0x4cad50; ATAN=0x4cade0
res={}
for nm,t in (('tan_0x4cad50',TAN),('atan_0x4cade0',ATAN)):
    cl=callers_of(t)
    res[nm]={'target':'%08x'%t,'n_callers':len(cl),'callers':['%08x'%c for c in cl]}
# table base immediate refs
for tname,tv in (('tab_tan_0x85d0a4',0x85d0a4),('tab_atan_0x8610b4',0x8610b4),
                 ('div_const_0x8650b8',0x8650b8),('scale_0x7e8970',0x7e8970)):
    refs=imm_refs(tv)
    res[tname]={'va':'%08x'%tv,'n':len(refs),'refs':['%08x'%x for x in refs[:20]]}
json.dump(res,open('_r264/m22.json','w'),indent=1)
print(json.dumps(res,indent=1))
