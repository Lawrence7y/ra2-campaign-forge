import re,json,struct,pefile
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress+pe.OPTIONAL_HEADER.ImageBase,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
def rdva(va,n):
    for nm,rva,vs,pr,rs in secs:
        if rva<=va<rva+max(vs,rs):
            return data[pr+(va-rva):pr+(va-rva)+n]
    return b''
def U32(va): return struct.unpack('<I',rdva(va,4))[0]
def DBL(va): return struct.unpack('<d',rdva(va,8))[0]
# startup table
t1a,t1b=0x812004,0x815da0
n=(t1b-t1a)//4
t1=struct.unpack('<%dI'%n,rdva(t1a,t1b-t1a))
t2=struct.unpack('<4I',rdva(0x815dac,16))
T=sorted(set(t1)|set(t2))
print('startup entries',len(T),'range %08x..%08x'%(T[0],T[-1]))
js=set(T)
# instruction-start index from objdump dump
import bisect
starts=[]
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s{2,}(.*)$')
ins=[]
for ln in open('/tmp/text_r262_a.txt',errors='replace'):
    m=pat.match(ln)
    if m:
        ins.append((int(m.group(1),16), m.group(3).strip()))
ins.sort()
addrs=[a for a,_ in ins]
print('instructions',len(ins))
def text_at(a):
    i=bisect.bisect_left(addrs,a)
    if i<len(addrs) and addrs[i]==a: return ins[i][1]
    return None
def containing_func(site):
    # walk backwards for prologue: push ebp / mov ebp,esp OR 'sub esp' preceded by ret
    i=bisect.bisect_left(addrs,site)-1
    while i>0:
        a,t=ins[i]
        prev=ins[i-1][1]
        if prev=='ret' or prev.startswith('ret ') or prev=='int3':
            # a is function start candidate
            return a
        i-=1
    return None
def res(id):
    return {id:'sample'}
targets={'tan':0x4cad50,'atan':0x4cade0}
raw=data[[s for s in secs if s[0]=='.text'][0][3]:][:[s for s in secs if s[0]=='.text'][0][4]]
TBASE=[s for s in secs if s[0]=='.text'][0][1]
sites={'tan':[],'atan':[]}
for i in range(len(raw)-4):
    if raw[i]==0xe8:
        rel=struct.unpack_from('<i',raw,i+1)[0]
        t=TBASE+i+5+rel
        if t==0x4cad50: sites['tan'].append(TBASE+i)
        elif t==0x4cade0: sites['atan'].append(TBASE+i)
out={'startup_n':len(T)}
allo={}
for k,v in sites.items():
    fs={}
    for s in v:
        f=containing_func(s)
        fs[f]=fs.get(f,0)+1
    inS=sum(c for f,c in fs.items() if f in js)
    out[k]={'sites':len(v),'funcs':len(fs),'funcs_in_startup':sum(1 for f in fs if f in js),
            'sites_in_startup':inS,'sample':['%08x'%f for f in list(fs)[:10]]}
    # what global written after each site (next few insns: mov ds:X,eax)
    writes={}
    nxt=0
    for s in v:
        i=bisect.bisect_left(addrs,s)+1
        for j in range(i,min(len(ins),i+12)):
            t=ins[j][1]
            if t.startswith('ret'): break
            m=re.search(r'mov\s+ds:0x([0-9a-f]+),e',t)
            if m:
                g=int(m.group(1),16); writes[g]=writes.get(g,0)+1; nxt+=1; break
    out[k]['globals_written']=len(writes)
    out[k]['globals_sample']=['%08x'%g for g in list(writes)[:12]]
    allo[k]=writes
json.dump(out,open('_r264/m23.json','w'),indent=1)
print(json.dumps(out,indent=1)[:3000])
# print a few sample disasm windows
for s in sites['tan'][:2]+sites['atan'][:2]:
    i=bisect.bisect_left(addrs,s)
    print('=== site %08x func %s'%(s,'%08x'%containing_func(s)))
    for j in range(max(0,i-8),min(len(ins),i+10)):
        print('  %08x  %s'%(ins[j][0],ins[j][1]))
