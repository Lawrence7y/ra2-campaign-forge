import re,json,struct,pefile,bisect
EXE='ra2bench/gamemd.exe'
pe=pefile.PE(EXE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
data=pe.__data__
TX=[s for s in secs if s[0]=='.text'][0]
TBASE,TVS,TPR,TRS=TX[1],TX[2],TX[3],TX[4]
raw=data[TPR:TPR+TRS]; N=len(raw)
pat=re.compile(r'^  ([0-9a-f]{6,8}):\t([0-9a-f ]{2,40}?)\s+\t(.*)$')
ins=[]
for ln in open('/tmp/text_r264_a.txt',errors='replace'):
    m=pat.match(ln)
    if m: ins.append((int(m.group(1),16),m.group(3).strip()))
ins.sort(); A=[a for a,_ in ins]; M=dict(ins)
d=json.load(open('_r264/m28.json'))
# collect all slots (int + double) from main shapes
slots=set()
for nm in ('tan','atan'):
    for e in d[nm+'_ents']:
        for g in e['globals']: slots.add(int(g,16))
        for w in e['writes']: slots.add(int(w,16))
slots={s for s in slots if 0x800000<=s<0xb80000}
print('distinct .data slots',len(slots),'min %08x max %08x'%(min(slots),max(slots)))
# instruction-level absolute-immediate address loads: any insn containing the hex address as imm, excluding ds: direct form
addrload={}
direct=0
for a,t in ins:
    for s in slots:
        h='0x%x'%s
        if h in t:
            if 'ds:'+h in t: direct+=1; continue
            addrload.setdefault(s,[]).append((a,t)); break
print('direct ds accesses',direct)
print('slots with address-load immediates:',len(addrload))
for s,v in list(addrload.items())[:10]:
    print('  %08x n=%d %s'%(s,len(v),[( '%08x'%a, t[:70]) for a,t in v[:3]]))
# region structure: group slots into blocks by proximity (consecutive diff<=0x100)
S=sorted(slots)
gaps=[S[i+1]-S[i] for i in range(len(S)-1)]
import collections
print('gaps hist',collections.Counter(gaps).most_common(8))
blocks=[[S[0]]]
for i in range(1,len(S)):
    if S[i]-S[i-1]<=0x100: blocks[-1].append(S[i])
    else: blocks.append([S[i]])
print('contiguous groups',len(blocks),'sizes',collections.Counter(len(b) for b in blocks).most_common(6))
print('first groups',[('%08x'%b[0],'%08x'%b[-1],len(b)) for b in blocks[:5]])
json.dump({'slots':['%08x'%s for s in S],'addrload':{('%08x'%s):[('%08x'%a,t) for a,t in v] for s,v in addrload.items()},
           'groups':[('%08x'%b[0],'%08x'%b[-1],len(b)) for b in blocks]},open('_r264/m30.json','w'),indent=1)
