import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
# boundaries ret-only
st=[0]
for i in range(1,len(ins)):
    pt=ins[i-1][2].strip()
    if pt.startswith(('ret','int3','hlt')):
        j=i
        while j<len(ins) and ins[j][2].strip().startswith(('nop','int3','hlt')): j+=1
        if j<len(ins): st.append(j)
st=sorted(set(st))
def fof(i):
    k=bisect.bisect_right(st,i)-1
    return ins[st[k]][0]
# --- A: byte-level e8/e9/ff call audit ---
text=p.get_data(0x1000,p.sections[0].SizeOfRawData)
def rel_scan(tgt):
    e8=e9=0;sites=[]
    for i in range(len(text)-5):
        if text[i]==0xe8:
            d=struct.unpack('<i',text[i+1:i+5])[0]
            if (0x401000+i+5+d)==tgt: e8+=1;sites.append(0x401000+i)
        elif text[i]==0xe9:
            d=struct.unpack('<i',text[i+1:i+5])[0]
            if (0x401000+i+5+d)==tgt: e9+=1
    return e8,e9,sites
for tgt in (0x4cad50,0x4cade0,0x4cad51,0x4cace0,0x4cad4f):
    e8,e9,sites=rel_scan(tgt)
    print("byte e8->%08x = %d ; e9(jmp)->%d ; first=%s"%(tgt,e8,e9,['%08x'%s for s in sites[:3]]))
# textual e8 sites consistency
tset={}
for tgt,nm in ((0x4cad50,'tan'),(0x4cade0,'atan')):
    s=[v for i,(v,b,t) in enumerate(ins) if t.strip().endswith('0x%x'%tgt) and t.strip().startswith('call')]
    byf=defaultdict(list)
    for v in s: byf[fof(va2i[v])].append(v)
    tset[nm]=(s,byf)
    print("%s textual call sites=%d distinct funcs=%d mult=%s"%(nm,len(s),len(byf),dict(Counter(len(x) for x in byf.values()))))
# check no call target lands strictly between the double sites
allsites=[v for nm in ('tan','atan') for v in tset[nm][0]]
callt=set()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('call'):
        m=re.search(r'0x([0-9a-f]{5,8})$',ts)
        if m: callt.add(int(m.group(1),16))
print("distinct direct call targets:",len(callt))
for a,b in ((0x4b60df,0x4b6133),(0x5a0afa,0x5a0eb6),(0x662b1e,0x662d22)):
    inner=[('%08x'%c) for c in sorted(callt) if a<c<=b]
    print("between %08x..%08x call targets: %d %s"%(a,b,len(inner),inner[:6]))
