import pickle,pefile,struct,re,json,bisect
from collections import Counter,defaultdict
ins=pickle.load(open('/tmp/r264c_ins.pkl','rb'))
p=pefile.PE('ra2bench/gamemd.exe'); base=p.OPTIONAL_HEADER.ImageBase
va2i={v:i for i,(v,b,t) in enumerate(ins)}
def dump(va,n,label=''):
    print("--- %s %08x ---"%(label,va)); i=va2i[va]
    for k in range(n): print("%08x %s"%(ins[i+k][0],ins[i+k][2]))
M=json.load(open('/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/_r264/C_audit/main252.json'))
kinds={a:k for k in M for a in M[k]}
print("=== pointer-walk loops whose bound is a slot address ===")
for f0,nm in ((0x4a88c0,'4a88c0'),(0x545150,'545150'),(0x59640a,'59640a'),(0x758b70,'758b70'),(0x56c210,'56c210')):
    dump(f0,26,nm)
print("=== what slot is the bound? ===")
for a in (0x8a03d8,0xaa1070,0xabd458,0xabe368,0xb45b10):
    print("  %08x -> %s ; is start of a slot array? next slots:"%(a,kinds[a]),
          [ "%08x"%(a+4*k) for k in range(3)])
print("=== ITEM5 ctrl word writer ctx ===")
dump(0x7c5ee0,12,'7c5ee0')
print("=== ITEM4 C gen + pow helper call convention check ===")
dump(0x403ce0,10,'403ce0')
print("pow helper 7c8fb0 head:",[ins[va2i[0x7c8fb0]+k][2].strip() for k in range(6)])
print("=== ITEM2 shape funcs distinct entries / boundary ===")
main=[]
for s in [i for i,(v,b,t) in enumerate(ins) if t.strip()=='call   0x4cad50']:
    if tuple(ins[s+k][2].split(None,1)[0] for k in range(-5,7))==('nop','fld','fsub','sub','fstp','call','fmul','add','fmul','call','mov','ret'): main.append(s)
print("main sites",len(main),"distinct start VAs",len({ins[s-5][0] for s in main}))
print("prev-of-pad mnem hist:",dict(Counter(ins[s-6][2].split(None,1)[0] for s in main)))
print("next-after-ret mnem hist:",dict(Counter(ins[s+7][2].split(None,1)[0] for s in main)))
calltargets=set()
for i,(v,b,t) in enumerate(ins):
    ts=t.strip()
    if ts.startswith('call'):
        m=re.search(r'0x([0-9a-f]{5,8})$',ts)
        if m: calltargets.add(int(m.group(1),16))
starts=[ins[s-5][0] for s in main]
print("shape starts present as call targets:",len(set(starts)&calltargets))
