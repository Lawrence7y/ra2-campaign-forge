import re,sys,array,pickle
PATH='/tmp/text_r264_a.txt'
line_re=re.compile(r'^\s*([0-9a-f]{5,8}):\t([0-9a-f ]+)\t(.*)$')
ins=[]  # (va, nbytes, text)
with open(PATH,'r',errors='replace') as f:
    for ln in f:
        m=line_re.match(ln.rstrip('\n'))
        if not m: continue
        va=int(m.group(1),16); by=m.group(2).strip(); t=m.group(3)
        ins.append((va,len(by.split()),t))
print("instructions parsed:",len(ins))
va_arr=[x[0] for x in ins]
len_arr=[x[1] for x in ins]
txt=sys.argv[1] if len(sys.argv)>1 else ''
# call sites to 4cad50 / 4cade0 and negatives
for tgt in ('4cad50','4cade0','4cad51','4cade1','4cad54','4cade4'):
    hits=[(v,b,t) for v,b,t in ins if ('call' in t and t.strip().startswith('call') and tgt in t)]
    print("TGT %s callhits=%d"%(tgt,len(hits)),[(("%08x"%v),t.strip()) for v,b,t in hits[:3]])
# function entry determination: entry = instruction after a terminator (ret/int3/jmp-thunk endings)
entries=[]
for i,(v,b,t) in enumerate(ins):
    if i>0:
        pv,pb,pt=ins[i-1]
        if pt.strip().startswith(('ret','int3','hlt')) or pt.strip()=='jmp' :
            entries.append(v)
entries=sorted(set(entries))
print("term-based boundaries:",len(entries))
