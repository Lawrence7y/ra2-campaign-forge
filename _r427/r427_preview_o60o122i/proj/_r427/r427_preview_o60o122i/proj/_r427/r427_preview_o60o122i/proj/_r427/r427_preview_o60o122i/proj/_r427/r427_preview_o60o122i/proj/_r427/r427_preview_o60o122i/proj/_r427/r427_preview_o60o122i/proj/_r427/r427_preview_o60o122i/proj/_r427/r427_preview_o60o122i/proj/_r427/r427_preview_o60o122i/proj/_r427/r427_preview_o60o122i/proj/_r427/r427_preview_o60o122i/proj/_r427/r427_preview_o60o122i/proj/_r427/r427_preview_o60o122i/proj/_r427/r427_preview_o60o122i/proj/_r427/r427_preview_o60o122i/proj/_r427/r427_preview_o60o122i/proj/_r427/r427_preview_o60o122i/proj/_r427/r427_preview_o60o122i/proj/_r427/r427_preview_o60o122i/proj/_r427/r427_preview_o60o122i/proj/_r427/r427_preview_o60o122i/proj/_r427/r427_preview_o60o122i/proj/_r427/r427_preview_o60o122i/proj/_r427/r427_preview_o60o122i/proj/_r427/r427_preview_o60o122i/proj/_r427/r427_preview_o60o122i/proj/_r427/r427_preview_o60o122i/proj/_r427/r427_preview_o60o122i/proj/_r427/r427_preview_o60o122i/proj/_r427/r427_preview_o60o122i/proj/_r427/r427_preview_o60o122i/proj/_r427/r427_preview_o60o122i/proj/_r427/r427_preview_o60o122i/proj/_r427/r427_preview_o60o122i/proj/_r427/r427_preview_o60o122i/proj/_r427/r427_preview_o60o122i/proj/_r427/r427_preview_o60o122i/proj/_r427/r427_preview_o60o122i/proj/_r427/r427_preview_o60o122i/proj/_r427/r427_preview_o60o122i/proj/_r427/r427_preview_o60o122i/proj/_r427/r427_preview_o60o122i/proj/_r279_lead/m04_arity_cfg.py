# R279 m04: CFG-aware call-site arity for the 27 virtual slots.
# Pass 1: collect branch targets (any jcc/jmp/call with imm operand) into a set.
# Pass 2: for each 'call dword ptr [reg+disp]' with disp in 0..0x68 step 4,
#         walk back within the same basic block (stop when the previous insn
#         address is a branch target, or when a ret/jmp/unconditional branch
#         is hit, or when a call is hit) accumulating push/pop/sub-esp/add-esp.
import re, collections, sys
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SLOTS=set(range(0,0x69,4))
Vpat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
Ipat=re.compile(r'^(0x[0-9a-f]+|\d+)$')
def parse_v(op):
    m=Vpat.match(op)
    if not m: return None,None
    d=m.group(2)
    return m.group(1), 0 if d is None else (int(d,16) if d.startswith('0x') else int(d))
targets=set()
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        mn,ops=p[2],p[3]
        if mn in ('jmp','call') or mn.startswith('j'):
            m=Ipat.match(ops)
            if m: targets.add(int(m.group(1),16) if m.group(1).startswith('0x') else int(m.group(1)))
print('branch targets:',len(targets))
arity=collections.defaultdict(collections.Counter)
raw=collections.Counter()
win=collections.deque(maxlen=64)
def walk(w):
    net=0
    for (wa,wm,wo) in reversed(w):
        if wa in targets: break            # start of this basic block
        if wm=='push': net+=1
        elif wm=='pop': net-=1
        elif wm=='sub' and wo.startswith('esp, '):
            v=wo.split(', ')[1]; v=int(v,16) if v.startswith('0x') else int(v); net-=v//4
        elif wm=='add' and wo.startswith('esp, '):
            v=wo.split(', ')[1]; v=int(v,16) if v.startswith('0x') else int(v); net+=v//4
        elif wm=='ret' or wm.startswith('ret'):
            break
        elif wm=='jmp': break
        elif wm=='call': break
        elif wm.startswith('j') and wm!='jmp': break
    return net
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a,mn,ops=int(p[0],16),p[2],p[3]
        if mn=='call':
            reg,dsp=parse_v(ops)
            if reg is not None and dsp in SLOTS:
                raw[dsp]+=1
                arity[dsp][walk(win)]+=1
        win.append((a,mn,ops))
print(f"{'slot':>6} {'sites':>6}  netpush distribution (top 6)")
for d in sorted(SLOTS):
    c=arity[d]
    print(f"{d:#06x} {raw[d]:6d}  {c.most_common(6)}")
