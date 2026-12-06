# R279 lead: windowed stack-delta arity census for all 27 virtual slots.
# Method: stream insn.tsv, keep a 24-insn window; for each `call dword ptr [reg+disp]`
# with disp in {0x00..0x68 step 4}, walk the window backwards accumulating
# pushes minus (pop / add esp,N / sub esp,N) up to the nearest "barrier"
# (ret / jmp / call ... unless we have not yet consumed a matching push).
import re, collections
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SLOTS=list(range(0x00,0x69,4))
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
addexp=re.compile(r'^esp, (0x[0-9a-f]+|\d+)$')
def parse(op):
    m=pat.match(op)
    if not m: return None,None
    d=m.group(2)
    return m.group(1), 0 if d is None else (int(d,16) if d.startswith('0x') else int(d))
hits=collections.defaultdict(list); win=collections.deque(maxlen=24); total=0
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        total+=1
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        a,mn,ops=p[0],p[2],p[3]
        if mn=='call':
            reg,dsp=parse(ops)
            if reg is not None and dsp in SLOTS:
                net=0; seen=0; stopped=None
                for (wa,wm,wo) in reversed(win):
                    if wm=='push': net+=1
                    elif wm=='pop': net-=1
                    elif wm in ('add','sub') and wo.startswith('esp,'):
                        m2=addexp.match(wo)
                        if m2:
                            v=int(m2.group(1),16) if m2.group(1).startswith('0x') else int(m2.group(1))
                            net += (-v//4) if wm=='sub' else (v//4)
                        else:
                            stopped=wm+' '+wo; break
                    elif wm in ('ret','retn') or wm.startswith('ret'):
                        stopped='ret'; break
                    elif wm=='jmp' or wm.startswith('j'):
                        stopped='branch'; break
                    elif wm=='call':
                        stopped='call'; break
                    seen+=1
                    if seen>=24: break
                hits[dsp].append((a,reg,net,stopped))
        win.append((a,mn,ops))
print('total insn lines',total,' windows',sum(len(v) for v in hits.values()))
out=[]
for dsp in SLOTS:
    lst=hits.get(dsp,[])
    cnt=collections.Counter(n for _,_,n,_ in lst)
    top=cnt.most_common(4)
    out.append(f"slot {dsp:#04x}: {len(lst):5d} sites ; net-push dist top {top}")
print('\n'.join(out))
# control blocks
for dsp,name,expect in [(0x00,'QueryInterface ret 0xc',3),(0x64,'LoadFromINI ret 4',1),(0x68,'SaveToINI ret 4',1),(0x48,'ret 4 slot',1),(0x2c,'ret 0 slot',0)]:
    lst=hits.get(dsp,[]); cnt=collections.Counter(n for _,_,n,_ in lst)
    print(f"CTRL {name} slot {dsp:#04x}: expect net={expect} ; dist={dict(sorted(cnt.items()))}")
