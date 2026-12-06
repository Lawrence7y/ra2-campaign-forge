import re, collections
TSV='/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
SLOTS=list(range(0x00,0x69,4))
pat=re.compile(r'^dword ptr \[(e[a-z]{2})(?: \+ (0x[0-9a-f]+|\d+))?\]$')
def parse(op):
    m=pat.match(op)
    if not m: return None,None
    d=m.group(2)
    return m.group(1), 0 if d is None else (int(d,16) if d.startswith('0x') else int(d))
c=collections.Counter(); j=collections.Counter(); other=collections.Counter()
with open(TSV,encoding='utf-8',errors='replace') as f:
    for line in f:
        p=line.rstrip('\n').split('\t')
        if len(p)<4: continue
        mn,ops=p[2],p[3]
        if mn in ('call','jmp'):
            reg,dsp=parse(ops)
            if reg is not None and dsp in SLOTS:
                (c if mn=='call' else j)[dsp]+=1
R278={0x00:819,0x04:659,0x08:1714,0x0c:1527,0x10:1328,0x14:274,0x18:367,0x1c:142,0x20:358,0x24:205,
0x28:140,0x2c:1114,0x30:146,0x34:201,0x38:125,0x3c:119,0x40:233,0x44:133,0x48:931,0x4c:123,0x50:37,
0x54:83,0x58:80,0x5c:166,0x60:235,0x64:49,0x68:51}
print(f"{'slot':>6} {'call':>6} {'jmp':>4} {'sum':>5} {'R278':>5} {'delta':>6}")
tc=tj=ts=0
for d in SLOTS:
    s=c[d]+j[d]; tc+=c[d]; tj+=j[d]; ts+=s
    print(f"{d:#06x} {c[d]:6d} {j[d]:4d} {s:5d} {R278[d]:5d} {s-R278[d]:+6d}")
print(f"TOTAL  {tc:6d} {tj:4d} {ts:5d} {sum(R278.values()):5d} {ts-sum(R278.values()):+6d}")
print("jmp nonzero slots:", {hex(k):v for k,v in sorted(j.items()) if v})
