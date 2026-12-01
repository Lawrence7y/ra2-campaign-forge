import re,collections
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
# prologues in 0x530400..0x531780
print("== prologue candidates (sub esp / push ebp;mov ebp,esp / 53 56 57) ==")
prev=None
for i,(a,b,m,o) in enumerate(rows):
    if '530300'<=a<='531800':
        nxt=rows[i-1][0] if i else ''
        if m=='sub' and 'esp,' in o and prev in ('ret','nop') or (m=='push' and o=='ebp' and prev=='nop'):
            print("CAND",a,b,m,o,"prev",prev)
    prev=m if m!='nop' else prev
print("\n== all targets of call/jmp into 0x530000..0x531800 from anywhere ==")
tgt=collections.defaultdict(list)
for a,b,m,o in rows:
    if m in ('call','jmp') and o.startswith('0x'):
        v=int(o,16)
        if 0x530000<=v<=0x531800: tgt[v].append((a,m))
for v in sorted(tgt): print(f"{v:#x}: {tgt[v]}")
print("\n== disasm 0x40d310..0x40d560 ==")
for a,b,m,o in rows:
    if '40d310'<=a<='40d560': print(a,b,m,o)
