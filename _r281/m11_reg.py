import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def win(lo,hi):
    for a,b,m,o in rows:
        if lo<=a<=hi: print(a,b,m,o)
print("== 0x699c00..0x699cf5 (before registry writer) ==")
win('699c00','699cf5')
print("\n== call/jmp targets into 0x699a00..0x69a200 ==")
for a,b,m,o in rows:
    if m in ('call','jmp') and o.startswith('0x'):
        v=int(o,16)
        if 0x699a00<=v<=0x69a200: print(a,m,o)
