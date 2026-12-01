import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def win(lo,hi):
    for a,b,m,o in rows:
        if lo<=a<=hi: print(a,b,m,o)
print("== loader vector use 0x530040..0x530270 ==")
win('530040','530270')
