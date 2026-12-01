import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def win(lo,hi,c=200):
    n=0
    for a,b,m,o in rows:
        if lo<=a<=hi:
            print(a,b,m,o); n+=1
            if n>c: print('...'); break
print("== 0x52c560..0x52c5f0 (caller of loader) ==")
win('52c560','52c5f0')
print("\n== 0x5256f0 head 40 ==")
win('5256f0','525730',40)
print("\n== 0x535a70 head 40 ==")
win('535a70','535ab0',40)
