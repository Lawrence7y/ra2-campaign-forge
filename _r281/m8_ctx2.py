import re,collections
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
ix={a:i for i,(a,b,m,o) in enumerate(rows)}
def win(lo,hi,n=250):
    c=0
    for a,b,m,o in rows:
        if lo<=a<=hi:
            print(a,b,m,o); c+=1
            if c>n: print('...');break
print("== 0x52c2e0..0x52c340 (calls 0x530000/0x535a70) ==")
win('52c2e0','52c340')
print("\n== 0x52c5e0..0x52c620 ==")
win('52c5e0','52c620')
print("\n== 0x5312a0 head..0x531300 ==")
win('5312a0','531320')
print("\n== 0x52c9a0..0x52ca00 ==")
win('52c9a0','52ca00')
