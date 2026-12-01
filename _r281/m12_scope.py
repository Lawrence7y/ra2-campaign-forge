import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,b,m,o))
def win(lo,hi,n=400):
    c=0
    for a,b,m,o in rows:
        if lo<=a<=hi:
            print(a,b,m,o); c+=1
            if c>n: print('...');break
# find prologue before 52c946: search backwards for 'sub esp' or push ebp
i=[k for k,(a,b,m,o) in enumerate(rows) if a=='52c946'][0]
print("== backwards from 52c946 ==")
for a,b,m,o in rows[max(0,i-120):i-100]: print(a,b,m,o)
print("\n== prologues in 0x52b000..0x52c946 (sub esp/adjust) ==")
for k in range(len(rows)):
    a,b,m,o=rows[k]
    if '52b000'<=a<='52c946' and m=='sub' and 'esp' in o and k+1<len(rows) and rows[k-1][2]=='ret':
        print("PRO",a,b,m,o)
print("\n== callers of function range 0x52c2xx/0x52c4xx: search call targets 0x52b800..0x52c950 ==")
for a,b,m,o in rows:
    if m in ('call','jmp') and o.startswith('0x'):
        v=int(o,16)
        if 0x52ba00<=v<=0x52c950: print(a,m,o)
