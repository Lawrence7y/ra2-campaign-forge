import re
P='_r281_lead/insn.tsv'
rows=[]
with open(P) as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((a,int(b,16),m,o))
# find function start: scan back from 530460 for padding/ret boundary
i=[k for k,(a,b,m,o) in enumerate(rows) if a=='530460'][0]
print("== backward 40 ==")
for a,b,m,o in rows[i-40:i+2]: print(a,f"{b:02x}",m,o)
print("\n== forward exits/calls/globals 530460..531700 ==")
for a,b,m,o in rows[i:]:
    if a>'531700': break
    if m in ('ret','jmp') or m=='call' or re.search(r'0x88[0-9a-f]{4}|0x87e7', o) or (m=='mov' and 'dword ptr [0x' in o):
        print(a,m,o)
