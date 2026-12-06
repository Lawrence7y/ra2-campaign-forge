import re
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort(); IDX={r[0]:i for i,r in enumerate(rows)}
BODY=[(a,b,m,o) for a,b,m,o in rows if 0x52d9a0<=a<=0x52e816]
print("=== 0x52d9a0 body insn count = %d ==="%len(BODY))
print("=== all writes to esi in body ===")
for a,b,m,o in BODY:
    if m in ('mov','lea','xor','or','and','add','sub','inc','dec','pop','sete','movsx','movzx') and o.split(',')[0].strip() in ('esi',):
        print("   %#x %-6s %s"%(a,m,o))
print()
print("=== every mention of esi in body (context) ===")
for a,b,m,o in BODY:
    if re.search(r'\besi\b',o): print("   %#x %-6s %s"%(a,m,o))
