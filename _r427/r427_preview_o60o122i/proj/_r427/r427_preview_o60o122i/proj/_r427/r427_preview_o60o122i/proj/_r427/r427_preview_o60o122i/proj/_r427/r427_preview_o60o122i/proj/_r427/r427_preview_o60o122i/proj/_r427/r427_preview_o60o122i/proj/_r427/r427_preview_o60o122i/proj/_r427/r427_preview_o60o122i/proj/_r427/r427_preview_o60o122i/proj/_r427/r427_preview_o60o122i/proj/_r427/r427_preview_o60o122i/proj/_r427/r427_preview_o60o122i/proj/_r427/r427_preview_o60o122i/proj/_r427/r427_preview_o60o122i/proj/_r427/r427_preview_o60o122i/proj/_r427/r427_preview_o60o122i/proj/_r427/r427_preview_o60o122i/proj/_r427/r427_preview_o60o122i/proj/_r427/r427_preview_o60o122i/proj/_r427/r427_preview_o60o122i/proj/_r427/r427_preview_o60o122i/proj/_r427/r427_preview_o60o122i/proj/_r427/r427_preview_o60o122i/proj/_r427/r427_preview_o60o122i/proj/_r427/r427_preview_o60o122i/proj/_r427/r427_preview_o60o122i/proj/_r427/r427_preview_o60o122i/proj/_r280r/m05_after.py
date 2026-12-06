from common import *
print("== 0x52f620 after each string-match: what globals get written ==")
body=[r for r in rows if 0x52f620<=r[0]<=0x52fb40]
# find push str -> nearby call 0x7ca4b0 -> test/je -> writes
import re
for i,(a,b,m,o) in enumerate(body):
    if m=='push':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if not mm: continue
        va=int(mm.group(1),16)
        if not (0x810000<=va<0x880000): continue
        s=cstr(va)
        # look ahead up to 12 insns for a conditional jcc and record target
        seg=[]
        for j in range(i,min(i+14,len(body))):
            seg.append(body[j])
        jcc=[(x[0],x[2],x[3]) for x in seg if x[2] in ('je','jne','ja','jb','jae','jbe','jz','jnz')]
        print("  %#x %-14r -> jcc %s"%(a,s,[(hex(t),mn,oo) for t,mn,oo in jcc][:2]))
print()
print("== globals written inside 0x52f620 body (abs .data/.bss stores) ==")
seen={}
for a,b,m,o in body:
    mm=re.search(r'(?:byte|dword|word)?\s*(?:ptr\s*)?\[(0x[0-9a-f]+)\]',o)
    tgts=re.findall(r'\[(0x[0-9a-f]+)\]',o)
    for t in tgts:
        tv=int(t,16)
        if 0x810000<=tv<0xb00000:
            is_store = (m in ('mov','or','and','xor','add','sub','inc','dec') and o.strip().startswith(('byte','dword','word','mov','or','and')))
            seen.setdefault(tv,[]).append((a,m,o))
for t in sorted(seen):
    print("   %#x : %d sites -> %s"%(t,len(seen[t]),[ (hex(x[0]),x[1]) for x in seen[t]][:4]))
