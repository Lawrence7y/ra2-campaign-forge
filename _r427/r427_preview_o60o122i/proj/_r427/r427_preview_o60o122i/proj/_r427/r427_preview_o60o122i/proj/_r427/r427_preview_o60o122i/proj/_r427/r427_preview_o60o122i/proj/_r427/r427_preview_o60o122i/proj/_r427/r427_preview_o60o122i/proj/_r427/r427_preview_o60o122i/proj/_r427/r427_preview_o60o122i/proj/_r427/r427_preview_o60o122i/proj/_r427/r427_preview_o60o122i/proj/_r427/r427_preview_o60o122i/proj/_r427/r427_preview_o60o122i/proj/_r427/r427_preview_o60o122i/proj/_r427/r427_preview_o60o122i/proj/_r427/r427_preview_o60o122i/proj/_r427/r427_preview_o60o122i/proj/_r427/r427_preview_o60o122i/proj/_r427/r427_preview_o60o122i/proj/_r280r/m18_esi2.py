import re
ROOT='/home/t628/projects/ra2-campaign-forge'
rows=[]
for ln in open(ROOT+'/_r281_lead/insn.tsv'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4: continue
    try: a=int(p[0],16)
    except: continue
    rows.append((a,p[1],p[2],p[3].strip()))
rows.sort()
print("=== 0x52db09..0x52db2d : esi derivation guarding the read block ===")
for a,b,m,o in rows:
    if 0x52db09<=a<=0x52db2e: print("   %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("=== 0x52e446 landing (ja target for esi=0x12) ===")
for a,b,m,o in rows:
    if 0x52e446<=a<=0x52e470: print("   %#x %-12s %-7s %s"%(a,b,m,o))
print()
print("=== writers of 0xa8b238 ===")
W=[(a,m,o) for a,b,m,o in rows if '0xa8b238' in o and o.split(',')[0].strip().startswith(('byte','dword','word')) and m in ('mov','or','and')]
print("   count=%d"%len(W))
for a,m,o in W: print("      %#x %-6s %s"%(a,m,o))
print()
print("=== is 0x52dce8 reachable when esi==0x12 ? (eax=esi+1=0x13 > 0x12 => ja) ===")
print("   0x52dcd5:",[ (hex(a),o) for a,b,m,o in rows if a==0x52dcd5])
print("   0x52dcd8:",[ (hex(a),o) for a,b,m,o in rows if a==0x52dcd8])
print("   0x52dcdb:",[ (hex(a),o) for a,b,m,o in rows if a==0x52dcdb])
