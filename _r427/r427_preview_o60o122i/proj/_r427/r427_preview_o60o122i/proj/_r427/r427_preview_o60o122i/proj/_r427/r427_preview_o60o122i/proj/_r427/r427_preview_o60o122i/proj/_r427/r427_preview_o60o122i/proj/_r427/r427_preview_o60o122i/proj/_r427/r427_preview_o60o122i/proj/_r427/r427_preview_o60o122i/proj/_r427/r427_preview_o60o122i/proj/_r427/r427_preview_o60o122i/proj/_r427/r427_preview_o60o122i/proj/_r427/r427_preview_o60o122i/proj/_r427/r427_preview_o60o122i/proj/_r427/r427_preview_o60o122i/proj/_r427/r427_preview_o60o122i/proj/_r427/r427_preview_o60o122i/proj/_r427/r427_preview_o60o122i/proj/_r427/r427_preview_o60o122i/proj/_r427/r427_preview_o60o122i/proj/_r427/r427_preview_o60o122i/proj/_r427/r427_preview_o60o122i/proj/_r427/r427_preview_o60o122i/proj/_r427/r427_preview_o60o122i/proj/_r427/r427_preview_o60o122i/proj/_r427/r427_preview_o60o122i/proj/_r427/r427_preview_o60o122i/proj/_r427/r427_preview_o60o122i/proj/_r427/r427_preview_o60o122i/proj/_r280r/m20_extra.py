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
CALL={};JTGT=set()
for a,b,m,o in rows:
    if m=='call':
        mm=re.match(r'^0x([0-9a-f]+)$',o)
        if mm: CALL.setdefault(int(mm.group(1),16),[]).append(a)
    if m.startswith('j') and re.match(r'^0x[0-9a-f]+$',o): JTGT.add(int(o,16))
print("=== E1 0x52d9a0 头 3 条指令证明 esi 无入参 ===")
for a,b,m,o in rows:
    if 0x52d9a0<=a<=0x52d9b2: print("   %#x %-12s %-7s %s"%(a,b,m,o))
print("   0x52d9a0 是否 call 目标:%s ; 0x52d9c9 是否分支目标:%s"%(0x52d9a0 in CALL,0x52d9c9 in JTGT))
print()
print("=== E2 0x52d9c9 的回边与 esi 在回边处的值 ===")
for a,b,m,o in rows:
    if m=='jmp' and o=='0x52d9c9': print("   backedge %#x jmp 0x52d9c9"%a)
print("   回边来源若在 esi=0x12 之后，则读块仍不执行（因下一轮 0x52db09 重算 esi）")
print("   0x52db09 前是否有跳过重算的入口？分支目标落入 [0x52db26,0x52db3a] 的：",
      [hex(t) for t in JTGT if 0x52db26<=t<=0x52db3a])
print()
print("=== E3 0x52db09 的 eax=[0xa8b238] 与 0x52e446 分支关系 ===")
print("   esi=0x12 时 eax=0x13 > 0x12 -> ja 0x52e446 -> 0x52e44c je 0x52e5e3 或 0x52e455 jmp 0x52dc40")
print("   0x52e446..0x52e456 实测:")
for a,b,m,o in rows:
    if 0x52e446<=a<=0x52e456: print("      %#x %-12s %-6s %s"%(a,b,m,o))
print()
print("=== E4 7 次读块调用的目标槽 ===")
cnt=[(a,o) for a,b,m,o in rows if 0x52db40<=a<=0x52dc07 and m=='call']
print("   call 站点数=%d %s"%(len(cnt),[(hex(a),o) for a,o in cnt]))
print("   其中 [reg+0x24] 形态=%d"%len([1 for a,o in cnt if '0x24' in o]))
