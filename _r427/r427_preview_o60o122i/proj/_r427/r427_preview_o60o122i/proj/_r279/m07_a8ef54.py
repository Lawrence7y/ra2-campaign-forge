# R279 main: 0xa8ef54 semantics - readers/writers + is 0x4f4463 a branch target of 0x4f4450
import n_util as U
res=[]
def chk(n,c,d=""):
    res.append((n,c)); print(("PASS " if c else "FAIL ")+n+(" | "+d if d else ""))
t=U.rd(0x401000,0x3df38d)
print("== 1. self-refutation check: is 0x4f4463 a branch target inside 0x4f4450? ==")
bd=U.txt(0x4f4450,0x24)
targets=[]
for a,b,m,o in bd:
    print(f"  {a:#08x} {b:<16s} {m} {o}")
    if m.startswith('j'):
        try: targets.append(int(o,16))
        except: pass
print("  branch targets:", [hex(x) for x in targets])
chk("0x4f4463 IS a branch target of 0x4f4450 (R278 claim stands, my function-split was wrong)",
    0x4f4463 in targets, str([hex(x) for x in targets]))
print("\n== 2. 0xa8ef54 all 7 refs with context ==")
tg=0xa8ef54
refs=[]
i=0
while i<len(t)-6:
    if t[i] in (0xA1,0xA3) and int.from_bytes(t[i+1:i+5],'little')==tg:
        refs.append((0x401000+i, 'MOV-EAX' if t[i]==0xA1 else 'MOV-TO'))
    elif t[i] in (0x89,0x8B) and t[i+1] in (0x05,0x0D,0x15,0x1D,0x35,0x3D) and int.from_bytes(t[i+2:i+6],'little')==tg:
        refs.append((0x401000+i, ('MOV-TO' if t[i]==0x89 else 'MOV-FROM')+' '+hex(t[i+1])))
    i+=1
print("  refs:", [(hex(a),k) for a,k in refs])
writers=[a for a,k in refs if k.startswith('MOV-TO')]
readers=[a for a,k in refs if not k.startswith('MOV-TO')]
chk("0xa8ef54 has 2 writers (0x4f443c, 0x4f446a)", writers==[0x4f443c,0x4f446a], str([hex(x) for x in writers]))
chk("0xa8ef54 has 5 readers", len(readers)==5, str([hex(x) for x in readers]))
for r in sorted(set(writers+readers)):
    print(f"\n  --- {r:#x} ---")
    for a,b,m,o in U.txt(r-0x1c,0x34):
        print(f"    {a:#08x} {b:<16s} {m} {o}"+(" <<<" if a==r else ""))
print("\n== 3. exit counts of the three shared gadget slots (full body, count ALL rets) ==")
for f in (0x4e1570,0x4e1920,0x4e1a00):
    ins=U.txt(f,0x120); rets=[]
    for a,b,m,o in ins:
        if m.startswith('ret'): rets.append((a,b,m,o))
        if len(rets)>=2 and a>rets[0][0]+8: break
    print(f"  {f:#x}: rets={[(hex(a),b,o) for a,b,m,o in rets[:3]]}")
chk("0x4e1a00 has exactly 2 exits, both c3",
    [x[1] for x in [y for y in U.txt(0x4e1a00,0x30) if y[2].startswith('ret')]]==['c3','c3'],
    str([(hex(y[0]),y[1]) for y in U.txt(0x4e1a00,0x30) if y[2].startswith('ret')]))
print("\n== 4. 0x6d04a0 / 0x6d04d0 call TabClass +0x30 / +0x34 -> map to 0x4f4410 / 0x4f4450 ==")
vt=0x7edfb4
chk("TabClass +0x30 == 0x4f4410", U.u32(vt+0x30)==0x4f4410, hex(U.u32(vt+0x30)))
chk("TabClass +0x34 == 0x4f4450", U.u32(vt+0x34)==0x4f4450, hex(U.u32(vt+0x34)))
print("  0x6d04a0 uses ff5020 (slot +0x20) then ff5230 (slot +0x30)")
print("  0x6d04d0 uses ff5034 (slot +0x34)")
chk("0x6d04a0 disasm has ff5230", U.rd(0x6d04b5,2).hex()=='ff52', U.rd(0x6d04b5,3).hex())
chk("0x6d04d0 disasm has ff5034", U.rd(0x6d04de,3).hex()=='ff5034', U.rd(0x6d04de,3).hex())
print("\nTOTAL PASS=%d FAIL=%d"%(sum(1 for _,c in res if c),sum(1 for _,c in res if not c)))
