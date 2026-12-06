import capstone,hashlib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
print("sha256",hashlib.sha256(data).hexdigest())
def f2o(a): return 0x1000+(a-0x401000)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
def insn_at(a):
    it=md.disasm(data[f2o(a):f2o(a)+16],a)
    for i in it: return i
    return None
def reach(entry,limit=4000):
    seen=set(); rets=set(); work=[entry]; maxa=entry; n=0
    while work and n<limit:
        a=work.pop()
        while a not in seen and n<limit:
            i=insn_at(a)
            if i is None: break
            seen.add(a); n+=1; maxa=max(maxa,a)
            mn=i.mnemonic; ops=i.op_str or ''
            if mn.startswith('ret'): rets.add(a); break
            if mn=='jmp':
                if ops.startswith('0x'): a=int(ops,16); continue
                break
            if mn.startswith('j'):
                if ops.startswith('0x'): work.append(int(ops.split(',')[0],16))
            a=i.address+i.size
    return seen,rets,maxa,n
for e in (0x7c2590,0x7c2d00,0x7c3750,0x7c35c0):
    seen,rets,maxa,n=reach(e)
    print("  entry %08x reachable insns=%d maxaddr=%08x extent=%d B rets=%d %s"%(e,n,maxa,maxa+3-e,len(rets),['%08x'%r for r in sorted(rets)][:20]))
print()
print("=== arrival check: does 0x759db4 / 0x759d87 / 0x759da5 have any aligned call/jmp arrival? ===")
TG={0x759db4,0x759d87,0x759da5}
arr={t:[] for t in TG}
addr=0x401000
while addr<0x7e1000:
    end=min(addr+0x10000,0x7e1000)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        a,mn,ops=i[0],i[2],(i[3] or '').strip()
        if mn in ('call','jmp') or mn.startswith('j'):
            if ops.startswith('0x'):
                try: v=int(ops.split(',')[0],16)
                except: continue
                if v in arr: arr[v].append((a,mn))
    addr=end
for t in sorted(TG): print("  %08x -> %d %s"%(t,len(arr[t]),['%08x/%s'%x for x in arr[t]][:6]))
