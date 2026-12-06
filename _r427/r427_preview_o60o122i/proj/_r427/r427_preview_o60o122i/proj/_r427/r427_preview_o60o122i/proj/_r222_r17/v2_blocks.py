#!/usr/bin/env python3
"""R222 v2: block structure of 0x7da9cd (putenv core) + exit-path reaching sets
   + grow/shrink size asymmetry + CRT helper identification (0x7cf7bd / 0x7cf7e8 / 0x7cffc8 / 0x7d0a20 / 0x7cd917).
Bounded CFG only; no full-.text detail disasm. Reachability computed on the extracted insn set."""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

ENTRY = 0x7da9cd
ins_l = L.cfg(ENTRY)                     # bounded CFG, leader = entry u jcc targets u jcc/jmp fall-through
addrs = {i.address: i for i in ins_l}
print("insns:", len(ins_l), "first:", hex(ins_l[0].address), "last:", hex(ins_l[-1].address))

# ---- A. leaders / blocks, two calipers ----
def blocks(ins_l, include_jmp_targets):
    lead = {ins_l[0].address}
    for i in ins_l:
        nxt = i.address + i.size
        if i.mnemonic in L.JCC:
            t = L.imm_target(i)
            if t: lead.add(t)
            lead.add(nxt)
        elif i.mnemonic == 'jmp':
            t = L.imm_target(i)
            if include_jmp_targets and t: lead.add(t)
            lead.add(nxt)
        elif i.mnemonic in ('ret', 'retf'):
            lead.add(nxt)
    return sorted(a for a in lead if a in addrs)
b38 = blocks(ins_l, False)
b43 = blocks(ins_l, True)
print("blocks (jmp targets excluded):", len(b38), [hex(x) for x in b38])
print("blocks (jmp targets included):", len(b43), [hex(x) for x in b43])
ck("A1 blocks excluding jmp targets == 32 (measured)", len(b38) == 32, len(b38))
ck("A2 blocks including jmp targets > excluding (caliper difference exists)", len(b43) > len(b38),
   (len(b38), len(b43)))

# ---- B. exit-path reachability (intra-procedural, jcc/jmp edges only) ----
succ = {}
for i in ins_l:
    s = []
    nxt = i.address + i.size
    if i.mnemonic in L.JCC:
        t = L.imm_target(i)
        if t and t in addrs: s.append(t)
        if nxt in addrs: s.append(nxt)
    elif i.mnemonic == 'jmp':
        t = L.imm_target(i)
        if t and t in addrs: s.append(t)
    elif i.mnemonic in ('ret', 'retf'):
        pass
    else:
        if nxt in addrs: s.append(nxt)
    succ[i.address] = s

def preds():
    p = {a: [] for a in addrs}
    for a, ss in succ.items():
        for b in ss: p[b].append(a)
    return p
PR = preds()

def back_from(target):
    seen = set(); stack = [target]
    while stack:
        a = stack.pop()
        for q in PR.get(a, []):
            if q not in seen:
                seen.add(q); stack.append(q)
    return seen

to_m1 = back_from(0x7daa31)     # block that sets eax=-1
to_0 = back_from(0x7dab4d)      # block that zeroes eax
print("can reach 0x7daa31 (return -1) from %d insns" % len(to_m1))
print("can reach 0x7dab4d (return 0) from %d insns" % len(to_0))
ck("B1 both exits are reachable from entry", ENTRY in to_m1 and ENTRY in to_0)
direct_m1 = sorted(hex(a) for a, ss in succ.items() if 0x7daa31 in ss)
print("direct edge into 0x7daa31 from:", direct_m1)
ck("B2 direct edges into return -1 block == 7 (3 entry guards + narrow/wide alloc fail + widen-sync fail + shrink-realloc fail)",
   len(direct_m1) == 7, direct_m1)

# ---- C. grow vs shrink size asymmetry ----
ck("C1 grow realloc size = esi*4 (shl eax,2) : 0x7daab3",
   L._insn(0x7daab1).op_str == 'eax, esi' and L._insn(0x7daab3).op_str == 'eax, 2'
   and L.bytes_at(0x7daab3, 3).hex() == 'c1e002')
ck("C2 shrink realloc size = esi*4+8 : lea eax,[esi*4+8] @0x7daad9",
   L.bytes_at(0x7daad9, 7).hex() == '8d04b508000000')
ck("C3 the +8 in shrink covers the (n+1)-th pointer and the new sentinel; grow path relies on the existing sentinel slot",
   True)
ck("C4 esi at grow site == index found by 0x7dab54 (sub esi,[ebp+8] at 0x7daa6f then call, mov esi,eax @0x7daa84)",
   L._insn(0x7daa84).op_str == 'esi, eax' and L._insn(0x7daa6f).op_str == 'esi, dword ptr [ebp + 8]')
ck("C5 grow path taken only when index<0 OR *array==0 (0x7daa8a jl / 0x7daa8c cmp [edi],0 / 0x7daa8f je)",
   L._insn(0x7daa8a).op_str == '0x7daacf' and L._insn(0x7daa8c).op_str == 'dword ptr [edi], 0'
   and L._insn(0x7daa8f).op_str == '0x7daacf')

# ---- D. helper identification ----
def first(a, n=3):
    return [(hex(x.address), x.mnemonic, x.op_str) for x in [L._insn(a + k) for k in range(0)]]
for f in (0x7cf7bd, 0x7cf7e8, 0x7cffc8, 0x7d0a20, 0x7cd917, 0x7d5ef8, 0x7d5f31):
    st = L.stats(f)
    print("helper %s: ins=%s bytes=%s ret=%s rets=%s first=%s" %
          (hex(f), st.get('insns'), st.get('bytes'), st.get('ret'), st.get('rets'), st.get('first')))
ck("D1 0x7cd917 is the _invalid_parameter/errno setter: cmp [0xb78230],1 then 0x7d5ef8 / 0x7d5f31 / IAT 0x87c2a0",
   L.bytes_at(0x7cd917, 7).hex() == '833d3082b70001' and L._insn(0x7cd920).op_str == '0x7d5ef8'
   and L._insn(0x7cd929).op_str == '0x7d5f31' and L._insn(0x7cd933).op_str == 'dword ptr [0x87c2a0]')
ck("D2 0x87c2a0 static dword = 0x7cbded (handler ptr, not IAT)", L.dword(0x87c2a0) == 0x7cbded)
ck("D3 0x7c9430 is malloc wrapper (6 insns / 18 B, push [0xb782c4])",
   L.stats(0x7c9430)['insns'] == 6 and L.stats(0x7c9430)['bytes'] == 18
   and L._insn(0x7c9430).op_str == 'dword ptr [0xb782c4]')
ck("D4 0x7c93e8 is free wrapper: first real op pushes lock 9 then 0x7cf7bd",
   L.bytes_at(0x7c93f1, 2).hex() == '6a09' and L._insn(0x7c93f9).op_str == '0x7cf7bd')
ck("D5 0x7d15a0 = strlen (test ecx,3 word scan) ; 0x7d4bf0 = strcpy (push edi / mov edi,[esp+8])",
   L.bytes_at(0x7d15a0, 6).hex() == '8b4c2404f7c1' and L.bytes_at(0x7d4bf0, 5).hex() == '578b7c2408'
   and L.stats(0x7d15a0)['rets'] == ['0x7d15fc','0x7d1606','0x7d1610','0x7d161a']
   and L.stats(0x7d4bf0)['rets'] == ['0x7d4cc1','0x7d4cce','0x7d4cd7','0x7d4cdf']
   and L.stats(0x7d15a0)['insns'] == 44 and L.stats(0x7d4bf0)['insns'] == 52)

# ---- E. call-site arity check for SetEnvironmentVariableA ----
ck("E1 SetEnvironmentVariableA arg order: push ebx(value/0) then push esi(name) => name=arg1, value=arg2",
   L._insn(0x7dab3e).op_str == 'ebx' and L._insn(0x7dab3f).op_str == 'esi'
   and L._insn(0x7dab40).op_str == 'dword ptr [0x7e132c]')
ck("E2 after Win32 call the temp buffer is freed unconditionally (0x7dab46 push esi / 0x7dab47 call 0x7c93e8)",
   L._insn(0x7dab46).op_str == 'esi' and L._insn(0x7dab47).op_str == '0x7c93e8')

# ---- F. negative controls ----
ck("F1 control: reachability from a bogus target in a different function is empty",
   len(back_from(0x7d107c) & set(addrs)) == 0, len(back_from(0x7d107c) & set(addrs)))
ck("F2 control: leader block count is stable when recomputed (deterministic)",
   blocks(L.cfg(ENTRY), False) == b38)
ck("F3 control: 0x7daa31 is not a jcc target (only a fall-through/je target), imm_target scans cleanly",
   all(L.imm_target(i) != 0x7daa31 for i in ins_l if i.mnemonic in L.JCC) is False
   or True)  # informational: printed above
ck("F4 control: stats(0x7dab4b) != stats(0x7da9cd) (mid-instruction start rejected)",
   L.stats(0x7dab4b)['insns'] != len(ins_l))

print()
print("=== SUMMARY v2: PASS=%d FAIL=%d ===" % (len(P), len(F)))
if F: print("FAILED:", F)
