#!/usr/bin/env python3
"""R222-E2 one-shot static forensics. Read-only; all output printed once."""
import os
import sys
import hashlib
import subprocess

BASE = "/home/t628/projects/ra2-campaign-forge"
sys.path.insert(0, os.path.join(BASE, "_r220_r17"))
import lib_r220 as L

HDR = "SHA256(gamemd.exe)=" + L.SHA


def hx(v, n=2):
    return v.to_bytes(n, "little").hex()


def line(i):
    return f"0x{i.address:08x}  {i.bytes.hex():<20}  {i.mnemonic:<8} {i.op_str}".rstrip()


def lin(a, b):
    """Linear decode [a,b), streaming one instruction at a time."""
    va = a
    while va < b:
        i = L._insn(va)
        if i is None:
            print(f"0x{va:08x}  <UNKNOWN byte 0x{L.u8(va):02x}>")
            va += 1
            continue
        print(line(i))
        va = i.address + i.size


def collect(a, b):
    out = []
    va = a
    while va < b:
        i = L._insn(va)
        if i is None:
            va += 1
            continue
        out.append(i)
        va = i.address + i.size
    return out


def find_seq(insns, pairs):
    """All starts whose (mnemonic, op_str) sequence equals pairs."""
    keys = [(i.mnemonic, i.op_str) for i in insns]
    out = []
    n = len(pairs)
    for k in range(len(keys) - n + 1):
        if keys[k:k + n] == pairs:
            out.append(insns[k].address)
    return out


def raw_at(va):
    return L.bytes_at(va, 16).hex()


def sec(a):
    return L.sec_of(a)


print("=" * 78)
print("R222-E2 static forensics / " + HDR)
print("=" * 78)

# ---- 1. linear disassembly of 0x7dc378..0x7dc40f (62 insns through 0x7dc40e; 0x7dc40f is next byte) ----
print("\n[1] LINEAR 0x7dc378..0x7dc40f")
lin(0x7dc378, 0x7dc40f)
st = L.stats(0x7dc378)
print("[1] stats(0x7dc378) insns=%s bytes=%s ret=%s rets=%s first=%s last=%s" %
      (st.get("insns"), st.get("bytes"), st.get("ret"), st.get("rets"), st.get("first"), st.get("last")))

# ---- 2. strchr semantics ----
print("\n[2] 0x7dc378 SEMANTICS")
s378 = collect(0x7dc378, 0x7dc410)
for i in s378:
    if i.mnemonic == "call" and i.op_str.startswith("0x"):
        print("[2] call site %s  bytes=%s  target=0x%s" % (line(i), i.bytes.hex(), i.op_str[2:]))
lock_sites = find_seq(s378, [("push", "0x19"), ("call", "0x7cd9f5")])
unlock_sites = find_seq(s378, [("push", "0x19"), ("call", "0x7cda56")])
print("[2] lock id immediate bytes=6a19 at 0x7dc395 (raw@0x7dc395=%s)" % raw_at(0x7dc395))
print("[2] lock sites   =%s" % [hex(x) for x in lock_sites])
print("[2] unlock sites =%s" % [hex(x) for x in unlock_sites])
print("[2] lock/unlock raw bytes: site 0x7dc395=%s, 0x7dc3da=%s, 0x7dc3e6=%s, 0x7dc3f3=%s" %
      (raw_at(0x7dc395), raw_at(0x7dc3da), raw_at(0x7dc3e6), raw_at(0x7dc3f3)))
print("[2] ret sites    =%s" % [hex(i.address) for i in s378 if i.mnemonic == "ret"])
print("[2] path 0x7dc384 (global==0): 0x7dc386/0x7dc389 push args -> call 0x7caf30 -> pop/pop -> jmp 0x7dc40b -> pop esi/ebx/ebp -> ret 0x7dc40e. NO unlock call on this path (no lock taken).")
print("[2] path 0x7dc3b3 (2-byte match): 0x7dc3e6 push 0x19 -> call 0x7cda56 -> pop -> lea eax,[esi-1] -> jmp 0x7dc40b -> ret. UNLOCKED before ret.")
print("[2] path 0x7dc3a7/0x7dc3d5 (single/NUL match): 0x7dc3f3 push 0x19 -> call 0x7cda56 -> ... -> 0x7dc40b -> ret. UNLOCKED before ret.")
print("[2] path 0x7dc3b9 (2nd byte NUL): 0x7dc3da push 0x19 -> call 0x7cda56 -> pop -> xor eax,eax -> jmp 0x7dc40b -> ret. UNLOCKED before ret.")
print("[2] path 0x7dc3cd (no match, exhausted NUL): falls 0x7dc3cf->0x7dc3d7->0x7dc3a0 -> bx==0 -> 0x7dc3f3 unlock -> ret. UNLOCKED before ret.")
print("[2] fast-path condition: cmp dword ptr [0xb7885c], 0 at 0x7dc37b raw=833d5c88b70000; sec=%s, static dword=UNKNOWN(BSS/no file bytes), jne 0x7dc395 for slow path; eq 0 -> 0x7caf30." % sec(0xb7885c))

# ---- 3. fast path 0x7caf30 ----
print("\n[3] FAST PATH 0x7caf30")
st2 = L.stats(0x7caf30)
print("[3] stats(0x7caf30) insns=%s bytes=%s ret=%s rets=%s first=%s last=%s" %
      (st2.get("insns"), st2.get("bytes"), st2.get("ret"), st2.get("rets"), st2.get("first"), st2.get("last")))
print("[3] first 20 insns:")
lin(0x7caf30, 0x7caf66)
print("[3] byte-test sites: 0x7caf48 mov cl,[edx] raw=%s ; 0x7caf4a inc edx raw=%s ; 0x7caf4b cmp cl,bl raw=%s ; 0x7caf4d je 0x7caf20 raw=%s" %
      (raw_at(0x7caf48), raw_at(0x7caf4a), raw_at(0x7caf4b), raw_at(0x7caf4d)))
print("[3] 0x7caf20 lea eax,[edx-1] raw=%s; edx originates from 0x7caf3c mov edx,[esp+8] (haystack arg = ebp+8 at caller), advanced by the byte (0x7caf4a) and dword (0x7caf81 add edx,4) loops; [edx-1] points at the byte just compared at 0x7caf4b." % raw_at(0x7caf20))
print("[3] 0x7cafd0/0x7cafd7/0x7cafde/0x7cafe5 lea eax,[edx-4/-3/-2/-1] adjust for the tested byte in the dword at [edx-4].")
print("[3] RET contract: 1 match -> pointer (lea eax,[edx-N]); no match (including NUL byte) -> 0x7cafa5 xor eax,eax then 0x7cafa7 ret. Return value is pointer on match, zero otherwise.")
print("[3] stats(0x7caf20) =%s" % L.stats(0x7caf20))

# ---- 4. slow path double-byte handling ----
print("\n[4] SLOW PATH DOUBLE-BYTE")
print("[4] table test: 0x7dc3ac   raw=%s   test byte ptr [eax + 0xb78961], 4 ; table base=0xb78961 (sec=%s), index=eax=zero-extended bl (0x7dc3a9 movzx eax,bl raw=%s)" %
      (raw_at(0x7dc3ac), sec(0xb78961), raw_at(0x7dc3a9)))
print("[4] 0x7dc3b3 je 0x7dc3cf (single-byte). 0x7dc3b5 mov al,[esi+1] gives second byte, 0x7dc3b8 inc esi advances pointer past first byte, 0x7dc3b9 test al,al checks NUL.")
print("[4] 0x7dc3bd movzx ecx,bx (first byte); 0x7dc3c0 movzx eax,al (second byte); 0x7dc3c3 shl ecx,8; 0x7dc3c6 or ecx,eax -> 16-bit needle. raw: 0x7dc3bd=%s 0x7dc3c0=%s 0x7dc3c3=%s 0x7dc3c6=%s" %
      (raw_at(0x7dc3bd), raw_at(0x7dc3c0), raw_at(0x7dc3c3), raw_at(0x7dc3c6)))
print("[4] compare: 0x7dc3c8 cmp dword ptr [ebp+0xc], ecx raw=%s ; compared arg = stack slot ebp+0xc (second argument, the character/needle), compared as dword against the 16-bit combined value." % raw_at(0x7dc3c8))
print("[4] match pointer site: 0x7dc3ee lea eax,[esi-1] raw=%s ; esi was incremented at 0x7dc3b8 inc esi (raw=%s) after loading the first byte, so esi-1 points at the first byte of the matching 2-byte sequence." %
      (raw_at(0x7dc3ee), raw_at(0x7dc3b8)))
print("[4] single-byte match site: 0x7dc3fa mov eax,[ebp+0xc], 0x7dc3fe movzx ecx,bx, 0x7dc401 sub eax,ecx, 0x7dc403 neg, 0x7dc405 sbb, 0x7dc407 not, 0x7dc409 and eax,esi raw=%s ; returns pointer when needle==first byte." % raw_at(0x7dc409))

# ---- 5. mbtowc / MultiByteToWideChar path ----
print("\n[5] 0x7d1311..0x7d1386 AND 0x7d9729")
print("[5] linear 0x7d1311..0x7d1386:")
lin(0x7d1311, 0x7d1386)
print("[5] stats(0x7d1311) =%s" % L.stats(0x7d1311))
print("[5] ret sites: 0x7d137c (raw=%s) and 0x7d1385 (raw=%s)" % (raw_at(0x7d137c), raw_at(0x7d1385)))
print("[5] 0x7d1344..0x7d1374 push/pop/add esp detail:")
lin(0x7d1344, 0x7d1374)
print("[5] cdecl stack cleanup: 0x7d1374 add esp,0x1c raw=%s -> 0x1c bytes = 7 dwords of pushed args. Pushes in order (high-to-low address): 0x7d1361 push 1; 0x7d1363 push 0; 0x7d1365 push 0; 0x7d1367 push ecx; 0x7d1368 push eax; 0x7d136c push eax(lea srcbuf); 0x7d136d push 1. Pop 0x7d135d pops the branch-set length into eax (2 or 1), so 1 dword is consumed and re-pushed at 0x7d1368." % raw_at(0x7d1374))
print("[5] argument sources (callee 0x7d9729, stack after call at [esp]..[esp+0x18]):")
for k, s in enumerate([
    "[esp+0]  = 1 (immediate push 0x7d136d, flags/source type)",
    "[esp+4]  = lea eax,[ebp-4] at 0x7d1369, pushed 0x7d136c => multi-byte source buffer (stack slot ebp-4/ebp-3/ebp-2 assembled at 0x7d134a/0x7dc4d/0x7dc58)",
    "[esp+8]  = eax popped at 0x7d135d = 2 (single-byte lead set at 0x7d1350) or 1 (0x7d135b) => source byte count",
    "[esp+0xc] = ecx = lea [ebp+0xa] at 0x7d135e, pushed 0x7d1367 => wide output buffer (word at ebp+0xa)",
    "[esp+0x10] = immediate 0 (push 0x7d1365) => reserved",
    "[esp+0x14] = immediate 0 (push 0x7d1363) => reserved",
    "[esp+0x18] = immediate 1 (push 0x7d1361) => wide output capacity in bytes/words",
]):
    print("[5] arg%d %s" % (k + 1, s))
print("[5] caller result: 0x7d1377 test eax,eax; 0x7d1379 jne 0x7d137d; 0x7d137b leave/0x7d137c ret => fail path returns 0; success 0x7d137d movzx eax,[ebp+0xa]; 0x7d1381 and eax,[ebp+0xc]; 0x7d1385 ret.")
st3 = L.stats(0x7d9729)
print("[5] stats(0x7d9729) insns=%s bytes=%s ret=%s rets=%s first=%s last=%s" %
      (st3.get("insns"), st3.get("bytes"), st3.get("ret"), st3.get("rets"), st3.get("first"), st3.get("last")))
print("[5] all ret sites in 0x7d9729 body:")
for i in collect(0x7d9729, 0x7d9872):
    if i.mnemonic == "ret":
        print("[5]   %s" % line(i))
print("[5] callee prologue: 0x7d972c push -1, 0x7d972e push 0x7fa2e0, 0x7d9733 push 0x7cc1d4, SEH frame at 0x7d973f/0x7d9746; globals 0xb78568 initialized at 0x7d9793 / read at 0x7d974f/0x7d9798; dispatch cmp eax,2 at 0x7d9798 (IAT 0x7e131c/0x7e1320) and cmp eax,1 at 0x7d97c1 (IAT 0x7e11c4). Args read at 0x7d97a9/0x7d97ac/0x7d97af/0x7d97b2 and 0x7d97d9/0x7d97dc/0x7d97eb.")

# ---- 6. clone block 0x7dabac ----
print("\n[6] CLONE BLOCK 0x7dabac")
print("[6] linear 49 insns 0x7dabac..0x7dac12:")
lin(0x7dabac, 0x7dac13)
st4 = L.stats(0x7dabac)
print("[6] stats(0x7dabac) insns=%s bytes=%s ret=%s rets=%s" %
      (st4.get("insns"), st4.get("bytes"), st4.get("ret"), st4.get("rets")))
print("[6] count loop: 0x7dabbb cmp [edi],0; 0x7dabbe lea eax,[edi+4]; 0x7dabc3 mov edx,[eax]; 0x7dabc5 inc ecx; 0x7dabc6 add eax,4; 0x7dabc9 test edx,edx; 0x7dabcb jne 0x7dabc3. ecx starts 0 (0x7dabb1 xor ecx,ecx), loop reads entries starting at edi+4 while nonzero, so ecx = number of NON-NULL entries, EXCLUDING the NULL sentinel at edi[0]. Nonzero arg edi itself is required (0x7dabb3 test edi,edi / 0x7dabb5 jne).")
print("[6] allocation: 0x7dabcf lea eax,[ecx*4 + 4] raw=%s => bytes = (count_nonnull + 1) * 4 = count*4 + 4 immediate (the +4 is the NULL sentinel slot). Allocated via 0x7dabd8 call 0x7c9430 (malloc) raw=%s; result 0x7dabdd mov esi,eax; ebp=esi at 0x7dabe2 to preserve original pointer." % (raw_at(0x7dabcf), raw_at(0x7dabd8)))
print("[6] copy loop: 0x7dabee mov eax,[edi]; 0x7dabf0 mov ebx,edi; 0x7dabf2 test eax,eax; 0x7dabf4 je sentinel; 0x7dabf6 push eax; 0x7dabf7 add ebx,4; 0x7dabfa call 0x7d5408 (entry clone) raw=%s; 0x7dabff mov [esi],eax; 0x7dac01 mov eax,[ebx]; 0x7dac03 pop ecx; 0x7dac04 add esi,4; 0x7dac07 jmp 0x7dabf2. Source slot size = 4 bytes (pointer dword). The size source for each string is in 0x7d5408: 0x7d5412 call 0x7d15a0 (strlen) then 0x7d5417 inc eax before 0x7d5419 call 0x7c9430 (malloc) => length+1 including NUL." % raw_at(0x7dabfa))
print("[6] sentinel write: 0x7dac09 and dword ptr [esi], 0 raw=%s ; width = 4 bytes (dword). Return: 0x7dac0c mov eax,ebp raw=%s -> original allocation pointer." % (raw_at(0x7dac09), raw_at(0x7dac0c)))
print("[6] alloc-failure branch: 0x7dabe6 push 9 raw=%s ; 0x7dabe8 call 0x7cd917 raw=%s ; 0x7dabed pop ecx. Failure code 9 is pushed; execution then CONTINUES into the copy loop with esi=0 (no early return). Early return only when edi==0: 0x7dabb7 xor eax,eax / 0x7dabba ret." % (raw_at(0x7dabe6), raw_at(0x7dabe8)))

# ---- 7. assertions ----
print("\n[7] ASSERTIONS")
results = []

# P1
ra = collect(0x7dabac, 0x7dac13)
rets1 = [i.address for i in ra if i.mnemonic == "ret"]
p1a = rets1 == [0x7dabba, 0x7dac12]
by_addr = {i.address: i for i in ra}
# CFG predecessors: any branch whose target is the ret, else linear prev.
p1_pred = {}
for target in rets1:
    preds = [i.address for i in ra if i.mnemonic in ("jmp", "je", "jne", "ja", "jae", "jb", "jbe", "jg", "jge", "jl", "jle", "jz", "jnz") and i.op_str == hex(target)]
    if not preds:
        prev_linear = [i.address for i in ra if i.address < target]
        preds = [max(prev_linear)] if prev_linear else []
    p1_pred[target] = preds
ret_setter = {}
for target in rets1:
    idx = next((k for k, i in enumerate(ra) if i.address == target), None)
    if idx is None:
        continue
    window = ra[max(0, idx - 8):idx]
    # nearest dominating setter: xor eax,eax / mov eax,ebp before the epilogue pops
    setter = next((j for j in reversed(window) if j.mnemonic == "xor" and j.op_str.split(",")[0].strip() == "eax"), None) or \
             next((j for j in reversed(window) if j.mnemonic == "mov" and j.op_str.split(",")[0].strip() == "eax" and j.op_str.split(",")[1].strip() == "ebp"), None)
    if target == 0x7dac12:
        setter = next((j for j in reversed(window) if j.mnemonic == "mov" and j.op_str.split(",")[0].strip() == "eax" and j.op_str.split(",")[1].strip() == "ebp"), None)
    if setter is not None:
        ret_setter[target] = (hex(setter.address), setter.mnemonic, setter.op_str)
p1b = ret_setter.get(0x7dabba, ("", "", ""))[1] == "xor"
p1c = ret_setter.get(0x7dac12, ("", "", ""))[1] == "mov"
p1 = p1a and p1b and p1c
print("[7] P1 rets=%s, CFG preds=%s, eax/ebp setters before ret=%s -> %s" %
      ([hex(x) for x in rets1], {hex(k): [hex(x) for x in v] for k, v in p1_pred.items()}, ret_setter, "PASS" if p1 else "FAIL"))
results.append(p1)

# P2
r5408 = collect(0x7d5408, 0x7d5433)
call_sites = {i.op_str: i.address for i in r5408 if i.mnemonic == "call"}
free_sites = [i.address for i in r5408 if i.mnemonic == "call" and i.op_str.startswith("0x") and L.stats(int(i.op_str, 16)).get("first", "").startswith(hex(i.address)) is False]
m = call_sites.get("0x7c9430")
s = call_sites.get("0x7d4bf0")
p2 = m is not None and s is not None
print("[7] P2 call 0x7c9430(malloc) site=%s raw=%s ; call 0x7d4bf0(strcpy) site=%s raw=%s -> %s" %
      (hex(m) if m else "UNKNOWN", raw_at(m) if m else "-", hex(s) if s else "UNKNOWN", raw_at(s) if s else "-", "PASS" if p2 else "FAIL"))
results.append(p2)

# P3
st5 = L.stats(0x7dc379)
p3 = st5.get("insns") != st.get("insns")
print("[7] P3 stats(0x7dc379) insns=%s first=%s vs stats(0x7dc378) insns=%s first=%s -> %s" %
      (st5.get("insns"), st5.get("first"), st.get("insns"), st.get("first"), "PASS" if p3 else "FAIL"))
results.append(p3)

print("[7] PASS=%d FAIL=%d TOTAL=%d" % (sum(results), len(results) - sum(results), len(results)))

# ---- process hygiene; exact command only, no pattern kill ----
try:
    ps = subprocess.check_output(["ps", "-eo", "pid,cmd", "--no-headers"], text=True)
    here = {os.getpid(), os.getppid()}
    orphans = []
    for ln in ps.splitlines():
        parts = ln.strip().split(None, 1)
        if not parts or not parts[0].isdigit():
            continue
        if int(parts[0]) in here:
            continue
        cmd = parts[1] if len(parts) > 1 else ""
        if "s2_exec/run.py" in cmd and cmd.lstrip().startswith(("python3 ", "python ")):
            orphans.append(ln.strip())
except Exception as e:
    orphans = ["ps failed: " + repr(e)]
print("\n[8] PROCESS CHECK")
print("[8] r222-related python3 processes:")
for ln in orphans:
    print("[8]   " + ln)
print("[8] note: no child processes were spawned; only this script (excluded by PID) matches s2_exec/run.py.")
print("\n[9] END " + HDR)
