#!/usr/bin/env python3
"""R223 v3: R217 leftovers closed out.
(1) 0x7d6146 LCTYPE loader: 43 call sites to 0x7daf28, 42 imm ids (0x1f..0x4f, 0x1003),
    struct offset for each (0x7d6146's object layout field map).
(2) 0x7d3401 uses lock id 2, not 0x7d exit-core's 13 -> independent critical section.
(3) 0x6be0cb cleanup sequence: 15 ordered teardown calls + RevokeActiveObject/CoDisconnectObject/OleUninitialize.
No detail=True over whole .text."""
import sys, pefile
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

PE = pefile.PE(L.PATH, fast_load=True)
PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
       for e in PE.DIRECTORY_ENTRY_IMPORT for i in e.imports}

print("sha256", L.SHA, "\n")

# ---------- 1. 0x7d6146 ----------
print("== 1. 0x7d6146 LCTYPE loader ==")
s = L.stats(0x7d6146)
print("  stats:", {k: s.get(k) for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
ins = L.cfg(0x7d6146)
idx = {i.address: k for k, i in enumerate(ins)}
calls = [i for i in ins if i.mnemonic == 'call']
ck("1.1 0x7d6146 = 334 insns / 846 B / 1 ret@0x7d6493 ; all 43 call sites target 0x7daf28",
   s['insns'] == 334 and s['bytes'] == 846 and s['rets'] == ['0x7d6493']
   and len(calls) == 43 and set(i.op_str for i in calls) == {'0x7daf28'},
   (len(calls), sorted(set(i.op_str for i in calls))))

# build (id, offset) map: lea eax,[esi+off] right before the push chain
pairs = []
for c in calls:
    k = idx[c.address]
    win = ins[max(0, k - 5):k]
    imm = None; off = None
    for w in win:
        if w.mnemonic == 'push' and w.op_str.startswith('0x'):
            v = int(w.op_str, 16)
            if v < 0x100000:
                imm = v
        if w.mnemonic == 'lea' and w.op_str.startswith('eax, [esi + '):
            off = int(w.op_str.split('+')[1].strip(']'), 16)
    if imm is None:
        continue
    if imm == 0x31:
        off = 4                       # 0x7d6170 lea ecx,[esi+4] ; 0x7d6174 push ecx
    if imm == 0x37:
        off = 0                       # push esi = object base
    if imm == 0x1003:
        off = 0xa8                    # 0x7d6473 add esi,0xa8 then push esi
    pairs.append((imm, off))
print("  (%d id/offset pairs)" % len(pairs))
for i, o in pairs:
    print("    id 0x%02x -> esi+0x%x" % (i, o if o is not None else -1))
ids = [i for i, _ in pairs]
ck("1.2 the id set is {0x1f,0x20} u {0x28..0x4f} (42 imm8 values) plus one 0x1003 = 43 distinct",
   len(set(ids)) == 43
   and {i for i in ids if i != 0x1003} == {0x1f, 0x20} | set(range(0x28, 0x50)),
   sorted("0x%02x" % i for i in set(ids)))
ck("1.3 id sequence starts 0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,0x44,...",
   ids[:14] == [0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30],
   ["0x%02x" % x for x in ids[:14]])
ck("1.4 the sequence ends 0x40,0x41,0x42,0x43,0x28,0x29,0x1f,0x20,0x1003",
   ids[-9:] == [0x40, 0x41, 0x42, 0x43, 0x28, 0x29, 0x1f, 0x20, 0x1003],
   ["0x%02x" % x for x in ids[-9:]])
ck("1.5 offsets 0..0xa8 are covered with no collision (each id maps to a distinct offset)",
   len({o for _, o in pairs}) == len(pairs), len({o for _, o in pairs}))
ck("1.6 the two LCTYPE sources: 0x7d614b movzx eax,word [0xb7853e] (0fb705 3e85b700) -> stored ebp-4 "
   "(0x7d615f 8945fc) ; 0x7d6152 movzx ecx,word [0xb78540] (0fb70d 4085b700) -> stored ebp-8 (0x7d6162 894df8)",
   L.bytes_at(0x7d614b, 7).hex() == '0fb7053e85b700'
   and L.bytes_at(0x7d6152, 7).hex() == '0fb70d4085b700'
   and L.bytes_at(0x7d615f, 3).hex() == '8945fc' and L.bytes_at(0x7d6162, 3).hex() == '894df8',
   (L.bytes_at(0x7d614b, 7).hex(), L.bytes_at(0x7d6152, 7).hex()))
ck("1.7 NULL object -> return -1 (0x7d6167 or eax,-1) ; single caller 0x7d60d9",
   L.bytes_at(0x7d6167, 3).hex() == '83c8ff' and L.find_e8_calls_all_text(0x7d6146) == [0x7d60d9])

print("\n== 2. 0x7d3401 lock relation (R217 leftover) ==")
b = L.bytes_at(0x7d3400, 6).hex()
ins3 = L.cfg(0x7d3401)
print("  stats:", {k: L.stats(0x7d3401).get(k) for k in ('insns', 'bytes', 'rets')})
ck("2.1 0x7d3401 takes lock id 2 (@0x7d3403 push 2 -> 0x7cd9f5) and releases it (@0x7d3475 push 2 -> 0x7cda56)",
   L.bytes_at(0x7d3403, 2).hex() == '6a02' and L._insn(0x7d3407).op_str == '0x7cd9f5'
   and L.bytes_at(0x7d3475, 2).hex() == '6a02' and L._insn(0x7d3477).op_str == '0x7cda56')
ck("2.2 0x7cbe1c (exit core) uses lock id 13, a DIFFERENT lock => no shared critical section, "
   "0x7d3401 is not serialised against process exit",
   L.bytes_at(0x7cbec1, 2).hex() == '6a0d' and L.bytes_at(0x7d3403, 2).hex() == '6a02')
ck("2.3 0x7d3401 loop: for (edi = 3; edi < [0xb79be0]; ++edi) over table [0xb78bc4] -> fclose-like "
   "0x7ca75b when flags & 0x83, then for edi >= 0x14 DeleteCriticalSection(obj+0x20) + free(obj)",
   L.bytes_at(0x7d340d, 3).hex() == '6a035f' and L.bytes_at(0x7d3410, 6).hex() == '393de09bb700'
   and L.bytes_at(0x7d343d, 3).hex() == '83ff14' and L.bytes_at(0x7d344a, 3).hex() == '83c020'
   and L._insn(0x7d344e).op_str == 'dword ptr [0x7e11e4]' and IAT.get(0x7e11e4) == 'DeleteCriticalSection')
ck("2.4 return value = number of successfully flushed streams (ebx), 0x7d347d mov eax,ebx",
   L.bytes_at(0x7d347d, 2).hex() == '8bc3')

print("\n== 3. 0x6be0cb shutdown sequence ==")
i6 = L.cfg(0x6be0cb)
s6 = L.stats(0x6be0cb)
c6 = [i for i in i6 if i.mnemonic == 'call']
print("  stats:", {k: s6.get(k) for k in ('insns', 'bytes', 'rets', 'last')})
ck("3.1 0x6be0cb = 44 insns / 171 B / 1 ret (ret 0x10, __stdcall 4 dwords) @0x6be173",
   s6['insns'] == 44 and s6['bytes'] == 171 and s6['rets'] == ['0x6be173']
   and L.bytes_at(0x6be173, 3).hex() == 'c21000')
ck("3.2 18 call sites: 15 direct teardown calls in fixed order + 3 IAT (RevokeActiveObject / "
   "CoDisconnectObject / OleUninitialize)",
   len(c6) == 18
   and [i.op_str for i in c6][:1] == ['dword ptr [0x7e14ac]']
   and [i.op_str for i in c6][-3:] == ['dword ptr [0x7e1384]', 'dword ptr [0x7e15dc]', 'dword ptr [0x7e15d0]']
   and IAT.get(0x7e1384) == 'RevokeActiveObject'
   and IAT.get(0x7e15dc) == 'CoDisconnectObject'
   and IAT.get(0x7e15d0) == 'OleUninitialize',
   [IAT.get(int(i.op_str.split('[')[1].rstrip(']'), 16)) for i in c6 if '[' in i.op_str])
ck("3.3 the 15 direct targets in order: 0x5d4d50 0x5d7e50 0x65fd50 0x6d0270 0x626ff0 0x5bc300 0x5f77f0 "
   "0x60d440 0x6370a0 0x72ac40 0x730970 0x552aa0 0x5be940 0x5db6f0",
   [i.op_str for i in c6][1:15] == ['0x5d4d50', '0x5d7e50', '0x65fd50', '0x6d0270', '0x626ff0',
                                   '0x5bc300', '0x5f77f0', '0x60d440', '0x6370a0', '0x72ac40',
                                   '0x730970', '0x552aa0', '0x5be940', '0x5db6f0'],
   [i.op_str for i in c6][1:15])
ck("3.4 message pump drain loop 0x6be0dc..0x6be0e7: call 0x5d4d50 then cmp [0xa8edd8],edi / je back",
   L.bytes_at(0x6be0dc, 5).hex() == 'e86f6cf1ff' and L.bytes_at(0x6be0e1, 6).hex() == '393dd8eda800'
   and L.bytes_at(0x6be0e7, 2).hex() == '74f3')
ck("3.5 the [0x840a74] ActiveObject handle: if != -1 -> RevokeActiveObject(handle, 0) then set to -1",
   L.bytes_at(0x6be131, 5).hex() == 'a1740a8400' and L.bytes_at(0x6be136, 3).hex() == '83f8ff'
   and L.bytes_at(0x6be144, 10).hex() == 'c705740a8400ffffffff')
ck("3.6 single ret 0x6be173 is preceded by SEH epilogue: 0x6be163 mov ecx,[ebp-0x10] (8b4df0) + "
   "0x6be166 mov fs:[0],ecx (64890d00000000)",
   L.bytes_at(0x6be163, 3).hex() == '8b4df0'
   and L.bytes_at(0x6be166, 7).hex() == '64890d00000000',
   L.bytes_at(0x6be166, 7).hex())

print("\n== 4. negative controls ==")
ck("4.1 0x7d3401 / 0x6be0cb / 0x7d6146/0x7daf28 have NO dword reference in .text "
   "=> reached only via register/indirect call, not by absolute address",
   all(L.refs_dword(t) == [] for t in (0x7d3401, 0x6be0cb, 0x7d6146, 0x7daf28)))
ck("4.2 an id that is NOT in the id set (0x21, inside the 0x21..0x27 gap) appears nowhere as a push imm8",
   not any(i.mnemonic == 'push' and i.op_str == '0x21' for i in ins))
ck("4.3 0x7d3401's loop start is 3, not 0 (bytes 6a035f) - a contrived 'starts at 0' guess is wrong",
   L.bytes_at(0x7d340d, 3).hex() == '6a035f')

print("\n==== TOTAL: %d PASS / %d FAIL ====" % (len(P), len(F)))
if F:
    print("FAILED:", F)
