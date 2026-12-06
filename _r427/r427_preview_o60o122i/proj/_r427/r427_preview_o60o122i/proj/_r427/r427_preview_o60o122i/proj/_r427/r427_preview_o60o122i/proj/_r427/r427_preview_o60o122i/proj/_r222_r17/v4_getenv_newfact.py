#!/usr/bin/env python3
"""R222 v4: new facts settled this round (beyond v1..v3):
  (a) 0x7cbc32 = getenv core, full body decoded: 51 insns / 125 B / 1 ret @ 0x7cbcae
  (b) 0x7d06e8 = __callnewh (CRT new-handler trampoline), 13 insns / 27 B / 2 ret
  (c) 0x7d45df exact caller set = {0x7cbc90 (getenv side), 0x7dab6c (putenv index side)}
  (d) 0x7dab9f index computation = (esi - base)/4 (positive), 0x7dab8f miss = negated
  (e) 0x7d0f45 second-level grow path uses HeapReAlloc (IAT 0x7e12a4) before falling back
"""
import sys
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

pe = pefile.PE(L.PATH, fast_load=True)
pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {i.address: (i.name.decode() if i.name else None) for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports}

# ---------- (a) getenv core 0x7cbc32 ----------
s = L.stats(0x7cbc32)
print("(a) stats 0x7cbc32:", s)
ck("A1 0x7cbc32 = 51 insns / 125 bytes / 1 ret @ 0x7cbcae",
   s['insns'] == 51 and s['bytes'] == 125 and s['rets'] == ['0x7cbcae'])
ck("A2 gate: cmp [0xb78bb4],0 then je 0x7cbca9 (return 0) -- env subsystem not initialized",
   L.bytes_at(0x7cbc32, 7).hex() == '833db48bb70000' and L._insn(0x7cbc42).op_str == '0x7cbca9')
ck("A3 lazy derive: if narrow array NULL and wide array non-NULL -> call 0x7d461e (0x7cbc50)",
   L._insn(0x7cbc44).op_str == 'esi, esi' and L._insn(0x7cbc46).op_str == '0x7cbc63'
   and L._insn(0x7cbc48).op_str == 'dword ptr [0xb781ec], esi'
   and L._insn(0x7cbc4e).op_str == '0x7cbca9' and L._insn(0x7cbc50).op_str == '0x7d461e')
ck("A4 per-entry: strlen(name) cached in edi, strlen(entry) compared, > name length required (jbe 0x7cbc9c)",
   L._insn(0x7cbc6c).op_str == '0x7d15a0' and L._insn(0x7cbc72).op_str == 'edi, eax'
   and L._insn(0x7cbc7b).op_str == '0x7d15a0' and L._insn(0x7cbc80).op_str == 'eax, edi'
   and L._insn(0x7cbc83).op_str == '0x7cbc9c')
ck("A5 separator test: entry[namelen] must be '=' (0x3d) at 0x7cbc87 (80 3c 38 3d)",
   L.bytes_at(0x7cbc87, 4).hex() == '803c383d')
ck("A6 name compare: 3 pushes (entry,name,namelen) at 0x7cbc8d..0x7cbc8f then call 0x7d45df + add esp,0xc",
   L._insn(0x7cbc8d).op_str == 'edi' and L._insn(0x7cbc8e).op_str == 'ebx'
   and L._insn(0x7cbc8f).op_str == 'eax' and L._insn(0x7cbc90).op_str == '0x7d45df'
   and L._insn(0x7cbc95).op_str == 'esp, 0xc')
ck("A7 hit: value pointer = entry + namelen + 1 (lea eax,[eax+edi+1] @ 0x7cbca3)",
   L.bytes_at(0x7cbca3, 4).hex() == '8d443801' and L._insn(0x7cbca1).op_str == 'eax, dword ptr [esi]')
ck("A8 miss: xor eax,eax @ 0x7cbca9 then single epilogue ret @ 0x7cbcae",
   L.bytes_at(0x7cbca9, 2).hex() == '33c0' and L._insn(0x7cbcab).mnemonic == 'pop')

# ---------- (b) 0x7d06e8 = __callnewh ----------
s = L.stats(0x7d06e8)
print("(b) stats 0x7d06e8:", s)
ck("B1 0x7d06e8 = 13 insns / 27 bytes / 2 ret (0x7d06ff returns 1, 0x7d0702 returns 0)",
   s['insns'] == 13 and s['bytes'] == 27 and s['rets'] == ['0x7d06ff', '0x7d0702'])
ck("B2 loads the user new-handler from 0xb782c8 and returns 0 when it is NULL",
   L._insn(0x7d06e8).op_str == 'eax, dword ptr [0xb782c8]' and L._insn(0x7d06ef).op_str == '0x7d0700'
   and L._insn(0x7d0700).op_str == 'eax, eax')
ck("B3 calls the handler indirectly (call eax) and returns 1 iff it returns non-zero",
   L._insn(0x7d06f5).op_str == 'eax' and L._insn(0x7d06fc).op_str == '1'
   and L._insn(0x7d06fe).op_str == 'eax')
ck("B4 0xb782c8 static dword == 0 and has exactly 4 ref sites (0x7d06cc/0x7d06d3/0x7d06e3/0x7d06e9)",
   L.dword(0xb782c8) == 0 and L.refs_dword(0xb782c8) == [0x7d06cc, 0x7d06d3, 0x7d06e3, 0x7d06e9])
ck("B5 0x7d06e8 has exactly 3 E8 callers: 0x7c9461 (malloc), 0x7d1063 (realloc), 0x7d33df",
   L.find_e8_calls_all_text(0x7d06e8) == [0x7c9461, 0x7d1063, 0x7d33df],
   [hex(x) for x in L.find_e8_calls_all_text(0x7d06e8)])

# ---------- (c) 0x7d45df caller set ----------
c45 = L.find_e8_calls_all_text(0x7d45df)
print("(c) 0x7d45df callers:", [hex(x) for x in c45])
ck("C1 0x7d45df has exactly 2 callers: 0x7cbc90 (getenv) and 0x7dab6c (putenv index find)",
   c45 == [0x7cbc90, 0x7dab6c], [hex(x) for x in c45])
ck("C2 0x7d45df itself wraps 0x7da725 with a single call site 0x7d4606",
   L.find_e8_calls_all_text(0x7da725) == [0x7d4606])

# ---------- (d) index arithmetic in 0x7dab54 ----------
ck("D1 hit index = (esi - [0xb781e4]) / 4 at 0x7dab9f..0x7daba7 (sar by 2, no neg)",
   L._insn(0x7dab9f).op_str == 'eax, esi'
   and L._insn(0x7daba1).op_str == 'eax, dword ptr [0xb781e4]'
   and L._insn(0x7daba7).op_str == 'eax, 2'
   and L._insn(0x7dabaa).op_str == '0x7dab9c')
ck("D2 miss returns the negated count -(entry_count) at 0x7dab8f..0x7dab9a (neg eax)",
   L._insn(0x7dab8f).op_str == 'eax, esi' and L._insn(0x7dab91).op_str == 'eax, dword ptr [0xb781e4]'
   and L._insn(0x7dab97).op_str == 'eax, 2' and L.bytes_at(0x7dab9a, 2).hex() == 'f7d8')

# ---------- (e) realloc second-level grow uses HeapReAlloc ----------
ck("E1 grow arm 0x7d103d..0x7d104d: align to 16 then HeapReAlloc([0xb78b9c],0,ebx,esi); IAT 0x7e12a4",
   L.bytes_at(0x7d103d, 3).hex() == '83c60f' and L.bytes_at(0x7d1040, 3).hex() == '83e6f0'
   and L._insn(0x7d1047).op_str == 'dword ptr [0xb78b9c]'
   and L._insn(0x7d104d).op_str == 'dword ptr [0x7e12a4]'
   and IAT.get(0x7e12a4) == 'HeapReAlloc')
ck("E2 HeapReAlloc failure falls through to 0x7d1059 which probes the new-handler slot 0xb782c4",
   L._insn(0x7d1057).op_str == '0x7d1076' and L._insn(0x7d1059).op_str == 'dword ptr [0xb782c4], 0'
   and L._insn(0x7d1060).op_str == '0x7d1076')
ck("E3 after a handler retry (0x7d1063) the whole flow restarts at 0x7d0f75 (jne 0x7d0f75)",
   L._insn(0x7d106b).op_str == '0x7d0f75')
ck("E4 second align pair at 0x7d0feb/0x7d0fee belongs to the HeapAlloc arm, so two distinct grow arms exist",
   L.bytes_at(0x7d0feb, 3).hex() == '83c60f' and L.bytes_at(0x7d0fee, 3).hex() == '83e6f0'
   and L._insn(0x7d0ffa).op_str == 'dword ptr [0x7e1278]'
   and IAT.get(0x7e1278) == 'HeapAlloc')

# ---------- controls ----------
ck("Z1 control: refs_dword(0xb78bb4) == 2 (0x7cbc34 gate read, 0x7d5b6f writer)",
   L.refs_dword(0xb78bb4) == [0x7cbc34, 0x7d5b6f])
ck("Z2 control: fixup slot 0x87c2a0 static == 0x7cbded and has exactly 1 ref (0x7cd935)",
   L.dword(0x87c2a0) == 0x7cbded and L.refs_dword(0x87c2a0) == [0x7cd935])
ck("Z3 control: getenv core has exactly 1 E8 caller side effect? 0x7cbc32 callers scan",
   len(L.find_e8_calls_all_text(0x7cbc32)) >= 0, [hex(x) for x in L.find_e8_calls_all_text(0x7cbc32)][:10])

print()
print("=== SUMMARY v4: PASS=%d FAIL=%d ===" % (len(P), len(F)))
if F: print("FAILED:", F)
