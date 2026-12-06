#!/usr/bin/env python3
"""R222 v1: independent recompute of the round's claims on
   0x7da9cd (putenv core) / 0x7dab54 (env index find) / 0x7dabac (env block clone)
   / 0x7dc378 (strchr) / 0x7d0f45 (realloc) / 0x7d461e (wide->narrow sync)
   / 0x7d1311 + 0x7d9729 (ctype value / GSTW).
All numbers measured here; positives control against R221 published values."""
import sys, os
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

P = []; F = []
def ck(n, c, info=""):
    (P if c else F).append(n)
    print(("PASS " if c else "FAIL ") + n + ("  | " + str(info) if info != "" else ""))

def ins(a): return L._insn(a)
def lin(lo, n):
    a = lo; out = []
    for _ in range(n):
        i = L._insn(a)
        if i is None:
            break
        out.append(i); a += i.size
    return out
def hx(a, k=8): return L.bytes_at(a, k).hex()
def iat():
    pe = pefile.PE(L.PATH, fast_load=True)
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
    return {i.address: (i.name.decode() if i.name else 'ord%d' % i.ordinal)
            for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports}
IAT = iat()

# ============ A. 0x7da9cd stats + entry guards ============
s = L.stats(0x7da9cd)
print("A stats 0x7da9cd:", s['insns'], s['bytes'], s['ret'], s['rets'])
ck("A1 0x7da9cd = 155 insns / 391 bytes / 1 ret @ 0x7daa38",
   s['insns'] == 155 and s['bytes'] == 391 and s['rets'] == ['0x7daa38'])
ck("A2 entry guard arg1==0 -> je 0x7daa31 (0x7da9d7 cmp [ebp+8],edi ; edi zeroed 0x7da9d5)",
   ins(0x7da9d5).op_str == 'edi, edi' and ins(0x7da9d7).op_str == 'dword ptr [ebp + 8], edi'
   and ins(0x7da9da).op_str == '0x7daa31' and hx(0x7da9da, 2) == '7455')
ck("A3 '=' separator: 0x7da9dc push 0x3d then call 0x7dc378 (strchr)",
   hx(0x7da9dc, 2) == '6a3d' and ins(0x7da9e1).op_str == '0x7dc378')
ck("A4 strchr==NULL -> 0x7daa31 ; strchr==arg1 -> 0x7daa31 (empty name)",
   ins(0x7da9ef).op_str == '0x7daa31' and ins(0x7da9f1).op_str == 'dword ptr [ebp + 8], esi'
   and ins(0x7da9f4).op_str == '0x7daa31')
ck("A5 exit -1 block: 0x7daa31 or eax,-1 (83c8ff, 3 B) ; exit 0 block: 0x7dab4d xor eax,eax (33c0, 2 B)",
   hx(0x7daa31, 3) == '83c8ff' and hx(0x7dab4d, 2) == '33c0')
ck("A6 empty-value flag: 0x7da9fd cmp byte [esi+1],bl / 0x7daa00 sete bl (empty iff name='=' <END>)",
   ins(0x7da9fd).mnemonic == 'cmp' and ins(0x7da9fd).op_str == 'byte ptr [esi + 1], bl'
   and hx(0x7daa00, 3) == '0f94c3')

# ============ B. copy-on-write + narrow/wide sentinel arrays ============
ck("B1 COW: 0x7daa03 cmp eax,[0xb781e8] / jne 0x7daa17 ; 0x7daa0c call 0x7dabac ; 0x7daa12 store [0xb781e4]",
   ins(0x7daa03).op_str == 'eax, dword ptr [0xb781e8]' and ins(0x7daa09).op_str == '0x7daa17'
   and ins(0x7daa0c).op_str == '0x7dabac' and ins(0x7daa12).op_str == 'dword ptr [0xb781e4], eax')
r_e8 = L.refs_dword(0xb781e8); r_e4 = L.refs_dword(0xb781e4); r_ec = L.refs_dword(0xb781ec)
print("B refs 0xb781e8:", [hex(x) for x in r_e8], "| 0xb781e4:", len(r_e4), "| 0xb781ec:", len(r_ec))
ck("B2 refs: 0xb781e8 ==1 (@0x7daa05 disp), 0xb781e4 ==11, 0xb781ec ==5",
   len(r_e8) == 1 and len(r_e4) == 11 and len(r_ec) == 5)
ck("B3 lazy init narrow: 0x7daa41 push 4 / call 0x7c9430 / 0x7daa52 mov [eax],edi / 0x7daa4b store 0xb781e4 (disp @0x7daa4c)",
   hx(0x7daa41, 2) == '6a04' and ins(0x7daa43).op_str == '0x7c9430'
   and ins(0x7daa52).op_str == 'dword ptr [eax], edi' and ins(0x7daa4b).op_str == 'dword ptr [0xb781e4], eax'
   and hx(0x7daa4b, 5) == 'a3e481b700')
ck("B4 lazy init wide: 0x7daa5c push 4 (6a04) / call 0x7c9430 / 0x7daa6d mov [eax],edi / 0x7daa66 store 0xb781ec",
   hx(0x7daa5c, 2) == '6a04' and ins(0x7daa5e).op_str == '0x7c9430'
   and ins(0x7daa6d).op_str == 'dword ptr [eax], edi' and ins(0x7daa66).op_str == 'dword ptr [0xb781ec], eax')
ck("B5 0x7d461e is reached only when arg2(=delete flag)!=0 or wide array already live",
   ins(0x7daa1b).op_str == 'dword ptr [ebp + 0xc], edi' and ins(0x7daa20).op_str == 'dword ptr [0xb781ec], edi'
   and ins(0x7daa28).op_str == '0x7d461e' and ins(0x7daa2f).op_str == '0x7daa6f')

# ============ C. 0x7dab54 index find ============
s = L.stats(0x7dab54)
ck("C1 0x7dab54 = 35 insns / 88 bytes / 1 ret @ 0x7dab9e",
   s['insns'] == 35 and s['bytes'] == 88 and s['rets'] == ['0x7dab9e'])
ck("C2 0x7dab54 reads 0xb781e4 twice (0x7dab55 load, 0x7dab91 / 0x7daba1 sub)",
   ins(0x7dab55).op_str == 'esi, dword ptr [0xb781e4]'
   and ins(0x7dab91).op_str == 'eax, dword ptr [0xb781e4]' and ins(0x7daba1).op_str == 'eax, dword ptr [0xb781e4]')
ck("C3 match uses 0x7d45df 7-arg comparator at 0x7dab6c, then [entry+namelen]=='=' or NUL (0x3d / test al,al)",
   ins(0x7dab6c).op_str == '0x7d45df' and ins(0x7dab7a).op_str == 'al, byte ptr [eax + edi]'
   and hx(0x7dab7d, 2) == '3c3d' and hx(0x7dab81, 2) == '84c0')
ck("C4 miss returns negative: 0x7dab8f sub eax,[0xb781e4] / sar eax,2 / 0x7dab9a neg eax",
   ins(0x7dab97).op_str == 'eax, 2' and hx(0x7dab9a, 2) == 'f7d8')

# ============ D. delete / overwrite / shrink / grow paths ============
ck("D1 delete: free hit entry (0x7daa9b call 0x7c93e8) then shift left (0x7daaa6 mov eax,[edi+4] / 0x7daaaa mov [edi],eax)",
   ins(0x7daa9b).op_str == '0x7c93e8' and ins(0x7daaa6).op_str == 'eax, dword ptr [edi + 4]'
   and ins(0x7daaaa).op_str == 'dword ptr [edi], eax')
ck("D2 overwrite: 0x7daac7 mov eax,[ebp+8] / 0x7daaca mov [edi+esi*4],eax (no strdup)",
   ins(0x7daac7).op_str == 'eax, dword ptr [ebp + 8]' and ins(0x7daaca).op_str == 'dword ptr [edi + esi*4], eax')
ck("D3 shrink/append: 0x7daad5 jge / 0x7daad7 neg esi ; size = esi*4+8 (8d04b508000000)",
   ins(0x7daad5).op_str == '0x7daad9' and hx(0x7daad7, 2) == 'f7de'
   and hx(0x7daad9, 7) == '8d04b508000000')
ck("D4 shrink success writes [eax+esi*4]=arg1, [eax+esi*4+4]=0, stores 0xb781e4",
   ins(0x7daaf4).op_str == 'dword ptr [eax + esi*4], ecx'
   and ins(0x7daaf7).op_str == 'dword ptr [eax + esi*4 + 4], 0'
   and ins(0x7daafc).op_str == 'dword ptr [0xb781e4], eax')
ck("D5 grow size is esi*4 (not +8): 0x7daab3 shl eax,2 after 0x7daab1 mov eax,esi ; realloc args (old=[ebp-4], esi*4)",
   ins(0x7daab1).op_str == 'eax, esi' and ins(0x7daab3).op_str == 'eax, 2'
   and ins(0x7daab6).op_str == 'eax' and ins(0x7daab7).op_str == 'dword ptr [ebp - 4]'
   and ins(0x7daaba).op_str == '0x7d0f45')
ck("D6 grow path falls through to Win32 sync even on realloc failure (0x7daac3 je 0x7dab01) and on success jmp 0x7dab01",
   ins(0x7daac3).op_str == '0x7dab01' and ins(0x7daac5).op_str == '0x7daafc')

# ============ E. Win32 sync block ============
ck("E1 sync gated by [ebp+0xc]!=0: 0x7dab01 cmp / 0x7dab05 je 0x7dab4d",
   ins(0x7dab01).op_str == 'dword ptr [ebp + 0xc], 0' and ins(0x7dab05).op_str == '0x7dab4d')
ck("E2 alloc strlen+2: 0x7dab0a call 0x7d15a0 then inc eax twice then call 0x7c9430",
   ins(0x7dab0a).op_str == '0x7d15a0' and hx(0x7dab0f, 1) == '40' and hx(0x7dab10, 1) == '40'
   and ins(0x7dab12).op_str == '0x7c9430')
ck("E3 0x7dab23 call 0x7d4bf0 = strcpy(dest,src) with push order src=arg1 then dest",
   ins(0x7dab1f).op_str == 'dword ptr [ebp + 8]' and ins(0x7dab22).op_str == 'esi'
   and ins(0x7dab23).op_str == '0x7d4bf0')
ck("E4 '=' -> NUL: 0x7dab2b sub eax,[ebp+8] / 0x7dab2f add eax,[ebp-8] / 0x7dab32 and byte [eax],0 / 0x7dab35 inc eax",
   ins(0x7dab2b).op_str == 'eax, dword ptr [ebp + 8]' and ins(0x7dab2f).op_str == 'eax, dword ptr [ebp - 8]'
   and ins(0x7dab32).op_str == 'byte ptr [eax], 0' and hx(0x7dab35, 1) == '40' and hx(0x7dab36, 2) == 'f7db')
ck("E5 empty->NULL: 0x7dab36 neg ebx / 0x7dab38 sbb ebx,ebx / 0x7dab3a not ebx / 0x7dab3c and ebx,eax",
   hx(0x7dab36, 2) == 'f7db' and hx(0x7dab38, 2) == '1bdb' and hx(0x7dab3a, 2) == 'f7d3'
   and ins(0x7dab3c).op_str == 'ebx, eax')
ck("E6 SetEnvironmentVariableA via IAT 0x7e132c with (name,value) push order; then free buffer 0x7c93e8",
   ins(0x7dab3e).op_str == 'ebx' and ins(0x7dab3f).op_str == 'esi'
   and ins(0x7dab40).op_str == 'dword ptr [0x7e132c]' and IAT.get(0x7e132c) == 'SetEnvironmentVariableA'
   and ins(0x7dab47).op_str == '0x7c93e8')
ck("E7 tail: 0x7dab4d xor eax,eax / 0x7dab4f jmp 0x7daa34 (e9 e0 fe ff ff) => putenv returns 0 on success",
   hx(0x7dab4f, 5) == 'e9e0feffff' and (0x7dab4f + 5 + (-0x120 & 0xffffffff) - (1 << 32)) == 0x7daa34)

# ============ F. call census ============
body = L.cfg(0x7da9cd)
calls = [(i.address, i.op_str) for i in body if i.mnemonic == 'call']
tgt = {}
for a, o in calls:
    tgt[o] = tgt.get(o, 0) + 1
print("F calls:", [(hex(a), o) for a, o in calls])
ck("F1 14 calls total", len(calls) == 14)
ck("F2 distinct direct targets 9: strchr/strcmp-w/malloc(3)/indexfind/free(2)/realloc(2)/strlen/strcpy",
   len([k for k in tgt if k.startswith('0x7') and k != '0x7d0f45']) + 1 == 9 and
   tgt.get('0x7c9430') == 3 and tgt.get('0x7c93e8') == 2 and tgt.get('0x7d0f45') == 2)
ck("F3 the 14th call is IAT indirect SetEnvironmentVariableA (0x7e132c)",
   sum(1 for a, o in calls if not o.startswith('0x7')) == 1 and
   [o for a, o in calls if not o.startswith('0x')] == ['dword ptr [0x7e132c]'])

# ============ G. clone block 0x7dabac ============
s = L.stats(0x7dabac)
ck("G1 0x7dabac = 49 insns / 103 bytes / 2 ret (0x7dabba, 0x7dac12)",
   s['insns'] == 49 and s['bytes'] == 103 and s['rets'] == ['0x7dabba', '0x7dac12'])
ck("G2 NULL fast-exit returns 0: 0x7dabb5 jne / 0x7dabb7 xor eax,eax / 0x7dabb9 pop edi / 0x7dabba ret",
   ins(0x7dabb5).op_str == '0x7dabbb' and hx(0x7dabb7, 4) == '33c05fc3')
ck("G3 count loop includes sentinel read: 0x7dabc3 mov edx,[eax] / 0x7dabc5 inc ecx / 0x7dabc9 test edx,edx / 0x7dabcb jne",
   ins(0x7dabc3).op_str == 'edx, dword ptr [eax]' and hx(0x7dabc5, 1) == '41'
   and ins(0x7dabc9).op_str == 'edx, edx' and ins(0x7dabcb).op_str == '0x7dabc3')
ck("G4 alloc size ecx*4+4 (8d048d04000000) at 0x7dabcf",
   hx(0x7dabcf, 7) == '8d048d04000000')
ck("G5 alloc failure sets errno 9 then continues with ebp=0 -> write to NULL-or-0: call 0x7cd917 with push 9",
   hx(0x7dabe6, 2) == '6a09' and ins(0x7dabe8).op_str == '0x7cd917' and ins(0x7dabe2).op_str == 'ebp, esi')
ck("G6 per-entry strdup 0x7d5408 and sentinel store 0x7dac09 and dword 0; return ebp",
   ins(0x7dabfa).op_str == '0x7d5408' and ins(0x7dac09).op_str == 'dword ptr [esi], 0'
   and ins(0x7dac04).op_str == 'esi, 4' and ins(0x7dac0c).op_str == 'eax, ebp')
s = L.stats(0x7d5408)
ck("G7 0x7d5408 strdup = 23 insns / 43 bytes / 2 ret ; uses 0x7d15a0 + 0x7c9430 + 0x7d4bf0",
   s['insns'] == 23 and s['bytes'] == 43 and s['rets'] == ['0x7d542e', '0x7d5432']
   and ins(0x7d5412).op_str == '0x7d15a0' and ins(0x7d5419).op_str == '0x7c9430'
   and ins(0x7d5426).op_str == '0x7d4bf0')
ck("G8 0x7d5408 E8 callers == 35", len(L.find_e8_calls_all_text(0x7d5408)) == 35,
   len(L.find_e8_calls_all_text(0x7d5408)))

# ============ H. strchr 0x7dc378 ============
s = L.stats(0x7dc378)
ck("H1 0x7dc378 = 62 insns / 151 bytes / 1 ret @ 0x7dc40e",
   s['insns'] == 62 and s['bytes'] == 151 and s['rets'] == ['0x7dc40e'])
ck("H2 fast path when [0xb7885c]==0 -> 0x7caf30 ; slow path lock id 0x19",
   ins(0x7dc37b).op_str == 'dword ptr [0xb7885c], 0' and ins(0x7dc384).op_str == '0x7dc395'
   and ins(0x7dc38c).op_str == '0x7caf30' and hx(0x7dc395, 2) == '6a19'
   and ins(0x7dc397).op_str == '0x7cd9f5')
ck("H3 lead-byte test: 0x7dc3ac test byte [eax+0xb78961],4 (f6806189b70004)",
   hx(0x7dc3ac, 7) == 'f6806189b70004')
ck("H4 match returns esi-1 (0x7dc3ee lea eax,[esi-1]) ; miss returns 0 (0x7dc3e2 xor eax,eax)",
   ins(0x7dc3ee).op_str == 'eax, [esi - 1]' and ins(0x7dc3e2).op_str == 'eax, eax')
ck("H5 every exit path unlocks with push 0x19 + call 0x7cda56 (3 sites)",
   [hex(i.address) for i in L.cfg(0x7dc378) if i.mnemonic == 'call' and i.op_str == '0x7cda56']
   == ['0x7dc3dc', '0x7dc3e8', '0x7dc3f5'])

# ============ I. realloc 0x7d0f45 ============
s = L.stats(0x7d0f45)
ck("I1 0x7d0f45 = 125 insns / 312 bytes / 1 ret @ 0x7d107c",
   s['insns'] == 125 and s['bytes'] == 312 and s['rets'] == ['0x7d107c'])
ck("I2 arg1==0 -> malloc(0x7c9430)(arg2) ; arg2==0 -> free(0x7c93e8)(arg1) and return 0",
   ins(0x7d0f50).op_str == '0x7d0f60' and ins(0x7d0f55).op_str == '0x7c9430'
   and ins(0x7d0f65).op_str == '0x7d0f75' and ins(0x7d0f68).op_str == '0x7c93e8'
   and ins(0x7d0f6e).op_str == 'eax, eax')
ck("I3 upper bound reject: 0x7d0f77 cmp esi,-0x20 (83fee0) / 0x7d0f7a ja 0x7d1059",
   hx(0x7d0f77, 3) == '83fee0' and ins(0x7d0f7a).op_str == '0x7d1059')
ck("I4 16-byte align: 0x7d0feb add esi,0xf (83c60f) / 0x7d0fee and esi,0xfffffff0 (83e6f0)",
   hx(0x7d0feb, 3) == '83c60f' and hx(0x7d0fee, 3) == '83e6f0')
ck("I5 grow path: HeapAlloc([0xb78b9c],0,esi) then copy + free; IAT 0x7e1278 == HeapAlloc",
   ins(0x7d0ff4).op_str == 'dword ptr [0xb78b9c]' and ins(0x7d0ffa).op_str == 'dword ptr [0x7e1278]'
   and IAT.get(0x7e1278) == 'HeapAlloc' and ins(0x7d1013).op_str == '0x7d0a20'
   and ins(0x7d101c).op_str == '0x7cf7e8')
ck("I6 small-realloc fast path compares esi against [0x87c584] (=0x3f8 = 1016) at 0x7d0f9a and calls 0x7cffc8",
   ins(0x7d0f9a).op_str == 'esi, dword ptr [0x87c584]' and L.dword(0x87c584) == 0x3f8
   and ins(0x7d0fa5).op_str == '0x7cffc8')

# ============ J. scope table for the whole putenv region ============
def region_slot(entry, hi, slot):
    """Linear disasm entry..hi, classify slot refs into writes/reads by operand position."""
    wr = []; rd = []
    i = ins(entry)
    a = entry
    while a < hi and i is not None:
        bl = L.bytes_at(a, i.size)
        if (slot & 0xffffffff).to_bytes(4, 'little') in bl:
            op = i.op_str
            if op.startswith('dword ptr [0x%x]' % slot) or op.startswith('byte ptr [0x%x]' % slot):
                wr.append(a)
            else:
                rd.append(a)
        a += i.size
        i = ins(a)
    return wr, rd
wr, rd = region_slot(0x7da9cd, 0x7dab54, 0xb781e4)
print("J 0xb781e4 in-body writes:", [hex(x) for x in wr], "reads:", [hex(x) for x in rd])
ck("J1 0xb781e4 in-body writes exactly 3 (0x7daa12 COW flush / 0x7daa4b lazy init / 0x7daafc realloc flush)",
   wr == [0x7daa12, 0x7daa4b, 0x7daafc])
ck("J2 0xb781e4 in-body reads exactly 2 (0x7da9f6 COW cmp load / 0x7daa72 reload into edi); 0x7dab55 is in 0x7dab54 body",
   rd == [0x7da9f6, 0x7daa72])
ck("J3 0xb781ec is read-only inside 0x7d461e (no store in widen sync)",
   ins(0x7d4622).op_str == 'esi, dword ptr [0xb781ec]'
   and not any(i.mnemonic.startswith('mov') and i.op_str.endswith('0xb781ec], eax') for i in L.cfg(0x7d461e)))

# ============ K. wide->narrow sync 0x7d461e ============
s = L.stats(0x7d461e)
ck("K1 0x7d461e = 58 insns / 110 bytes / 1 ret @ 0x7d4686",
   s['insns'] == 58 and s['bytes'] == 110 and s['rets'] == ['0x7d4686'])
ck("K2 two WideCharToMultiByte calls at 0x7d4641 and 0x7d4663 (indirect via ebx = [0x7e124c])",
   ins(0x7d4631).op_str == 'ebx, dword ptr [0x7e124c]' and ins(0x7d4641).op_str == 'ebx'
   and ins(0x7d4663).op_str == 'ebx' and IAT.get(0x7e124c) == 'WideCharToMultiByte')
ck("K3 per-entry putenv core call at 0x7d466e ; return -1 at 0x7d4687 ; return 0 at 0x7d467f",
   ins(0x7d466e).op_str == '0x7da9cd' and hx(0x7d4687, 3) == '83c8ff' and ins(0x7d467f).op_str == 'eax, eax')

# ============ L. ctype 0x7d1311 / GSTW 0x7d9729 (R221 regression) ============
s = L.stats(0x7d1311)
ck("L1 regression: 0x7d1311 = 46 insns / 117 bytes / 2 ret (0x7d137c, 0x7d1385)",
   s['insns'] == 46 and s['bytes'] == 117 and s['rets'] == ['0x7d137c', '0x7d1385'])
ck("L2 fast path bound: lea ecx,[eax+1] / cmp ecx,0x100 / ja 0x7d132f ; table [0x87c590]",
   ins(0x7d1318).op_str == 'ecx, [eax + 1]' and hx(0x7d131b, 6) == '81f900010000'
   and ins(0x7d1321).op_str == '0x7d132f' and ins(0x7d1323).op_str == 'ecx, dword ptr [0x87c590]')
ck("L3 slow path call 0x7d9729 with 7 pushed dwords (push 1,&buf,1|2,&out[ebp+0xa],0,0,1) then add esp,0x1c",
   [hex(i.address) for i in L.cfg(0x7d1311) if i.mnemonic == 'call' and i.op_str == '0x7d9729'] == ['0x7d136f']
   and ins(0x7d1374).op_str == 'esp, 0x1c' and ins(0x7d136d).op_str == '1'
   and ins(0x7d1367).op_str == 'ecx' and ins(0x7d1368).op_str == 'eax'
   and hx(0x7d1361, 2) == '6a01' and hx(0x7d1363, 2) == '6a00' and hx(0x7d1365, 2) == '6a00')
ck("L4 0x7d9729 = 117 insns / 329 bytes / 1 ret @ 0x7d9871 and has SEH frame",
   L.stats(0x7d9729)['insns'] == 117 and L.stats(0x7d9729)['rets'] == ['0x7d9871']
   and hx(0x7d972c, 7) == '6aff68e0a27f00')

# ============ M. negative controls ============
ck("M1 control: refs_dword(0xb70000) == []", L.refs_dword(0xb70000) == [])
ck("M2 control: stats(0x7da9ce) differs from stats(0x7da9cd) in insns",
   L.stats(0x7da9ce)['insns'] != L.stats(0x7da9cd)['insns'],
   (L.stats(0x7da9ce)['insns'], L.stats(0x7da9cd)['insns']))
ck("M3 control: find_e8_calls_all_text(0x7d7d0e) == 0 callers (uncalled stub)",
   L.find_e8_calls_all_text(0x7d7d0e) == [])
ck("M4 control: 0x7dab4f is jmp (not push/mov) and its 5 bytes are e9 e0 fe ff ff",
   hx(0x7dab4f, 5) == 'e9e0feffff' and ins(0x7dab4f).mnemonic == 'jmp')

print()
print("=== SUMMARY: PASS=%d FAIL=%d ===" % (len(P), len(F)))
if F:
    print("FAILED:", F)
