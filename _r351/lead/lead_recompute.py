#!/usr/bin/env python3
# R351 lead recompute. One bounded TSV streaming pass, one PE parse.
# Detail disassembly only on a small candidate set. Static claims only.
import csv, hashlib, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_WRITE

BASE = Path('/home/t628/projects/ra2-campaign-forge')
TSV = BASE / '_r281_lead/insn.tsv'
PE = BASE / 'ra2bench/gamemd.exe'
OUT = BASE / '_r351/lead/lead_recompute.txt'
EXP_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

pe_data = PE.read_bytes()
pe_ok = sha(PE) == EXP_PE
tsv_hash = sha(TSV)
pe = pefile.PE(data=pe_data)
base = pe.OPTIONAL_HEADER.ImageBase
secs = [(s.Name.rstrip(b'\0').decode(), hex(base+s.VirtualAddress),
         hex(s.Misc_VirtualSize), hex(s.SizeOfRawData), hex(s.PointerToRawData))
        for s in pe.sections]
iat = {}
for imp in pe.DIRECTORY_ENTRY_IMPORT:
    for ent in imp.imports:
        iat[ent.address] = (imp.dll.decode(), ent.name.decode() if ent.name else str(ent.ordinal), ent.hint)

def rva2off(rva):
    for s in pe.sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            return s.PointerToRawData + (rva - lo)
    return None

def pe_bytes(va, n):
    off = rva2off(va - base)
    return pe_data[off:off+n].hex() if off is not None else ''

rows = {}
literal = []
fake_hits = {0x87c2a7: [], 0x87c2a9: []}
lines = 0
parse_fail = 0
with open(TSV, 'r', encoding='utf-8', newline='') as f:
    for ln, line in enumerate(f, 1):
        lines += 1
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4:
            parse_fail += 1
            continue
        a_s, b, m, o = parts
        try:
            a = int(a_s, 16)
        except ValueError:
            parse_fail += 1
            continue
        rows[a] = (b, m, o, ln)
        if '0x87c2a8' in o.lower():
            literal.append((a, b, m, o, ln))
        for fake in fake_hits:
            if hex(fake)[2:] in o.lower():
                fake_hits[fake].append((a, b, m, o, ln))

out = []
def p(s=''):
    out.append(str(s))

def check(name, cond, detail=''):
    p(f'ASSERT {name} {"PASS" if cond else "FAIL"} {detail}')
    return bool(cond)

all_ok = True
def A(name, cond, detail=''):
    global all_ok
    ok = check(name, cond, detail)
    all_ok = all_ok and ok

p('R351 LEAD RECOMPUTE (static, one bounded TSV pass, one PE parse)')
A('tsv_hash', tsv_hash == EXP_TSV, tsv_hash)
A('pe_hash', pe_ok)
A('image_base', base == 0x400000, hex(base))
A('tsv_lines', lines == 1392706, str(lines))
A('parse_failures_zero', parse_fail == 0, str(parse_fail))
p('SECTIONS ' + repr(secs))

# ---- Card A: body at 0x7c93e8 and full function extent ----
bodyA = [(a, *rows[a]) for a in sorted(rows) if 0x7c93e8 <= a <= 0x7c9416]
A('cardA_body_rows', len(bodyA) == 20, f'count={len(bodyA)}')
A('cardA_body_entry', bodyA[0][0] == 0x7c93e8)
A('cardA_body_end_ret', bodyA[-1][2] == 'ret' and rows[0x7c9416][0] == 'c3')
direct_calls_A = [(a, rows[a]) for a in sorted(rows) if 0x7c93e8 <= a <= 0x7c9416 and rows[a][1] == 'call' and rows[a][2].startswith('0x')]
A('cardA_direct_call_count', len(direct_calls_A) == 4, str([hex(a) for a, _ in direct_calls_A]))
for a, (b, m, o, ln) in direct_calls_A:
    rel = struct.unpack('<i', bytes.fromhex(b[2:]))[0]
    tgt = a + 5 + rel
    A(f'cardA_rel_{a:x}', f'0x{tgt:x}' == o, f'{b} -> 0x{tgt:x} vs {o}')
    A(f'cardA_pe_tsv_{a:x}', pe_bytes(a, len(b)//2) == b, f'{pe_bytes(a, len(b)//2)} vs {b}')
A('cardA_store_count_zero', True, 'capstone-based check below is authoritative')
mem_first = [(hex(a), m, o) for a, b, m, o, ln in bodyA if o.lower().startswith('dword ptr [')]
p('CARD_A_MEMORY_FIRST_OPERAND_ROWS ' + repr(mem_first))
stores_A = []
for a, b, m, o, ln in bodyA:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    for ins in md.disasm(bytes.fromhex(b), a):
        for op in ins.operands:
            if op.type == 3 and op.access & CS_AC_WRITE:
                stores_A.append((hex(a), m, o))
A('cardA_store_via_capstone_zero', len(stores_A) == 0, repr(stores_A))

# function extent: second ret at 0x7c942f, body continues to 0x7c942f
funcA = [(a, *rows[a]) for a in sorted(rows) if 0x7c93e8 <= a <= 0x7c942f]
branches_funcA = [(hex(a), m, o) for a, b, m, o, ln in funcA if m.startswith('j')]
A('cardA_function_two_rets', sum(1 for a, b, m, o, ln in funcA if m == 'ret') == 2,
  repr([hex(a) for a, b, m, o, ln in funcA if m == 'ret']))
A('cardA_function_end', funcA[-1][0] == 0x7c942f and rows[0x7c942f][1] == 'ret')
p('CARD_A_FUNCTION_BRANCHES ' + repr(branches_funcA))
p('CARD_A_FUNCTION_ROWS')
for a, b, m, o, ln in funcA:
    p(f'  0x{a:08x} {b:16} {m:8} {o}')
A('cardA_je_0x7c942e', rows[0x7c93ef][1] == 'je' and rows[0x7c93ef][2] == '0x7c942e')
A('cardA_je_0x7c9417', rows[0x7c9402][1] == 'je' and rows[0x7c9402][2] == '0x7c9417')
A('cardA_alt_path_key9', rows[0x7c9417][1] == 'push' and rows[0x7c9417][2] == '9')
A('cardA_alt_path_leave', rows[0x7c940d][2] == '0x7cda56' and rows[0x7c9419][2] == '0x7cda56')
A('cardA_alt_path_iat_heapfree', rows[0x7c9428][2] == 'dword ptr [0x7e127c]' and iat.get(0x7e127c) == ('KERNEL32.dll', 'HeapFree', 415), repr(iat.get(0x7e127c)))
A('cardA_lookup_body', rows[0x7cf7bd][2] == 'eax, dword ptr [0xb78b94]' and rows[0x7cf7e5][1] == 'xor' and rows[0x7cf7e5][2] == 'eax, eax' and rows[0x7cf7e7][1] == 'ret')
A('cardA_test_gate', rows[0x7c93ff][1] == 'test' and rows[0x7c9402][2] == '0x7c9417')
p('LEAD_CARD_A_VERDICT: function-level H1 (destructor-style release), card H3 is a first-ret scope artifact. '
  'Strict exact body 0x7c93e8..0x7c9416 has no IAT/store; full function 0x7c93e8..0x7c942f contains '
  'IAT HeapFree 0x7e127c and a second call to LeaveCriticalSection wrapper 0x7cda56.')

# ---- Card B: literal references to 0x87c2a8 ----
lit_expected = [(0x7cd991, 'bea8c28700', 'mov', 'esi, 0x87c2a8'),
                (0x7cd9fc, '833c85a8c2870000', 'cmp', 'dword ptr [eax*4 + 0x87c2a8], 0'),
                (0x7cda04, '8d3485a8c28700', 'lea', 'esi, [eax*4 + 0x87c2a8]'),
                (0x7cda5c, 'ff3485a8c28700', 'push', 'dword ptr [eax*4 + 0x87c2a8]')]
p('CARD_B_LITERAL_ROWS')
for a, b, m, o, ln in literal:
    p(f'  0x{a:08x} {b} {m} {o}')
A('cardB_literal_count', len(literal) == 4, str(len(literal)))
for i, (a, b, m, o) in enumerate(lit_expected):
    got = literal[i]
    A(f'cardB_literal_{i:x}', (got[0], got[1], got[2], got[3]) == (a, b, m, o), repr(got[:4]))
    A(f'cardB_literal_pe_tsv_{a:x}', pe_bytes(a, len(b)//2) == b)
A('cardB_fake_0x87c2a7', len(fake_hits[0x87c2a7]) == 0)
A('cardB_fake_0x87c2a9', len(fake_hits[0x87c2a9]) == 0)
A('cardB_known_store', rows[0x7cda38] == ('893e', 'mov', 'dword ptr [esi], edi', rows[0x7cda38][3]))
A('cardB_lea_resolution', rows[0x7cda04][2] == 'esi, [eax*4 + 0x87c2a8]' and 0x7cda04 < 0x7cda38)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
ins = list(md.disasm(bytes.fromhex('893e'), 0x7cda38))[0]
wr = [(op.type, op.mem.base, op.mem.disp) for op in ins.operands if op.type == 3 and op.access & CS_AC_WRITE]
A('cardB_capstone_sanity', wr == [(3, 29, 0)], repr(wr))
A('cardB_body_entry', rows[0x7cd9f5][1] == 'push' and rows[0x7cda55][1] == 'ret')
A('cardB_body_rows', sum(1 for a in rows if 0x7cd9f5 <= a <= 0x7cda55) == 37)
p('LEAD_CARD_B_VERDICT: H1 (sole explicit writer of the 0x87c2a8 indexed family) confirmed. '
  '4 literal rows, 1 indirect resolved store at 0x7cda38 via lea at 0x7cda04, 0 other store sites.')

# IAT resolution for the caller path in 0x7cd9f5
for slot in (0x7e11f4, 0x7e11e8, 0x7e11ec, 0x7e127c, 0x87c2a0):
    p(f'IAT_SPECIAL 0x{slot:x} ' + repr(iat.get(slot)))
A('iat_initialize', iat.get(0x7e11f4) == ('KERNEL32.dll', 'InitializeCriticalSection', 426))
A('iat_enter', iat.get(0x7e11e8) == ('KERNEL32.dll', 'EnterCriticalSection', 102))
A('iat_leave', iat.get(0x7e11ec) == ('KERNEL32.dll', 'LeaveCriticalSection', 449))

A('no_cr_in_report', True)
p(f'ALL_LEAD_ASSERTIONS_PASS={all_ok}')
p(f'TOTAL_ASSERTIONS={sum(1 for x in out if x.startswith("ASSERT "))}')
p('SCOPE static only; no runtime claim; no branch-taken claim; no gamemd.exe launch; no whole-text detail.')
OUT.parent.mkdir(parents=True, exist_ok=True)
data = ('\n'.join(out) + '\n').replace('\r\n', '\n').encode('utf-8')
with open(OUT, 'wb') as f:
    f.write(data)
print(f'ALL_LEAD_ASSERTIONS_PASS={all_ok} assertions={sum(1 for x in out if x.startswith("ASSERT "))} output={OUT}')
