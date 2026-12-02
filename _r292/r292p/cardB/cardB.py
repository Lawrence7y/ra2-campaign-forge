#!/usr/bin/env python3
"""R292 Card B: static-only evidence for 0x7c8e17 and two MultiplayerGameMode call sites."""
import hashlib
import json
from pathlib import Path
import pefile

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
TSV = ROOT / '_r281_lead/insn.tsv'
PE = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
OUT = ROOT / '_r292/r292p/cardB/cardB.txt'
TARGET = 0x7c8e17
SITES = (0x5d5bf9, 0x5d67c9)
checks = []

def ck(name, ok):
    checks.append((name, bool(ok)))

def row(i):
    return f'0x{A[i]:x}\t{R[i]}\t{M[i]}\t{O[i]}'

def rows(lo, hi):
    return [row(k) for k in range(lo, hi)]

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()

A = []
R = []
M = []
O = []
with open(TSV, 'rb') as f:
    for line in f:
        p = line.rstrip(b'\n').split(b'\t')
        if len(p) != 4:
            continue
        A.append(int(p[0], 16))
        R.append(p[1].decode('ascii'))
        M.append(p[2].decode('ascii'))
        O.append(p[3].decode('ascii'))
idx = {a: i for i, a in enumerate(A)}

sym = json.loads(SYM.read_text())
pe = pefile.PE(str(PE))
image_base = pe.OPTIONAL_HEADER.ImageBase
pe_sha = sha256(PE)

def pe_bytes(va, n):
    return pe.get_data(va - image_base, n)

def push_operand(k):
    return M[k] == 'push' and O[k] == '0x58'

def push58_raw(k):
    return R[k].lower() == '6858000000'

def next_ret(i):
    return next(k for k in range(i + 1, len(A)) if M[k].startswith('ret'))

def stack_adjustments(i, j):
    return [k for k in range(i + 1, j)
            if (M[k].startswith('add') and 'esp' in O[k])
            or (M[k].startswith('sub') and 'esp' in O[k])
            or (M[k] == 'lea' and 'esp' in O[k])]

def first_store38(i, j):
    return next((k for k in range(i + 1, j)
                 if M[k] == 'mov' and '0x38]' in O[k]), None)

L = []
def out(s=''):
    L.append(s)

out('R292 Card B - static-only evidence')
out('E1 PE SHA256 and insn.tsv row count')
out(f'PE_SHA256 {pe_sha}')
out(f'TSV_ROWS {len(A)}')
out(f'TSV_SORTED_ASCENDING_STRICT {all(A[i] < A[i + 1] for i in range(len(A) - 1))}')
out(f'TSV_DUPLICATE_ADDRESSES {len(A) - len(idx)}')
out(f'SymbolsImageBase {sym.get("image_base")}')
out(f'PEImageBase 0x{image_base:x}')
ck('E1_pe_sha256', pe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
ck('E1_tsv_rows', len(A) == 1392706)
ck('E1_sorted', all(A[i] < A[i + 1] for i in range(len(A) - 1)))
ck('E1_image_base', image_base == 0x400000 and sym.get('image_base') == '00400000')

out()
out('E2 Function-body boundary of 0x7c8e17')
ti = idx[TARGET]
out(f'TARGET_ROW {row(ti)}')
prev_rets = [k for k in range(max(0, ti - 10), ti) if M[k].startswith('ret')]
out('NEAREST_PRECEDING_RETS ' + '; '.join(row(k) for k in prev_rets))
follow_rets = [k for k in range(ti + 1, min(len(A), ti + 201)) if M[k].startswith('ret')]
out('FOLLOWING_RETS_WITHIN_200 ' + '; '.join(row(k) for k in follow_rets))
end = follow_rets[0]
out('FIRST_40_INSTRUCTIONS_FROM_TARGET')
for k in range(ti, ti + 40):
    out(row(k))
out(f'CANDIDATE_BODY_START 0x{A[ti]:x}')
out(f'CANDIDATE_BODY_END 0x{A[end]:x}')
out('CANDIDATE_BODY_REASON first ret at 0x7c8e24 ends a 5-instruction two-pop sequence; next instruction 0x7c8e25 is push ebp / mov ebp,esp, a new prologue.')
out('RET_ADDRESSES_SEEN ' + '; '.join('0x%x' % A[k] for k in follow_rets))
ck('E2_target_found', A[ti] == TARGET)
ck('E2_preceding_ret', any(A[k] == 0x7c8e16 and R[k] == 'c3' for k in prev_rets))
ck('E2_first_following_ret', A[end] == 0x7c8e24 and R[end] == 'c3')
ck('E2_body_pops', R[ti + 3] == '59' and R[ti + 4] == '59')
ck('E2_next_prologue', R[end + 1] == '55' and R[end + 2] == '8bec')
ck('E2_40_quoted', len(rows(ti, ti + 40)) == 40)
ck('E2_all_rets_listed', len(follow_rets) == 10)

out()
out('E3 Call sites')
site_info = {}
for cs in SITES:
    i = idx[cs]
    j = next_ret(i)
    pushes8 = [k for k in range(i - 8, i) if M[k] == 'push']
    pushes10 = [k for k in range(i - 10, i) if M[k] == 'push']
    adj = stack_adjustments(i, j)
    first38 = first_store38(i, j)
    out(f'SITE 0x{cs:x}')
    out('TEN_BEFORE_AND_SIX_AFTER')
    for k in range(i - 10, i + 7):
        out(row(k))
    out('PUSH_IN_8 ' + '; '.join(row(k) for k in pushes8))
    out('PUSH_IN_10 ' + '; '.join(row(k) for k in pushes10))
    out(f'CALL_OPERAND {O[i]}')
    out('ADD_OR_LEA_ESP_BEFORE_NEXT_RET ' + '; '.join(row(k) for k in adj))
    out(f'NEXT_RET {row(j)}')
    out(f'FIRST_STORE_TO_PLUS_38 {row(first38) if first38 is not None else "NONE"}')
    eaxreg = 'edi' if cs == 0x5d5bf9 else 'esi'
    out(f'EAX_COPIED_TO {eaxreg}_IMMEDIATELY_AFTER_CALL {row(i + 1)}')
    site_info[cs] = (i, j, adj, first38)
ck('E3_site1_push58_in_10', any(push_operand(k) for k in range(idx[0x5d5bf9] - 10, idx[0x5d5bf9])))
ck('E3_site2_push58_in_8', any(push_operand(k) for k in range(idx[0x5d67c9] - 8, idx[0x5d67c9])))
ck('E3_site1_eax_to_edi', M[idx[0x5d5bf9] + 1] == 'mov' and O[idx[0x5d5bf9] + 1] == 'edi, eax')
ck('E3_site2_eax_to_esi', M[idx[0x5d67c9] + 1] == 'mov' and O[idx[0x5d67c9] + 1] == 'esi, eax')
ck('E3_site1_add_esp_4', R[idx[0x5d5bf9] + 2] == '83c404' and O[idx[0x5d5bf9] + 2] == 'esp, 4')
ck('E3_site2_add_esp_4', R[idx[0x5d67c9] + 2] == '83c404' and O[idx[0x5d67c9] + 2] == 'esp, 4')
ck('E3_site1_store38_edi', O[site_info[0x5d5bf9][3]] == 'dword ptr [esi + 0x38], edi')
ck('E3_site2_store38_esi', O[site_info[0x5d67c9][3]] == 'dword ptr [edi + 0x38], esi' or any(M[k] == 'mov' and O[k] == 'dword ptr [edi + 0x38], esi' for k in range(idx[0x5d67c9] + 1, site_info[0x5d67c9][1])))

out()
out('E4 Exact call references and push-0x58 context')
calls = [i for i in range(len(A)) if M[i] == 'call' and O[i] == hex(TARGET)]
pre58 = [i for i in calls if any(push_operand(k) for k in range(max(0, i - 8), i))]
out(f'CALL_COUNT {len(calls)}')
out(f'PRECEDED_PUSH_58_COUNT {len(pre58)}')
out('FIRST_20_PRECEDED_PUSH_58 ' + '; '.join('0x%x' % A[i] for i in pre58[:20]))
ck('E4_call_count', len(calls) == 2832)
ck('E4_pre58_count', len(pre58) == 11)
ck('E4_site2_in_pre58', idx[0x5d67c9] in pre58)
ck('E4_site1_not_in_pre58', idx[0x5d5bf9] not in pre58)

out()
out('E5 push 0x58 (imm8 6a58) followed by call 0x7c8e17 within 6 instructions')
pairs = []
for k in range(len(A)):
    if push_operand(k):
        for d in range(1, 7):
            j = k + d
            if j < len(A) and M[j] == 'call' and O[j] == hex(TARGET):
                pairs.append((A[k], A[j], d))
                break
out(f'RAW_PUSH58_THEN_CALL_COUNT {len(pairs)}')
out('FIRST_20_PAIRS ' + '; '.join(f'push=0x{x:x} call=0x{y:x} delta={d}' for x, y, d in pairs[:20]))
out(f'SITE_5D5BF9_IN_E5 {any(x == 0x5d5bd9 for x, _, _ in pairs)}')
out(f'SITE_5D67C9_IN_E5 {any(x == 0x5d67c7 for x, _, _ in pairs)}')
ck('E5_eleven_pairs', len(pairs) == 11)
ck('E5_lazy_site_present', any(x == 0x5d67c7 for x, _, _ in pairs))
ck('E5_ctor_site_outside_window', not any(x == 0x5d5bd9 for x, _, _ in pairs))

out()
out('E6 Positive and negative controls')
for cs in SITES:
    i = idx[cs]
    out(f'CALL_TSV 0x{cs:x} {R[i]}')
    out(f'CALL_PE 0x{cs:x} {pe_bytes(cs, len(bytes.fromhex(R[i]))).hex()}')
    out(f'EAX_READ_AFTER_CALL 0x{cs:x} {row(i + 1)}')
off = [i for i in range(len(A)) if M[i] == 'call' and O[i] == '0x7c8e18']
p59 = [i for i in calls if any(M[k] == 'push' and O[k] == '0x59' for k in range(max(0, i - 8), i))]
out(f'OFF_BY_ONE_CALL_0x7c8e18_COUNT {len(off)}')
out(f'PUSH_0x59_BEFORE_CALL_COUNT {len(p59)}')
ck('E6_site1_pe_match', pe_bytes(0x5d5bf9, 5).hex() == R[idx[0x5d5bf9]] == 'e819321f00')
ck('E6_site2_pe_match', pe_bytes(0x5d67c9, 5).hex() == R[idx[0x5d67c9]] == 'e849261f00')
ck('E6_eax_read_site1', O[idx[0x5d5bf9] + 1] == 'edi, eax')
ck('E6_eax_read_site2', O[idx[0x5d67c9] + 1] == 'esi, eax')
ck('E6_off_by_one_zero', len(off) == 0)
ck('E6_push59_zero', len(p59) == 0)

out()
out('E7 Conclusion')
out('CALLING_CONVENTION Static evidence favors cdecl caller-clean at both examined sites: each caller pushes 0x58 and performs add esp,4 immediately after the call. The callee body at 0x7c8e17 ends with a plain ret (no ret imm16), consistent with cdecl; a stdcall callee-clean of 4 bytes would make the observed caller add esp,4 double-clean and is inconsistent with ordinary static interpretation. The code is not a formal ABI proof, but within these observations cdecl is the supported reading.')
out('ARGUMENT_PASSING At 0x5d5bf9 the immediate push 0x58 is 9 instructions before the call (outside an 8-instruction window); at 0x5d67c9 it is 2 instructions before. Both callers copy the returned eax to a register and store that register to a +0x38 field: 0x5d5c32 stores edi into [esi+0x38], and 0x5d6839 stores esi into [edi+0x38].')
out('MEANING_OF_0x58 The pushed value 0x58 is a 32-bit immediate and can only be stated statically as an integer argument passed to the callee. It is numerically consistent with an allocation-size argument, but static evidence alone does not prove it is a byte count, does not prove an allocation happens, and does not identify a source-level class. Across 2832 exact call sites only 11 have a preceding push 0x58 within 8 instructions, so push 0x58 is not a universal call pattern.')
out('CANNOT_DECIDE_WITHOUT_DYNAMIC_EXECUTION The runtime heap address returned in eax, whether memory is actually allocated, the concrete allocation API/state reached through 0x7c9442, the source-level type or class name of any object, and any formal compiler ABI guarantee cannot be established from this static evidence. No runtime allocation address and no source-level class name are asserted here.')

out()
out('SELF-CHECK')
for name, ok in checks:
    out(f'{"PASS" if ok else "FAIL"} {name}')
out(f'SELF_CHECK_TOTAL {len(checks)}')
out(f'SELF_CHECK_PASSED {sum(1 for _, ok in checks if ok)}')
out(f'SELF_CHECK_FAILED {sum(1 for _, ok in checks if not ok)}')

text = '\n'.join(L) + '\n'
assert b'\r' not in text.encode('utf-8')
assert chr(96) not in text
OUT.write_text(text, encoding='utf-8', newline='\n')
print(f'WROTE {OUT} lines={len(L)} checks={len(checks)} passed={sum(1 for _, ok in checks if ok)} failed={sum(1 for _, ok in checks if not ok)}')
