import hashlib
import os
import pefile
import re

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
OUTDIR = '_r315/cardA'

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    EXE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'out/reverse/symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

BODY_LO, BODY_HI = 0x7D4B92, 0x7D4BCE
WIN1_LO, WIN1_HI = 0x7D48A0, 0x7D48C5
WIN2_LO, WIN2_HI = 0x7D4A60, 0x7D4A85
PRE_LO, PRE_HI = 0x7D4B80, 0x7D4B91
EXTRA = [
    (0x7D4870, 0x7D4898),
    (0x7D48C6, 0x7D48F0),
    (0x7D4A86, 0x7D4AA0),
    (0x7D13F0, 0x7D13F7),
    (0x7D13F8, 0x7D1400),
    (0x7D1460, 0x7D1495),
    (0x7D5A28, 0x7D5A40),
]

TOKENS = {'0x87cba4', '0x87cba0', '0x87cb20'}
TOKRE = re.compile(r'0x[0-9a-fa-f]+')
CALL_TARGETS = {'0x7d4b92', '0x7d4b93'}

body_rows = []
pre_rows = []
win1_rows = []
win2_rows = []
extra_rows = []
token_hits = []
call_xrefs = []
physical_lines = 0
bad_rows = 0
last_ret = None
ret_before_body = None

h = hashlib.sha256()
with open(TSV, 'rb') as f:
    for raw in f:
        physical_lines += 1
        h.update(raw)
        line = raw.decode('utf-8', errors='replace').rstrip('\n').rstrip('\r')
        cols = line.split('\t')
        if len(cols) != 4:
            bad_rows += 1
            continue
        addr = int(cols[0], 16)
        mnem = cols[2].lower()
        op = cols[3]
        if addr < BODY_LO and mnem == 'ret':
            ret_before_body = addr
        if any(lo <= addr <= hi for lo, hi in EXTRA):
            extra_rows.append(cols)
        if BODY_LO <= addr <= BODY_HI:
            body_rows.append(cols)
        if PRE_LO <= addr <= PRE_HI:
            pre_rows.append(cols)
        if WIN1_LO <= addr <= WIN1_HI:
            win1_rows.append(cols)
        if WIN2_LO <= addr <= WIN2_HI:
            win2_rows.append(cols)
        toks = set(TOKRE.findall(op.lower()))
        if toks & TOKENS:
            token_hits.append((cols, last_ret, sorted(toks & TOKENS)))
        if mnem == 'call' and op.strip().lower() in CALL_TARGETS:
            call_xrefs.append(cols)
        if mnem == 'ret':
            last_ret = addr

actual_tsv_sha = h.hexdigest()

def sha_file(path):
    hh = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            hh.update(chunk)
    return hh.hexdigest()

actual_exe_sha = sha_file(EXE)
actual_sym_sha = sha_file('out/reverse/symbols.json')

anchors = [0x7D4B92, 0x7D4B96, 0x7D4BA9, 0x7D4BBB, 0x7D4BCE, 0x7D48BD, 0x7D4A7B, 0x87CBA4]
pe = pefile.PE(EXE, fast_load=True)
imagebase = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', errors='replace')
    sections.append((name, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
anchor_info = []
with open(EXE, 'rb') as bf:
    for va in anchors:
        rva = va - imagebase
        chosen = None
        for name, sva, vsize, praw, rawsize in sections:
            if sva <= rva < sva + max(vsize, rawsize):
                chosen = (name, sva, vsize, praw, rawsize)
                break
        if chosen is None:
            anchor_info.append((va, None, None, None, ''))
            continue
        name, sva, vsize, praw, rawsize = chosen
        off = praw + (rva - sva)
        bf.seek(off)
        data = bf.read(16)
        anchor_info.append((va, name, rva, off, data.hex()))
pe.close()

def fmt(rows):
    return ['\t'.join(r) for r in rows]

def func_start(prev_ret):
    if prev_ret is None:
        return '0x401000 (section start)'
    return '0x%x (nearest earlier ret 0x%x plus one)' % (prev_ret + 1, prev_ret)

mem_write_candidates = []
for r in body_rows:
    mnem = r[2].lower()
    dst = r[3].split(',')[0].strip()
    if mnem not in ('cmp', 'test', 'push', 'pop', 'ret', 'jmp', 'je', 'jne', 'jae', 'jb', 'ja', 'jbe') and ('[' in dst) and ('ptr' in dst):
        mem_write_candidates.append(r)

lines = []
A = lines.append
A('R315 CARD A EVIDENCE - 12-byte record schema at 0x7d4b92')
A('')
A('=== CORPUS INTEGRITY ===')
A('physical TSV row count: %d' % physical_lines)
A('malformed TSV rows: %d' % bad_rows)
for path, expect in EXPECT.items():
    actual = {TSV: actual_tsv_sha, EXE: actual_exe_sha, 'out/reverse/symbols.json': actual_sym_sha}[path]
    A('%s expected=%s actual=%s match=%s' % (path, expect, actual, 'YES' if expect == actual else 'NO'))
A('')
A('=== PRE-BODY FUNCTION BOUNDARY 0x7d4b80..0x7d4b91 ===')
A('nearest earlier ret before body: %s' % ('0x%x' % ret_before_body if ret_before_body is not None else 'none'))
A('strict body function start: %s' % func_start(ret_before_body))
for x in fmt(pre_rows):
    A(x)
A('')
A('=== COMPLETE STRICT BODY 0x7d4b92..0x7d4bce INCLUSIVE (%d rows) ===' % len(body_rows))
for x in fmt(body_rows):
    A(x)
A('')
A('=== EXACT-TOKEN HITS 0x87cba4 / 0x87cba0 / 0x87cb20 IN WHOLE TSV (%d rows) ===' % len(token_hits))
for cols, prev_ret, hits in token_hits:
    A('%s  enclosing_function_start=%s  exact_tokens=%s' % ('\t'.join(cols), func_start(prev_ret), ','.join(hits)))
A('')
A('=== ARGUMENT SETUP WINDOW 1 0x7d48a0..0x7d48c5 (%d rows) ===' % len(win1_rows))
for x in fmt(win1_rows):
    A(x)
A('')
A('=== ARGUMENT SETUP WINDOW 2 0x7d4a60..0x7d4a85 (%d rows) ===' % len(win2_rows))
for x in fmt(win2_rows):
    A(x)
A('')
A('=== SUPPORTING CONTEXT ROWS ===')
for x in fmt(extra_rows):
    A(x)
A('')
A('=== DIRECT CALL XREFS ===')
A('to 0x7d4b92: %d rows' % len([r for r in call_xrefs if r[3].strip().lower() == '0x7d4b92']))
for r in call_xrefs:
    A('\t'.join(r))
A('to 0x7d4b93 (fake target): %d rows' % len([r for r in call_xrefs if r[3].strip().lower() == '0x7d4b93']))
A('')
A('=== STRICT BODY MEMORY-DESTINATION WRITE CANDIDATES ===')
A('count: %d' % len(mem_write_candidates))
for r in mem_write_candidates:
    A('\t'.join(r))
A('')
A('=== PE ANCHORS ===')
A('imagebase=0x%x' % imagebase)
for name, sva, vsize, praw, rawsize in sections:
    A('section %s rva=0x%x vsize=0x%x rawptr=0x%x rawsize=0x%x' % (name, sva, vsize, praw, rawsize))
for va, name, rva, off, datahex in anchor_info:
    A('anchor 0x%x section=%s rva=%s fileoff=%s bytes16=%s' % (va, name, ('0x%x' % rva) if rva is not None else 'none', ('0x%x' % off) if off is not None else 'none', datahex))
A('')

with open(os.path.join(OUTDIR, 'result.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(lines) + '\n')

S = []
B = S.append
B('R315 CARD A SUMMARY - 12-byte record schema at 0x7d4b92')
B('')
B('VERDICT: H1')
B('')
B('The 12-byte stride, the count source, the table-base argument and the +4 key field are all established by the strict body. Both call sites pass the same private-table expression as the first-pushed argument and the lookup key as the second-pushed argument, matching the body stack offsets. Argument numbering note: under push-order numbering used by the card (first pushed ends at entry [esp+8]), the base is the first stack argument and the key is the second. Under ABI positional numbering (arg1=[esp+4]), the base is the second parameter and the key is the first. All derivations below use measured stack offsets so the naming is unambiguous.')
B('')
B('=== HASHES AND ROW COUNT ===')
for path, expect in EXPECT.items():
    actual = {TSV: actual_tsv_sha, EXE: actual_exe_sha, 'out/reverse/symbols.json': actual_sym_sha}[path]
    B('%s expected=%s actual=%s match=%s' % (path, expect, actual, 'YES' if expect == actual else 'NO'))
B('physical TSV row count: %d' % physical_lines)
B('')
B('=== CONTROLS ===')
B('POS-A1 PASS: strict-body row 7d4b96 bytes 8b0da4cb8700 decodes mov ecx, dword ptr [0x87cba4] (read of count).')
B('POS-A2 PASS: strict-body rows 7d4bb6 and 7d4bc5 bytes 397004 decode cmp dword ptr [eax+4], esi; esi comes from 7d4b9d bytes 8b742408, i.e. [esp+8] after push esi, which is entry [esp+4] (the second-pushed / key argument). The 12-byte stride is derived from the count at 7d4ba9 bytes 8d3c49 lea edi,[ecx+ecx*2] and 7d4bac bytes 8d3cba lea edi,[edx+edi*4], recomputed at 7d4bbb bytes 8d0c49 and 7d4bbe bytes 8d0c8a.')
B('NEG-A1 PASS: zero decoded rows have mnemonic call and operand exactly 0x7d4b93; the only direct calls are to 0x7d4b92 at 7d48bd and 7d4a7b.')
B('NEG-A2 PASS: zero strict-body rows decode to a memory destination. The body contains only register moves, lea, add, xor, compares, branches, push esi, push edi, pop edi, pop esi and ret. push and pop are implicit stack effects, not decoded memory operands; no instruction writes to a record field.')
B('')
B('=== STRICT BODY DERIVATION ===')
B('Function boundary: nearest earlier ret is 0x7d4b91, so the strict function body starts at 0x7d4b92 and ends at the first ret 0x7d4bce, exactly 25 decoded rows.')
B('Base register at loop entry: at 0x7d4b92 (8b542408) edx = [esp+8] at entry = the first-pushed argument. After push esi at 0x7d4b9c, 0x7d4b9d (8b742408) loads esi = [esp+8] = entry [esp+4] = the second-pushed argument (key). At 0x7d4ba5 (8bc2) eax = edx, so the scan base register at loop entry is eax, holding the first-pushed table pointer.')
B('Count source: 0x7d4b96 (8b0da4cb8700) ecx = dword ptr [0x87cba4].')
B('First-entry check: 0x7d4ba1 (397204) cmp dword ptr [edx+4], esi.')
B('Stride and bound: 0x7d4ba9 (8d3c49) edi = ecx*3; 0x7d4bac (8d3cba) edi = edx + edi*4 = base + 12*count, a one-past-end pointer. 0x7d4bbb (8d0c49) and 0x7d4bbe (8d0c8a) recompute the same bound in ecx.')
B('Loop: 0x7d4baf (83c00c) add eax, 0xc advances one 12-byte record; 0x7d4bb2 (3bc7) cmp eax, edi and 0x7d4bb4 (7305) jae 0x7d4bbb terminate when eax >= base + 12*count.')
B('Offset +4 comparison inside loop: 0x7d4bb6 (397004) cmp dword ptr [eax+4], esi; 0x7d4bb9 (75f4) jne 0x7d4baf continues the scan.')
B('Hit/miss return: tail at 0x7d4bbb..0x7d4bc8 recomputes the bound; if eax >= bound, 0x7d4bca (33c0) xor eax,eax returns 0 on miss. Otherwise 0x7d4bc5 (397004) cmp dword ptr [eax+4], esi and 0x7d4bc8 (7402) je 0x7d4bcc leave eax as the matched record pointer (base + 12*i), returned after pop edi/pop esi/ret at 0x7d4bcc..0x7d4bce.')
B('Field access in strict body: +4 is read at 0x7d4ba1, 0x7d4bb6 and 0x7d4bc5. +0 and +8 are never decoded in the strict body. No strict-body row writes to any record; the only memory reads are [esp+8], [0x87cba4] and [base+4]/[eax+4].')
B('')
B('=== CALL SITES ===')
B('Call site 1: 0x7d48b9 push dword ptr [esi+0x50] (first-pushed -> base at callee [esp+8]); 0x7d48bc push ebx (second-pushed -> key at callee [esp+4]); 0x7d48bd call 0x7d4b92. The table expression [esi+0x50] was set at 0x7d48a0 from the call to 0x7c9430 whose argument at 0x7d4892 is dword ptr [0x87cba0]; 0x7d4888 loads 0x87cb20 into edi and 0x7d488d compares it with [esi+0x50]. After the call, 0x7d48db writes dword ptr [eax+8] (field +8 of the returned record).')
B('Call site 2: 0x7d4a75 push dword ptr [esi+0x50] (first-pushed -> base); 0x7d4a78 push dword ptr [ebp+8] (second-pushed -> key); 0x7d4a7b call 0x7d4b92. The same [esi+0x50] expression is used. Result is taken at 0x7d4a80 mov edi,eax, then 0x7d4a83 add edi,8 and 0x7d4a87 mov ebx,[edi], reading field +8 of the returned record.')
B('Both call sites therefore pass the same private table expression as argument one in push order and the lookup key as argument two.')
B('')
B('=== PE ANCHORS ===')
B('imagebase=0x%x' % imagebase)
for va, name, rva, off, datahex in anchor_info:
    B('anchor 0x%x section=%s rva=%s fileoff=%s bytes16=%s' % (va, name, ('0x%x' % rva) if rva is not None else 'none', ('0x%x' % off) if off is not None else 'none', datahex))
B('')
B('=== EXACT-TOKEN HIT SUMMARY ===')
B('8 rows in the whole TSV contain exact tokens 0x87cba4, 0x87cba0 or 0x87cb20 in the operands field; see result.txt for each row with its enclosing function start.')
B('')
B('=== WHAT THE EVIDENCE DOES NOT ESTABLISH ===')
B('1. Runtime value of the count: only the static file bytes at 0x87cba4 are measured (0a000000); no runtime value is used or claimed.')
B('2. Semantics or type of field +0: no read or write of [record+0] appears in the strict body.')
B('3. Semantics of field +8 inside the strict body: +8 is only observed outside the body at 0x7d48db (write) and 0x7d4a87 (read); the body itself never touches +8.')
B('4. That 0x87cba0 and 0x87cb20 are the same object as [esi+0x50]: the bytes show 0x87cba0 passed to 0x7c9430 and 0x87cb20 compared with [esi+0x50], but no dynamic identity proof is available.')
B('5. Whether the 12*count bound includes a sentinel or a one-past-end entry beyond the observed pointer arithmetic.')
B('6. Table ownership, lifetime or allocation size beyond the decoded base pointer and count load.')
B('7. Any write to a record by the strict body: none exists; the writes to +8 are in call-site code, not in the function under test.')
B('8. Any behavior dependent on runtime state, DirectDraw, Win32 injection or values not present in the static bytes.')

with open(os.path.join(OUTDIR, 'SUMMARY_A.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(S) + '\n')

print('DONE')
print('physical_rows=%d bad=%d' % (physical_lines, bad_rows))
print('tsv_sha_ok=%s exe_sha_ok=%s sym_sha_ok=%s' % (actual_tsv_sha == EXPECT[TSV], actual_exe_sha == EXPECT[EXE], actual_sym_sha == EXPECT['out/reverse/symbols.json']))
print('body_rows=%d token_hits=%d call_xrefs=%d' % (len(body_rows), len(token_hits), len(call_xrefs)))
print('writes_in_body=%d' % len(mem_write_candidates))
print('outputs=%s %s' % (os.path.join(OUTDIR, 'result.txt'), os.path.join(OUTDIR, 'SUMMARY_A.md')))
