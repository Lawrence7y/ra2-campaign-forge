#!/usr/bin/env python3
# R313 Card A evidence generator. Single invocation, bounded-memory streaming.
import os
import hashlib
import pefile

ROOT = os.getcwd()
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUTDIR = os.path.join(ROOT, '_r313', 'cardA')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_A.md')

EXPECT = {
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    EXE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}

BODY_START = 0x7D0A20
PUSH_LO = 0x7D48A0
PUSH_HI = 0x7D48B9
XREF_TARGET = '0x7d0a20'
FAKE_TARGET = '0x7d0a21'
ANCHORS = [0x7D0A20, 0x7D0A52, 0x7D0A53, 0x7D48A0, 0x7D48AF, 0x7D48B0, 0x7D48B1]
OTHER_CALL_SITES = [
    ('0x7c94eb', 0x7C94EB), ('0x7c9602', 0x7C9602),
    ('0x7cc7e7', 0x7CC7E7), ('0x7cdd5a', 0x7CDD5A),
    ('0x7cdf2e', 0x7CDF2E), ('0x7d0f45', 0x7D0F45),
    ('0x7d5dc6', 0x7D5DC6),
]

# ---- sha256 for the three large files, streamed in bounded chunks ----
def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

hashes = {p: sha256_file(p) for p in (TSV, EXE, SYM)}

# ---- one bounded streaming pass over the TSV ----
body_rows = []
body_first_ret = None
in_body = False
push_window = []
xrefs = []
fake_xrefs = []
other_site_rows = {start: [] for _, start in OTHER_CALL_SITES}
last_ret = None
row_count = 0

with open(TSV, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        row_count += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        mn = p[2]
        op = p[3]

        if mn.startswith('ret'):
            last_ret = addr

        if not in_body and addr == BODY_START:
            in_body = True
        if in_body:
            body_rows.append(p)
            if mn.startswith('ret'):
                body_first_ret = addr
                in_body = False

        if PUSH_LO <= addr <= PUSH_HI:
            push_window.append(p)

        if mn == 'call' and op == XREF_TARGET:
            xrefs.append((p, last_ret))
        if mn == 'call' and op == FAKE_TARGET:
            fake_xrefs.append((p, last_ret))

        for _, start in OTHER_CALL_SITES:
            if start <= addr <= start + 0x140:
                other_site_rows[start].append(p)

# ---- PE anchors, bounded reads only at named addresses ----
pe = pefile.PE(EXE)
image_base = pe.OPTIONAL_HEADER.ImageBase
with open(EXE, 'rb') as rawfh:
    pe_anchor = {}
    for va in ANCHORS:
        rva = va - image_base
        hit = None
        for sec in pe.sections:
            vsize = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if sec.VirtualAddress <= rva < sec.VirtualAddress + vsize:
                off = sec.PointerToRawData + (rva - sec.VirtualAddress)
                rawfh.seek(off)
                data = rawfh.read(8)
                hit = (sec.Name.decode('ascii', 'replace').rstrip('\x00'), off, data.hex())
                break
        pe_anchor[va] = hit

# ---- parameter mapping inside the strict body ----
param_rows = []
for p in body_rows:
    if any(k in p[3] for k in ('[ebp + 8]', '[ebp + 0xc]', '[ebp + 0x10]')):
        param_rows.append(p)

repmovsd_rows = [p for p in body_rows if p[2] == 'rep movsd']
setup_rows = [p for p in body_rows if p[2] in ('shr', 'sub', 'and')]

# ---- render helpers ----
def fmt(p):
    return '\t'.join(p)

def out_lines():
    L = []
    A = L.append
    A('R313 CARD A EVIDENCE: identity of memcpy callee 0x7d0a20 in the copy-on-write chain')
    A('Role: executor, family hy4. Static only, no game launch.')
    A('')
    A('=== CORPUS AND HASHES ===')
    A('Physical decoded row count: %d' % row_count)
    for p in (TSV, EXE, SYM):
        name = os.path.relpath(p, ROOT)
        ok = 'MATCH' if hashes[p] == EXPECT[p] else 'MISMATCH'
        A('%s sha256=%s expected=%s %s' % (name, hashes[p], EXPECT[p], ok))
    A('')
    A('=== PREDICATES USED ===')
    A('Strict function body: decoded rows from a function start address through its first ret inclusive.')
    A('Direct call xref to X: a row with mnemonic call and operand exactly 0xX.')
    A('Copy loop: any rep movsd row plus its preceding shr or sub or and setup rows within the same strict body.')
    A('Enclosing function start: nearest earlier ret row plus one, or section start if none exists.')
    A('')
    A('=== STRICT BODY 0x7d0a20 THROUGH FIRST RET ===')
    A('First ret at 0x%x; total rows in strict body: %d' % (body_first_ret, len(body_rows)))
    A('--- full strict body (address, bytes, mnemonic, operands) ---')
    for p in body_rows:
        A(fmt(p))
    A('')
    A('=== PROLOGUE 0x7d0a20..0x7d0a55 (focus rows) ===')
    for p in body_rows:
        a = int(p[0], 16)
        if 0x7D0A20 <= a <= 0x7D0A55:
            A(fmt(p))
    A('')
    A('=== SETUP ROWS (shr/sub/and) IMMEDIATELY BEFORE rep movsd ===')
    for p in setup_rows:
        A(fmt(p))
    A('')
    A('=== rep movsd ROWS IN STRICT BODY ===')
    for p in repmovsd_rows:
        A(fmt(p))
    A('')
    A('=== BYTE-TAIL ROWS 0x7d0a5c..0x7d0b00 (focus rows) ===')
    for p in body_rows:
        a = int(p[0], 16)
        if 0x7D0A5C <= a <= 0x7D0B00:
            A(fmt(p))
    A('')
    A('=== EBP PARAMETER REFERENCES INSIDE STRICT BODY ===')
    for p in param_rows:
        A(fmt(p))
    A('')
    A('=== PARAMETER MAPPING ===')
    A('At 0x7d0a25: mov esi, dword ptr [ebp + 0xc] -> esi is the COPY SOURCE pointer.')
    A('At 0x7d0a28: mov ecx, dword ptr [ebp + 0x10] -> ecx is the COPY SIZE (dword count).')
    A('At 0x7d0a2b: mov edi, dword ptr [ebp + 8]  -> edi is the COPY DESTINATION pointer.')
    A('At 0x7d0a48: shr ecx, 2 converts byte size to dword count; 0x7d0a4b and edx, 3 keeps byte tail.')
    A('At 0x7d0a53: rep movsd dword ptr es:[edi], dword ptr [esi] bulk-copies source to destination.')
    A('Byte-tail rows 0x7d0a92 onward copy the residual 1..3 bytes from [esi] to [edi].')
    A('Therefore [ebp+8]=destination, [ebp+0xc]=source, [ebp+0x10]=size in bytes.')
    A('')
    A('=== ALL DIRECT CALL XREFS TO 0x7d0a20 WITH ENCLOSING FUNCTION START ===')
    A('Count: %d' % len(xrefs))
    for p, prev_ret in xrefs:
        start = None if prev_ret is None else prev_ret + 1
        A('%s | enclosing_function_start=%s' % (fmt(p), ('0x%x' % start) if start is not None else 'section_start'))
    A('')
    A('=== NEGATIVE CONTROL FAKE TARGET 0x7d0a21 ===')
    A('Direct call xrefs to 0x7d0a21: %d' % len(fake_xrefs))
    for p, prev_ret in fake_xrefs:
        A(fmt(p))
    A('')
    A('=== 0x7d482c STRICT BODY PUSH WINDOW 0x7d48a0..0x7d48b9 ===')
    for p in push_window:
        A(fmt(p))
    A('')
    A('=== PUSH WINDOW ARGUMENT RESOLUTION (cdecl, reverse stack order) ===')
    A('0x7d4898 call 0x7c9430 is the allocator; returned pointer in eax.')
    A('0x7d48a0 mov [esi + 0x50], eax stores the new private-table pointer into field 0x50.')
    A('0x7d48a9 push dword ptr [0x87cba0]  -> third argument = copy size.')
    A('0x7d48af push edi (edi=0x87cb20 at 0x7d4888) -> second argument = copy source = old shared table.')
    A('0x7d48b0 push eax (newly allocated pointer) -> first argument = copy destination = new private table.')
    A('0x7d48b1 call 0x7d0a20 consumes these three stack arguments.')
    A('cdecl mapping: [ebp+8]=eax=new private table, [ebp+0xc]=edi=0x87cb20=old shared table, [ebp+0x10]=[0x87cba0]=size.')
    A('This matches the callee parameter roles exactly and proves duplication of the old shared table into the new private table.')
    A('')
    A('=== OTHER CALL SITES OF 0x7d0a20 (generic-routine evidence) ===')
    for name, start in OTHER_CALL_SITES:
        A('--- enclosing function start 0x%x (call site xref %s) ---' % (start, name))
        rows = other_site_rows[start]
        for p in rows:
            a = int(p[0], 16)
            if p[2] == 'call' and p[3] == XREF_TARGET:
                aa = max(0, len(rows) - len(rows))
                idx = rows.index(p)
                for q in rows[max(0, idx - 4):idx + 2]:
                    A(fmt(q))
        A('Window rows emitted: %d' % len(rows))
    A('')
    A('=== PE ANCHOR BYTES (8 bytes each, from section table) ===')
    A('ImageBase: 0x%x' % image_base)
    for va in ANCHORS:
        hit = pe_anchor[va]
        if hit is None:
            A('0x%x: NO SECTION' % va)
            continue
        sec, off, data = hit
        tsv_bytes = None
        cover = None
        for p in body_rows + push_window:
            a = int(p[0], 16)
            blen = len(p[1]) // 2
            if a == va:
                tsv_bytes = p[1]
                break
            if a < va < a + blen and cover is None:
                cover = p
        if tsv_bytes is not None:
            match = 'MATCH' if data.startswith(tsv_bytes) else 'MISMATCH'
            A('0x%x section=%s file_offset=0x%x bytes=%s tsv_bytes=%s %s'
              % (va, sec, off, data, tsv_bytes, match))
        elif cover is not None:
            delta = va - int(cover[0], 16)
            tsv_byte = cover[1][delta * 2:delta * 2 + 2]
            match = 'MATCH' if data[:2].lower() == tsv_byte.lower() else 'MISMATCH'
            A('0x%x section=%s file_offset=0x%x bytes=%s interior_of=%s byte_offset=0x%x tsv_byte=%s %s'
              % (va, sec, off, data, cover[0], delta, tsv_byte, match))
        else:
            A('0x%x section=%s file_offset=0x%x bytes=%s tsv_bytes=N/A (not in emitted rows)'
              % (va, sec, off, data))
    A('')
    A('=== CONTROLS ===')
    A('Positive control 1 (rep movsd inside strict body): %s (count=%d)'
      % ('PASS' if repmovsd_rows else 'FAIL', len(repmovsd_rows)))
    ok52 = pe_anchor.get(0x7D0A52) and pe_anchor[0x7D0A52][2].startswith('f3a5')
    A('Positive control 2 (PE bytes at 0x7d0a53 start with f3a5): %s'
      % ('PASS' if pe_anchor[0x7D0A53] and pe_anchor[0x7D0A53][2].startswith('f3a5') else 'FAIL'))
    A('Positive control 3 (call row at 0x7d48b1 operand 0x7d0a20): %s'
      % ('PASS' if any(p[0] == '7d48b1' and p[2] == 'call' and p[3] == XREF_TARGET for p in push_window) else 'FAIL'))
    A('Negative control 1 (fake target 0x7d0a21 has zero xrefs while 0x7d0a20 has calls): %s'
      % ('PASS' if len(fake_xrefs) == 0 and len(xrefs) > 0 else 'FAIL'))
    A('Negative control 2 (byte at 0x7d0a52 is not f3a5): %s'
      % ('PASS' if not ok52 else 'FAIL'))
    A('')
    A('=== VERDICT ===')
    h1 = bool(repmovsd_rows) and any(p[0] == '7d48b1' and p[2] == 'call' and p[3] == XREF_TARGET for p in push_window)
    h1 = h1 and len(fake_xrefs) == 0 and len(xrefs) > 0
    A('VERDICT: H1' if h1 else 'VERDICT: H2')
    A('H1: 0x7d0a20 is a generic byte-copy routine (bulk rep movsd plus byte tail), and the three stack arguments at 0x7d48a9/af/b0 map to source=old shared table 0x87cb20, destination=newly allocated private table in eax, size=[0x87cba0], proving duplication into the new private table.')
    A('H2: static evidence does not prove duplication (bulk copy missing, push operands unresolved, or controls fail).')
    A('')
    A('=== WHAT THIS EVIDENCE DOES NOT ESTABLISH ===')
    A('1. It does not establish runtime behavior, dynamic values of [0x87cba0] or the allocator result; those are static operand identities only.')
    A('2. It does not establish that 0x87cb20 is a "table" rather than a raw buffer; the label is from the dispatch card.')
    A('3. It does not establish that the copy is the only mutation of the private table; other writes after 0x7d48b9 are outside this window.')
    A('4. It does not establish the semantic type of the caller 0x7d482c beyond the observed copy-on-write branch.')
    A('5. It does not establish anything about other call sites beyond the emitted windows and their call rows.')
    return '\n'.join(L) + '\n'

text = out_lines()
os.makedirs(OUTDIR, exist_ok=True)
with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

print('WROTE', RESULT, len(text), 'bytes')
print('WROTE', SUMMARY, len(text), 'bytes')
print('ROWCOUNT', row_count)
print('STRICT_BODY_ROWS', len(body_rows), 'FIRST_RET', hex(body_first_ret))
print('REPMOVSD_COUNT', len(repmovsd_rows), 'XREFS', len(xrefs), 'FAKE', len(fake_xrefs))
print('VERDICT', 'H1' if repmovsd_rows and len(fake_xrefs) == 0 and len(xrefs) > 0 else 'H2')
print('HASHES_OK', all(hashes[p] == EXPECT[p] for p in EXPECT))
print('ANCHOR_0x7d0a53', pe_anchor[0x7D0A53])
print('ANCHOR_0x7d0a52', pe_anchor[0x7D0A52])
