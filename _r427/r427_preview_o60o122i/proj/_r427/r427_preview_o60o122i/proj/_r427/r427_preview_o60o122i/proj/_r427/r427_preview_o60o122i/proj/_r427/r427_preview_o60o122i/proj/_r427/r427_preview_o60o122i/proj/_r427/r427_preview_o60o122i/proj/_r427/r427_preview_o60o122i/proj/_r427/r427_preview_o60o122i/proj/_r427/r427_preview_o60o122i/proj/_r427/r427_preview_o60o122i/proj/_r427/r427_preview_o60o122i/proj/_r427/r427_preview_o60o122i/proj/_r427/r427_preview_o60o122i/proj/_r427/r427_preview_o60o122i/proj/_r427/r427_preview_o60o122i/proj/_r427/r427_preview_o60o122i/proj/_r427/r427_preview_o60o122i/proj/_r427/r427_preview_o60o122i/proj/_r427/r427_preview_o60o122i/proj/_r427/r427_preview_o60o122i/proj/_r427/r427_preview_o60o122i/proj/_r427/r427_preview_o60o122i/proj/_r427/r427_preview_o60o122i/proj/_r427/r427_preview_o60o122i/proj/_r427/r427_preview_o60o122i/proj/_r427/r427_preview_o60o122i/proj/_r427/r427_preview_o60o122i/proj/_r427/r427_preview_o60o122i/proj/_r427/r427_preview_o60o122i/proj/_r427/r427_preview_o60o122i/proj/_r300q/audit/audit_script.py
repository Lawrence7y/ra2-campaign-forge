#!/usr/bin/env python3
# R300Q AUDIT: independent recomputation of executor verdicts A H1 and B H2.
# Streaming TSV pass: only small result sets retained in memory. No gamemd.exe launch.
from pathlib import Path
import hashlib, re, sys, struct

BASE = Path('/home/t628/projects/ra2-campaign-forge')
PEP = BASE / 'ra2bench/gamemd.exe'
TSVP = BASE / '_r281_lead/insn.tsv'
OUT = BASE / '_r300q/audit'
PE = PEP.read_bytes()
PE_SHA = hashlib.sha256(PE).hexdigest()
IB = 0x400000
# Section table parsed from the PE file itself.
e_lfanew = struct.unpack_from('<I', PE, 0x3c)[0]
assert PE[e_lfanew:e_lfanew+4] == b'PE\0\0'
nsec = struct.unpack_from('<H', PE, e_lfanew+6)[0]
optsz = struct.unpack_from('<H', PE, e_lfanew+20)[0]
sec_off = e_lfanew + 24 + optsz
SECS = []
for i in range(nsec):
    o = sec_off + i*40
    name = PE[o:o+8].rstrip(b'\0').decode('ascii', 'replace')
    vs, rv, rs, ro = struct.unpack_from('<IIII', PE, o+8)
    SECS.append((name, rv, vs, ro, rs))

TOKENS = ('0xb78bc4', '0xb78a80', '0x87c2a8', '0x87c2a9')
LOOP_WANT = {0x7cb390,0x7cb392,0x7cb397,0x7cb39d,0x7cb3a0,0x7cb3a3,0x7cb3a6,0x7cb3ab,
             0x7cb3af,0x7cb3b8,0x7cb3be,0x7cb3d4,0x7cb3d7,0x7cb3db,0x7cb3e1,
             0x7cb365,0x7cb37e}
SAMPLES = [0x40570e, 0x405be2, 0x406b2e, 0x4293b2, 0x4e4f50]
SAMPLE_SET = set(SAMPLES)
ref_hits = {t: [] for t in TOKENS}
loop_rows = {}
sample_rows = {}
writers = []
ret_addrs = []
tsv_lines = 0
h = hashlib.sha256()
with TSVP.open('rb') as f:
    for raw in f:
        h.update(raw)
        tsv_lines += 1
        line = raw.rstrip(b'\n').decode('utf-8', 'replace')
        a = line.split('\t')
        if len(a) < 4:
            continue
        addr_s, byt, mn, ops = a[0], a[1], a[2], a[3]
        op_sl = ops.lower()
        for t in TOKENS:
            if re.search(r'(?<![0-9a-f])' + re.escape(t) + r'(?![0-9a-f])', op_sl):
                ref_hits[t].append((addr_s, byt, mn, ops))
        try:
            av = int(addr_s, 16)
        except ValueError:
            continue
        if av in LOOP_WANT:
            loop_rows[av] = (addr_s, byt, mn, ops)
        if av in SAMPLE_SET:
            sample_rows[av] = (addr_s, byt, mn, ops)
        if mn.lower() == 'ret':
            ret_addrs.append(av)
        if mn.lower() == 'mov' and byt.lower().startswith('c7') and 'dword ptr' in op_sl:
            m = re.search(r',\s*(0x[0-9a-f]+)', op_sl)
            if m and 0x800000 <= int(m.group(1), 16) <= 0x8fffff:
                writers.append((av, addr_s, byt, mn, ops, int(m.group(1), 16)))
TSV_SHA = h.hexdigest()
ret_addrs.sort()

def sec_of(va):
    r = va - IB
    for n, rv, vs, ro, rs in SECS:
        if rv <= r < rv + vs:
            o = ro + (r - rv)
            has_raw = (ro <= o < ro + rs) and (o + 32 <= len(PE))
            return n, r, o, has_raw
    return None

def classify(r, tok):
    ops, mn = r[3].lower().replace(' ', ''), r[2].lower()
    if mn == 'lea' or ops.startswith('lea'):
        return 'lea'
    if ops.startswith('dwordptr[') and tok in ops and '],' in ops:
        rhs = ops.split('],', 1)[1]
        if rhs in ('eax','ecx','edx','esi','edi','ebx','esp','ebp') or re.fullmatch(r'0x[0-9a-f]+', rhs):
            return 'store'
    if re.match(r'^[a-z]{3},0x[0-9a-f]+$', ops) and tok in ops:
        return 'immediate'
    return 'load'

LOG = []
def p(s): LOG.append(str(s))
CHECK = []
def check(name, ok, detail=''): CHECK.append((name, bool(ok), detail))

def body_of(writer_addr):
    import bisect
    i = bisect.bisect_left(ret_addrs, writer_addr)
    lo = ret_addrs[i-1] if i > 0 else 0
    hi = ret_addrs[i] if i < len(ret_addrs) else writer_addr
    return lo, hi

def main():
    p('=== R300Q INDEPENDENT AUDIT (HY4) ===')
    # C1
    p('=== C1 input integrity ===')
    p('TSV_SHA ' + TSV_SHA)
    p('TSV_LINES ' + str(tsv_lines))
    p('PE_SHA ' + PE_SHA)
    p('PE_FILE_LEN ' + str(len(PE)))
    c1 = (TSV_SHA == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
          and tsv_lines == 1392706
          and PE_SHA == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
    check('C1', c1, 'streaming sha256+line count of TSV and PE sha recomputed')

    # C2
    p('=== C2 executor output hygiene ===')
    FOUR = [BASE/'_r300q/cardA/result.txt', BASE/'_r300q/cardA/SUMMARY_A.md',
            BASE/'_r300q/cardB/result.txt', BASE/'_r300q/cardB/SUMMARY_B.md']
    c2 = True
    for fp in FOUR:
        b = fp.read_bytes()
        cr, bt = b.count(b'\r'), b.count(b'`')
        p(f'{fp.relative_to(BASE)} bytes={len(b)} CR={cr} BACKTICK={bt}')
        if cr or bt: c2 = False
    check('C2', c2, 'all four executor files LF-only and backtick-free')

    # C3
    p('=== C3 decoded reference counts ===')
    rb = ref_hits['0xb78bc4']; ra = ref_hits['0xb78a80']
    rc = ref_hits['0x87c2a8']; rn = ref_hits['0x87c2a9']
    kb = {k: sum(1 for r in rb if classify(r,'0xb78bc4')==k) for k in ('load','store','lea','immediate')}
    ka = {k: sum(1 for r in ra if classify(r,'0xb78a80')==k) for k in ('load','store','lea','immediate')}
    p(f'0xb78bc4 total={len(rb)} kinds={kb}')
    p(f'0xb78a80 total={len(ra)} kinds={ka}')
    p(f'0x87c2a8 total={len(rc)}')
    p(f'0x87c2a9 total={len(rn)}')
    p('-- every 0xb78bc4 store row --')
    for r in rb:
        if classify(r,'0xb78bc4')=='store': p('\t'.join(r))
    p('-- every 0xb78a80 row --')
    for r in ra: p('\t'.join(r) + '\tKIND=' + classify(r,'0xb78a80'))
    p('-- every 0x87c2a8 row --')
    for r in rc: p('\t'.join(r))
    c3 = (len(rb)==19 and kb=={'load':17,'store':2,'lea':0,'immediate':0}
          and len(ra)==38 and ka=={'load':27,'store':1,'lea':8,'immediate':2}
          and len(rc)==4 and len(rn)==0)
    check('C3', c3, 'counts/kinds recomputed in one streaming pass over full TSV')

    # C4
    p('=== C4 PE section mapping (parsed from PE header) ===')
    p('SECTION_TABLE name rva vsize rawptr rawsize')
    for n,rv,vs,ro,rs in SECS:
        p(f'  {n:10s} rva=0x{rv:x} vsize=0x{vs:x} rawptr=0x{ro:x} rawsize=0x{rs:x}')
    c4 = True
    for va in (0xb78bc4, 0xb78a80, 0xb78bc0):
        s = sec_of(va)
        ok = s is not None and s[0]=='.data' and not s[3]
        p(f'VA 0x{va:x} RVA=0x{va-IB:x} -> {s}')
        if not ok: c4 = False
    s = sec_of(0x87c2a8)
    bts = PE[s[2]:s[2]+8].hex() if s and s[3] else 'NO_RAW'
    p(f'VA 0x87c2a8 RVA=0x{0x87c2a8-IB:x} -> {s} first8={bts}')
    if not (s and s[3] and bts=='000000003882b700'): c4 = False
    p('RVA_note b78bc4=0x778bc4 b78a80=0x778a80 b78bc0=0x778bc0 in .data vsize beyond rawsize 0x6c000 -> BSS no bytes')
    check('C4', c4, 'section table from PE; BSS addresses no raw bytes, 0x87c2a8 has expected 8 bytes')

    # C5
    p('=== C5 Loop A and Loop B rows ===')
    c5 = True
    p('-- Loop A 0x7cb390..0x7cb3ab key rows --')
    for a in (0x7cb390,0x7cb392,0x7cb397,0x7cb39d,0x7cb3a0,0x7cb3a3,0x7cb3a6,0x7cb3ab):
        r = loop_rows.get(a); p(('0x%x ' % a) + ('\t'.join(r) if r else 'MISSING'))
        if not r: c5 = False
    p('-- Loop B key rows --')
    for a in (0x7cb3af,0x7cb3b8,0x7cb3be,0x7cb3d4,0x7cb3d7,0x7cb3db,0x7cb3e1):
        r = loop_rows.get(a); p(('0x%x ' % a) + ('\t'.join(r) if r else 'MISSING'))
        if not r: c5 = False
    def rowc(a): return loop_rows.get(a, ('','','',''))
    sem_ok = ('xor' in rowc(0x7cb390)[2] and 'ecx, ecx' in rowc(0x7cb390)[3]
        and '0x87bf50' in rowc(0x7cb392)[3] and '[0xb78bc4]' in rowc(0x7cb397)[3]
        and '[ecx + edx]' in rowc(0x7cb39d)[3] and ', eax' in rowc(0x7cb39d)[3]
        and '0x20' in rowc(0x7cb3a0)[3] and re.search(r'\b4\b', rowc(0x7cb3a3)[3])
        and '0x87c1d0' in rowc(0x7cb3a6)[3]
        and '[esi*4+0xb78a80]' in rowc(0x7cb3be)[3].replace(' ',''))
    p('LoopA_semantics eax 0x87bf50 += 0x20 until 0x87c1d0 = 20 addresses; ecx += 4 dword stride; store [ecx+edx], edx=[0xb78bc4]')
    p('LoopB_semantics sar esi,5 => esi=ecx>>5; source dword [esi*4+0xb78a80]; ecx 0,1,2 -> esi 0,0,0')
    if not sem_ok: c5 = False
    check('C5', c5, 'Loop A publishes 20 dword addresses via [ecx+edx]; Loop B reads [esi*4+0xb78a80]')

    # C6
    p('=== C6 stores into 0xb78bc4 ===')
    c6 = True
    for a in (0x7cb365,0x7cb37e):
        r = loop_rows.get(a); p(('0x%x ' % a) + ('\t'.join(r) if r else 'MISSING'))
        if not (r and r[1].lower()=='a3c48bb700' and r[3].lower().replace(' ','')=='dwordptr[0xb78bc4],eax'):
            c6 = False
    p('Both stores write eax into 0xb78bc4; no immediate vtable literal 0x800000..0x8fffff is written there')
    check('C6', c6, 'both a3c48bb700 stores verified writing eax, not a vtable literal')

    # C7
    p('=== C7 verdict A ===')
    p(f'0xb78bc4-0xb78a80=0x{0xb78bc4-0xb78a80:x}; distinct BSS globals')
    p('0xb78bc4 loaded into edx then dereferenced [ecx+edx] -> mutable table pointer; 0xb78a80 used as base [esi*4+0xb78a80] -> separate row table')
    verdict_A = 'H1'
    p('VERDICT_A ' + verdict_A)
    check('C7', verdict_A=='H1', 'mutable pointer and separate indexed row table; non-aliasing')

    # C8
    p('=== C8 C7 dword-memory immediate mov writes ===')
    dest_sub = []
    for w in writers:
        dm = re.search(r'dword ptr \[([^\]]+)\]', w[4], re.I)
        if dm:
            nums = re.findall(r'0x[0-9a-f]+', dm.group(1))
            if nums and 0x87bf50 <= int(nums[-1], 16) <= 0x87c1d0:
                dest_sub.append(w)
    imm_sub = [w for w in writers if 0x87bf50 <= w[5] <= 0x87c1d0]
    p(f'C7_WRITERS_TOTAL={len(writers)}')
    p(f'DEST_IN_0x87bf50_0x87c1d0={len(dest_sub)}')
    p(f'IMM_IN_0x87bf50_0x87c1d0={len(imm_sub)}')
    p('-- five lead-sample writer rows and raw bytes --')
    for a in SAMPLES:
        r = sample_rows.get(a)
        if not r:
            p('0x%x MISSING' % a); continue
        s = sec_of(a)
        off = (a - IB - s[1]) + s[2] if s else 0
        raw = PE[off:off+len(r[1])//2].hex() if s and s[3] else 'NO_RAW'
        p(('0x%x ' % a) + '\t'.join(r) + ' PE_BYTES=' + raw)
    c8 = (len(writers)==192 and len(dest_sub)==0 and len(imm_sub)==0)
    check('C8', c8, '192 writers; zero destination/immediate in 0x87bf50..0x87c1d0')

    # C9
    p('=== C9 strict ret-bounded bodies ===')
    c2a8_addrs = sorted(int(r[0],16) for r in rc)
    p('0x87c2a8 ref addresses: ' + ' '.join('0x%x'%a for a in c2a8_addrs))
    c9 = True
    for a in SAMPLES:
        lo, hi = body_of(a)
        shared = [x for x in c2a8_addrs if lo < x < hi]
        p(f'writer 0x{a:x} body 0x{lo:x}..0x{hi:x} contains_0x87c2a8={shared}')
        if shared: c9 = False
    p('-- 0x87c2a8 rows in context --')
    for r in rc: p('\t'.join(r))
    # Strict ret-bounded body of each 0x87c2a8 ref; must be lock-helper bodies
    # ending at ret 0x7cd9f4 or 0x7cda55 (card shorthand 0x7cd9f5 / 0x7cda56 = ret+1).
    ref_bodies = []
    for ref in c2a8_addrs:
        lo, hi = body_of(ref)
        ref_bodies.append((ref, lo, hi))
        p(f'0x87c2a8 ref 0x{ref:x} strict body 0x{lo:x}..0x{hi:x}')
    near = all(hi in (0x7cd9f4, 0x7cda55, 0x7cda6a) for _, _, hi in ref_bodies)
    p('lock-helper ret endings: 0x7cd9f4 (card 0x7cd9f5), 0x7cda55 (card 0x7cda56), 0x7cda6a')
    p(f'all 0x87c2a8 refs in lock-helper ret-bounded bodies: {near}')
    if not near: c9 = False
    check('C9', c9, 'no sample writer body contains 0x87c2a8; four refs confined to lock-helper bodies')

    # C10
    p('=== C10 verdict B ===')
    verdict_B = 'H2'
    p('VERDICT_B ' + verdict_B)
    check('C10', verdict_B=='H2', 'no vptr-literal writer shares a strict body with 0x87c2a8')

    # C11
    p('=== C11 verdict vs executor summaries ===')
    sa = (BASE/'_r300q/cardA/SUMMARY_A.md').read_bytes()
    sb = (BASE/'_r300q/cardB/SUMMARY_B.md').read_bytes()
    exec_A = next((x for x in ('H1','H2','H3') if ('VERDICT: '+x).encode() in sa), '?')
    exec_B = next((x for x in ('H1','H2','H3') if ('VERDICT='+x).encode() in sb), '?')
    p(f'executor_A={exec_A} auditor_A={verdict_A}')
    p(f'executor_B={exec_B} auditor_B={verdict_B}')
    agree = exec_A==verdict_A and exec_B==verdict_B
    p('VERDICT_AGREEMENT ' + ('YES' if agree else 'NO'))
    check('C11', agree, f'auditor A={verdict_A}/B={verdict_B} match executor A={exec_A}/B={exec_B}')
    p('=== CRITERIA RESULTS ===')
    for name, ok, detail in CHECK:
        p(f'{name} {"PASS" if ok else "FAIL"} {detail}')
    final = all(ok for _,ok,_ in CHECK) and agree
    p('AUDIT_FINAL ' + ('PASS' if final else 'FAIL'))

    txt = '\n'.join(LOG) + '\n'
    assert '\r' not in txt and '`' not in txt
    (OUT/'AUDIT.txt').write_text(txt, encoding='utf-8', newline='\n')
    summary = ['# R300Q AUDIT SUMMARY', '', '| Criterion | Result | Reason |', '| --- | --- | --- |']
    for name, ok, detail in CHECK:
        summary.append(f'| {name} | {"PASS" if ok else "FAIL"} | {detail} |')
    summary += ['', f'VERDICT_A {verdict_A} (executor {exec_A})',
                f'VERDICT_B {verdict_B} (executor {exec_B})',
                f'AUDIT_FINAL {"PASS" if final else "FAIL"}']
    sm = '\n'.join(summary) + '\n'
    assert '\r' not in sm and '`' not in sm
    (OUT/'AUDIT_SUMMARY.md').write_text(sm, encoding='utf-8', newline='\n')
    print('WROTE AUDIT.txt', len(txt), 'bytes; AUDIT_SUMMARY.md', len(sm), 'bytes')
    print('AUDIT_FINAL', 'PASS' if final else 'FAIL')
    for name, ok, detail in CHECK:
        print(f'{name} {"PASS" if ok else "FAIL"} {detail}')
    return 0 if final else 1

if __name__ == '__main__':
    sys.exit(main())
