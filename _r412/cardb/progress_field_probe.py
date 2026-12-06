#!/usr/bin/env python3
"""R412 Card B single-run evidence collector.

Goal: identify upper consumer of [edx+0x284] ms float written from 0x408560,
and the second divide-by-1000 near 0x7208dc. Read-only static analysis.
"""
import hashlib, json, os, re, struct, sys, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r412/cardb"
WIN_MAIN_LO, WIN_MAIN_HI = 0x720880, 0x7209a0
WIN_BACK_LO, WIN_BACK_HI = 0x720700, 0x720a40
WIN_KEY_LO, WIN_KEY_HI = 0x7208b0, 0x720920
CALL560 = 0x408560
SITE = 0x7208ce
CHUNK = 65536

def sha(b):
    return hashlib.sha256(b).hexdigest()

exe_bytes = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = None
for s in pe.sections:
    if s.Name.rstrip(b'\x00') == b'.text':
        text = s
        break
if text is None:
    sys.exit("no .text section")
text_va = base + text.VirtualAddress
text_size = text.SizeOfRawData
text_data = text.get_data()
if len(text_data) > text_size:
    text_data = text_data[:text_size]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def slice_va(lo, hi):
    a = max(0, lo - text_va)
    b = min(len(text_data), hi - text_va)
    return text_data[a:b], text_va + a

def detail_rows(lo, hi):
    data, v = slice_va(lo, hi)
    rows = []
    for insn in md.disasm(data, v):
        rows.append(dict(addr='0x%x' % insn.address, bytes=insn.bytes.hex(),
                         mnem=insn.mnemonic, op=insn.op_str, size=insn.size))
    return rows

PAT284 = re.compile(r'\[[^\]]*\b0x284\b[^\]]*\]')

def tag(r):
    ts = []
    if r['mnem'] == 'call' and ('0x%x' % CALL560) in r['op']:
        ts.append('CALL_408560')
    if r['mnem'] in ('fild','fstp','fld','fst','fadd','fmul','fsub','fdiv','fcom','fcomp') and '0x284' in r['op']:
        ts.append('FP_284')
    if r['mnem'] == 'push' and r['op'].strip() in ('0x1000', '1000', '0x3e8'):
        ts.append('PUSH_1000')
    if r['mnem'] in ('div', 'idiv'):
        ts.append('DIV')
    if PAT284.search(r['op']):
        ts.append('DISP284')
    return ts

win_main = detail_rows(WIN_MAIN_LO, WIN_MAIN_HI)
for r in win_main:
    r['tags'] = tag(r)
win_back = detail_rows(WIN_BACK_LO, WIN_BACK_HI)
win_key = detail_rows(WIN_KEY_LO, WIN_KEY_HI)
for r in win_key:
    r['tags'] = tag(r)

exe_sha = sha(exe_bytes)
text_sha = sha(text_data)
win_main_sha = sha(slice_va(WIN_MAIN_LO, WIN_MAIN_HI)[0])
win_key_sha = sha(slice_va(WIN_KEY_LO, WIN_KEY_HI)[0])

# ---- full .text streaming lite scan (64KB chunks, release each) ----
# To avoid missing instructions that straddle a 64KB boundary, we decode each
# chunk starting at a safe rollback point (up to 16 bytes back) and keep only
# instructions whose first byte lies in the nominal chunk range.
disp284 = []
calls560 = []
off = 0
total_insns = 0
nchunks = 0
MAX_INSN = 16
while off < len(text_data):
    nominal_end = min(off + CHUNK, len(text_data))
    decode_start = max(off - MAX_INSN, 0)
    chunk = text_data[decode_start:nominal_end]
    insns = list(mdl.disasm_lite(chunk, text_va + decode_start))
    nchunks += 1
    kept = 0
    for (addr, size, mnem, op) in insns:
        addr_off = addr - text_va
        if not (off <= addr_off < nominal_end):
            continue
        kept += 1
        if PAT284.search(op):
            disp284.append(dict(addr='0x%x' % addr, size=size, mnem=mnem, op=op))
        if mnem == 'call' and op.strip() == hex(CALL560):
            calls560.append(dict(addr='0x%x' % addr, size=size, mnem=mnem, op=op))
    total_insns += kept
    del insns, chunk
    off = nominal_end

# ---- detail refine each disp284 hit ----
for d in disp284:
    addr = int(d['addr'], 16)
    data, v = slice_va(addr, addr + 16)
    insn = next(md.disasm(data, v), None)
    d['access'] = '?'
    d['bytes_detail'] = ''
    if insn:
        d['bytes_detail'] = insn.bytes.hex()
        for opnd in insn.operands:
            if opnd.type == X86_OP_MEM and opnd.mem.disp == 0x284:
                a = opnd.access
                rw = []
                if a & CS_AC_READ:
                    rw.append('R')
                if a & CS_AC_WRITE:
                    rw.append('W')
                d['access'] = ''.join(rw) or '?'
                break
    d['in_main_window'] = WIN_MAIN_LO <= addr < WIN_MAIN_HI

# ---- control checks ----
site_bytes = text_data[SITE - text_va:SITE - text_va + 16]
call_ok = site_bytes[0] == 0xe8
rel = struct.unpack('<i', site_bytes[1:5])[0] if call_ok else None
site_target = SITE + 5 + rel if call_ok else None
right = list(md.disasm(site_bytes[:8], SITE))
wrong_data = slice_va(SITE + 1, SITE + 17)[0]
wrong = list(md.disasm(wrong_data, SITE + 1))

# ---- second divide-by-1000 locus ----
divs = [r for r in win_key if 'DIV' in r['tags']]
pushes1000 = [r for r in win_key if 'PUSH_1000' in r['tags']]
key_calls = [r for r in win_key if r['mnem'] == 'call']

# ---- backtrace clues (edx/ebp origin, vptr, ctor) ----
back_clues = []
for r in win_back:
    op = r['op']
    if ((r['mnem'] in ('mov', 'lea') and re.match(r'^edx,', op)) or
            (r['mnem'] == 'mov' and op == 'ebp, esp') or
            (r['mnem'] in ('mov', 'lea') and re.match(r'^(eax|ecx|esi|edi),', op) and '[' in op) or
            (r['mnem'] == 'call' and ('0x%x' % CALL560) in op) or
            (r['mnem'] == 'mov' and re.search(r'\[e[a-z]{2}[^\]]*\], offset', op))):
        back_clues.append(r)

ev = dict(
    exe=EXE,
    exe_sha256=exe_sha,
    image_base='0x%x' % base,
    text_va='0x%x' % text_va,
    text_size=text_size,
    text_len=len(text_data),
    text_sha256=text_sha,
    windows=dict(main=['0x%x' % WIN_MAIN_LO, '0x%x' % WIN_MAIN_HI, win_main_sha],
                 key=['0x%x' % WIN_KEY_LO, '0x%x' % WIN_KEY_HI, win_key_sha],
                 back=['0x%x' % WIN_BACK_LO, '0x%x' % WIN_BACK_HI]),
    scan=dict(chunk=CHUNK, nchunks_naive=nchunks, total_insns_naive=total_insns,
              note='lite scan advanced by fixed 64KB per chunk; disp284 hits re-verified by detail at exact address'),
    call560=CALL560,
    call560_sites=calls560,
    call560_site_count=len(calls560),
    disp284_hits=disp284,
    disp284_count=len(disp284),
    disp284_in_main=sum(1 for d in disp284 if d['in_main_window']),
    disp284_reads=sum(1 for d in disp284 if 'R' in d['access']),
    disp284_writes=sum(1 for d in disp284 if 'W' in d['access']),
    control=dict(site='0x%x' % SITE, site_bytes=site_bytes[:5].hex(),
                 starts_e8=call_ok, rel32=rel, target=('0x%x' % site_target) if site_target else None,
                 right_disasm=[('%s' % r.address, r.bytes.hex(), r.mnemonic + ' ' + r.op_str) for r in right],
                 wrong_disasm=[('%s' % r.address, r.bytes.hex(), r.mnemonic + ' ' + r.op_str) for r in wrong]),
    win_main=win_main,
    win_key=win_key,
    key_divs=divs,
    key_pushes1000=pushes1000,
    key_calls=key_calls,
    backtrace_clues=back_clues,
)

with open(os.path.join(OUTDIR, 'evidence.json'), 'w') as f:
    json.dump(ev, f, indent=2)

ts = datetime.datetime.now().isoformat()
with open(os.path.join(OUTDIR, 'commands.log'), 'w') as f:
    f.write("# R412 Card B evidence command log\n")
    f.write("timestamp: %s\n" % ts)
    f.write("exe: %s\n" % EXE)
    f.write("exe_sha256: %s\n" % exe_sha)
    f.write("cmd: python3 %s/progress_field_probe.py\n" % OUTDIR)
    f.write("tools: pefile=%s capstone=%s\n" % (pefile.__version__, __import__('capstone').__version__))
    f.write("mode: read-only; detail=True only on small windows and exact disp284 hits; lite 64KB streaming for full .text\n")
    f.write("windows: main=%s..%s key=%s..%s back=%s..%s\n" %
            ('0x%x' % WIN_MAIN_LO, '0x%x' % WIN_MAIN_HI, '0x%x' % WIN_KEY_LO,
             '0x%x' % WIN_KEY_HI, '0x%x' % WIN_BACK_LO, '0x%x' % WIN_BACK_HI))
    f.write("text_va=%s text_size=%d text_len=%d text_sha256=%s\n" %
            ('0x%x' % text_va, text_size, len(text_data), text_sha))
    f.write("win_main_sha256=%s win_key_sha256=%s\n" % (win_main_sha, win_key_sha))
    f.write("stats: disp284_count=%d disp284_in_main=%d reads=%d writes=%d call560_count=%d\n" %
            (len(disp284), ev['disp284_in_main'], ev['disp284_reads'], ev['disp284_writes'], len(calls560)))
    f.write("control: site_bytes=%s starts_e8=%s rel32=%s target=%s\n" %
            (site_bytes[:5].hex(), call_ok, rel, ('0x%x' % site_target) if site_target else None))

# ======= PRINT FULL SUMMARY =======
print("=== HEADER ===")
print("exe_sha256   =", exe_sha)
print("text_sha256  =", text_sha)
print("image_base   = 0x%x | text_va=0x%x | text_size=%d | text_len=%d" % (base, text_va, text_size, len(text_data)))
print("win_main_sha =", win_main_sha, "(%s..%s)" % ('0x%x'%WIN_MAIN_LO,'0x%x'%WIN_MAIN_HI))
print("win_key_sha  =", win_key_sha, "(%s..%s)" % ('0x%x'%WIN_KEY_LO,'0x%x'%WIN_KEY_HI))
print("lite scan: nchunks=%d total_insns=%d" % (nchunks, total_insns))

print("\n=== CONTROL (call 0x408560 @ 0x7208ce) ===")
print("site_bytes =", site_bytes[:5].hex(), "starts_e8 =", call_ok, "rel32 =", rel, "target =", ('0x%x'%site_target) if site_target else None)
print("RIGHT @0x7208ce:", [(r.address, r.bytes.hex(), r.mnemonic + ' ' + r.op_str) for r in right[:3]])
print("WRONG @0x7208cf:", [(r.address, r.bytes.hex(), r.mnemonic + ' ' + r.op_str) for r in wrong[:4]])
print("call560_sites =", calls560, "count =", len(calls560))

print("\n=== DISP 0x284 HITS (full .text) ===")
print("count=%d in_main=%d reads=%d writes=%d" % (len(disp284), ev['disp284_in_main'], ev['disp284_reads'], ev['disp284_writes']))
for d in disp284:
    print("  %s  %-20s %-8s %-40s acc=%s main=%s" % (d['addr'], d['bytes_detail'], d['mnem'], d['op'], d['access'], d['in_main_window']))

print("\n=== MAIN WINDOW 0x720880..0x7209a0 (tagged) ===")
for r in win_main:
    if r['tags']:
        print("  %s  %-20s %-8s %-42s %s" % (r['addr'], r['bytes'], r['mnem'], r['op'], ','.join(r['tags'])))

print("\n=== KEY WINDOW 0x7208b0..0x720920 (all) ===")
for r in win_key:
    print("  %s  %-20s %-8s %-42s %s" % (r['addr'], r['bytes'], r['mnem'], r['op'], ','.join(r['tags'])))

print("\n=== SECOND DIV/1000 LOCUS ===")
print("divs:", [(r['addr'], r['bytes'], r['mnem']+' '+r['op']) for r in divs])
print("push1000:", [(r['addr'], r['bytes'], r['mnem']+' '+r['op']) for r in pushes1000])
print("calls in key:", [(r['addr'], r['bytes'], r['op']) for r in key_calls])

print("\n=== BACKTRACE CLUES (0x720700..0x720a40) ===")
for r in back_clues:
    print("  %s  %-20s %-8s %s" % (r['addr'], r['bytes'], r['mnem'], r['op']))

print("\n=== FILES ===")
for fn in ('evidence.json', 'commands.log'):
    p = os.path.join(OUTDIR, fn)
    print("  %s %d bytes" % (fn, os.path.getsize(p)))
