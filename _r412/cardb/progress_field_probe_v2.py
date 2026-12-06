#!/usr/bin/env python3
"""R412 Card B v2 robust evidence collector.

Robustness: x86 linear disasm_lite over .text desyncs on embedded data, so we
locate every candidate [reg+disp32=0x284] by deterministic BYTE PATTERN scan
(disp32 little-endian 84 02 00 00 preceded by a mod=10 modrm), then verify
each hit with detail=True disassembly at the exact address. Same for call sites.
"""
import hashlib, json, os, re, struct, sys, datetime
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_AC_READ, CS_AC_WRITE
from capstone.x86 import X86_OP_MEM

EXE = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUTDIR = "/home/t628/projects/ra2-campaign-forge/_r412/cardb"
CALL560 = 0x408560
SITE = 0x7208ce
DIVFUNC = 0x7c9380
DISP = 0x284
DISPB = struct.pack('<I', DISP)  # b'\x84\x02\x00\x00'

def sha(b):
    return hashlib.sha256(b).hexdigest()

exe_bytes = open(EXE, 'rb').read()
pe = pefile.PE(EXE, fast_load=True)
base = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b'\x00') == b'.text')
text_va = base + text.VirtualAddress
text_data = text.get_data()[:text.SizeOfRawData]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def data_at(va, n):
    off = va - text_va
    return text_data[off:off + n]

def detail_rows(lo, hi):
    out = []
    for i in md.disasm(data_at(lo, hi - lo), lo):
        out.append(dict(addr='0x%x' % i.address, bytes=i.bytes.hex(),
                        mnem=i.mnemonic, op=i.op_str, size=i.size))
    return out

exe_sha = sha(exe_bytes)
text_sha = sha(text_data)
win_main_sha = sha(data_at(0x720880, 0x7209a0 - 0x720880))

# ===== deterministic byte-pattern scan for [reg + disp32=0x284] =====
# modrm with mod=10 => [reg + disp32]; byte pattern: [opcode][modrm][84 02 00 00]
hits284 = []
i = text_data.find(DISPB)
while i != -1:
    addr = text_va + i
    if i >= 1:
        modrm = text_data[i - 1]
        mod = modrm >> 6
        if mod == 2:  # disp32 addressing
            # decode a few bytes before modrm to capture full instruction
            dec_start = max(0, i - 14)
            # attempt detail disasm from candidate starts i-1..i-3
            insn = None
            used_start = None
            for k in (i - 1, i - 2, i - 3):
                if k < 0:
                    continue
                chunk = text_data[k:i + 4 + 8]
                got = list(md.disasm(chunk, text_va + k))
                if got and got[0].address == text_va + k and \
                        any(o.type == X86_OP_MEM and o.mem.disp == DISP
                            for o in got[0].operands):
                    insn = got[0]
                    used_start = k
                    break
            info = dict(addr='0x%x' % addr, disp_off='0x%x' % i, modrm='0x%02x' % modrm,
                        raw=text_data[max(0, i - 3):i + 4].hex())
            if insn:
                access = '?'
                for o in insn.operands:
                    if o.type == X86_OP_MEM and o.mem.disp == DISP:
                        rw = []
                        if o.access & CS_AC_READ: rw.append('R')
                        if o.access & CS_AC_WRITE: rw.append('W')
                        access = ''.join(rw) or '?'
                        break
                info.update(addr_insn='0x%x' % insn.address, bytes=insn.bytes.hex(),
                            mnem=insn.mnemonic, op=insn.op_str, access=access,
                            is_float=insn.mnemonic.startswith('f'))
            else:
                info.update(addr_insn=None, bytes=None, mnem=None, op=None,
                            access='?', is_float=None, note='mod=10 but no decoded insn')
            hits284.append(info)
    i = text_data.find(DISPB, i + 1)

# ===== call 0x408560 unique via rel32 byte pattern =====
call_hits = []
for i in range(0, len(text_data) - 4):
    if text_data[i] != 0xe8:
        continue
    rel = struct.unpack('<i', text_data[i + 1:i + 5])[0]
    if text_va + i + 5 + rel == CALL560:
        call_hits.append(dict(addr='0x%x' % (text_va + i), bytes=text_data[i:i + 5].hex(),
                              rel32=rel, target='0x%x' % CALL560))

# ===== control: site bytes, aligned vs misaligned disasm =====
site_bytes = data_at(SITE, 8)
call_ok = site_bytes[0] == 0xe8
rel = struct.unpack('<i', site_bytes[1:5])[0] if call_ok else None
site_target = SITE + 5 + rel if call_ok else None
right = list(md.disasm(site_bytes[:8], SITE))
wrong = list(md.disasm(data_at(SITE + 1, 10), SITE + 1))

# ===== key windows =====
win_key = detail_rows(0x7208b0, 0x720920)
win_main_tagged = [r for r in detail_rows(0x720880, 0x7209a0)
                   if ('0x284' in r['op'] or '0x408560' in r['op'] or
                       r['op'].strip() == '0x3e8' or r['mnem'] in ('div', 'idiv'))]
divfunc = detail_rows(DIVFUNC, DIVFUNC + 0x120)
divfunc_divs = [r for r in divfunc if r['mnem'] in ('div', 'idiv', 'fdiv', 'fdivp', 'fidiv')]
# object-type clues near 0x719983 / 0x719b23
obj_neighbor = detail_rows(0x719930, 0x719b60)

ev = dict(
    exe=EXE,
    exe_sha256=exe_sha,
    image_base='0x%x' % base,
    text_va='0x%x' % text_va,
    text_size=text_size if 'text_size' in dir() else text.SizeOfRawData,
    text_sha256=text_sha,
    main_window_sha256=win_main_sha,
    method=dict(disp284='byte pattern 84 02 00 00 + modrm mod=10, verified by detail=True at exact addr',
                call560='byte pattern e8 rel32 target=0x408560'),
    disp284_byte_pattern_count=len(hits284),
    disp284_float_reads=[h for h in hits284 if h.get('is_float') and 'R' in h.get('access','')],
    disp284_float_writes=[h for h in hits284 if h.get('is_float') and 'W' in h.get('access','')],
    disp284_all=hits284,
    call560_sites=call_hits,
    call560_count=len(call_hits),
    control=dict(site='0x%x' % SITE, site_bytes=site_bytes[:5].hex(),
                 starts_e8=call_ok, rel32=rel,
                 target=('0x%x' % site_target) if site_target else None,
                 right=[(hex(i.address), i.bytes.hex(), i.mnemonic + ' ' + i.op_str) for i in right],
                 wrong=[(hex(i.address), i.bytes.hex(), i.mnemonic + ' ' + i.op_str) for i in wrong]),
    win_key=win_key,
    win_main_tagged=win_main_tagged,
    divfunc=dict(addr='0x%x' % DIVFUNC, rows=divfunc, divs=divfunc_divs),
    obj_neighbor=obj_neighbor,
)

with open(os.path.join(OUTDIR, 'evidence.json'), 'w') as f:
    json.dump(ev, f, indent=2)

with open(os.path.join(OUTDIR, 'commands.log'), 'w') as f:
    f.write("# R412 Card B v2 command log\n")
    f.write("timestamp: %s\n" % datetime.datetime.now().isoformat())
    f.write("exe: %s\nexe_sha256: %s\n" % (EXE, exe_sha))
    f.write("cmd: python3 %s/progress_field_probe_v2.py\n" % OUTDIR)
    f.write("tools: pefile=%s capstone=%s\n" % (pefile.__version__, __import__('capstone').__version__))
    f.write("mode: read-only; deterministic byte-pattern scan + per-hit detail=True\n")
    f.write("text_va=0x%x text_size=%d text_sha256=%s\n" % (text_va, text.SizeOfRawData, text_sha))
    f.write("win_main_sha256=%s\n" % win_main_sha)
    f.write("disp284_hits=%d float_reads=%d float_writes=%d call560_count=%d\n" %
            (len(hits284), len(ev['disp284_float_reads']), len(ev['disp284_float_writes']), len(call_hits)))
    f.write("control: bytes=%s e8=%s rel32=%s target=%s\n" %
            (site_bytes[:5].hex(), call_ok, rel, ('0x%x' % site_target) if site_target else None))

# ======= FULL SUMMARY =======
print("=== HEADER ===")
print("exe_sha256  =", exe_sha)
print("text_sha256 =", text_sha)
print("image_base=0x%x text_va=0x%x text_size=%d win_main_sha=%s" %
      (base, text_va, text.SizeOfRawData, win_main_sha))

print("\n=== CONTROL ===")
print("site=0x%x bytes=%s e8=%s rel32=%s target=%s" %
      (SITE, site_bytes[:5].hex(), call_ok, rel, ('0x%x'%site_target) if site_target else None))
print("RIGHT:", [(hex(i.address), i.bytes.hex(), i.mnemonic+' '+i.op_str) for i in right[:3]])
print("WRONG @+1:", [(hex(i.address), i.bytes.hex(), i.mnemonic+' '+i.op_str) for i in wrong[:4]])
print("call560 hits:", call_hits, "count=", len(call_hits))

print("\n=== DISP 0x284 BYTE-PATTERN HITS (count=%d) ===" % len(hits284))
for h in hits284:
    print("  %-10s %-22s %-8s %-42s acc=%-2s float=%s raw=%s" %
          (h.get('addr_insn') or h['addr'], h.get('bytes') or '-', h.get('mnem') or '-',
           h.get('op') or '-', h.get('access','?'), h.get('is_float'), h['raw']))

print("\n=== FLOAT 0x284 READ(S) ===")
for h in ev['disp284_float_reads']:
    print("  %s %s %s %s" % (h['addr_insn'], h['bytes'], h['mnem'], h['op']))
print("=== FLOAT 0x284 WRITE(S) ===")
for h in ev['disp284_float_writes']:
    print("  %s %s %s %s" % (h['addr_insn'], h['bytes'], h['mnem'], h['op']))

print("\n=== MAIN WINDOW 0x720880..0x7209a0 TAGGED ===")
for r in win_main_tagged:
    print("  %s %-20s %-8s %s" % (r['addr'], r['bytes'], r['mnem'], r['op']))

print("\n=== KEY WINDOW 0x7208b0..0x720920 ===")
for r in win_key:
    print("  %s %-20s %-8s %s" % (r['addr'], r['bytes'], r['mnem'], r['op']))

print("\n=== DIV FUNC 0x7c9380 (first 0x120) ===")
for r in divfunc:
    mark = ' <== DIV' if r['mnem'] in ('div','idiv','fdiv','fdivp','fidiv') else ''
    if r['mnem'] in ('push','call','div','idiv','ret','mov','pop','add','sub','imul') or mark:
        print("  %s %-20s %-8s %s%s" % (r['addr'], r['bytes'], r['mnem'], r['op'], mark))
print("DIVFUNC divs:", [(r['addr'], r['mnem'], r['op']) for r in divfunc_divs])

print("\n=== OBJECT NEIGHBOR 0x719930..0x719b60 ===")
for r in obj_neighbor:
    print("  %s %-20s %-8s %s" % (r['addr'], r['bytes'], r['mnem'], r['op']))

print("\n=== FILES ===")
for fn in ('evidence.json', 'commands.log'):
    print("  %s %d bytes" % (fn, os.path.getsize(os.path.join(OUTDIR, fn))))
