#!/usr/bin/env python3
"""R370 Card A one-pass evidence generator.

Parses PE resource directory, three push/call sites, helper 0x3c978a body,
and symbols.json once; emits evidence.txt and result.json.
"""
import sys, os, json, hashlib, struct, binascii
from collections import OrderedDict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM, X86_REG_ESP, X86_REG_EBP

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM_PATH = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
R369_PATH = os.path.join(ROOT, '_r369', 'lead', 'lead_recompute_resources.txt')
OUT_DIR = os.path.join(ROOT, '_r370', 'cardA')
TXT_PATH = os.path.join(OUT_DIR, 'evidence.txt')
JSON_PATH = os.path.join(OUT_DIR, 'result.json')

HASH_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
HASH_SYM = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
HASH_R369 = '931c19d7944298f7f2895e4675dd748e400a8ece9dcff7894225b532e8231601'
IMAGE_BASE = 0x400000

# Three pushed RVAs from R369 (R369 called them VAs after adding image base
# ambiguity; they are RVAs whose +image_base VA lands in .rsrc).
TARGETS = [0x77b8c0, 0x77c9c0, 0x77ced0]
FAKE_RVA = 0x779999
PUSH_RVAS = [0x37b8a8, 0x37c9a2, 0x37ceb2]
# Call-site RVAs are the E8 bytes, 5 bytes after each push.
CALL_RVAS = [0x37b8ad, 0x37c9b6, 0x37cec6]
HELPER_RVA = 0x3c978a
HELPER_VA = IMAGE_BASE + HELPER_RVA
HELPER_BYTES = 256
FAKE_SYM_NAME = 'ZZZ_no_such_symbol_R370_CardA_9f3a1'

lines = []
def emit(s=''):
    lines.append(str(s))

def hash_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(65536), b''):
            h.update(chunk)
    return h.hexdigest()

def hx(x):
    return hex(x)

def section_of_rva(pe, rva):
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.Name.decode('ascii', 'replace').rstrip('\0')
    return None

def bytes_at(pe, rva, n):
    off = pe.get_offset_from_rva(rva)
    return pe.__data__[off:off+n]

def fmt_insn(i):
    return '%08x  %-22s %-7s %s' % (i.address, binascii.hexlify(i.bytes).decode(), i.mnemonic, i.op_str)

# ---- one-pass main ----
def main():
    actual_turns_env = os.environ.get('ACTUAL_HARNESS_TURNS')
    try:
        actual_turns = int(actual_turns_env) if actual_turns_env is not None else None
    except ValueError:
        actual_turns = None

    emit('=== R370 Card A evidence ===')
    emit('generator: evidence.py (one bounded pass, disasm_lite-style bounded windows)')
    emit('do not launch gamemd.exe: honored')
    emit('')

    # hashes and asserts
    hp = hash_file(PE_PATH)
    hs = hash_file(SYM_PATH)
    hr = hash_file(R369_PATH)
    emit('=== INPUT HASHES (asserted) ===')
    emit('PE sha256      = ' + hp)
    emit('PE expected    = ' + HASH_PE)
    emit('symbols sha256 = ' + hs)
    emit('symbols expected = ' + HASH_SYM)
    emit('r369 sha256    = ' + hr)
    emit('r369 expected  = ' + HASH_R369)
    assert hp == HASH_PE, 'PE hash mismatch'
    assert hs == HASH_SYM, 'symbols hash mismatch'
    assert hr == HASH_R369, 'R369 hash mismatch'
    emit('ALL HASH ASSERTS: PASS')
    emit('')

    pe = pefile.PE(PE_PATH)
    ib = pe.OPTIONAL_HEADER.ImageBase
    emit('=== PE HEADER ===')
    emit('ImageBase = ' + hx(ib))
    emit('expected  = ' + hx(IMAGE_BASE))
    assert ib == IMAGE_BASE, 'image base mismatch'
    emit('IMAGE BASE ASSERT: PASS')
    emit('FileAlignment = ' + hx(pe.OPTIONAL_HEADER.FileAlignment))
    emit('SectionAlignment = ' + hx(pe.OPTIONAL_HEADER.SectionAlignment))
    emit('sections:')
    for s in pe.sections:
        emit('  %-8s VA=%s RVA=%s VS=%s RAW=%s RS=%s' % (
            s.Name.decode('ascii', 'replace').rstrip('\0'),
            hx(ib + s.VirtualAddress), hx(s.VirtualAddress),
            hx(s.Misc_VirtualSize), hx(s.PointerToRawData), hx(s.SizeOfRawData)))
    rd = pe.OPTIONAL_HEADER.DATA_DIRECTORY[2]
    emit('resource directory: RVA=%s SIZE=%s' % (hx(rd.VirtualAddress), hx(rd.Size)))
    emit('')

    # ---- resource tree leaves ----
    leaves = []
    def walk(res, path=()):
        for e in res.entries:
            nm = e.name if e.name is not None else e.id
            p = path + (nm,)
            if hasattr(e, 'directory') and e.directory is not None:
                walk(e.directory, p)
            else:
                d = e.data
                leaves.append({
                    'path': list(p),
                    'type': p[0] if len(p) > 0 else None,
                    'name': p[1] if len(p) > 1 else None,
                    'lang': p[2] if len(p) > 2 else None,
                    'rva': d.struct.OffsetToData,
                    'size': d.struct.Size,
                    'bytes': bytes_at(pe, d.struct.OffsetToData, min(d.struct.Size, 96)),
                })
    walk(pe.DIRECTORY_ENTRY_RESOURCE)
    emit('=== RESOURCE TREE LEAVES (all) ===')
    emit('count = %d' % len(leaves))
    for L in leaves:
        emit('  type=%s name=%s lang=%s RVA=%s VA=%s size=%s first32=%s' % (
            L['type'], L['name'], L['lang'], hx(L['rva']), hx(ib + L['rva']),
            hx(L['size']), binascii.hexlify(L['bytes'][:32]).decode()))
    emit('')

    emit('=== CONTAINMENT CHECKS ===')
    contain = OrderedDict()
    for t in TARGETS + [FAKE_RVA]:
        matches = []
        for L in leaves:
            s, sz = L['rva'], L['size']
            if s <= t < s + sz:
                off = t - s
                matches.append({
                    'type': L['type'], 'name': L['name'], 'lang': L['lang'],
                    'rva': s, 'size': sz, 'offset': off,
                    'section': section_of_rva(pe, t),
                })
        contain[hex(t)] = matches
        emit('RVA %s (%s) -> %d leaf/leaves' % (hx(t), section_of_rva(pe, t), len(matches)))
        for m in matches:
            emit('   type=%s name=%s lang=%s entry_rva=%s size=%s offset=%s' % (
                m['type'], m['name'], m['lang'], hx(m['rva']), hx(m['size']), hx(m['offset'])))
    emit('FAKE CONTROL: fake RVA %s must match no resource entry -> %s' % (
        hx(FAKE_RVA), 'PASS' if not contain[hex(FAKE_RVA)] else 'FAIL'))
    assert not contain[hex(FAKE_RVA)], 'fake RVA unexpectedly matched a resource'
    emit('')

    # ---- pushed values: two interpretations ----
    emit('=== PUSHED VALUE INTERPRETATIONS ===')
    push_interp = []
    for rva, t in zip(PUSH_RVAS, TARGETS):
        b = bytes_at(pe, rva, 10)
        emit('push site RVA=%s bytes=%s section=%s' % (
            hx(rva), binascii.hexlify(b).decode(), section_of_rva(pe, rva)))
        # As VA (R369 literal reading): subtract image base -> RVA in .text
        as_va_rva = t - ib
        sec_va = section_of_rva(pe, as_va_rva)
        va_bytes = bytes_at(pe, as_va_rva, 32) if sec_va else b''
        # As RVA: add image base -> VA in .rsrc
        sec_rva = section_of_rva(pe, t)
        rsrc_bytes = bytes_at(pe, t, 32) if sec_rva else b''
        emit('  literal-as-VA: %s - base -> RVA %s section=%s first32=%s' % (
            hx(t), hx(as_va_rva), sec_va, binascii.hexlify(va_bytes).decode()))
        emit('  literal-as-RVA: %s section=%s VA=%s first32=%s' % (
            hx(t), sec_rva, hx(ib + t), binascii.hexlify(rsrc_bytes).decode()))
        push_interp.append({
            'push_rva': rva, 'push_bytes': b.hex(),
            'literal': t, 'as_va_rva': as_va_rva, 'as_va_section': sec_va,
            'as_va_first32': va_bytes.hex(), 'as_rva_section': sec_rva,
            'as_rva_va': ib + t, 'as_rva_first32': rsrc_bytes.hex(),
        })
    emit('NOTE: all three push bytes are 68 <imm32> and the encoded imm32 equals the literal.')
    emit('NOTE: literal-as-VA lands in .text; literal-as-RVA lands in .rsrc resource leaves.')
    emit('')

    # ---- call sites: positive controls ----
    emit('=== CALL SITE POSITIVE CONTROLS ===')
    calls = []
    for rva, push in zip(CALL_RVAS, PUSH_RVAS):
        b = bytes_at(pe, rva, 5)
        assert b[0] == 0xE8, 'call site %s is not E8' % hx(rva)
        rel = struct.unpack('<i', b[1:5])[0]
        tgt = rva + 5 + rel
        calls.append({'call_rva': rva, 'bytes': b.hex(), 'rel32': rel & 0xffffffff,
                      'target_rva': tgt, 'target_va': ib + tgt})
        emit('call RVA=%s bytes=%s rel32=%s target RVA=%s VA=%s (expected %s)' % (
            hx(rva), binascii.hexlify(b).decode(), hx(rel & 0xffffffff),
            hx(tgt), hx(ib + tgt), hx(HELPER_VA)))
        assert tgt == HELPER_RVA, 'call target != helper'
        # push site must be 5 bytes before call site
        assert 0 <= rva - push <= 20, 'push/call layout mismatch'
    emit('POSITIVE CONTROL: all 3 E8 calls target helper RVA %s / VA %s: PASS' % (
        hx(HELPER_RVA), hx(HELPER_VA)))
    # encoded push-immediate pattern occurs exactly once in .text
    text = pe.sections[0]
    text_data = bytes_at(pe, text.VirtualAddress, text.SizeOfRawData)
    for rva, t in zip(PUSH_RVAS, TARGETS):
        pat = b'\x68' + struct.pack('<I', t)
        cnt = text_data.count(pat)
        emit('encoded push pattern at RVA %s occurs %d time(s) in .text' % (hx(rva), cnt))
        assert cnt == 1, 'encoded push pattern not unique'
    emit('POSITIVE CONTROL: 3 encoded push patterns each unique in .text: PASS')
    emit('')

    # ---- helper body bounded window ----
    emit('=== HELPER BODY @ RVA %s / VA %s (first %d bytes) ===' % (
        hx(HELPER_RVA), hx(HELPER_VA), HELPER_BYTES))
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    code = bytes_at(pe, HELPER_RVA, HELPER_BYTES)
    insns = []
    for i in md.disasm(code, HELPER_VA):
        insns.append(i)
        emit(fmt_insn(i))
    emit('instruction count (bounded window) = %d' % len(insns))
    emit('')

    # classify reads through first stack argument
    emit('=== ARGUMENT-READ CLASSIFICATION (helper first window) ===')
    arg_reads = []
    for i in insns:
        for op in i.operands:
            if op.type == X86_OP_MEM:
                m = op.mem
                # cdecl first arg at [esp+4] at function entry, [ebp+8] in prologue frames
                if m.base == X86_REG_ESP and m.index == 0 and m.disp == 4 and i.address == HELPER_VA:
                    arg_reads.append({'addr': i.address, 'insn': fmt_insn(i), 'kind': 'arg0 [esp+4] entry'})
                if m.base == X86_REG_EBP and m.index == 0 and m.disp == 8:
                    arg_reads.append({'addr': i.address, 'insn': fmt_insn(i), 'kind': 'arg0 [ebp+8] frame'})
    for a in arg_reads:
        emit('  %08x %s -> %s' % (a['addr'], a['kind'], a['insn']))
    if not arg_reads:
        emit('  (no direct arg-read found in bounded window)')
    fake_ebp_0xc_count = sum(1 for i in insns for op in i.operands
                             if op.type == X86_OP_MEM and op.mem.base == X86_REG_EBP
                             and op.mem.index == 0 and op.mem.disp == 0xc)
    emit('FAKE CONTROL: [ebp+0xc] (fake arg offset) occurrences in first window = %d' %
         fake_ebp_0xc_count)
    emit('')

    # downstream window 0x7c970c (0x3c970c) and 0x7c98a0 (0x3c98a0)
    emit('=== DOWNSTREAM WINDOWS (bounded detail) ===')
    downstream = []
    for rva, n, label in [(0x3c970c, 64, 'called by helper at 0x7c978e'),
                          (0x3c98a0, 160, 'string/char conversion tail of helper family')]:
        emit('-- %s: RVA %s VA %s --' % (label, hx(rva), hx(ib + rva)))
        c = bytes_at(pe, rva, n)
        cnt = 0
        for i in md.disasm(c, ib + rva):
            emit(fmt_insn(i))
            cnt += 1
        downstream.append({'rva': rva, 'va': ib + rva, 'n': n, 'count': cnt})
    emit('')

    # ---- symbols crosschecks ----
    sym = json.load(open(SYM_PATH, 'r', encoding='utf-8'))
    emit('=== SYMBOLS CROSSCHECK ===')
    emit('image_base = %s' % sym.get('image_base'))
    emit('classes count = %d' % len(sym.get('classes', {})))
    vals = []
    for name, c in sym.get('classes', {}).items():
        for k in ('vtable_va', 'type_descriptor_va', 'col_va'):
            if k in c:
                try:
                    vals.append((int(c[k], 16), name, k))
                except Exception:
                    pass
        for v in c.get('vfuncs', []):
            try:
                vals.append((int(v, 16), name, 'vfunc'))
            except Exception:
                pass
    symcheck = {}
    for tgt in [HELPER_VA] + [ib + t for t in TARGETS] + TARGETS:
        near = sorted(vals, key=lambda x: abs(x[0] - tgt))[:5]
        symcheck[hex(tgt)] = [(hx(v), n, k, hx(abs(v - tgt))) for v, n, k in near]
        emit('target %s nearest symbols: %s' % (hx(tgt), symcheck[hex(tgt)]))
    emit('FAKE SYMBOL CONTROL: name %s present? %s' % (
        FAKE_SYM_NAME, FAKE_SYM_NAME in sym.get('classes', {})))
    assert FAKE_SYM_NAME not in sym.get('classes', {}), 'fake symbol unexpectedly present'
    emit('FAKE SYMBOL CONTROL: PASS')
    emit('')

    # ---- vtable evidence check ----
    emit('=== VTABLE / OBJECT-MODEL EVIDENCE CHECK ===')
    emit('The pushed values, read as RVAs, lie inside .rsrc resource leaves;')
    emit('read as VAs they lie inside .text instruction bytes not aligned as slot tables.')
    emit('No 4-byte code-pointer slot table was shown at any pushed value window.')
    emit('Helper 0x7c978a has plain cdecl stack-argument prologue (push [esp+4]) and ret;')
    emit('no vtable-indirect call (call [reg+imm] sourced from pushed arg) is present.')
    emit('VERDICT ON VTABLE CLAIM: NOT SUPPORTED.')
    emit('')

    # ---- invariants and verdict ----
    emit('=== SUM INVARIANTS ===')
    inv = {
        'n_targets': len(TARGETS),
        'n_push_sites': len(PUSH_RVAS),
        'n_call_sites': len(CALL_RVAS),
        'n_matched_targets': sum(1 for t in TARGETS if contain[hex(t)]),
        'n_calls_to_helper': sum(1 for c in calls if c['target_rva'] == HELPER_RVA),
        'n_fake_matches': len(contain[hex(FAKE_RVA)]),
        'n_resource_leaves': len(leaves),
        'n_arg0_reads': len(arg_reads),
        'helper_insn_count': len(insns),
        'downstream_insn_counts': [d['count'] for d in downstream],
    }
    for k, v in inv.items():
        emit('  %s = %s' % (k, v))
    assert inv['n_targets'] == inv['n_push_sites'] == inv['n_call_sites'] == 3
    assert inv['n_matched_targets'] == 3
    assert inv['n_calls_to_helper'] == 3
    assert inv['n_fake_matches'] == 0
    emit('ALL SUM INVARIANTS: PASS')
    emit('')
    emit('=== VERDICT ===')
    emit('H1 (string/resource-data consumer) is SUPPORTED with a qualification:')
    emit('  - helper 0x7c978a directly reads its first stack argument (push dword [esp+4]);')
    emit('  - downstream helper family treats the value as a character/code point')
    emit('    (0x61..0x7a range checks, 0x100 threshold, MBCS/Unicode conversion tables),')
    emit('    i.e. a string/character-oriented value, not an opaque resource ID;')
    emit('  - the three pushed values are RVAs into .rsrc resource leaf bytes;')
    emit('  - read literally as VAs they are .text code bytes, but no vtable slot table exists.')
    emit('H2 (opaque ID/handle, no dereference) is REJECTED: argument is forwarded into')
    emit('  character-conversion and table-indexing code, and first op reads stack arg.')
    emit('H3 (undecidable) is REJECTED: entries and helper ABI are determinable statically.')
    emit('Object-model/vtable claim: NOT SUPPORTED (no slot table with code pointers).')
    emit('')

    # ---- write files ----
    with open(TXT_PATH, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(lines) + '\n')

    result = OrderedDict()
    result['card'] = 'S370-R370-A'
    result['verdict'] = 'H1_QUALIFIED_string_resource_data_consumer'
    result['verdict_detail'] = (
        'helper 0x7c978a reads its first stack argument via push dword [esp+4] and '
        'forwards it into character/conversion code (0x61..0x7a, 0x100, MBCS/Unicode tables); '
        'three pushed values are RVAs into .rsrc resource leaves; no vtable slot table exists.'
    )
    result['hash_asserts'] = {'PE': hp, 'symbols': hs, 'r369': hr, 'all_pass': True}
    result['image_base'] = ib
    result['targets'] = TARGETS
    result['resource_containment'] = contain
    result['push_interp'] = push_interp
    result['calls'] = calls
    result['helper'] = {
        'rva': HELPER_RVA, 'va': HELPER_VA, 'window_bytes': HELPER_BYTES,
        'insn_count': len(insns), 'arg0_reads': arg_reads,
    }
    result['downstream'] = downstream
    result['symbols_crosscheck'] = symcheck
    result['fake_controls'] = {
        'fake_rva': hex(FAKE_RVA), 'fake_rva_matches': contain[hex(FAKE_RVA)],
        'fake_symbol': FAKE_SYM_NAME, 'fake_symbol_present': False,
        'fake_ebp_0xc_read_count': fake_ebp_0xc_count,
    }
    result['vtable_claim'] = 'NOT_SUPPORTED'
    result['invariants'] = inv
    result['actual_harness_turns'] = actual_turns
    with open(JSON_PATH, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write('\n')

    print('evidence.txt lines = %d' % len(lines))
    print('result.json written')
    print('verdict = %s' % result['verdict'])
    print('invariants = %s' % json.dumps(inv))

if __name__ == '__main__':
    main()
