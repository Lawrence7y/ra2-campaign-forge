#!/usr/bin/env python3
# R284-C-AUDIT: read-only verification of 12 claims about gamemd.exe
# streaming: detail=True only on the named function windows.
import struct, hashlib, sys
import pefile
import capstone as cs

IMG = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
data = open(IMG, 'rb').read()
pe = pefile.PE(IMG, fast_load=True)
BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append((s.Name.rstrip(b'\0').decode('latin1'), BASE + s.VirtualAddress,
                 s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData))
print('== image ==')
print('sha256', hashlib.sha256(data).hexdigest())
print('size', len(data), 'ImageBase', hex(BASE), 'SizeOfImage', hex(pe.OPTIONAL_HEADER.SizeOfImage))
for n, sv, vs, pr, sr in SECS:
    print('  sec %-8s va[%08x,%08x) rawptr=%08x rawsize=%08x raw_end_va=%08x'
          % (n, sv, sv + vs, pr, sr, sv + min(vs, sr)))

def va2off(va):
    for n, sv, vs, pr, sr in SECS:
        if sv <= va < sv + vs and (va - sv) < sr:
            off = pr + (va - sv)
            if off + 1 <= len(data):
                return off
    return None

def rd(va, n=4):
    off = va2off(va)
    if off is None or off + n > len(data):
        return None
    if n == 1:
        return data[off]
    if n == 4:
        return struct.unpack_from('<I', data, off)[0]
    return data[off:off + n]

def bytes_at(va, n):
    off = va2off(va)
    if off is None:
        return None
    return data[off:off + n]

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
md.detail = True

def dis(start, end):
    off = va2off(start)
    if off is None:
        return []
    raw = data[off:off + (end - start)]
    out = []
    for ins in md.disasm(raw, start):
        out.append(ins)
        if ins.address + ins.size > end:
            break
    return out

def imms(ins):
    return [o.imm for o in ins.operands if o.type == cs.x86.X86_OP_IMM]

def is_call_to(ins, tgt):
    return ins.mnemonic == 'call' and len(ins.operands) == 1 and ins.operands[0].type == cs.x86.X86_OP_IMM and ins.operands[0].imm == tgt

def is_push_imm(ins):
    return ins.mnemonic == 'push' and len(ins.operands) == 1 and ins.operands[0].type == cs.x86.X86_OP_IMM

def mem_is(ins, idx, base=None, disp=None, index=None, size=None):
    o = ins.operands[idx]
    if o.type != cs.x86.X86_OP_MEM:
        return False
    if size is not None and o.size != size:
        return False
    if base is not None and ins.reg_name(o.mem.base) != base:
        return False
    if disp is not None and o.mem.disp != disp:
        return False
    if index is not None and (ins.reg_name(o.mem.index) if o.mem.index else None) != index:
        return False
    return True

def store_imm(ins, base=None, disp=None):
    """mov dword ptr [base+disp], imm -> (imm) else None"""
    if ins.mnemonic != 'mov' or len(ins.operands) != 2:
        return None
    if ins.operands[1].type != cs.x86.X86_OP_IMM:
        return None
    if not mem_is(ins, 0, base=base, disp=disp, size=4):
        return None
    return ins.operands[1].imm

def rtti_name(vt):
    col = rd(vt - 4)
    if not col:
        return None
    td = rd(col + 0xc)
    if not td:
        return None
    off = va2off(td + 8)
    if off is None:
        return None
    e = data.find(b'\0', off)
    return data[off:e].decode('latin1')

def func_window(start, maxlen=0x400):
    """linear sweep until first ret (C3/C2) inclusive."""
    ins = dis(start, start + maxlen)
    out = []
    for i in ins:
        out.append(i)
        if i.mnemonic in ('ret', 'retf'):
            break
    return out

VT_LO, VT_HI = 0x7e0000, 0x880000

# ---------------- P1 / P2 / P3 / P4 ----------------
print('\n== P1: function 0x532150 body window ==')
F, E = 0x532150, 0x533d1e
body = dis(F, E)
print('window', hex(F), hex(E), 'instrs', len(body),
      'first', hex(body[0].address), 'last', hex(body[-1].address), body[-1].mnemonic, body[-1].op_str)
print('last_instr_end', hex(body[-1].address + body[-1].size))
rets = [(hex(i.address), i.mnemonic, i.op_str) for i in body if i.mnemonic in ('ret', 'retf')]
print('ret_count', len(rets), rets)
other = [(hex(i.address), i.mnemonic) for i in body if i.mnemonic.startswith('j') and i.mnemonic in ('jmp',) ]
print('tail_region: instrs in [0x533d00,0x533d1e):',
      [(hex(i.address), i.mnemonic, i.op_str) for i in body if i.address >= 0x533d00])
print('any_branch_outside_body:',
      [(hex(i.address), i.mnemonic, i.op_str) for i in body
       if i.mnemonic.startswith(('j', 'call')) and imms(i) and i.mnemonic != 'call'
       and not (F <= imms(i)[0] < E)])

print('\n== P2: call 0x7c8e17 sites in body + nearest preceding push imm ==')
sites = []
for i, ins in enumerate(body):
    if is_call_to(ins, 0x7c8e17):
        j = i - 1
        prev = None
        steps = 0
        while j >= 0 and steps < 12:
            if is_push_imm(body[j]):
                prev = (hex(body[j].address), imms(body[j])[0])
                break
            if body[j].mnemonic in ('mov', 'push') and body[j].mnemonic == 'push':
                prev = (hex(body[j].address), 'non-imm')
                break
            j -= 1
            steps += 1
        sites.append({'i': i, 'call_va': ins.address, 'push': prev})
print('call_sites', len(sites))
vals = {}
for s in sites:
    v = s['push'][1] if s['push'] else None
    s['size'] = v
    vals[v] = vals.get(v, 0) + 1
print('push_imm_hist', sorted([(str(k), v) for k, v in vals.items()]))

print('\n== P3/P4: post-alloc registration form ==')
inline, ctors = [], []
for s in sites:
    i = s['i']
    w = body[i + 1:i + 7]
    vtw = None
    for k, ins in enumerate(w):
        v = store_imm(ins, base='eax', disp=0)
        if v is not None and VT_LO <= v < VT_HI:
            vtw = (k + 1, ins, v)
            break
    ca = None
    for k, ins in enumerate(w):
        if ins.mnemonic == 'call' and ins.operands[0].type == cs.x86.X86_OP_IMM:
            ca = (k + 1, ins, ins.operands[0].imm)
            break
    if vtw is not None:
        s['form'] = 'inline'
        s['vt'] = vtw[2]
        s['vt_lag'] = vtw[0]
        s['vt_va'] = vtw[1].address
        inline.append(s)
    else:
        s['form'] = 'ctor'
        s['ctor'] = ca[2] if ca else None
        s['ctor_lag'] = ca[0] if ca else None
        s['ctor_va'] = ca[1].address if ca else None
        ctors.append(s)
        s['id'] = None
        if ca:
            k = ca[0]
            for m in range(1, 7):
                if i + k - m <= i:
                    break
                ins = body[i + k - m]
                if is_push_imm(ins):
                    s['id'] = imms(ins)[0]
                    s['id_va'] = ins.address
                    break
print('inline_count', len(inline), 'ctor_count', len(ctors), 'total', len(inline) + len(ctors))
print('inline_vt_unique', len(set(s['vt'] for s in inline)))
from collections import Counter
c = Counter(s['vt'] for s in inline)
print('vt_hist_tople', [(hex(k), v) for k, v in c.most_common(6)])
print('0x7eb84c_count', c.get(0x7eb84c))
print('inline_vt_sorted', [hex(x) for x in sorted(c)])
print('inline_vt_lag_hist', sorted(Counter(s['vt_lag'] for s in inline).items()))
print('ctor_hist', [(hex(k), v) for k, v in Counter(s['ctor'] for s in ctors).most_common()])

# ---------------- P5 ----------------
print('\n== P5: 0x7eb84c RTTI + vtable slots ==')
print('rtti 0x7eb84c =', rtti_name(0x7eb84c))
print('col_ptr', hex(rd(0x7eb848) or 0))
slots = [rd(0x7eb84c + 4 * k) for k in range(11)]
print('raw_dwords', [hex(x) if x is not None else None for x in slots])
card5 = [0x535cd0, 0x535c20, 0x535c40, 0x535c70, 0x535c90, 0x535bd0, 0x535be0, 0x535bf0, 0x535cc0]
print('card9_match', slots[:9] == card5)
print('slot10_dword', hex(slots[9]) if slots[9] is not None else None,
      '(should be 0 if only 9 slots)')

# ---------------- P6 ----------------
print('\n== P6: 5 x 0x7eb84c sites, [eax+4] writes ==')
five = [s for s in inline if s['vt'] == 0x7eb84c]
for s in five:
    w = body[s['i'] + 1:s['i'] + 12]
    row = [(hex(ins.address), ins.mnemonic, ins.op_str) for ins in w]
    print('alloc_call', hex(s['call_va']), 'size', s['size'], 'vt_write', hex(s['vt_va']))
    for r in row:
        print('   ', r)

# ---------------- P7 / P8 ----------------
print('\n== P7: ctor id immediates per ctor ==')
by = {}
for s in ctors:
    by.setdefault(s['ctor'], []).append(s)
for k in sorted(x for x in by if x):
    ids = [s.get('id') for s in by[k]]
    print('ctor', hex(k), 'n', len(by[k]), 'ids', ids)
if None in by:
    print('ctor None (no .text call within 6 insns after alloc): n', len(by[None]),
          [hex(s['call_va']) for s in by[None]])
print('distinct_ctors', len([k for k in by if k]), 'nonnull_registrations', len([s for s in ctors if s['ctor']]))

print('\n== P8: vtable + RTTI written by each ctor ==')
card8 = {0x535c00: 0x7eb84c, 0x535fc0: 0x7ebe64, 0x5360b0: 0x7ebe8c, 0x5361a0: 0x7ebeb4,
         0x536290: 0x7ebedc, 0x537b40: 0x7ebf04, 0x537dd0: 0x7ebf2c, 0x537e70: 0x7ebf54,
         0x537f10: 0x7ebf7c}
for k in sorted(card8):
    fw = func_window(k)
    vt = None
    vt_va = None
    for ins in fw:
        if ins.mnemonic != 'mov' or len(ins.operands) != 2:
            continue
        if ins.operands[1].type != cs.x86.X86_OP_IMM:
            continue
        if ins.operands[0].type != cs.x86.X86_OP_MEM or ins.operands[0].size != 4:
            continue
        v = ins.operands[1].imm
        if VT_LO <= v < VT_HI:
            vt = v
            vt_va = ins.address
            break
    print('ctor', hex(k), 'body_end', hex(fw[-1].address), 'n_ins', len(fw),
          'vt', hex(vt) if vt else None, 'card', hex(card8[k]),
          'OK' if vt == card8[k] else 'MISMATCH',
          'rtti', rtti_name(vt) if vt else None)

# ---------------- P9 ----------------
print('\n== P9: 0x538780 ==')
w9 = dis(0x538780, 0x5387d0)
print('n_ins_in_[538780,5387d0)', len(w9))
for ins in w9:
    print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
end9 = None
for ins in w9:
    if ins.mnemonic in ('ret', 'retf'):
        end9 = ins.address + ins.size
print('first_ret_end', hex(end9))
print('bytes_5387a8..0x5387d0', bytes_at(0x5387a8, 0x28).hex())
print('xref_scan: rel32 branches to 0x5387b5 elsewhere in .text:')
tgt = 0x5387b5
hits = []
for n, sv, vs, pr, sr in SECS:
    if n != '.text':
        continue
    blob = data[pr:pr + sr]
    for op in (b'\xe9', b'\xe8', b'\x0f\x85', b'\x0f\x84', b'\x0f\x8c', b'\x0f\x8d',
               b'\x0f\x8e', b'\x0f\x8f', b'\x0f\x82', b'\x0f\x83'):
        start = 0
        while True:
            p = blob.find(op, start)
            if p < 0:
                break
            start = p + 1
            va = sv + p
            if op[0] == 0x0f:
                if p + 6 > len(blob):
                    continue
                rel = struct.unpack_from('<i', blob, p + 2)[0]
                ins_end = va + 6
            else:
                if p + 5 > len(blob):
                    continue
                rel = struct.unpack_from('<i', blob, p + 1)[0]
                ins_end = va + 5
            if ins_end + rel == tgt:
                hits.append((hex(va), op.hex()))
print('  branch_hits_to_5387b5', hits)

# ---------------- P10 ----------------
print('\n== P10: 0x5387d0 (8-byte append) ==')
w10 = dis(0x5387d0, 0x5388a0)
sel = []
for ins in w10:
    s = ins.mnemonic + ' ' + ins.op_str
    if (ins.mnemonic == 'lea' and '*8' in ins.op_str) or \
       ('e[abcd]i+4' in ins.op_str and 'mov' in ins.mnemonic) or \
       ('[esi]' in ins.op_str or '[esi + 4]' in ins.op_str or '[esi + 8]' in ins.op_str
        or '[esi + 0xc]' in ins.op_str or '[esi + 0x10]' in ins.op_str) or \
       ('0xa' in ins.op_str) or is_call_to(ins, 0x7c8e17) or is_call_to(ins, 0x7c8b3d) or \
       ins.mnemonic in ('ret', 'retf'):
        sel.append('%08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
print('window_instrs', len(w10), 'ret_at', [hex(i.address) for i in w10 if i.mnemonic in ('ret', 'retf')])
print('selected_lines:')
for s in sel:
    print('   ', s)
print('has_lea_edi_times8', any(i.mnemonic == 'lea' and i.op_str.startswith('edi, [ebp*8]') or
                               (i.mnemonic == 'lea' and 'ebp*8' in i.op_str) for i in w10))
print('has_call_7c8e17', any(is_call_to(i, 0x7c8e17) for i in w10),
      'n=', sum(1 for i in w10 if is_call_to(i, 0x7c8e17)))
print('has_call_7c8b3d', any(is_call_to(i, 0x7c8b3d) for i in w10),
      'n=', sum(1 for i in w10 if is_call_to(i, 0x7c8b3d)))

# ---------------- P11 ----------------
print('\n== P11: 0x5388a0 (first-call sort + bsearch) ==')
w11 = dis(0x5388a0, 0x538960)
for ins in w11:
    if is_call_to(ins, 0x7c8b48) or is_call_to(ins, 0x7c8e17) or ins.mnemonic in ('ret', 'retf') or \
       ('0x48bc20' in ins.op_str) or ('[esi + 0x10]' in ins.op_str) or ('[esi + 0xc]' in ins.op_str) or \
       ('[esi + 8]' in ins.op_str) or ins.mnemonic == 'push':
        print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
print('window_instrs_scanned', len(w11))
i11 = None
for k, ins in enumerate(w11):
    if is_call_to(ins, 0x7c8b48):
        i11 = k
        break
if i11 is not None:
    print('context_around_7c8b48:',
          [(hex(w11[k].address), w11[k].mnemonic, w11[k].op_str) for k in range(max(0, i11 - 5), i11 + 1)])
after = [(hex(w11[k].address), w11[k].mnemonic, w11[k].op_str) for k in range(i11 + 1, min(i11 + 12, len(w11)))]
print('after_7c8b48:', after)

# ---------------- P12 ----------------
print('\n== P12: BSS singletons + init ==')
for va in (0x87f658, 0x87f680):
    print(hex(va), 'file_backed', va2off(va) is not None, 'dword(if any)', rd(va))
raw_end = max(sv + min(vs, sr) for n, sv, vs, pr, sr in SECS)
print('raw_backed_max_va', hex(raw_end))
print('is_87e000_raw_end', raw_end == 0x87e000)
print('bytes 0x87dff0..0x87e000', bytes_at(0x87dff0, 16).hex() if va2off(0x87dff0) else 'n/a')
print('pad 0x40bd60..0x40bd80', bytes_at(0x40bd60, 0x20).hex())
w = dis(0x40bd70, 0x40bdc0)
for ins in w:
    print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
print('push_40bda0_at_40bd72', any(is_push_imm(i) and imms(i)[0] == 0x40bda0 and i.address == 0x40bd72 for i in w))
print('pad 0x40bdc4..0x40bdd0', bytes_at(0x40bdc4, 0x0c).hex())
w2 = dis(0x40bdd0, 0x40be10)
for ins in w2:
    print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
w3 = dis(0x40be10, 0x40be50)
for ins in w3:
    print('   %08x %-8s %s' % (ins.address, ins.mnemonic, ins.op_str))
print('nops_40bd68_40bd6f', all(b == 0x90 for b in bytes_at(0x40bd68, 8)))
print('nops_40bdca_40bdcf', all(b == 0x90 for b in bytes_at(0x40bdca, 6)))
