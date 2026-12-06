#!/usr/bin/env python3
"""R91 exec: installation-side vtable census. Read-only on gamemd.exe."""
import re, struct, json, sys, collections
import pefile

BIN = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
DIS = '/home/t628/projects/ra2-campaign-forge/_r91/_exec/disasm.txt'
OUTD = '/home/t628/projects/ra2-campaign-forge/_r91/_exec'

pe = pefile.PE(BIN, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
raw = pe.__data__
SECS = []
for s in pe.sections:
    SECS.append((s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress,
                 IB + s.VirtualAddress + s.Misc_VirtualSize,
                 s.PointerToRawData, s.SizeOfRawData))

def insec(addr, name):
    for nm, va, ve, pr, rs in SECS:
        if nm == name and va <= addr < ve:
            return True
    return False

def rdva(va):
    for nm, sva, ve, pr, rs in SECS:
        if sva <= va < ve:
            off = pr + (va - sva)
            if 0 <= off and off + 4 <= pr + rs:
                return struct.unpack('<I', raw[off:off+4])[0]
    return None

def bytes_at(va, n):
    for nm, sva, ve, pr, rs in SECS:
        if sva <= va < ve:
            off = pr + (va - sva)
            if 0 <= off and off + n <= pr + rs:
                return raw[off:off+n]
    return None

def is_vtable(V):
    """Exact predicate from the dispatch card."""
    if not insec(V, '.rdata'):
        return False
    col = rdva(V - 4)
    if col is None or not insec(col, '.rdata'):
        return False
    if rdva(col) != 0:
        return False
    td = rdva(col + 0xC)
    if td is None or not insec(td, '.data'):
        return False
    if rdva(td) != 0x7F9594:
        return False
    b = bytes_at(td + 8, 3)
    if b != b'.?A':
        return False
    dv = rdva(V)
    if dv is None or not insec(dv, '.text'):
        return False
    return True

# vtable memo
vtcache = {}
def is_vt(V):
    if V not in vtcache:
        vtcache[V] = is_vtable(V)
    return vtcache[V]

# objdump address-line: "  401000:\t53 ...\tpush..."
LINE_RE = re.compile(r'^\s*([0-9a-fA-F]{6,8}):\t([0-9a-fA-F]{2}(?: [0-9a-fA-F]{2})*)\s*\t(\S+)\s*(.*)$')
# operands: "$0x.......,OFFSET(%reg)" ; OFFSET may be 0x0, bare, or 0x14/0x30 etc.
MOV_RE = re.compile(r'^\$0x([0-9a-fA-F]+)\s*,\s*(?:(0x[0-9a-fA-F]+|0|[1-9][0-9]*)\()?\(?%(\w+)\)?$')
# simpler explicit forms
OP_RE = re.compile(r'^\$0x([0-9a-fA-F]+)\s*,\s*(?:(0x[0-9a-fA-F]+)?\(%(\w+)\)|(%\w+))$')

TARGETS = {0: 'off00', 4: 'off04', 0x14: 'off14', 0x30: 'off30'}

sites = []          # dict per site
func_cur = None     # objdump function label line "<name>:"
instr_count = 0
label_re = re.compile(r'^[0-9a-fA-F]{6,8} <(.+)>:$')

with open(DIS, 'r', errors='replace') as f:
    for ln in f:
        m = label_re.match(ln.strip())
        if m:
            func_cur = m.group(1)
            continue
        m = LINE_RE.match(ln.rstrip('\n'))
        if not m:
            continue
        instr_count += 1
        addr = int(m.group(1), 16)
        mnem = m.group(3)
        ops = m.group(4).strip()
        if mnem not in ('mov', 'movl'):
            continue
        # parse "$imm,dest"
        p = ops.split(',', 1)
        if len(p) != 2:
            continue
        src, dst = p[0].strip(), p[1].strip()
        if not src.lower().startswith('$0x'):
            continue
        try:
            imm = int(src[1:], 16)
        except ValueError:
            continue
        # dst forms: 0x0(%reg), (%reg), 0x14(%reg), 0x30(%reg), 0x4(%reg)
        # AT&T: optional displacement + "(%reg)"; bare form has no displacement.
        dm = re.match(r'^(?:(0x[0-9a-fA-F]+|[0-9]+)\()?\(?%(\w+)\)$', dst)
        if not dm:
            continue
        offs, reg = dm.group(1), dm.group(2)
        if offs is None or offs == '' or offs == '0' or offs.lower() == '0x0':
            off = 0
        else:
            try:
                off = int(offs, 16) if offs.lower().startswith('0x') else int(offs, 10)
            except ValueError:
                continue
        if off not in TARGETS:
            continue
        sites.append(dict(addr=addr, func=func_cur, off=off, imm=imm,
                          is_vt=is_vt(imm), dst=dst, reg=reg))

# counts
summary = {}
for off, key in TARGETS.items():
    ss = [s for s in sites if s['off'] == off]
    summary[key] = dict(total=len(ss), vtable=sum(s['is_vt'] for s in ss),
                        nonvtable=sum(not s['is_vt'] for s in ss))

# vtable-writing sites at offset 0
vt0 = [s for s in sites if s['off'] == 0 and s['is_vt']]

# intersection: same base register + same function
def inter(target_off):
    others = [s for s in sites if s['off'] == target_off]
    out = []
    for a in vt0:
        for b in others:
            if a['reg'] == b['reg'] and a['func'] == b['func'] and a['addr'] != b['addr']:
                out.append((a, b))
    return out

# reg is populated at site construction time
    pairs = inter(off)
    a_regs = set((a['reg'], a['func']) for a, b in pairs)
    b_regs = set((b['reg'], b['func']) for a, b in pairs)
    summary[key + '_inter'] = dict(pairs=len(pairs), unique_vt0_sites=len(a_regs),
                                   unique_other_sites=len(b_regs))

# global same-register intersection (no function constraint)
for off, key in [(0x30, 'off30'), (0x14, 'off14')]:
    others = [s for s in sites if s['off'] == off]
    regs_vt = set(s['reg'] for s in vt0)
    regs_o = set(s['reg'] for s in others)
    summary[key + '_inter_global_regs'] = dict(vt0_regs=sorted(regs_vt),
                                               other_regs=sorted(regs_o),
                                               common=sorted(regs_vt & regs_o))

# collect unique vtable addresses written at offset 0
vt_addrs = sorted(set(s['imm'] for s in vt0))
nonvt_addrs = sorted(set(s['imm'] for s in sites if s['off'] == 0 and not s['is_vt']))

result = dict(instr_count=instr_count, summary=summary,
              vt0_unique_vtables=len(vt_addrs),
              vt0_vtables=[hex(x) for x in vt_addrs],
              off0_nonvt_unique=len(nonvt_addrs),
              off0_nonvt_sample=[hex(x) for x in nonvt_addrs[:30]],
              vt0_sites=[dict(addr=hex(s['addr']), func=s['func'], imm=hex(s['imm']), reg=s['reg']) for s in vt0])

with open(OUTD + '/census.json', 'w') as f:
    json.dump(result, f, indent=1)

# print summary
print('instr_count', instr_count)
for k in sorted(summary):
    print(k, json.dumps(summary[k]))
print('vt0_unique_vtables', len(vt_addrs))
print('off0_nonvt_unique', len(nonvt_addrs))
print('vt0 sample:', [(hex(s['addr']), hex(s['imm']), s['reg']) for s in vt0[:10]])
