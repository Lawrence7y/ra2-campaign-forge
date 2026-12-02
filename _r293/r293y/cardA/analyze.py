#!/usr/bin/env python3
# R293Y Card A: 0x58bdc0 three-callers gap-byte and object-source static forensics.
# Pure static: PE raw bytes authoritative, TSV for instruction boundaries/disasm.
# One run emits: analyze.py (this file), evidence.json, report.txt, summary.json.
import os, sys, json, hashlib, struct
import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE  = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV  = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT  = os.path.dirname(os.path.abspath(__file__))
TARGET = 0x58bdc0
THREE = [0x578ea7, 0x57a109, 0x5856ff]
NEGCTRL = 0x585d4e
ALLOC  = 0x7c8e17
GRID   = 0x58c2c0
TEXT_BASE = 0x401000
GAP_REGS = (4, 5, 6, 7, 0x4c, 0x4d, 0x4e, 0x4f)

checks = {}
def chk(name, cond, detail=''):
    checks[name] = ('PASS' if cond else 'FAIL') + ((' | ' + detail) if detail else '')

# ---------- PE ----------
pe = pefile.PE(EXE, fast_load=True)
exe_sha = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
text_sec = None
for s in pe.sections:
    if s.Name.rstrip(b'\x00') == b'.text':
        text_sec = s
        break
if text_sec is None:
    raise SystemExit('no .text')
TEXT_RAW = text_sec.PointerToRawData
TEXT_VA  = text_sec.VirtualAddress + pe.OPTIONAL_HEADER.ImageBase
raw = open(EXE, 'rb').read()
def pe_bytes(va, n):
    off = TEXT_RAW + (va - TEXT_VA)
    return raw[off:off+n]

# ---------- TSV ----------
rows = []       # (va, byteshex, mnemonic, operands_str, full_line)
with open(TSV, 'r', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 3:
            continue
        va = int(p[0], 16)
        rows.append((va, p[1], p[2], p[3] if len(p) > 3 else '', line.rstrip('\n')))
if not all(rows[i][0] < rows[i+1][0] for i in range(len(rows)-1)):
    raise SystemExit('TSV not ascending')
N = len(rows)
vas = [r[0] for r in rows]
import bisect
def find_va(va):
    i = bisect.bisect_left(vas, va)
    return i if i < N and vas[i] == va else None
def slice_range(lo, hi):
    a = bisect.bisect_left(vas, lo)
    b = bisect.bisect_right(vas, hi)
    return rows[a:b]

# direct E8 callers of TARGET across entire TSV
def e8_target(va, hx):
    if len(hx) != 10 or not hx.startswith('e8'):
        return None
    # TSV hexbytes are in memory (little-endian) order; rel32 imm stored LE
    rel = int.from_bytes(bytes.fromhex(hx[2:10]), 'little', signed=True)
    return va + 5 + rel
all_e8 = []
for r in rows:
    t = e8_target(r[0], r[1])
    if t == TARGET:
        all_e8.append(r[0])

# ---------- x86 helpers ----------
REGS32 = ('eax','ecx','edx','ebx','esp','ebp','esi','edi')
def write_disp(hx, mnem, ops):
    """Return (base_reg, disp, width, kind) for an x86 memory write with displacement, else None.
    kind: imm / reg / mem / other."""
    o = ops.lower().replace(' ', '')
    # strip rep prefix etc
    mnem = mnem.lower()
    # only stores: mov, movsx?, movzx?, stos not relevant
    if not mnem.startswith('mov') and mnem not in ('add','sub','or','and','xor','inc','dec','cmp','test','xchg','call','push'):
        return None
    # find '[' ... ']'
    li = o.find('[')
    ri = o.find(']', li+1)
    if li < 0 or ri < 0:
        return None
    mem = o[li+1:ri]
    # parse base + disp  (allow [reg + disp], [reg+disp], [reg], [disp])
    parts = mem.split('+')
    base = None; disp = 0
    for p in parts:
        p = p.strip()
        if p in REGS32:
            base = p
        elif p.startswith('0x'):
            try: disp = int(p, 16)
            except ValueError: return None
        elif p.isdigit():
            disp = int(p)
        elif p.startswith('-0x'):
            try: disp = -int(p[3:], 16)
            except ValueError: return None
        elif '*' in p or p in REGS32:
            base = base  # scaled index ignored (none expected)
    if base is None:
        return None
    # Width from mnemonic byte/word/dword
    width = 4
    if mnem.startswith('movbyte') or mnem in ('movbyte','mov_BYTE') or hx.startswith('c6'):
        width = 1
    elif hx.startswith('c7') or hx.startswith('89') or hx.startswith('8b'):
        width = 4
    elif hx.startswith('66'):
        width = 2
    if mnem == 'cmp' or mnem == 'test':
        kind = 'cmp_read'
    elif mnem.startswith('mov'):
        # Source operand: for `mov [mem], src` src is AFTER ']'; for `mov dst, [mem]` src is BEFORE '['
        after = o[ri+1:].lstrip(', ')
        src = after if after else o[:li].rstrip(',')
        if src in ('0','1','0xffffffff') or (src.startswith('0x')) or src.isdigit():
            kind = 'imm_write'
        elif src in REGS32:
            kind = 'reg_write'
        elif '[' in src or src.startswith('dwordptr') or src.startswith('byteptr') or src.startswith('wordptr'):
            kind = 'mem_write'
        elif hx.startswith('c6') or hx.startswith('c7'):
            # opcode c6/c7 = mov imm8/imm32 to r/m -> immediate embedded in instruction bytes
            kind = 'imm_write'
        else:
            kind = 'other_write'
    elif mnem in ('add','sub','or','and','xor','inc','dec'):
        kind = 'rmw'
    else:
        kind = 'other'
    return (base, disp, width, kind)

def classify_writes(rr):
    """rr = list of rows; return list of (va,bytes,mnem,ops,base,disp,width,kind,target_reg)"""
    out = []
    for r in rr:
        va, hx, mnem, ops, _ = r
        w = write_disp(hx, mnem, ops)
        if w:
            base, disp, width, kind = w
            out.append((va, hx, mnem, ops, base, disp, width, kind))
    return out

# ---------- function boundaries ----------
def func_bounds(callsite_va):
    """Find function entry by scanning back from callsite for ret/int3 then a push or prologue.
    Find function end as next ret at same or shallower depth after callsite."""
    idx = find_va(callsite_va)
    if idx is None:
        return None, None
    # scan backward for a prior ret (0xc3 / 0xc2) or int3, then entry = first insn after it
    entry_i = 0
    for i in range(idx-1, -1, -1):
        hx = rows[i][1]
        if hx == 'c3' or hx.startswith('c2') or hx == 'cc':
            entry_i = i+1
            break
    entry = rows[entry_i][0]
    # forward: next ret after callsite
    end = None
    for i in range(idx+1, N):
        if rows[i][1] == 'c3' or rows[i][1].startswith('c2'):
            end = rows[i][0]
            break
    return entry, end

# ---------- per-caller analysis ----------
def source_chain(callsite_va, this_reg):
    """Walk back up to 15 instructions for mov reg,reg that feeds this_reg,
    and note allocator call feeding eax."""
    idx = find_va(callsite_va)
    chain = []
    cur = this_reg
    for i in range(idx-1, max(-1, idx-20), -1):
        va, hx, mnem, ops, _ = rows[i]
        o = ops.lower().replace(' ', '')
        if mnem == 'call' and e8_target(va, hx) in (ALLOC, GRID):
            chain.append({'va': hex(va), 'bytes': hx, 'ins': (mnem+' '+ops).strip(),
                          'note': ('allocator returns object base in eax' if e8_target(va,hx)==ALLOC
                                   else 'grid-slot helper returns slot in eax')})
            continue
        # mov cur, src
        if mnem == 'mov' and ',' in o:
            dst, src = o.split(',', 1)
            if dst == cur and src in REGS32 and src != 'eax':
                chain.append({'va': hex(va), 'bytes': hx, 'ins': (mnem+' '+ops).strip()})
                cur = src
        if len(chain) >= 8:
            break
    return chain

callers = []
for csva in THREE + [NEGCTRL]:
    entry, end = func_bounds(csva)
    idx = find_va(csva)
    r = rows[idx]
    # this register passed to 0x58bdc0 is ECX (fastcall this);
    # find the mov ecx,SRC immediately before the call.
    this_reg = 'ecx'
    src_reg = None
    for i in range(idx-1, max(-1, idx-10), -1):
        o = rows[i][3].lower().replace(' ', '')
        if rows[i][2].lower() == 'mov' and o.startswith('ecx,'):
            src_reg = o.split(',')[1]
            break
    pre40 = rows[max(0,idx-40):idx]
    post40 = rows[idx+1:idx+41]
    post60 = rows[idx+1:idx+61]
    # write scan on post60 for all offsets (target regs + ecx)
    writes = classify_writes(post60)
    interesting = []
    for w in writes:
        va, hx, mnem, ops, base, disp, width, kind = w
        if disp in (4,5,6,7,0x4c,0x4d,0x4e,0x4f,0x08,0x4a,0x38):
            interesting.append({'va': hex(va), 'bytes': hx, 'disasm': (mnem+' '+ops).strip(),
                                'base': base, 'disp': hex(disp), 'width': width, 'kind': kind})
    gap_writes = [x for x in interesting if int(x['disp'],16) in GAP_REGS]
    # grid/alloc call in post60, with return-value destination tracking
    special = []
    for j, rr in enumerate(post60):
        t = e8_target(rr[0], rr[1])
        if t in (ALLOC, GRID):
            # EAX holds the return value; capture via mov REG,eax.
            # Stop scanning at any intervening call (which would clobber EAX).
            dest = []
            for nx in post60[j+1:j+6]:
                no = nx[3].lower().replace(' ', '')
                if nx[2].lower() == 'call':
                    break
                if nx[2].lower()=='mov' and ',' in no:
                    dreg, sreg = no.split(',',1)
                    if sreg == 'eax':
                        dest.append({'va':hex(nx[0]),'bytes':nx[1],'disasm':(nx[2]+' '+nx[3]).strip(),'reg':dreg})
                        break
            # EAX consumed directly by a following memory write? (e.g. mov byte [eax+0x4a],1)
            if not dest:
                for nx in post60[j+1:j+4]:
                    w = write_disp(nx[1],nx[2],nx[3])
                    if w and w[0]=='eax' and w[3]!='cmp_read':
                        dest.append({'va':hex(nx[0]),'bytes':nx[1],'disasm':(nx[2]+' '+nx[3]).strip(),
                                     'reg':'eax','note':'EAX used directly as write base after 0x58c2c0'})
                        break
            special.append({'va': hex(rr[0]), 'bytes': rr[1], 'disasm': (rr[2]+' '+rr[3]).strip(),
                            'target': hex(t), 'return_dest': dest if dest else 'eax_unconsumed_in_window'})
    # grid confusion check: is 0x58c2c0 anywhere between alloc call and callsite?
    pre_window = rows[max(0,idx-40):idx]
    grid_before = [hex(rr[0]) for rr in pre_window if e8_target(rr[0],rr[1]) == GRID]
    alloc_before = [hex(rr[0]) for rr in pre_window if e8_target(rr[0],rr[1]) == ALLOC]
    callers.append({
        'va': hex(csva),
        'call_site': hex(csva),
        'call_bytes': r[1],
        'call_disasm': (r[2]+' '+r[3]).strip(),
        'func_entry': hex(entry) if entry else None,
        'func_end': hex(end) if end else None,
        'func_instr_count': (bisect.bisect_right(vas, end)-bisect.bisect_left(vas, entry)) if end else None,
        'this_reg': this_reg,
        'this_src_reg': src_reg,
        'obj_reg_source': source_chain(csva, src_reg or this_reg),
        'pre40': [{'va':hex(x[0]),'bytes':x[1],'disasm':(x[2]+' '+x[3]).strip()} for x in pre40],
        'post40': [{'va':hex(x[0]),'bytes':x[1],'disasm':(x[2]+' '+x[3]).strip()} for x in post40],
        'post60_offset_writes': interesting,
        'post60_gap_writes': gap_writes,
        'post60_special_calls': special,
        'grid_slot_confusion_check': {
            'grid_calls_before_callsite_in_window': grid_before,
            'alloc_calls_before_callsite_in_window': alloc_before,
            'verdict': 'PASS_no_grid_confusion' if not grid_before and alloc_before else 'REVIEW'
        }
    })

# ---------- required #3: full function range gap offset write count ----------
func_gap_hits = {}
for csva in THREE:
    entry, end = func_bounds(csva)
    fr = slice_range(entry, end)
    w = classify_writes(fr)
    hits = []
    for va, hx, mnem, ops, base, disp, width, kind in w:
        if disp in GAP_REGS and kind != 'cmp_read':
            hits.append({'va': hex(va), 'bytes': hx, 'disasm': (mnem+' '+ops).strip(),
                         'base': base, 'disp': hex(disp), 'width': width, 'kind': kind})
    func_gap_hits[hex(csva)] = {'func_entry': hex(entry), 'func_end': hex(end),
                                'gap_write_count': len(hits), 'hits': hits}
total_gap = sum(v['gap_write_count'] for v in func_gap_hits.values())

# ---------- required #4: positive/negative controls ----------
# Negative control: 0x585d4e cluster gap writes should be zero
neg = next(c for c in callers if c['va'] == hex(NEGCTRL))
chk('negctrl_585d4e_gap_zero', len(neg['post60_gap_writes'])==0)
# Positive anchors inside 0x58bdc0 body
anchor38_row = None; anchor4a_row = None
for rr in slice_range(0x58bdc0, 0x58be15):
    if rr[0] == 0x58bdef:
        anchor38_row = rr
    if rr[0] == 0x58be0e:
        anchor4a_row = rr
chk('anchor_58bdef_894838', anchor38_row is not None and anchor38_row[1]=='894838',
    anchor38_row[1] if anchor38_row else 'missing')
chk('anchor_58be0e_c6404a01', anchor4a_row is not None and anchor4a_row[1]=='c6404a01',
    anchor4a_row[1] if anchor4a_row else 'missing')
# PE/TSV byte consistency for sampled addresses
sample_vas = [0x578ea7,0x57a109,0x5856ff,0x585d4e,0x58bdef,0x58be0e,0x58bdc0,ALLOC]
pe_tsv_consistency = []
for va in sample_vas:
    i = find_va(va)
    tsv_hx = rows[i][1] if i is not None else None
    pe_hx = pe_bytes(va, 6).hex()
    ok = tsv_hx is not None and pe_hx.startswith(tsv_hx)
    pe_tsv_consistency.append({'va':hex(va),'tsv':tsv_hx,'pe6':pe_hx,'match':ok})
    chk('pe_tsv_'+hex(va), ok)
# E8 call target verification
for csva in THREE + [NEGCTRL]:
    i = find_va(csva)
    t = e8_target(rows[i][0], rows[i][1])
    chk('e8_target_'+hex(csva), t==TARGET, hex(t))
# all_e8 count
chk('direct_e8_callers_count', len(all_e8)==4, ','.join(hex(x) for x in all_e8))

# ---------- assemble ----------
summary = {
    'exe_sha256': exe_sha,
    'text_base': hex(TEXT_VA),
    'text_raw_ptr': hex(TEXT_RAW),
    'insn_total': N,
    'direct_e8_callers': [hex(x) for x in all_e8],
    'three_callers': [{
        'va': c['va'], 'func_entry': c['func_entry'], 'func_end': c['func_end'],
        'func_instr_count': c['func_instr_count'],
        'obj_reg_source': c['obj_reg_source'],
        'gap_writes': c['post60_gap_writes'],
        'grid_slot_confusion_check': c['grid_slot_confusion_check']
    } for c in callers],
    'gap_write_count': total_gap,
    'gap_write_by_func': func_gap_hits,
    'negctrl_585d4e': {'va': hex(NEGCTRL), 'gap_writes': neg['post60_gap_writes'],
                       'verdict': 'PASS_gap_zero' if not neg['post60_gap_writes'] else 'FAIL'},
    'positive_anchors': {
        '0x58bdef_894838': {'va':'0x58bdef','bytes':'894838','disasm':'mov dword ptr [eax + 0x38], ecx',
                            'verdict': checks.get('anchor_58bdef_894838','FAIL')},
        '0x58be0e_c6404a01': {'va':'0x58be0e','bytes':'c6404a01','disasm':'mov byte ptr [eax + 0x4a], 1',
                              'verdict': checks.get('anchor_58be0e_c6404a01','FAIL')}
    },
    'pe_tsv_consistency': pe_tsv_consistency,
    'selfcheck': {
        'PASS': sum(1 for v in checks.values() if v.startswith('PASS')),
        'FAIL': sum(1 for v in checks.values() if v.startswith('FAIL')),
        'detail': checks
    },
    'conclusion': ('PASS_all_three_gap_zero' if total_gap==0 else 'FAIL_gap_writes_found')
}

evidence = {
    'exe_sha256': exe_sha, 'pe_text': {'base':hex(TEXT_VA),'raw_ptr':hex(TEXT_RAW)},
    'direct_e8_callers': [hex(x) for x in all_e8],
    'callers': callers,
    'func_gap_scan': func_gap_hits,
    'pe_tsv_consistency': pe_tsv_consistency,
    'caller_0x58bdc0_body': [{'va':hex(x[0]),'bytes':x[1],'disasm':(x[2]+' '+x[3]).strip()}
                             for x in slice_range(0x58bdc0,0x58be15)]
}

# report
L = []
L.append('R293Y Card A - 0x58bdc0 three-callers gap-byte and object-source report')
L.append('exe_sha256: '+exe_sha)
L.append('text_base: %s  raw_ptr: %s  tsv_insn_total: %d' % (hex(TEXT_VA),hex(TEXT_RAW),N))
L.append('direct E8 callers of 0x58bdc0: '+', '.join(hex(x) for x in all_e8))
L.append('')
for c in callers:
    L.append('=== CALLER %s ===' % c['va'])
    L.append('call: %s %s | func_entry=%s func_end=%s instr_count=%s' %
             (c['call_bytes'],c['call_disasm'],c['func_entry'],c['func_end'],c['func_instr_count']))
    L.append('this_reg: %s (loaded from %s)' % (c['this_reg'],c.get('this_src_reg')))
    L.append('object source chain (walk back):')
    for s in c['obj_reg_source']:
        L.append('  %s %s %s%s' % (s['va'],s['bytes'],s['ins'],(' | '+s['note']) if 'note' in s else ''))
    L.append('grid_slot_confusion_check: %s (grid_before=%s alloc_before=%s)' %
             (c['grid_slot_confusion_check']['verdict'],
              c['grid_slot_confusion_check']['grid_calls_before_callsite_in_window'],
              c['grid_slot_confusion_check']['alloc_calls_before_callsite_in_window']))
    L.append('--- pre-call 40 instructions (addr bytes disasm) ---')
    for x in c['pre40']:
        L.append('  %s\t%s\t%s' % (x['va'],x['bytes'],x['disasm']))
    L.append('--- post-call 40 instructions ---')
    for x in c['post40']:
        L.append('  %s\t%s\t%s' % (x['va'],x['bytes'],x['disasm']))
    L.append('--- post-call 60 offset writes (0x04,0x08,0x4c,0x4a,0x38) ---')
    for x in c['post60_offset_writes']:
        L.append('  %s\t%s\t%s base=%s disp=%s w=%s kind=%s' %
                 (x['va'],x['bytes'],x['disasm'],x['base'],x['disp'],x['width'],x['kind']))
    if not c['post60_offset_writes']:
        L.append('  (none)')
    L.append('--- post-call 60 gap writes (0x04..0x07 / 0x4c..0x4f) ---')
    for x in c['post60_gap_writes']:
        L.append('  %s\t%s\t%s' % (x['va'],x['bytes'],x['disasm']))
    if not c['post60_gap_writes']:
        L.append('  (none -> gap not written by this cluster)')
    L.append('--- post-call 60 special calls (0x7c8e17 / 0x58c2c0) + return dest ---')
    for x in c['post60_special_calls']:
        L.append('  %s\t%s\t%s -> %s return_dest=%s' %
                 (x['va'],x['bytes'],x['disasm'],x['target'],x['return_dest']))
    if not c['post60_special_calls']:
        L.append('  (none)')
    L.append('')
L.append('=== FULL-FUNCTION GAP OFFSET WRITE SCAN (three callers) ===')
for va,v in func_gap_hits.items():
    L.append('%s range %s..%s: gap_write_count=%d' % (va,v['func_entry'],v['func_end'],v['gap_write_count']))
    for h in v['hits']:
        L.append('  %s\t%s\t%s' % (h['va'],h['bytes'],h['disasm']))
    if not v['hits']:
        L.append('  (zero - explicitly stated)')
L.append('total_gap_write_count: %d' % total_gap)
L.append('')
L.append('=== 0x58bdc0 BODY (positive anchors) ===')
for x in evidence['caller_0x58bdc0_body']:
    L.append('  %s\t%s\t%s' % (x['va'],x['bytes'],x['disasm']))
L.append('')
L.append('=== PE/TSV BYTE CONSISTENCY ===')
for x in pe_tsv_consistency:
    L.append('  %s tsv=%s pe6=%s match=%s' % (x['va'],x['tsv'],x['pe6'],x['match']))
L.append('')
L.append('=== SELFCHECK ===')
L.append('PASS=%d FAIL=%d' % (summary['selfcheck']['PASS'],summary['selfcheck']['FAIL']))
for k,v in checks.items():
    L.append('  %s: %s' % (k,v))
L.append('')
L.append('CONCLUSION: '+summary['conclusion'])

open(os.path.join(OUT,'evidence.json'),'w').write(json.dumps(evidence,indent=2,ensure_ascii=False))
open(os.path.join(OUT,'report.txt'),'w').write('\n'.join(L)+'\n')
open(os.path.join(OUT,'summary.json'),'w').write(json.dumps(summary,indent=2,ensure_ascii=False))
print('=== R293Y Card A SUMMARY ===')
print('exe_sha256:',exe_sha)
print('direct_e8_callers:',','.join(hex(x) for x in all_e8))
print('total_gap_write_count:',total_gap)
print('selfcheck PASS=%d FAIL=%d' % (summary['selfcheck']['PASS'],summary['selfcheck']['FAIL']))
print('conclusion:',summary['conclusion'])
for c in callers:
    print('  %s entry=%s end=%s instrs=%s this=%s gap_writes=%d grid_check=%s' %
          (c['va'],c['func_entry'],c['func_end'],c['func_instr_count'],c['this_reg'],
           len(c['post60_gap_writes']),c['grid_slot_confusion_check']['verdict']))
for k,v in checks.items():
    if v.startswith('FAIL'): print('  FAIL:',k,v)
print('artifacts: analyze.py evidence.json report.txt summary.json')
