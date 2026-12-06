#!/usr/bin/env python3
"""S391 R391 independent audit: one bounded pass, writes result.json + evidence.txt."""
import json, hashlib, struct, os
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OPT_DETAIL, CS_OPT_OFF
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
TARGET = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r391/audit')
os.makedirs(OUTDIR, exist_ok=True)

ev = []
def E(s):
    ev.append(str(s))
    print(s)

data = open(TARGET, 'rb').read()
sha = hashlib.sha256(data).hexdigest()
E(f'SHA256 {sha}')
E(f'FILE_SIZE 0x{len(data):x}')

pe = pefile.PE(TARGET, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode(errors='replace')
    secs.append(dict(name=name, va=IB + s.VirtualAddress,
                     raw=s.PointerToRawData, rsize=s.SizeOfRawData,
                     vsize=s.Misc_VirtualSize))
sec_by_name = {s['name']: s for s in secs}
for n in ('.text', '.rdata', '.data'):
    s = sec_by_name[n]
    E(f'SECTION {n} VA=0x{s["va"]:x} raw=0x{s["raw"]:x} rsize=0x{s["rsize"]:x} vsize=0x{s["vsize"]:x}')

def va2off(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['rsize']:
            return s['raw'] + (va - s['va']), s
    return None, None

def u32(off):
    return struct.unpack_from('<I', data, off)[0]

def i32(off):
    return struct.unpack_from('<i', data, off)[0]

def hx(x):
    return f'0x{x:x}'

def hx8(x):
    return f'0x{x:08x}'

# ---------- capstone instances ----------
# lite: detail OFF for broad scan; detailed instance used only on narrow windows/hits
ml = Cs(CS_ARCH_X86, CS_MODE_32); ml.detail = False
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

controls = {}
def control(name, expected, actual):
    ok = expected == actual
    controls[name] = dict(expected=expected, actual=actual,
                          verdict='CONFIRMED' if ok else 'DISPUTED')
    E(f'CONTROL {name}: expected={expected} actual={actual} -> {controls[name]["verdict"]}')
    return ok

control('sha256', '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
control('image_base', '0x400000', hx(IB))
for n, eva, eraw, ers in (('.text',0x401000,0x1000,0x3e0000),
                          ('.rdata',0x7e1000,0x3e1000,0x31000),
                          ('.data',0x812000,0x412000,0x6c000)):
    s = sec_by_name[n]
    control(n + '_va', hx(eva), hx(s['va']))
    control(n + '_raw', hx(eraw), hx(s['raw']))
    control(n + '_rsize', hx(ers), hx(s['rsize']))

# ---------- raw dword census helper ----------
def dword_offsets(value):
    pat = struct.pack('<I', value)
    out, pos = [], data.find(pat)
    while pos != -1:
        out.append(pos)
        pos = data.find(pat, pos + 1)
    return out

deadbeef_offs = dword_offsets(0xdeadbeef)
off_dead, sec_dead = va2off(0xdeadbeef)
control('deadbeef_raw_dword_count', 0, len(deadbeef_offs))
control('deadbeef_unmapped', True, sec_dead is None)

# ---------- CLAIM SET A ----------
carda = json.load(open(os.path.join(ROOT, '_r391/carda/result.json')))
claim_A = [
    # (call_va, target_va, disp, claimed verdict)
    (0x7d5647, 0x7d94c4, 15992, 'H2'),
    (0x7d2a9e, 0x7d96a8, 27653, 'H2'),
    (0x7d3101, 0x7d96a8, 26018, 'H2'),
    (0x7d7662, 0x7d96a8, 8257,  'H2'),
    (0x7d2aac, 0x7d9707, 27734, 'H2'),
    (0x7d3148, 0x7d9707, 26042, 'H2'),
    (0x7d570c, 0x7d9707, 16374, 'H2'),
    (0x7d7678, 0x7d9707, 8330,  'H2'),
    (0x7d969a, 0x7d9707, 104,   'H2'),
]
A_results = []
for call_va, exp_target, exp_disp, exp_verdict in claim_A:
    off, sec = va2off(call_va)
    bs = data[off:off+5]
    bts = bs.hex()
    is_call = bs[0] == 0xe8
    disp = i32(off + 1) if len(bs) == 5 else None
    target = call_va + 5 + disp if is_call else None
    # bounded 256-byte detail window around the call, with alignment chosen so the
    # decoded instruction stream reaches the call VA exactly (linear-sweep artifact guard)
    align_delta = None
    for delta in range(0, 16):
        cand = call_va - 256 + delta
        coff, _ = va2off(cand)
        if coff is None:
            continue
        probe = list(md.disasm(data[coff:coff+256], cand))
        if any(i.address == call_va for i in probe):
            align_delta = delta
            break
    wstart_va = call_va - 256 + (align_delta if align_delta is not None else 1)
    woff, _ = va2off(wstart_va)
    wbytes = data[woff:woff+256]
    wins = list(md.disasm(wbytes, wstart_va))
    call_ins = None
    pre = []
    for ins in wins:
        if ins.address == call_va:
            call_ins = ins
            break
        # push or mov within 32 bytes before call (starts at >= call_va-32)
        if ins.address >= call_va - 32 and ins.mnemonic in ('push','mov'):
            pre.append(dict(addr=hx(ins.address), bytes=ins.bytes.hex(),
                            mnemonic=ins.mnemonic, op_str=ins.op_str, size=ins.size))
    # terminator strictly between caller and callee, decoded from the bounded span
    terminators = []
    if target is not None and sec is not None and sec['name'] == '.text' and target > call_va:
        lo = call_va + 5
        hi = min(target, call_va + 5 + 512)  # bounded: at most 512 bytes after call
        lome, _ = va2off(lo)
        him, _ = va2off(hi)
        span = data[lome:him]
        for ins in ml.disasm(span, lo):
            if call_va < ins.address < target and ins.mnemonic in ('ret','leave'):
                terminators.append(dict(addr=hx(ins.address), bytes=ins.bytes.hex(),
                                        mnemonic=ins.mnemonic, op_str=ins.op_str, size=ins.size))
    rec = dict(call=hx(call_va), file_off=hx(off), call_bytes5=bts,
               is_e8_rel32_call=is_call, rel32_signed=disp,
               recomputed_va=call_va + 5 + disp if disp is not None else None,
               recomputed_va_hex=hx(target) if target is not None else None,
               claimed_target=hx(exp_target), claimed_disp=exp_disp,
               target_match=(target == exp_target), disp_match=(disp == exp_disp),
               arg_setup_count=len(pre), pre_call_32=pre,
               window_align_delta=align_delta,
               terminator_count=len(terminators), terminators=terminators,
               claimed_verdict=exp_verdict)
    # verdict check: H2 = separate callers with per-site arg setup and a terminator between
    h2_ok = bool(pre) and bool(terminators) and is_call and target == exp_target and disp == exp_disp
    rec['audited_verdict'] = 'H2' if h2_ok else 'H1'
    rec['verdict'] = 'CONFIRMED' if h2_ok and exp_verdict == 'H2' else 'DISPUTED'
    A_results.append(rec)
    E(f'A_CALL {hx(call_va)} bytes={bts} rel32={disp} target={hx(target) if target else None} '
      f'pre32={len(pre)} terminators={len(terminators)} claim={exp_verdict} audited={rec["audited_verdict"]} '
      f'-> {rec["verdict"]}')
    for t in terminators[:3]:
        E(f'  TERM {t["addr"]} {t["bytes"]} {t["mnemonic"]} {t["op_str"]}')

# known honest exception among shifted call VAs
shifted = []
for call_va, *_ in claim_A:
    sv = call_va + 0x10000
    so, ss = va2off(sv)
    first = None
    if so is not None:
        d = list(ml.disasm(data[so:so+16], sv))
        if d:
            first = dict(mnemonic=d[0].mnemonic,
                         op_str=d[0].op_str, bytes=d[0].bytes.hex())
    shifted.append(dict(base=hx(call_va), shifted=hx(sv), mapped=so is not None,
                        file_off=hx(so) if so is not None else None, first=first,
                        first_is_branch=bool(first and (first['mnemonic'].startswith('j') or
                                                        first['mnemonic'] in ('call','loop'))
                                             )))
    E(f'SHIFTED {hx(call_va)}+0x10000={hx(sv)} mapped={so is not None} first={first}')
exception_va = 0x7d2aac + 0x10000
exc = next(x for x in shifted if x['shifted'] == hx(exception_va))
control('shifted_0x7d2aac_exception', True,
        exc['mapped'] and exc['first'] is not None and exc['first']['bytes'].startswith('7005')
        and exc['first']['mnemonic'] == 'jo' and exc['shifted'] == '0x7e2aac')
other_branches = [x for x in shifted if x['base'] != hx(0x7d2aac) and x['first_is_branch']]
control('shifted_other_branches_zero', 0, len(other_branches))
E(f'SHIFTED_EXCEPTION detail: {json.dumps(exc)}')

# ---------- CLAIM SET B ----------
B = {}
TGT = 0x87c2a4
pat = struct.pack('<I', TGT)
offs = dword_offsets(TGT)
E(f'B_DWORD_CENSUS count={len(offs)} offsets={[hx(o) for o in offs]}')
control('B_dword_count', 4, len(offs))
control('B_dword_offsets', ['0x3d5f08','0x3d5f79','0x3d94f3','0x3d9576'], [hx(o) for o in offs])

expected_starts = [0x7d5f06, 0x7d5f77, 0x7d94f1, 0x7d9574]
expected_bytes16 = {
    0x7d5f06: '833da4c2870001752168fc000000e818',
    0x7d5f77: '833da4c28700010f84d700000081fafc',
    0x7d94f1: '833da4c2870001538b5c2414751e83e9',
    0x7d9574: '833da4c2870001751f33c02bc8741049',
}
read_decodes = []
delta_ok = True
bytes16_ok = True
for start in expected_starts:
    so, _ = va2off(start)
    b16 = data[so:so+16].hex()
    dstart = start + 2
    doff, _ = va2off(dstart)
    delta_ok &= (doff == start - 0x400000 + 2)
    bytes16_ok &= (b16 == expected_bytes16[start])
    ins = list(md.disasm(data[so:so+8], start))
    first = ins[0] if ins else None
    # ACCESS: op_str has absolute [0x87c2a4] as destination? for cmp it's read
    read = bool(first and first.mnemonic == 'cmp'
                and f'[{hx(TGT)}]' in first.op_str.replace(' ', '')
                and not (first.op_str.split(',')[0].strip().startswith('dword ptr [')
                         and first.mnemonic not in ('cmp','test')))
    rec = dict(va=hx(start), file_off=hx(so), dword_off=hx(doff),
               delta_minus2=(doff - 2 == so), bytes16=b16,
               expected_bytes16=expected_bytes16[start], bytes16_match=(b16 == expected_bytes16[start]),
               mnemonic=first.mnemonic if first else None,
               op_str=first.op_str if first else None,
               first8=first.bytes.hex() if first else None,
               classification='READ' if read else 'OTHER')
    read_decodes.append(rec)
    E(f'B_READ {hx(start)} off={hx(so)} bytes16={b16} match={rec["bytes16_match"]} '
      f'{rec["mnemonic"]} {rec["op_str"]} -> {rec["classification"]}')
control('B_instruction_start_delta_minus2', True, delta_ok)
control('B_instruction_start_bytes16', True, bytes16_ok)
control('B_four_cmp_reads', True, all(r['classification'] == 'READ' and r['mnemonic']=='cmp' for r in read_decodes))

# card-internal inconsistency: card's bytes16 literals began at DWORD offsets for 3 of 4
cardb = json.load(open(os.path.join(ROOT, '_r391/cardb/result.json')))
incons = cardb['positive_controls']['card_bytes16_literal_at_instruction_start']
mismatch_count = sum(1 for v in incons.values() if not v['match'])
control('B_card_internal_inconsistency_recorded', True,
        cardb['positive_controls']['card_bytes_literal_status'].startswith('MISMATCH_RECORDED') and mismatch_count >= 1)
E(f'B_CARD_INTERNAL_MISMATCH_COUNT {mismatch_count}')

# full .text disasm_lite pass in 64KB chunks: hits mentioning 0x87c2a4, and imm loads
text = sec_by_name['.text']
chunk = 65536
lite_hits = []
imm_loads = []
total_ins = 0
skipdata = 0
start_off = text['raw']
end_off = text['raw'] + text['rsize']
for cstart in range(start_off, end_off, chunk):
    cbytes = data[cstart:min(cstart+chunk, end_off)]
    base_va = text['va'] + (cstart - text['raw'])
    for ins in ml.disasm(cbytes, base_va):
        total_ins += 1
        ops = ins.op_str.replace(' ', '')
        if hx(TGT)[2:] in ops or hx(TGT) in ins.op_str:
            lite_hits.append(dict(va=hx(ins.address), mnemonic=ins.mnemonic,
                                  op_str=ins.op_str, bytes=ins.bytes.hex()))
        # immediate load of 0x87c2a4 into a register: mov reg, 0x87c2a4 / lea reg,[0x87c2a4]
        if ins.mnemonic in ('mov','lea','push') and hx(TGT) in ins.op_str:
            op0 = ins.op_str.split(',')[0].strip()
            if ins.mnemonic == 'mov' and op0 in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'):
                imm_loads.append(dict(va=hx(ins.address), mnemonic=ins.mnemonic,
                                      op_str=ins.op_str, bytes=ins.bytes.hex()))
E(f'B_SCAN total_instructions={total_ins} lite_hits={len(lite_hits)} imm_loads={len(imm_loads)}')
for h in lite_hits:
    E(f'  LITE_HIT {h}')
control('B_lite_hits_count', 4, len(lite_hits))
control('B_lite_hit_VAs', ['0x7d5f06','0x7d5f77','0x7d94f1','0x7d9574'], [h['va'] for h in lite_hits])
control('B_zero_immediate_register_loads', 0, len(imm_loads))

# negative controls for B
shift_tgt = dword_offsets(TGT + 0x10000)
control('B_target_plus_0x10000_raw_dwords', 0, len(shift_tgt))
control('B_deadbeef_raw_dword_count', 0, len(deadbeef_offs))
sym_path = os.path.join(ROOT, 'out/reverse/symbols.json')
fabricated = '__R391_FABRICATED_SYMBOL_NO_SUCH_ENTRY_9f3c__'
sym_hits = 0
if os.path.exists(sym_path):
    sym_hits = open(sym_path, 'rb').read().count(fabricated.encode())
control('B_fabricated_symbol_hits', 0, sym_hits)

# B verdict: H2 confirmed if all sub-claims confirmed
B_verdict_ok = (len(offs)==4 and delta_ok and bytes16_ok and
                all(r['classification']=='READ' for r in read_decodes) and
                len(lite_hits)==4 and len(imm_loads)==0 and len(shift_tgt)==0)
B['verdict'] = 'CONFIRMED' if B_verdict_ok else 'DISPUTED'
B['dword_count'] = len(offs)
B['dword_offsets'] = [hx(o) for o in offs]
B['instruction_starts'] = [hx(s) for s in expected_starts]
B['bytes16'] = read_decodes
B['lite_hits'] = lite_hits
B['lite_total_instructions'] = total_ins
B['immediate_register_loads'] = imm_loads
B['claim_hypothesis'] = 'H2'
E(f'B_VERDICT {B["verdict"]}')

# ---------- write outputs ----------
result = {
    'task': 'S391-R391-AUDIT', 'role': 'audit', 'family': 'hy4',
    'provider': 'magpie-anthropic', 'model': 'work/cn:hy4flash-free',
    'target_file': TARGET, 'sha256': sha, 'image_base': hx(IB),
    'sections': secs,
    'controls': controls,
    'claim_set_A': {
        'call_sites': A_results,
        'per_claim_verdicts': {r['call']: r['verdict'] for r in A_results},
        'shifted_call_VAs': shifted,
        'known_exception': exc,
        'all_A_confirmed': all(r['verdict']=='CONFIRMED' for r in A_results),
    },
    'claim_set_B': B,
    'findings': [],
    'all_controls_confirmed': all(v['verdict']=='CONFIRMED' for v in controls.values()),
}
# collect disputes as findings
for r in A_results:
    if r['verdict'] != 'CONFIRMED':
        result['findings'].append(dict(claim=r['call'], issue='A verdict/disp/target mismatch', detail=r))
if B['verdict'] != 'CONFIRMED':
    result['findings'].append(dict(claim='B', issue='B claim mismatch', detail=B))
for k,v in controls.items():
    if v['verdict'] != 'CONFIRMED':
        result['findings'].append(dict(claim=k, issue='control mismatch', detail=v))

with open(os.path.join(OUTDIR, 'result.json'), 'w') as f:
    json.dump(result, f, indent=2)
with open(os.path.join(OUTDIR, 'evidence.txt'), 'w') as f:
    f.write('\n'.join(ev) + '\n')
print(f'WROTE result.json ({len(json.dumps(result))} bytes) and evidence.txt ({len(ev)} lines)')
print(f'A_CONFIRMED={result["claim_set_A"]["all_A_confirmed"]} B={B["verdict"]} ALL_CONTROLS={result["all_controls_confirmed"]} FINDINGS={len(result["findings"])}')
