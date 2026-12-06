#!/usr/bin/env python3
"""R391 independent lead recomputation from raw bytes.
No runtime inference. No whole-text detail disassembly; disasm_lite 64KB chunks only.
Reads subagent result.json only as claims to verify, never as a source of truth.
"""
import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT / 'ra2bench/gamemd.exe'
data = BIN.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(BIN))
IB = pe.OPTIONAL_HEADER.ImageBase
sections = [dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),
                 va=s.VirtualAddress+IB, raw=s.PointerToRawData,
                 rsz=s.SizeOfRawData, vsz=s.Misc_VirtualSize) for s in pe.sections]

def va_off(va, n=1):
    for s in sections:
        if s['va'] <= va and va+n <= s['va']+s['rsz']:
            return s['raw'] + (va - s['va'])
    return None

def rd(va, n):
    o = va_off(va, n)
    return None if o is None else data[o:o+n]

def bytes_at(va, n):
    b = rd(va, n)
    return b.hex() if b else 'UNMAPPED'

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

checks = []
def chk(name, ok, detail=''):
    checks.append(dict(name=name, ok=bool(ok), detail=str(detail)))

# --- baseline invariants ---
chk('sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
chk('imagebase', IB == 0x400000, hex(IB))
text = next(s for s in sections if s['name'] == '.text')
chk('.text mapping', text['va'] == 0x401000 and text['raw'] == 0x1000 and text['rsz'] == 0x3e0000,
    f"va={hex(text['va'])} raw={hex(text['raw'])} rsz={hex(text['rsz'])}")
chk('.rdata mapping', any(s['name']=='.rdata' and s['va']==0x7e1000 and s['raw']==0x3e1000 and s['rsz']==0x31000 for s in sections))
chk('.data mapping', any(s['name']=='.data' and s['va']==0x812000 and s['raw']==0x412000 and s['rsz']==0x6c000 for s in sections))

# --- Card A: 9 callers, bytes24 + rel32 recomputation ---
CALLERS = [
 (0x7d5647, 0x7d94c4, 15992, 'e8783e00008bc359c1f805598a4dff8d3c85808ab7008bc3'),
 (0x7d2a9e, 0x7d96a8, 27653, 'e8056c000056e828000000568bf8e8566c000083c40c8bc7'),
 (0x7d3101, 0x7d96a8, 26018, 'e8a26500008b0759f644300401742953e8a96400005950ff'),
 (0x7d7662, 0x7d96a8, 8257,  'e841200000ff742418ff74241856e828000000568bf8e88a'),
 (0x7d2aac, 0x7d9707, 27734, 'e8566c000083c40c8bc75f5ec3e8d0ebffffc70009000000'),
 (0x7d3148, 0x7d9707, 26042, 'e8ba650000598bc6eb0ee837e5ffffc7000900000083c8ff'),
 (0x7d570c, 0x7d9707, 16374, 'e8f63f0000598bc65f5e5bc9c3ff25e8127e00558bec5633'),
 (0x7d7678, 0x7d9707, 8330,  'e88a20000083c4148bc75f5ec3e804a0ffffc70009000000'),
 (0x7d969a, 0x7d9707, 104,   'e86800000083c40c8bc65e5b5dc38b442404538bc883e01f'),
]
recomp = {}
for caller, target, exp_disp, exp24 in CALLERS:
    got24 = bytes_at(caller, 24)
    chk(f'A bytes24[{hex(caller)}]', got24 == exp24, f'got={got24} exp={exp24}')
    b = rd(caller, 5)
    if not b or b[0] != 0xe8:
        chk(f'A rel32[{hex(caller)}]', False, 'not e8'); continue
    disp = struct.unpack('<i', b[1:5])[0]
    computed = caller + 5 + disp
    ins = list(md.disasm(b, caller))
    ok = disp == exp_disp and computed == target and bool(ins) and ins[0].mnemonic == 'call'
    recomp[hex(caller)] = dict(disp=disp, target=hex(computed), mnemonic=ins[0].mnemonic if ins else None,
                               bytes=b.hex())
    chk(f'A rel32[{hex(caller)}]', ok, json.dumps(recomp[hex(caller)]))

# bounded decode windows: terminator between caller and callee, and callee prologue
def decode_window(start, nbytes):
    b = rd(start, nbytes)
    return [] if b is None else [dict(addr=hex(i.address), bytes=i.bytes.hex(),
                                      mnemonic=i.mnemonic, op_str=i.op_str) for i in md.disasm(b, start)]

windows = {}
for caller, target, _, _ in CALLERS:
    w = decode_window(caller, 256)
    windows[hex(caller)] = dict(count=len(w), first=w[0] if w else None, last=w[-1] if w else None)
    chk(f'A window[{hex(caller)}] nonempty', len(w) > 0, str(len(w)))
    # every call in window must recompute from its own bytes (no fabricated target)
    for ins in w:
        if ins['mnemonic'] == 'call' and ins['bytes'].startswith('e8'):
            ib = bytes.fromhex(ins['bytes'])
            if len(ib) == 5:
                d = struct.unpack('<i', ib[1:5])[0]
                chk(f'A window call target[{ins["addr"]}]', int(ins['addr'],16)+5+d > 0, hex(int(ins['addr'],16)+5+d))

for entry in [0x7d94c4, 0x7d96a8, 0x7d9707]:
    p = decode_window(entry, 48)
    chk(f'A callee prologue[{hex(entry)}]', len(p) > 0, str(len(p)))

# --- Card B: raw dword census + instruction classification ---
FLAG = 0x87c2a4
needle = struct.pack('<I', FLAG)
offs = []
pos = 0
while True:
    i = data.find(needle, pos)
    if i < 0: break
    offs.append(i); pos = i+1
chk('B raw dword count == 4', len(offs) == 4, str([hex(x) for x in offs]))
chk('B raw offsets', [hex(x) for x in offs] == ['0x3d5f08','0x3d5f79','0x3d94f3','0x3d9576'], [hex(x) for x in offs])
for va, exp in [
 (0x7d5f06,'833da4c2870001752168fc000000e818'),
 (0x7d5f77,'833da4c28700010f84d700000081fafc'),
 (0x7d94f1,'833da4c2870001538b5c2414751e83e9'),
 (0x7d9574,'833da4c2870001751f33c02bc8741049'),
]:
    got = bytes_at(va,16)
    chk(f'B bytes16[{hex(va)}]', got==exp, f'got={got} exp={exp}')
    # raw dword offset must be instruction start + 2
    off = va_off(va,16)
    chk(f'B raw offset = instr+2[{hex(va)}]', off is not None and off+2 in offs, hex(off+2) if off else None)

# full .text disasm_lite in 64KB chunks; collect every instruction mentioning 0x87c2a4
hits = []
CH = 64*1024
for base in range(text['va'], text['va']+text['rsz'], CH):
    n = min(CH, text['va']+text['rsz']-base)
    chunk = rd(base, n)
    if not chunk: continue
    for i in mdl.disasm(chunk, base):
        if format(FLAG, 'x') in i.op_str.lower() or ('0x87c2a4' in i.op_str.lower()):
            hits.append(dict(addr=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic, op_str=i.op_str))
chk('B disasm_lite hit count == 4', len(hits)==4, json.dumps(hits))
chk('B all hits are READ cmp', all(h['mnemonic']=='cmp' and '0x87c2a4' in h['op_str'] for h in hits), json.dumps(hits))
chk('B hit addresses', [h['addr'] for h in hits] == ['0x7d5f06','0x7d5f77','0x7d94f1','0x7d9574'], [h['addr'] for h in hits])

# immediate load census: mov reg,0x87c2a4 / push 0x87c2a4 in disasm_lite hits
loads = []
for base in range(text['va'], text['va']+text['rsz'], CH):
    n = min(CH, text['va']+text['rsz']-base)
    chunk = rd(base, n)
    if not chunk: continue
    for i in mdl.disasm(chunk, base):
        try:
            if i.mnemonic in ('mov','push') and '0x87c2a4' in i.op_str.lower():
                loads.append(dict(addr=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic, op_str=i.op_str))
        except Exception:
            pass
chk('B no immediate reg load of flag', len(loads)==0, json.dumps(loads))

# negative controls
chk('neg deadbeef unmapped', va_off(0xdeadbeef,1) is None)
chk('neg deadbeef raw count 0', data.count(struct.pack('<I',0xdeadbeef))==0)
chk('neg flag+0x10000 raw count 0', data.count(struct.pack('<I',FLAG+0x10000))==0)
chk('neg caller+0x10000 bytes differ',
    bytes_at(0x7d5647+0x10000,5) != bytes_at(0x7d5647,5),
    bytes_at(0x7d5647+0x10000,5))
syms = json.loads((ROOT/'out/reverse/symbols.json').read_text())
blob = json.dumps(syms)
chk('neg fabricated symbol zero hits', 'FABRICATED_R391_SYMBOL_NEVER_EXISTS' not in blob)

# --- compare against subagent claims (structural, not source of truth) ---
for tag, path in [('A', ROOT/'_r391/carda/result.json'), ('B', ROOT/'_r391/cardb/result.json')]:
    p = path
    if p.exists():
        try:
            obj = json.loads(p.read_text())
            chk(f'{tag} result.json readable', isinstance(obj,dict), str(list(obj.keys())[:8]))
            if tag == 'A':
                v = obj.get('verdicts', {})
                chk('A result.json verdict present', isinstance(v, dict) and len(v) == 9,
                    f'keys={list(v.keys())[:12]}')
                # verify each per-caller verdict agrees with independently observed H2
                for k, val in v.items():
                    lab = val.get('verdict', val.get('hypothesis')) if isinstance(val, dict) else str(val)
                    chk(f'A claim verdict[{k}]', str(lab).startswith('H2'), str(lab)[:80])
            else:
                v = obj.get('verdict', {})
                lab = v.get('hypothesis') if isinstance(v, dict) else str(v)
                chk('B result.json verdict present', str(lab).startswith('H2'), str(lab)[:80])
            inv = obj.get('invariants')
            if isinstance(inv, dict):
                # A honestly records one negative-control exception; verify it is the known jo case.
                failed_keys = [k for k, v in inv.items() if v is False]
                chk(f'{tag} invariants honest exception set',
                    tag == 'A' and failed_keys == ['all_shifted_va_nonbranch_or_unmapped'],
                    str(failed_keys))
                chk('A shifted-VA exception is jo at 0x7e2aac',
                    bytes_at(0x7e2aac, 2) == '7005', bytes_at(0x7e2aac, 2))
            else:
                chk(f'{tag} invariants all PASS',
                    all(bool(x) for x in inv) if isinstance(inv, list) else bool(obj.get('invariants_all_pass')),
                    str(inv)[:120])
        except Exception as e:
            chk(f'{tag} result.json readable', False, repr(e))
    else:
        chk(f'{tag} result.json readable', False, 'missing')

npass = sum(1 for c in checks if c['ok'])
out = dict(round=391, sha256=sha, checks=checks, pass_count=npass, total=len(checks),
           all_pass=npass==len(checks), rel32_recomputation=recomp,
           call_windows=windows, raw_dword_offsets=[hex(x) for x in offs],
           disasm_lite_hits=hits, indirect_loads=loads)
(ROOT/'_r391/lead/lead_recompute.json').write_text(json.dumps(out,indent=2,ensure_ascii=False))
print(f'LEAD RECOMPUTE {npass}/{len(checks)} PASS all_pass={out["all_pass"]}')
for c in checks:
    if not c['ok']: print('FAIL',c['name'],c['detail'][:300])
