#!/usr/bin/env python3
"""R390 independent lead recomputation. Every assertion is recomputed from raw bytes.
No runtime inference. No whole-text detail disassembly; disasm_lite chunks only.
"""
import json, pefile, hashlib, struct, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BIN = ROOT / 'ra2bench/gamemd.exe'
SYM = ROOT / 'out/reverse/symbols.json'
data = BIN.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(BIN))
IB = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    sections.append(dict(name=s.Name.rstrip(b'\0').decode(errors='replace'),
                         va=s.VirtualAddress+IB, raw=s.PointerToRawData,
                         rsz=s.SizeOfRawData, vsz=s.Misc_VirtualSize))

def va_off(va, n=1):
    for s in sections:
        if s['va'] <= va and va+n <= s['va']+s['rsz']:
            return s['raw']+(va-s['va'])
    return None

def rd(va, n):
    o = va_off(va, n)
    return None if o is None else data[o:o+n]

def bytes16(va):
    b = rd(va, 16)
    return b.hex() if b else 'UNMAPPED'

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = False
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

checks = []
def chk(name, ok, detail=''):
    checks.append(dict(name=name, ok=bool(ok), detail=str(detail)))

chk('sha256', sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', sha)
text = next(s for s in sections if s['name']=='.text')
chk('imagebase', IB == 0x400000, hex(IB))
chk('.text mapping', text['va']==0x401000 and text['raw']==0x1000 and text['rsz']==0x3e0000,
    f"va={hex(text['va'])} raw={hex(text['raw'])} rsz={hex(text['rsz'])}")

EXP16 = {
  0x7d9679:'e846feffff8bce8bc6c1f90583e01f80',
  0x7d94ad:'e8f6010000596a12e89c45ffff598bc7',
  0x7d94c4:'8b4c2404563b0d808bb7005773558bc1',
  0x7d96a8:'8b442404538bc883e01fc1f90556578b',
  0x7d94f1:'833da4c2870001538b5c2414751e83e9',
  0x7d5f08:'a4c2870001752168fc000000e8180000',
  0x7d5f79:'a4c28700010f84d700000081fafc0000',
  0x7d94f3:'a4c2870001538b5c2414751e83e90074',
  0x7d9576:'a4c2870001751f33c02bc87410497408',
}
for va, exp in EXP16.items():
    got = bytes16(va)
    chk(f'bytes16[{hex(va)}]', got==exp, f'got={got} exp={exp}')

rel32 = {}
for caller, target in [(0x7d9679,0x7d94c4),(0x7d94ad,0x7d96a8)]:
    b = rd(caller, 5)
    if not b or b[0]!=0xe8:
        rel32[hex(caller)] = dict(ok=False, bytes=b.hex() if b else None)
        chk(f'rel32[{hex(caller)}]', False, 'not e8'); continue
    disp = struct.unpack('<i', b[1:5])[0]
    computed = caller+5+disp
    ins = list(md.disasm(b, caller))
    rel32[hex(caller)] = dict(bytes=b.hex(), disp=disp, computed=hex(computed),
                              mnemonic=ins[0].mnemonic if ins else None, op_str=ins[0].op_str if ins else None)
    chk(f'rel32[{hex(caller)}]', computed==target and bool(ins) and ins[0].mnemonic=='call',
        json.dumps(rel32[hex(caller)]))

def decode_window(start_va, nbytes):
    b = rd(start_va, nbytes)
    if b is None: return []
    return [dict(addr=hex(i.address), bytes=i.bytes.hex(), mnemonic=i.mnemonic, op_str=i.op_str)
            for i in md.disasm(b, start_va)]

windows = {hex(va): decode_window(va, 256) for va in [0x7d9679,0x7d94ad]}
prologues = {hex(va): decode_window(va, 48) for va in [0x7d94c4,0x7d96a8]}
chk('window A 0x7d9679 nonempty', len(windows['0x7d9679'])>0, str(len(windows['0x7d9679'])))
chk('window A 0x7d94ad nonempty', len(windows['0x7d94ad'])>0, str(len(windows['0x7d94ad'])))

def dword_census(val):
    needle = struct.pack('<I', val); out=[]; pos=0
    while True:
        i = data.find(needle, pos)
        if i<0: break
        va=None
        for s in sections:
            if s['raw'] <= i < s['raw']+s['rsz']:
                va=s['va']+(i-s['raw']); break
        out.append(dict(off=hex(i), va=hex(va) if va else None,
                        section=next((s['name'] for s in sections if s['raw']<=i<s['raw']+s['rsz']), 'UNMAPPED')))
        pos=i+1
    return out
c_a4 = dword_census(0x87c2a4); c_ctl = dword_census(0x87c2a4+0x10000)
chk('dword census 0x87c2a4 == 4', len(c_a4)==4, json.dumps(c_a4))
chk('all 4 in .text', all(x['section']=='.text' for x in c_a4), json.dumps(c_a4))
chk('negative +0x10000 different', len(c_ctl)!=len(c_a4) or all(x['va']!=c_a4[0]['va'] for x in c_ctl),
    f'control_count={len(c_ctl)}')

refs=[]
base=text['va']; raw=text['raw']; rsz=text['rsz']; CH=0x10000
for off in range(0, rsz, CH):
    n=min(CH, rsz-off)
    chunk=data[raw+off:raw+off+n]
    for insn in mdl.disasm_lite(chunk, base+off):
        addr, size, mnemonic, op_str = insn
        if '0x87c2a4' in op_str:
            refs.append(dict(addr=hex(addr), size=size, mnemonic=mnemonic, op_str=op_str))
chk('disasm_lite refs count >=4', len(refs)>=4, f'count={len(refs)}')
# raw-dword-hit address (operand disp field, +2 into the cmp) maps to instruction start
raw_hit_to_insn = {0x7d5f08:0x7d5f06, 0x7d5f79:0x7d5f77, 0x7d94f3:0x7d94f1, 0x7d9576:0x7d9574}
chk('all four known READ present (raw-hit -> insn start)', all(
        any(r['addr']==hex(raw_hit_to_insn[va]) for r in refs)
        for va in [0x7d5f08,0x7d5f79,0x7d94f3,0x7d9576]), json.dumps(refs))

md.detail = True; det=[]
for r in refs:
    va=int(r['addr'],16); b=rd(va,16)
    if not b: continue
    ins=next(md.disasm(b,va),None)
    if not ins: continue
    det.append(dict(addr=r['addr'], bytes=b.hex(), mnemonic=ins.mnemonic, op_str=ins.op_str,
                    groups=list(ins.groups)))
md.detail=False
writes=[d for d in det if d['mnemonic'] in ('mov','add','sub','inc','dec','xchg','or','and','xor') and
        d['op_str'].split(',')[0].strip().startswith('dword ptr [0x87c2a4')]
chk('static WRITE count == 0', len(writes)==0, json.dumps(writes))

symbols={}
if SYM.exists():
    try:
        j=json.loads(SYM.read_text(errors='replace'))
        def walk(o):
            if isinstance(o,dict):
                for k,v in o.items():
                    if isinstance(v,str) and k.lower() in ('address','addr','va'):
                        try: symbols[int(v,16) if v.lower().startswith('0x') else int(v)]=k
                        except: pass
                    walk(v)
            elif isinstance(o,list):
                for x in o: walk(x)
        walk(j)
    except Exception as e:
        chk('symbols parse', False, str(e))
exact={hex(va):symbols.get(va) for va in [0x7d9679,0x7d94ad,0x7d94c4,0x7d96a8]}
chk('fabricated symbol zero hits', 'S390_FABRICATED_SYMBOL_DOES_NOT_EXIST' not in json.dumps(symbols), 'ok')
chk('0xdeadbeef unmapped', va_off(0xdeadbeef) is None, hex(0xdeadbeef) if va_off(0xdeadbeef) else 'mapped')

report=dict(sha256=sha, imagebase=hex(IB), sections=sections, bytes16={hex(k):v for k,v in EXP16.items()},
            rel32=rel32, window_A=windows, prologues_A=prologues,
            dword_census_a4=c_a4, dword_census_control=c_ctl,
            refs_87c2a4=refs, detail_hits=det, writes_87c2a4=writes,
            raw_hit_to_insn_start={hex(k):hex(v) for k,v in raw_hit_to_insn.items()},
            symbols_exact=exact, checks=checks,
            pass_count=sum(c['ok'] for c in checks), total=len(checks))
out=ROOT/'_r390/lead/lead_recompute.json'
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report,indent=2,ensure_ascii=False))
print(f"RECOMPUTE {sum(c['ok'] for c in checks)}/{len(checks)} PASS -> {out}")
for c in checks:
    if not c['ok']: print('FAIL', c['name'], c['detail'])
print('rel32', json.dumps(rel32))
print('writes', json.dumps(writes))
print('refs count', len(refs))
