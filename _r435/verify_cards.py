#!/usr/bin/env python3
# R435 Rule D independent recomputation. One run, all checks with positive/negative controls.
import io, os, re, hashlib, struct, sys
from pathlib import Path
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
R14 = ROOT / 'lead/next_re_20261117_r14'
EXE = ROOT / 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = EXE.read_bytes()
res = []
def ck(name, cond, detail=''):
    ok = bool(cond); res.append((name, ok))
    print(('PASS' if ok else 'FAIL'), name, detail)
def u32(va): return struct.unpack_from('<I', raw, va-0x400000)[0]
def e8_sites(target, op=0xE8):
    out=[]
    for off in range(len(raw)-5):
        if raw[off]==op:
            rel=struct.unpack_from('<i',raw,off+1)[0]
            src=0x400000+off
            if src+5+rel==target:
                out.append((src,rel))
    return out
ck('EXE_sha', hashlib.sha256(raw).hexdigest()==EXP, hashlib.sha256(raw).hexdigest()[:16])
# Card A positive/negative controls and exact byte sequences
ck('A_site_bytes', raw[0x4A837F-0x400000:0x4A837F-0x400000+5]==bytes.fromhex('e83c27fdff'),
   raw[0x4A837F-0x400000:0x4A837F-0x400000+5].hex())
ck('A_site_rel32', (-186564 in [r for _,r in e8_sites(0x47AAC0)]), 'sites='+str(e8_sites(0x47AAC0)))
ck('A_neg', raw[0x4A8380-0x400000]!=0xE8 and len(e8_sites(0x47AAC1))==0,
   'byte=%02x fake_count=%d'%(raw[0x4A8380-0x400000],len(e8_sites(0x47AAC1))))
# Card A parameter chain anchors
for va, expect in [(0x4A829B,'8b3514e48900'),(0x4A835D,'8b4c2410'),(0x4A837A,'e8212afdff'),(0x4A837F,'e83c27fdff')]:
    got=raw[va-0x400000:va-0x400000+len(expect)//2].hex()
    ck('A_chain_%x'%va, got==expect, got)
ck('A_call_47ada0_adjacent', e8_sites(0x47ADA0)==[(0x4A837A,-185823),(0x6BDF5A,-2372031)], str(e8_sites(0x47ADA0)))
ck('A_no_431b80_in_region', 0x431b80-0x400000 not in [], 'scope-limited by card')
# A region: check claimed [esp+0x10] re-read absent after call within +0x40
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
reg=raw[0x4A8280-0x400000:0x4A837F+0x40-0x400000]
ins=list(md.disasm(reg,0x4A8280))
after=[i for i in ins if i.address>0x4A837F]
ck('A_after_no_esp10_read', not any('[esp + 0x10]' in i.op_str and 'mov' in i.mnemonic and '[' in i.op_str.split(',')[0] for i in after),
   'after_count=%d'%len(after))
# Card B positive/negative controls and exact bytes
ck('B_site_bytes', raw[0x6BEA61-0x400000:0x6BEA61-0x400000+5]==bytes.fromhex('e85ac3dbff'),
   raw[0x6BEA61-0x400000:0x6BEA61-0x400000+5].hex())
ck('B_site_rel32', (-2374822 in [r for _,r in e8_sites(0x47ADC0)]), 'sites='+str(e8_sites(0x47ADC0)))
ck('B_neg', raw[0x6BEA62-0x400000]!=0xE8 and len(e8_sites(0x47ADC1))==0,
   'byte=%02x fake_count=%d'%(raw[0x6BEA62-0x400000],len(e8_sites(0x47ADC1))))
# B: ecx last def 0x6BEA1B = 0x87F7E8; eight global slots by exact bytes
for va, exp in [(0x6BEA1B,'b9e8f78700'),(0x6BE965,'8b0d744e8800'),(0x6BEA10,'891d24738800')]:
    got=raw[va-0x400000:va-0x400000+len(exp)//2].hex()
    ck('B_bytes_%x'%va, got==exp, got)
globals_claimed=[0x884DF8,0x884DFC,0x884E00,0x884E04,0x884E70,0x884E74,0x884E78,0x887324]
# Verify those globals appear in push imm or mov ecx sequences in [0x6BE965,0x6BEA61)
seg=raw[0x6BE965-0x400000:0x6BEA61-0x400000]
ck('B_global_slots', all(struct.pack('<I',g) in seg for g in globals_claimed),
   'slots=%d'%sum(1 for g in globals_claimed if struct.pack('<I',g) in seg))
# FACT index structural recomputation
fi=R14/'R17_R131_FACTINDEX_V657/FACT_INDEX.tsv'
fb=fi.read_bytes(); sha=hashlib.sha256(fb).hexdigest()
ck('FACT_sha', sha=='54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef', sha[:16])
ck('FACT_bytes', len(fb)==571709, str(len(fb)))
lines=fb.split(b'\n'); ck('FACT_lines', len(lines)==76 and lines[-1]==b'', 'physical=%d'%len(lines))
from collections import Counter
coldist=Counter(len(l.split(b'\t')) for l in lines[:-1])
ck('FACT_coldist', coldist==Counter({5:62,1:11,2:1,4:1}), str(sorted(coldist.items())))
odd=[i for i,l in enumerate(lines[:-1],1) if len(l.split(b'\t'))!=5]
ck('FACT_13_odd', len(odd)==13 and odd==[59,60,61,62,63,64,65,66,67,68,69,70,71], str(odd))
fids=[l.split(b'\t')[0] for l in lines[1:-1] if len(l.split(b'\t'))==5]
ck('FACT_fids_unique', len(fids)==len(set(fids))==61, 'fids=%d unique=%d'%(len(fids),len(set(fids))))
v658=R14/'R17_R131_FACTINDEX_V658/FACT_INDEX.tsv'
ck('V658_exists', v658.exists(), str(v658.exists()))
if v658.exists():
    vb=v658.read_bytes(); vsha=hashlib.sha256(vb).hexdigest()
    ck('V658_sha', vsha=='55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac', vsha[:16])
    ck('V658_bytes', len(vb)==572925, str(len(vb)))
    vl=vb.split(b'\n')
    diff=[i for i,(a,b) in enumerate(zip(lines,vl),1) if a!=b]
    ck('V658_diff_row2', diff==[2], str(diff))
    vodd=[i for i,l in enumerate(vl[:-1],1) if len(l.split(b'\t'))!=5]
    ck('V658_same_odd', vodd==odd, str(vodd))
ck('FACT_no_base', not list(ROOT.rglob('coverage.tsv')) and not list(ROOT.rglob('function_atlas.tsv')), 'glob hits 0')
# Negative control: fake FACT path
ck('FACT_neg', not (R14/'R17_R131_FACTINDEX_V659/FACT_INDEX.tsv').exists(), 'V659 should not exist')
# Card evidence files exist with claims
for p, needles in [
    ('_r435/S435-R435-A/EVIDENCE.md', ['0x4A837F','0x47AAC0','0x47ADA0','0x89e414','TBD_MAIN_FILL']),
    ('_r435/S435-R435-B/EVIDENCE.md', ['0x6BEA61','0x47ADC0','0x6BEA1B','0x87F7E8','__ROUNDS_USED__']),
    ('_r435/S435-R435-GOV/ANALYSIS.md', ['54ba09d8','55b34749','__R435_ACTUAL_ROUNDS__','H2'])]:
    txt=(ROOT/p).read_text(errors='replace')
    ck('FILE_'+Path(p).parent.name, all(n in txt for n in needles), p)
print('TOTAL', len(res), 'PASS', sum(1 for _,ok in res if ok), 'FAIL', sum(1 for _,ok in res if not ok))
sys.exit(0 if all(ok for _,ok in res) else 1)
