#!/usr/bin/env python3
"""R321 audit-result supplementary append to four pieces, wx backups and CR readback."""
from pathlib import Path
import hashlib, datetime
ROOT=Path('/home/t628/projects/ra2-campaign-forge'); BASE=ROOT/'R17_LEAD_BASELINE'
TS=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
files={
 'R14':ROOT/'lead/next_re_20261117_r14/R14_COMMON.md',
 'LED':ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',
 'LOCK':ROOT/'lead/LEAD_LOCK',
 'BOARD':ROOT/'lead/next_re_20261117_r14/STATUS_BOARD.md',
}
cr={'R14':1081,'LED':337,'LOCK':137,'BOARD':0}
old={k:v.read_bytes() for k,v in files.items()}
for k,b in old.items(): assert b.count(b'\r')==cr[k]
sha={k:hashlib.sha256(b).hexdigest() for k,b in old.items()}
add={
 'R14':("R321 auditor 1909 reported R321A_H2 DISAGREE and R321B_H2 AGREE with seven controls PASS. "
  "Lead adjudication: the DISAGREE rests on three push imm32 0xf7 false positives and twelve misaligned REVIEW decodes that the auditor itself labels push-immediate false positives; "
  "_r321/lead/audit_check.py independently reproduced all thirty auditor quantities with 30 PASS 0 FAIL, so Q1 H2 is sustained. "
  "Q2 H2 sustained; raw entry-xref counts 12 and 172 and capstone-validated 11 and 141 both show two distinct routines. Evidence _r321/EVIDENCE_R321.md.\n"),
 'LED':("R321 auditor 1909 DISAGREE on Q1 was adjudicated as a predicate artifact: the three 0xf768 hits are push imm32 0xf7 encodings and twelve REVIEW windows are misaligned decodes. "
  "Lead audit_check.py 30 PASS 0 FAIL sustains Q1 H2; Q2 H2 AGREE sustained. Evidence _r321/EVIDENCE_R321.md.\n"),
 'LOCK':("AUD · R321 auditor 1909: R321A_H2 DISAGREE, R321B_H2 AGREE, seven controls PASS. Lead rule-D overruled the Q1 DISAGREE because the auditor's own executor_errors call the three module-relative hits push-immediate false positives; "
  "30/30 auditor quantities recomputed PASS. Final verdicts remain H2 and H2. Evidence _r321/EVIDENCE_R321.md.\n"),
 'BOARD':("- 审计 1909 报 Q1 DISAGREE、Q2 AGREE，七项控制全 PASS；主会复算裁定 Q1 DISAGREE 系 push imm32 0xf7 误报与错位解码 predicate 缺陷，audit_check.py 30/30 PASS，最终判词维持 H2/H2。\n"),
}
names={'R14':'R14_COMMON','LED':'LEDGER','LOCK':'LEAD_LOCK','BOARD':'BOARD'}
for k,f in files.items():
 b=old[k]+add[k].encode('utf-8')
 assert b.count(b'\r')==cr[k]
 if k=='BOARD': assert len(b.splitlines())<=300
 bp=BASE/f'{TS}_R321_AUD_{names[k]}_{sha[k][:10]}.bak'
 with bp.open('xb') as fh: fh.write(old[k])
 assert bp.read_bytes()==old[k]
 with f.open('wb') as fh: fh.write(b)
 rb=f.read_bytes(); assert rb==b
 print('APPENDED',k,'lines',len(rb.splitlines()),'CR',rb.count(b'\r'))
print('DONE')
