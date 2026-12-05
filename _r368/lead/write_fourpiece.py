#!/usr/bin/env python3
# R368 four-piece append with wx backups, sha/CR assertions, LF-only writes.
from pathlib import Path
import hashlib, datetime

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
BASE = ROOT/'lead/next_re_20261117_r14'
BAK = BASE/'R17_LEAD_BASELINE'
FILES = {
 'R14_COMMON': (BASE/'R14_COMMON.md', 1081, 2.655),
 'LEDGER': (ROOT/'lead/GOAL_THREE_TARGETS_20261018.md', 337, 1702),
 'LEAD_LOCK': (ROOT/'lead/LEAD_LOCK', 137, None),
 'STATUS_BOARD': (BASE/'STATUS_BOARD.md', 0, None),
}

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def cr_count(b): return b.count(b'\r')

stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')

SECTIONS = {
 'R14_COMMON': """## 2.655

R368 static: two HY4-free executor cards plus lead independent recompute (39/39 PASS). Card A: the three R367 inconclusive call sites to helper 0x7c978a (0x77b8ad, 0x77c9b6, 0x77cec6) are real direct calls; each has a distinct push-immediate argument (0x77b8c0, 0x77c9c0, 0x77ced0) feeding the same helper stack ABI as the 16 strict sequences, but none is in the 24 thunk-start/global-base list that R367 used. Verdict H1: alternative argument source, one shared helper ABI. Card B: exactly two encoded push imm32 of 0x7b46f0 exist in .text (0x69cc99, 0x7704aa), each immediately followed by a direct call to 0x40afd0; the primitive pointer is pass-by-argument (slot -4), not a container store. Card premise of one push corrected by byte evidence. Lead: 39/39 PASS including 11 raw E8 rel32 direct calls to 0x40afd0 vs 7 decoded by capstone-lite due to 4 desynchronized linear starts. Input typo in both cards (45-char prior hash) was caught and corrected by both executors; actual prior hash 9f1cf6a2f79175bf6c726777b7a8fada44b6d0def5a399211aa6cc8f744cdb31. No gamemd launch, no whole-text detail, no dynamic inference.
""",
 'LEDGER': """## §1702

R368 static closeout of R367 side branches: (1) helper 0x7c978a three residual inconclusive sites resolved to H1, same stack-argument ABI with non-thunk push-immediate values; (2) the single data-like 0x7b46f0 push premise is corrected to two sites, both consumed as arg4 by call 0x40afd0; raw E8 scan count 11, capstone-lite count 7 with documented desync. Lead independent recompute in _r368/lead/lead_recompute.txt 39/39 PASS. Artifacts _r368/cardA and _r368/cardB. No gate/FACT_INDEX edits, no dynamic inference.
""",
 'LEAD_LOCK': """## ZI · R17 第 368 轮（2026-12-06）· helper 残点 ABI 与 primitive push 定性

R368: two HY4-free executor cards (tasks 2208 H1 with 27 harness turns / OVERTIME 11.8 min vs 8, 2209 H1 with 58 harness turns / 7.38 min) plus lead 39/39 PASS independent recompute. Helper 0x7c978a residual sites 0x77b8ad/0x77c9b6/0x77cec6 each push distinct VAs 0x77b8c0/0x77c9c0/0x77ced0 into the shared helper ABI; not thunk-list members. Two encoded pushes of 0x7b46f0 at 0x69cc99/0x7704aa each feed a direct call to 0x40afd0 as arg4 (pass-by-argument). 11 raw E8 calls to 0x40afd0 versus 7 capstone-lite decoded (4 desync). Both cards corrected a 45-char prior hash typo; actual prior hash pinned. No gate/FACT_INDEX edits, no dynamic inference.
""",
 'STATUS_BOARD': """## R368 · 2026-12-06 · helper 残点 ABI 与 primitive push 定性

- Inputs: invariants OK (R14 1081, LEDGER 337, LEAD_LOCK 137, BOARD 0, ARCHIVE 2952), board 257 lines, MAX_SUBAGENTS 3/4.
- Executors: 2208 task A (80 requested, 27 harness turns, OVERTIME 11.8m vs 8m budget) H1, _r368/cardA; 2209 task B (80 requested, 58 harness turns, 7.38m) H1, _r368/cardB.
- Lead: _r368/lead/lead_recompute.py 39/39 PASS, hashes pinned, raw E8 11 / lite 7 desync documented, card hash typo corrected.
- Static only: no gamemd launch, no whole-text detail, no gate/FACT_INDEX edits, no orphan processes.
- Next: gate C11/C7/C20 second priority; FACT_INDEX F23/F35 only when source TSVs exist.
""",
}

for key,(path,expected_cr,sec) in FILES.items():
    b = path.read_bytes()
    old_sha = hashlib.sha256(b).hexdigest()
    assert cr_count(b)==expected_cr, (key,'unexpected CR',cr_count(b),expected_cr)
    bak = BAK/(path.name+'.r368.'+stamp+'.bak')
    with bak.open('xb') as f:
        f.write(b)
    assert hashlib.sha256(bak.read_bytes()).hexdigest()==old_sha
    text = b.decode('utf-8')
    add = SECTIONS[key]
    assert '\r' not in add and '\n' in add
    if key=='LEAD_LOCK':
        new_text = text.rstrip('\n')+'\n'+add
    else:
        new_text = text.rstrip('\n')+'\n'+add
    nb = new_text.encode('utf-8')
    assert cr_count(nb)==expected_cr, (key,'post CR',cr_count(nb))
    if key=='STATUS_BOARD':
        lines = nb.decode().splitlines()
        assert len(lines)<=300, len(lines)
    path.write_bytes(nb)
    rb = path.read_bytes()
    assert hashlib.sha256(rb).hexdigest()==hashlib.sha256(nb).hexdigest()
    print(key,'old',old_sha[:12],'new',hashlib.sha256(rb).hexdigest()[:12],'CR',cr_count(rb),'bytes',len(rb),'bak',bak.name)
