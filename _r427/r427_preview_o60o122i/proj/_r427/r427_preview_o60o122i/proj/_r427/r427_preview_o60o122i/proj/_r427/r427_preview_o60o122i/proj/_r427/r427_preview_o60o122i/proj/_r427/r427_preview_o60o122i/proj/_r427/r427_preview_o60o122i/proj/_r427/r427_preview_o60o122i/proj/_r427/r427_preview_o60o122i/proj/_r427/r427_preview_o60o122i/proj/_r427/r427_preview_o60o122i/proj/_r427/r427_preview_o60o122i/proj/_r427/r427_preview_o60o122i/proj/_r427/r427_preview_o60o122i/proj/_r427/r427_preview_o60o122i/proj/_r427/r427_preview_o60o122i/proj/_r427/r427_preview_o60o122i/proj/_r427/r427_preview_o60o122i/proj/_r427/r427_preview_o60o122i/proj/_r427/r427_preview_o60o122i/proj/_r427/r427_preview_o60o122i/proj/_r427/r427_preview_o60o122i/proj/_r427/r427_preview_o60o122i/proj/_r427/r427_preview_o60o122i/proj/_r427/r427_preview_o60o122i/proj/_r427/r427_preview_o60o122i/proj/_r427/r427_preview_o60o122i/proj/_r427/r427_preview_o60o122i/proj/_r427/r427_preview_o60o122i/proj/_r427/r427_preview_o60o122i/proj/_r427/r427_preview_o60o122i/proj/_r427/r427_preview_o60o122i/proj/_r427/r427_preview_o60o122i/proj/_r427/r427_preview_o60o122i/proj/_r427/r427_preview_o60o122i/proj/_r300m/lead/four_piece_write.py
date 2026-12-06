from pathlib import Path
import hashlib, datetime, os
root=Path('/home/t628/projects/ra2-campaign-forge')
common=root/'lead/next_re_20261117_r14/R14_COMMON.md'
ledger=root/'lead/GOAL_THREE_TARGETS_20261018.md'
lock=root/'lead/LEAD_LOCK'
board=root/'lead/next_re_20261117_r14/STATUS_BOARD.md'
base=root/'R17_LEAD_BASELINE'
expected={
 'common':(common,1081,3486264,'c8a6b257343b66a45e33e316e39ffce6c26f5a63195fcef0f2a367178031300a'),
 'ledger':(ledger,337,6356738,'3bc4edcda0b8c4f313ea2e05fd9a8ec2da504621aa9ec13738d38a1deefa4614'),
 'lock':(lock,137,2535361,'28d32776d39db5e79e5152c05edec049bcc65851a5137cd74d367fb8d7ef1473'),
 'board':(board,0,46715,'647b15d456f41bfe7f0eea5bdaec8c445bece9b853abbcd8a9863a94c92600bc')}
stamp=datetime.datetime.now().strftime('%Y%m%d_%H%M%S_%f')
add={}
add['common']="""

## 2.545 R300M static: callback-slot consumer and variable slot indices
- Q1 exact operand-token hits on 0xb782c8 are 4 at 7d06ca, 7d06d2, 7d06e2 and 7d06e8. The 7d06ca load into esi is killed by 7d06e0 pop esi in the same strict body [7d0681,7d06e1]; 7d06e2 ends at 7d06e7 ret and its eax is reloaded at 7d06e8; 7d06f5 call eax lies in a different strict body [7d06e8,7d06ff] and is not a same-body pairing. Verdict H2, zero same-body load plus indirect-call pairings. No runtime reachability claim.
- Q2 decoded direct calls to 0x7cd9f5 and 0x7cda56 total 126. Last preceding immediate classification: 15 push 9, 104 non-9 immediate and 7 none. Helper bodies use [eax*4+0x87c2a8] at 7cd9fc, 7cda04 and 7cda5c, so the slot index is a caller-supplied variable, not fixed index 9. Verdict H1. No runtime table values inferred.
- Free executors 1804 25 harness turns with 12.1 minute overtime and 1805 33 turns without overtime, auditor 1806 37 turns without overtime, C1 through C5 all PASS. Lead rule-D recompute 27 of 27 PASS and audit-defect recompute 16 of 16 PASS after correcting a main-session hash-placeholder substitution detail. Evidence _r300m/EVIDENCE_R300M.md.
"""
add['ledger']="""

## §1595 R300M static: callback consumer and variable slot indices
- The global 0xb782c8 has four exact operand-token hits. No strict ret-bounded body materializes it and then indirectly calls the same container before an intervening overwrite; 7d06f5 call eax belongs to a separate body beginning at 7d06e8. Verdict H2 with no runtime claim.
- There are 126 decoded direct calls to lock helpers 0x7cd9f5 and 0x7cda56. The last preceding immediate is 9 in 15 cases, non-9 in 104 and unrecoverable in 7. The helpers index 0x87c2a8 by caller-supplied eax, so the protocol supports variable slot indices rather than only index 9. Verdict H1 with no runtime value inference.
- Free executors 1804 25 turns with overtime and 1805 33 turns, auditor 1806 37 turns; lead rule-D 27 of 27 PASS and audit recompute 16 of 16 PASS. Evidence _r300m/EVIDENCE_R300M.md.
"""
add['lock']="AV-298 · R300M 静态本体收口. 全局 0xb782c8 精确 token 四处；7d06ca 载入 esi 后被 7d06e0 pop esi 覆盖，7d06e2 后继 7d06e7 ret，7d06f5 call eax 属于另一个严格体，故同体物化加间接调用配对为零，判 H2，不声称运行期不可达。锁助手 0x7cd9f5 与 0x7cda56 的直达调用共 126 处，前置最后立即数 9 为 15 处、非 9 为 104 处、不可恢复 7 处；助手体以 eax 缩放索引 0x87c2a8，判可变槽索引而非固定 9，H1，不推断运行期值。免费执行 #1804 25 轮带 OVERTIME 12.1 分钟、#1805 33 轮无 OVERTIME，审计 #1806 37 轮 C1 至 C5 全 PASS；主会规则 D 27/27 PASS、审计复算 16/16 PASS。无启动、无整段 detail、无孤儿，门禁与 FACT_INDEX 未改。证据 _r300m/EVIDENCE_R300M.md。\n"
add['board']="""## R300M · 静态本体：回调槽消费者与可变槽索引
- 两问：0xb782c8 是否有同体物化加间接调用配对；锁助手 0x7cd9f5 与 0x7cda56 是否仅服务固定索引 9。判词 H2/H1。
- 精确 token 四处；7d06ca 被 pop esi 覆盖，7d06e2 立即 ret，7d06f5 call eax 位于另一个严格体，零同体配对。锁助手直达调用 126 处，最终前置立即数 9 为 15、非 9 为 104、不可恢复 7，助手体以 eax 作 0x87c2a8 缩放索引。
- 免费 #1804 25 轮带 OVERTIME 12.1 分钟、#1805 33 轮无 OVERTIME，审计 #1806 37 轮 C1 至 C5 全 PASS；主会 27/27 PASS、审计复算 16/16 PASS。无启动、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r300m/EVIDENCE_R300M.md。
"""
for key,(path,cr,size,sha) in expected.items():
    b=path.read_bytes()
    assert b.count(b'\r')==cr and len(b)==size and hashlib.sha256(b).hexdigest()==sha, key
for key,(path,_,_,_) in expected.items():
    bp=base/(f'r300m_four_{key}_{stamp}_{hashlib.sha256(path.read_bytes()).hexdigest()[:8]}.bak')
    fd=os.open(bp, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(path.read_bytes())
    print('backup',bp)
for key,(path,_,_,_) in expected.items():
    b=path.read_bytes(); addb=add[key].encode('utf-8')
    assert b'\r' not in addb and b'`' not in addb
    with open(path,'wb') as f: f.write(b+addb)
    out=path.read_bytes(); assert out.startswith(b) and out.endswith(addb)
    print('appended',path,'cr',out.count(b'\r'),'lf',out.count(b'\n'))
