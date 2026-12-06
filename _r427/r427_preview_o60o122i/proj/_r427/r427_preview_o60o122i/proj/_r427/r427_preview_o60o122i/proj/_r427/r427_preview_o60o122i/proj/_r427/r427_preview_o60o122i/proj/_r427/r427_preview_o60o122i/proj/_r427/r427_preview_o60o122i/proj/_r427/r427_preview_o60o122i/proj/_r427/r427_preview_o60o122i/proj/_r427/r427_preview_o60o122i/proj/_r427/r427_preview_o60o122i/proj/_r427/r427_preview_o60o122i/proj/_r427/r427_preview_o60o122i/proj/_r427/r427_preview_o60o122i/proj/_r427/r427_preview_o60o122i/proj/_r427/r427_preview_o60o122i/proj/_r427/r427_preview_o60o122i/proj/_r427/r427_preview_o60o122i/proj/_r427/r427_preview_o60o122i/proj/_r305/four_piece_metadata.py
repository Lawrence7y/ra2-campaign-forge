#!/usr/bin/env python3
# R305 four-piece follow-up: append final executor/audit metadata with wx backups.
import hashlib, os, time
BASE="lead/next_re_20261117_r14"; BK=os.path.join(BASE,"R17_LEAD_BASELINE"); TS=str(int(time.time()))
SPEC=[
 ("R14_COMMON.md",os.path.join(BASE,"R14_COMMON.md"),1081,"R14","\nR305 metadata correction: executors #1533 (card A) 10 turns/363s and #1534 (card B) 25 turns/229s, both 80 requested with no OVERTIME; auditor #1535 requested 50 turns did not return final wait status but produced audit_r305.py and audit_out.txt with 9 PASS, A4 INF and B4 FAIL. Rule-D lead recompute 13/13 PASS refuted the auditor B4 failure: its backward slice stopped at add ebx,0x14 and missed mov ebx,edx sourced from [0xb78b98]; full slice confirms H1. Card A noted the card's decimal 20956904 is not 0x7cf768 (correct decimal 8189800), but the executor searched both values and the zero-hit verdict is unaffected.\n"),
 ("GOAL_THREE_TARGETS_20261018.md","lead/GOAL_THREE_TARGETS_20261018.md",337,"LEDGER","\nR305 metadata correction: free executors #1533 10 turns/363s and #1534 25 turns/229s (80 requested, no OVERTIME); audit #1535 (50 requested) did not return final wait status, produced audit_out.txt with 9 PASS/A4 INF/B4 FAIL, and B4 was refuted by lead rule-D 13/13 PASS using the full ebx backward slice to [0xb78b98]. Lead recompute 20/20 plus rule-D 13/13.\n"),
 ("LEAD_LOCK","lead/LEAD_LOCK",137,"LOCK","ZZZZC · R305 元数据订正. free #1533 10轮363秒、#1534 25轮229秒，均申请80无 OVERTIME；audit #1535 申请50未回收最终 wait 状态，已产出 audit_out.txt 9 PASS/A4 INF/B4 FAIL，B4 由主会话全 ebx 切片复算反驳并订正为 H1，rule-D 13/13 PASS。卡 A 十进制笔误 20956904 已注明，其脚本同时检索正确值 8189800，零命中判词不变。\n"),
 ("STATUS_BOARD.md",os.path.join(BASE,"STATUS_BOARD.md"),0,"BOARD","- 元数据订正：free #1533 10轮363秒、#1534 25轮229秒（申请80，无 OVERTIME）；audit #1535 申请50未回收最终状态，产物 9 PASS/A4 INF/B4 FAIL，B4 由主会话全 ebx 切片复算反驳，rule-D 13/13 PASS。\n"),
]
EXPECT={
 "R14_COMMON.md":"858cdac041a4927a5de9b3cfa529ef7ef30ac2f8aa11948638775f31fe8caf6f",
 "GOAL_THREE_TARGETS_20261018.md":"745fb54176f76546f97ff9a8e99575d882cb20799e433113d3b6ae634c24e807",
 "LEAD_LOCK":"bbb1191929351b28a98368f028f61c450e182fedddb87ca46225c1a308d96d14",
 "STATUS_BOARD.md":None,
}
def sha(b): return hashlib.sha256(b).hexdigest()
for name,path,cr,tag,add in SPEC:
    old=open(path,'rb').read()
    assert old.count(b'\r')==cr
    expect=EXPECT[name]
    if expect: assert sha(old)==expect,(name,sha(old))
    backup=os.path.join(BK,f"{name}.before_r305_meta_{tag}_{TS}.bak")
    fd=os.open(backup,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(old); f.flush(); os.fsync(f.fileno())
    assert sha(open(backup,'rb').read())==sha(old)
    new=old+add.encode('utf-8')
    with open(path,'wb') as f: f.write(new)
    got=open(path,'rb').read()
    assert got==new and got.count(b'\r')==cr
    assert b'`' not in add.encode('utf-8')
    if name=="STATUS_BOARD.md": assert got.count(b'\n')<=300
    print(name,sha(got),cr,got.count(b'\n'))
print("META_APPEND_OK",TS)
