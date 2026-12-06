#!/usr/bin/env python3
"""R296b four-piece append with wx backups, sha/CR assertions, single write, readback verify."""
import hashlib, os, time
B='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
L='/home/t628/projects/ra2-campaign-forge/lead'
TARGETS={
 'r14':(B+'/R14_COMMON.md',B+'/R17_LEAD_BASELINE',1081),
 'ledger':(L+'/GOAL_THREE_TARGETS_20261018.md',L+'/R17_LEAD_BASELINE',337),
 'lock':(L+'/LEAD_LOCK',L+'/R17_LEAD_BASELINE',137),
 'board':(B+'/STATUS_BOARD.md',B+'/R17_LEAD_BASELINE',0),
}
SECTIONS={
 'r14':'\n## 2.479\n\nR296b static body evidence. Q1: do the three 0x87c584 compare sites (0x7c9473, 0x7d0f9a, 0x7d339b) derive their compared register values from one upstream expression? H1 confirmed under a 64-row window: the nearest definers are 0x7c946f mov esi,[esp+8], 0x7d0f60 mov esi,[ebp+0xc] and 0x7d3383 mov ebx,esi, with distinct source operands; full function-level def-use remains unresolved. Q2: does the 0x7cfb03 store to [0xb78b90] have a single data source? Window-level H2 holds syntactically: 24 rows contain 7 writes to eax and the nearest call is 0x7cfad6 to 0x7ca090. Cross-family audit plus rule-D recompute refutes strict data-flow H2: only 0x7cfafe jmp 0x7cfb03 enters the store, 0x7cfb00 is reached only from 0x7cfa1b and 0x7cfa92, both paths reload eax from [ebp+8] at 0x7cfadb or 0x7cfb00, and the only divergence is 0x7cfaed jbe skipping 0x7cfaef sub eax,0x14. The sound claim is one source location with a conditional adjustment. Free executors #1545 4 turns/137s and #1546 17 turns/238s (80 requested, no OVERTIME); auditor #1547 produced 205/205 PASS but its wait did not return within 10 minutes, so the harness wait was stopped after artifacts landed. Lead recompute 60/60 PASS and rule-D 21/21 PASS. No gamemd launch, no whole-text detail, no orphan processes; gates and FACT_INDEX untouched. Evidence _r296b/EVIDENCE_R296b.md.\n',
 'ledger':'\n## §1529\n\nR296b ledger entry. Static main attack advanced two R296 open items. Three 0x87c584 compare readers: 64-row nearest definers are 0x7c946f mov esi,[esp+8], 0x7d0f60 mov esi,[ebp+0xc] and 0x7d3383 mov ebx,esi, so distinct defining expressions, H1; compare bytes 3b3584c58700/3b3584c58700/3b1d84c58700 and first ja targets 0x7c949d/0x7d0fe4/0x7d33c0 all reproduce. Store 0x7cfb03: mov [0xb78b90],eax; 24-row window holds 7 eax writes and nearest call 0x7cfad6 to 0x7ca090, so window-level H2 holds syntactically. Auditor #1547 (deepseek) disagreed with strict H2 and lead rule-D 21/21 PASS confirmed: only 0x7cfafe enters the store, both reachable paths reload eax from [ebp+8] at 0x7cfadb/0x7cfb00, and 0x7cfaed jbe conditionally skips 0x7cfaef sub eax,0x14. Final claim: single source location with conditional adjustment. Free executors #1545 4 turns/137s and #1546 17 turns/238s (80 requested, no OVERTIME); auditor #1547 wait exceeded 10 minutes but audit_out.txt 205/205 PASS landed and was adopted under rule D. Lead 60/60 PASS. Corpus TSV 3677ef4c, PE 73201cc0. No gate, FACT_INDEX, or invariant change. Evidence _r296b/EVIDENCE_R296b.md.\n',
 'lock':'ZZZZH · R296b 待续. 0x87c584 三比较点最近定义者分属 0x7c946f [esp+8]、0x7d0f60 [ebp+0xc]、0x7d3383 ebx,esi，H1 句法口径；函数级 def-use 仍未覆盖。0x7cfb03 写入 eax 的 24 行窗口有 7 处写入，窗口级 H2 成立，但审计 #1547 与主会话规则 D 21/21 PASS 否证严格数据流 H2：唯一入边 0x7cfafe jmp 0x7cfb03，两条路径均以 [ebp+8] 重载 eax，差异仅 0x7cfaed 条件跳过 0x7cfaef 减 0x14。free #1545/#1546、audit #1547 已派；lead 60/60 PASS。次优先门禁 C16/C16b 自然真实行、C11 十二永不 FAIL id、C20 realpath/inode，台账 F24/F29 精度审计与 F23/F35 裁定，coverage.tsv/function_atlas.tsv 不可读禁止预估回填。\nZZZZI · R296b 静态本体收口. 卡 A H1、卡 B 窗口级 H2 但严格数据流 H2 被否证并订正为单源位置加条件调整。free #1545 4轮137秒、#1546 17轮238秒，均申请80无 OVERTIME；audit #1547 后台 wait 超时，产物 205/205 PASS 经规则 D 21/21 PASS 复算采信。lead 60/60 PASS。无动态取证、无整段 detail、无孤儿，门禁/FACT_INDEX 未改。证据 _r296b/EVIDENCE_R296b.md。\n',
 'board':'\n## R296b · 静态本体：0x87c584 比较源与 0x7cfb03 写入源订正\n- 开局两问：三比较点寄存器是否同源？0x7cfb03 写入 eax 是否单源？窗口级 H1/H2，严格数据流 H1（单源位置加条件调整）。\n- A：64 行最近定义者 0x7c946f mov esi,[esp+8]、0x7d0f60 mov esi,[ebp+0xc]、0x7d3383 mov ebx,esi；比较字节 3b3584c58700/3b3584c58700/3b1d84c58700，首 ja 目标 0x7c949d/0x7d0fe4/0x7d33c0。\n- B：24 行窗口 7 处 eax 写入、最近 call 0x7cfad6 到 0x7ca090；审计与主会话规则 D 否证严格 H2：唯一入边 0x7cfafe，两个路径均从 [ebp+8] 重载 eax，差异仅 0x7cfaed 条件跳过 0x7cfaef sub eax,0x14。\n- free #1545 4轮137秒、#1546 17轮238秒无 OVERTIME；audit #1547 wait 超时但产物 205/205 PASS 经规则 D 21/21 采信；lead 60/60 PASS。无动态取证、无整段 detail、无孤儿；门禁/FACT_INDEX 未改。证据 _r296b/EVIDENCE_R296b.md。\n',
}
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b'\r')
for key,(path,bdir,expect_cr) in TARGETS.items():
    stamp=time.strftime('%Y%m%d_%H%M%S')
    old=open(path,'rb').read(); oldsha=sha(old); oldcr=cr(old)
    assert oldcr==expect_cr,(key,'old CR',oldcr,expect_cr)
    bak=os.path.join(bdir,os.path.basename(path)+'.before_r296b_'+stamp+'.bak')
    with open(bak,'xb') as f: f.write(old)
    assert sha(open(bak,'rb').read())==oldsha,(key,'backup sha')
    add=SECTIONS[key].encode('utf-8')
    if key in ('r14','ledger','board'): assert b'\r' not in add,(key,'CR in LF-only section')
    new=old+add
    with open(path,'wb') as f: f.write(new)
    rb=open(path,'rb').read()
    assert rb==new,(key,'readback mismatch')
    assert sha(rb)==sha(new),(key,'sha readback')
    assert cr(rb)==expect_cr,(key,'CR changed',cr(rb))
    print('OK',key,'oldsha',oldsha[:12],'newsha',sha(rb)[:12],'CR',cr(rb),'lines',rb.count(b'\n'),'backup',os.path.basename(bak))
print('ALL_FOUR_PIECE_OK')
