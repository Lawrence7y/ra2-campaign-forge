# -*- coding: utf-8 -*-
"""R212 p5：把审计 B（#682）失败与 OVERTIME 如实补写进 R14 §2.258 K 段 + 看板第 212 轮 + LEAD_LOCK QZAA10"""
import os,hashlib
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=ROOT+'/lead/next_re_20261117_r14'; BASE=ROOT+'/lead/R17_LEAD_BASELINE'
def patch(P, anchor, add, exp_cr, tag):
    b=open(P,'rb').read(); n=len(b)
    assert b.count(b'\r')==exp_cr, '%s CR'%tag
    t=b.decode('utf-8'); assert t.count(anchor)==1, '%s anchor %d'%(tag,t.count(anchor))
    bak=BASE+'/'+os.path.basename(P)+'.before_r212_%s_20261129.bak'%tag
    fd=os.open(bak,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644); os.write(fd,b); os.close(fd)
    assert open(bak,'rb').read()==b
    new=(t.replace(anchor, anchor+add)).encode('utf-8')
    open(P+'.r212tmp','wb').write(new); os.replace(P+'.r212tmp',P)
    r=open(P,'rb').read(); assert r==new and r.count(b'\r')==exp_cr
    print('[%s] %d -> %d B (+%d) CR=%d'%(tag,n,len(r),len(r)-n,r.count(b'\r')))
R14_ADD=('\n   - **🔴 审计 B（#682）如实记录为失败**：同卡（`r212_audit_s2.md`，deepseek 只读，budget 8 分钟）在 **25.28 分钟**后仍未产出 '
 '`audit_deepseek_r212_b.json`，子代理自写脚本 `_r212/auditb_r212.py` 的 CFG 实现陷入死循环（PID 1580530 实测 **99.8% CPU / 4.5 分钟无输出**、'
 '日志只有 1 行 `text 0x401000 0x7e1000 4063232`），主会话先 kill 该失控脚本、再终止卡死的子代理进程，`wait_subagents` 回收状态为 '
 '**failed / error=claude exited with code 143 / num_turns=0 / elapsed 25.28 分 / [OVERTIME: 25.28 vs 8.0]**。'
 '**故本轮跨家族审计只有 #681 一份有效**（14/14 复算一致），审计 B 覆盖的 C1–C14 这 14 条**没有第二份独立审计**，'
 '其结论强度仍由主会话 `_r212/s2_FINAL.py` 的 94 断言 + 执行员 #680 的独立取证支撑，不额外声称已双家族闭合。\n')
patch(TIER+'/R14_COMMON.md','复算脚本与逐条结论落 `_r212/r41_xcheck.py` / `_r212/r41_xcheck.json`。',R14_ADD,1081,'note2')
BOARD_ADD=('\n- **🔴 审计 B 失败如实记录**：同卡 `r212_audit_s2.md`（deepseek 只读，budget 8 分钟）**25.28 分钟**后仍无产物，'
 '子代理自写 `_r212/auditb_r212.py` 的 CFG 实现死循环（PID 1580530 实测 **99.8% CPU / 4.5 分钟零输出**，日志仅 1 行），'
 '主会话 kill 失控脚本后终止子代理；`wait_subagents` 回收 **failed / code 143 / num_turns=0 / [OVERTIME: 25.28 vs 8.0]**。'
 '⇒ 本轮**只有审计 #681 一份有效**（14/14 复算一致），审计 B 的 14 条**无双家族独立复核**，结论强度仅由 94 断言 + 执行员 #680 支撑。\n')
patch(TIER+'/STATUS_BOARD.md','`_r212/r30_verify.py` 复算一致。',BOARD_ADD,0,'board2')
LOCK_ADD=('\n**QZAA10b. 🔴 审计 B（#682）失败（如实）.** 同卡 `r212_audit_s2.md`（deepseek 只读 / budget 8 分钟）在 **25.28 分钟**后仍无 '
 '`_r212/audit_deepseek_r212_b.json`；子代理自写 `_r212/auditb_r212.py` 的 CFG 实现死循环（PID 1580530 实测 **99.8% CPU、4.5 分钟零输出**，'
 '日志仅 1 行 `text 0x401000 0x7e1000 4063232 BASE -4194304`），主会话先 kill 失控脚本再终止子代理，`wait_subagents` 状态 '
 '**failed / error=claude exited with code 143 / num_turns=0 / elapsed 25.28 分 / [OVERTIME: 25.28 vs 8.0]**。'
 '**口径**：本轮跨家族审计**仅 #681 一份有效**（C1–C14 共 14 条 14/14 复算一致），审计 B 覆盖的同一批 14 条**没有第二份独立审计**，'
 '故其强度只由主会话 `s2_FINAL.py` 94 断言 + 执行员 #680 独立取证支撑，**不声称双家族闭合**。下轮派审计卡须在卡面显式给出「CFG 必须带 visiting 集防环 + 单目标 30 秒超时」，避免同类死循环。\n')
patch(ROOT+'/lead/LEAD_LOCK','`_r212/r30_verify.py` 复算一致。自错 4 条 0 进结论',LOCK_ADD,137,'lock2')
