#!/usr/bin/env python3
"""R268 m42: 四件套追加「审计 #893 + 规则 D 复算」段（wx 备份 -> CR 断言 -> 追加 -> 回读）"""
import hashlib, os, time
ROOT='/home/t628/projects/ra2-campaign-forge'; TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(ROOT,'R17_LEAD_BASELINE'); TS=time.strftime('%Y%m%d_%H%M%S')

AUDIT = """**审计（#893，deepseek / role=audit / 45 轮 / 27.4 分 / 无 OVERTIME）.** `_r268/work_C/AUDIT_REPORT.md`（17,986 B）：五条主张全部判 **TRUE**，其数字我已逐条复算一致（表 3945/3944/单调 3944-3944；偏移 ±4 得 3943/3944；伪表 0x81a000 = 127、0x81c000 = 59；随机三 seed = 53/63/50 per 500；全量基线 13067/110592 = 11.82%；入口点链 0x7cd80f → 0x7cd8b4 → 0x7cbdaf）。**采纳其四条**：(1) 我的「活块多压 ebx 才产生 +8 栈偏移」**成因错**——活块 0x406b16/0x406b17 只压 esi/edi，`push %ebx` 在 0x406c3f 才发生，晚于全部 esp 相对写（最后一条 0x406bff `movl $0x4,0x8(%esp)`），ebx 不可能是偏移来源；偏移事实本身成立、成因作废。(2) 我的「0x7edf50 第 1 项起全部不是代码地址」**不严密**——实测 0x7edf50 起 40 个 dword 里有 **18 个**落 .text 值域（+0x40 起 0x726569 / 0x6d1770 / 0x4f4240 / 0x40d230 … 0x4f42f0），单槽结论正确但唯一可靠依据是 **0x7edf54 == 0**。(3) 0x7edf50 前紧贴 **0x7edf40 三槽虚表**（0x5b45c0 / 0x6c9890 / 0x438210，5 个引用站点 0x5b3da1 / 0x5b3e0c / 0x5b45c7 / 0x633084 / 0x63337d），须与 0x7edf50 一并记账。(4) 存在**无人指向的析构器副本 0x5b3f50**（dword 0 次、指令引用 0 次、前 57 条归一化指令与 0x5b4630 完全相同，第 58 条起分叉）——与 0x406de0 同属「孤儿代码」现象，可作 C3 独立佐证。**不采纳其三条**：(a) 审计称「0x42ff80 / 0x4cb990 / 0x723e40 三项不是合法函数入口、是 .text 内嵌数据」——我用 capstone 从这三地址**重新解码**（detail=False，32 B）得三项全为合法的清零函数体（`xor eax,eax` + 4×(mov [全局],eax) + `ret` + nop 填充），真相是 objdump 线性扫描在 0x42ff70 / 0x4cb97c / 0x723e1e 起落入 `(bad)` 失步、把紧随其后的真函数体吞成垃圾字节；**这三项是真入口**，审计的推论方向反了。(b) 审计称 0x87e8a0 用到 **7 个**槽（含 0x0c）——严格数据流复算（读全局 → `mov (%eax),%REG` → 下一条 `call *off(%REG)`，中途 REG 被改写即断）得 **6 个** {0x08, 0x24, 0x30, 0x38, 0x48, 0x50}、14 个站点；0x0c 是 0x87e89c 槽 0x0c（0x40a16d）**写出** 0x87e8a0 的**产出**，不是 0x87e8a0 的槽。(c) 审计称 0x406bc9 不是函数入口、是 0x406b10 体内分支落点——此条**成立且我已在主结果 G 中按 0x406b10 叙述**，不算分歧，记为此前表述已含。**规则 D 复算脚本**：`_r268/m35_ruleD2.txt` … `_r268/m41_slots2.txt`（7 个脚本全量自测）。

"""

def backup(p):
    b=open(p,'rb').read()
    bp=os.path.join(BASE,os.path.basename(p)+'.before_r268_audit_'+TS+'.bak')
    fd=os.open(bp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644); os.write(fd,b); os.close(fd)
    return b,bp

def append(path,text,cr):
    b,bp=backup(path)
    assert b.count(b'\r')==cr, '%s CR=%d!=%d'%(path,b.count(b'\r'),cr)
    assert b.endswith(b'\n')
    nb=text.encode()
    with open(path,'ab') as fh: fh.write(nb)
    rb=open(path,'rb').read()
    assert rb==b+nb
    print('[%s] +%d B -> %d B CR=%d'%(os.path.basename(path),len(nb),len(rb),rb.count(b'\r')))

append(os.path.join(TIER,'R14_COMMON.md'), AUDIT, 1081)
append(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'), AUDIT, 337)
append(os.path.join(ROOT,'lead','LEAD_LOCK'), AUDIT, 137)
append(os.path.join(TIER,'STATUS_BOARD.md'), AUDIT, 0)
