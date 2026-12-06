# -*- coding: utf-8 -*-
"""R209S18 m275：在 GOAL/BOARD/LOCK 里补审计 #672 回收结论（本轮内到达）"""
import os
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BAS=os.path.join(ROOT,'lead','R17_LEAD_BASELINE')
def w(p,s,tag):
    b=os.path.join(BAS,'%s.before_r209_s18_%s_20261129.bak'%(os.path.basename(p).split('.')[0],tag))
    with open(b,'xb') as f: f.write(open(p,'rb').read())
    with open(p,'w',encoding='utf-8',newline='') as f: f.write(s)
    assert open(p,encoding='utf-8',newline='').read()==s
NOTE=("**跨家族审计 #672 已在本轮内回收（收口前最后一次 wait 成功，8.12 分 / 21 回合 / 有 OVERTIME）**，产物 `_r209/audit_s18.md`（19912 B）。"
"六条判定：C1 **TRUE**（唯一调用者=WinMain，并独立补测 .rdata/.data/.detour 各 0、全镜像 dword 指针 0、skipdata+64KB 复扫仍 1）；C2 **数字 TRUE / 根因 PARTIAL**；"
"C3 **字节面 TRUE**，但指出「IPersist」这个名字属外部 OLE 规范应记 **strong 而非 proven**，且 0x410260 第 4 分支（0x7e9ae0）写回的是 `[ebx+4]` 不是 `ebx`，"
"故我写的「统一 mov [eax],ebx」**只 3/4 成立**；C4 **TRUE**（并补 0x4e7ce2 存的是 `mov [0xa8e8c8],0x7ea564`、0x7ea564 首字段=0x429210）；C5 **PARTIAL**（type16=1032 我方对、84-78=6 与 6 个位置全对上）；C6 **TRUE**。"
"**主会话 m269 逐条复算**：① **我错**——「全镜像 GUID 文本 0」漏了无花括号口径，**裸 GUID 文本 ascii 实为 4 个**（.data 0x81f3e0 / 0x81f498 / 0x840eb0 / 0x840f14，均为 `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` 无花括号形式）；"
"② **我错**——根因是 `skipdata=False` 而非「用了 disasm_lite」：同块 skipdata=False 下 `disasm_lite` 与 `disasm` 都给 7002 条、同停 0x7c5d91，skipdata=True 的 `disasm` 同块 23361 条（末条 0x7d0ffa）；"
"③ **我错**——0x410260 第 4 分支确实 `lea ecx,[ebx+4]` → `mov [eax],ecx`，前 3 分支才是 `mov [eax],ebx`；"
"④ 其「64 KB 块 51/61 提前停」与我方「25/62（按末条未覆盖块尾 16 B 判）」口径不同，两数并列、不采信其一；"
"⑤ 其「IPersist 应记 strong」与 F59 limitations 的原写法一致（我已在 limitations 写明该步依赖 OLE 规范），故 grade 维持 [已证] 但正文与 limitations 双处标注该保留。"
"因这 3 条订正，FACT_INDEX 由 V619 **当轮再升 V620**（F59 statement 4231→**5081 B**、limitations 1318→**1572 B**），"
"sha256 `e241f0a8d3996679e756913af2e1df9f4c26d6a3bc34ec4cb20c7abbe87b54c1`、**384239 B**、59 数据行；"
"MASTER 二次重钉 `ba656aa2…`→`7d9d9bde…`；三门禁在 V620 下复跑 exit 0。")
targets=[(os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md'),337,'audit_goal'),
         (os.path.join(ROOT,'lead','LEAD_LOCK'),137,'audit_lock'),
         (os.path.join(TIER,'STATUS_BOARD.md'),0,'audit_board')]
for p,cr,tag in targets:
    s=open(p,encoding='utf-8',newline='').read()
    anchor='⑤ 跨家族审计 #672 未返回，下轮开工先回收。'
    if anchor in s:
        s=s.replace(anchor,'⑤ 跨家族审计 #672 见下条回收记录。',1)
        s=s.rstrip('\n')+'\n\n'+NOTE+'\n'
    elif '⑤ 跨家族审计 #672 未返回，下轮开工先 `wait_subagents 672` 回收。' in s:
        s=s.replace('⑤ 跨家族审计 #672 未返回，下轮开工先 `wait_subagents 672` 回收。','⑤ 跨家族审计 #672 见下条回收记录。',1)
        s=s.rstrip('\n')+'\n\n'+NOTE+'\n'
    else:
        s=s.rstrip('\n')+'\n\n'+NOTE+'\n'
    assert s.count('\r')==cr,(p,s.count('\r'))
    w(p,s,tag)
    print('%-30s 补审计回收记录，CR=%d OK'%(os.path.basename(p),s.count('\r')))
