R288-C-AUDIT（跨家族只读审计卡 · 50 轮配额 · 只读，禁止改任何文件）

# 任务
独立复核主会话在 R288 得到的五条主张。你必须自己写脚本从 ra2bench/gamemd.exe 重新测量，
不得引用主会话给出的数字作为证据。逐条给出 CONFIRMED / REFUTED / NOT_DETERMINED 与实测字节。

# 被审主张
P1. TabClass 命令槽数组 0xb0c1c0 起 25 个元素、步长 0x60、上界 0xb0cb20，
    在 0x6d04a0 / 0x6d04d0 / 0x6d04f0 三个函数体内被遍历。
    请自己定界这三个函数（0x6d04a0 至首个 ret、0x6d04d0 至首个 ret、0x6d04f0 至首个 ret 4），
    报告各自起止地址与指令条数，以及循环上界常量与步长。

P2. 槽元素虚表 0x7e8088 的 +0x1c 字节有真实读者：
    0x4e1a00（= 0x7e8088+0x5c 槽实现）在 0x4e1a04 读 [ecx+0x1c] 并在为 0 时循环
    call [eax+4] 沿链表前行；0x4886a0（= 0x7e8088+0x60 槽实现）在 0x4886a0 读 [ecx+0x1c] 后 ret。
    请复核这两条指令的字节原文，并核对 dw(0x7e8088+0x5c)==0x4e1a00 与 dw(0x7e8088+0x60)==0x4886a0。

P3. +0x1c 的写入者至少四处：
    0x4e1960（mov byte [ecx+0x1c],1）、0x4e1450（mov byte [ecx+0x1c],1 后 jmp [eax+0x54]）、
    0x4e1460（mov byte [ecx+0x1c],al 后 jmp [eax+0x54]）、0x4e131f（mov byte [eax+0x1c],bl）。
    请给出这四处的字节原文与所在函数，并核对 0x4e1450 与 0x4e1460 是否只差前缀。

P4. 0x4e1570（= 0x7e8088+0x2c 槽实现）不读也不写 +0x1c / +0x2c / +0x2d 三字节。
    请反汇编 0x4e1570 全文并统计这三字段的访问站点数（应为 0），
    同时给出该函数体内 call [reg+0x6c] 与 call [reg+4] 的站点地址作为正控。

P5. 0x723ea0 / 0x723eb0 在 .text 内有直接 call 站点（不是只能经虚表间接到达）。
    请统计 .text 段内 call 这两个地址的站点数并列出全部站点地址。

# 硬性要求
- 禁止整段 .text 一次性 detail 反汇编；用 disasm_lite 或 64KB 分块。
- 每个数字必须实测；不得预估；不得把主会话的数字当证据。
- 只读；禁止写仓库任何既有文件；脚本与输出只写 _r278/audit/ 目录。
- 卡面与回复禁止出现反引号。
- 末行输出 TOTAL CONFIRMED=n REFUTED=m NOT_DETERMINED=k。

# 输出
把脚本与输出写到 /home/t628/projects/ra2-campaign-forge/_r278/audit/ 下（目录可自建），文件名 auditC.py / auditC.txt。
