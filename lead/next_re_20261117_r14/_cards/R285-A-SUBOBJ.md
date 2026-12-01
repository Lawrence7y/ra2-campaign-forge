# R285-A-SUBOBJ · 0x5518/0x551c 子对象边界与字段语义定界

工作库：/home/t628/projects/ra2-campaign-forge
二进制：ra2bench/gamemd.exe（32 位 PE，.text VA 0x401000 大小 0x3df38d）

## 开工问题
+0x5518 处是一个真实子对象（有虚表、有构造器、有地址调整析构）还是对象主体里的普通 POD 字段？
判别观察：若 +0x5518 的虚表被 +0x551c 起的成员构造器之外的东西装载，且析构路径对该位移做 this 调整，
则为真实子对象；若它只被当作 dword 值读写，则是普通字段。

## 已知事实（主会话已实测，作为你的输入，不要重复测）
- TabClass 构造器 0x6cfe20：0x6cfe30 lea edi,[esi+0x5518]; 0x6cfe36 lea ecx,[esi+0x551c];
  0x6cfe3c mov [edi],0x7e1fbc; 0x6cfe42 call 0x4a2350; 0x6cfe6e mov [edi],0x7edfac;
  0x6cfe86 mov [esi],0x7edfb4
- 0x4a2350 是 leaf 零初始化：清 [eax+0] .. [eax+0xc] 后 ret，全镜像 E8 调用点仅 0x6cfe42 一处
- 0xa8ed84 全局在 .text 中只有 1 处立即数引用：0x41441d
- 0x7edfac 虚表已导出 32 槽
- 0x6d0233-0x6d0241 存在 neg/sbb/and/call 0x637060 的 this 调整析构序列，调整量 = [esi+0x5518]

## 任务（按优先级，一次取证纪律，每条用一条命令出全部证据）
T1 把 0x6d0200 到 0x6d0260 这段所在函数的入口定出来（用 ret 边界回溯：向前找最近的 c3/c2/cc，跳过后随 nops），
   给出入口 VA、该函数从入口到第一个 ret 的完整反汇编清单，标出 [esi+0x5518] 与 [esp+0x10] 的关系。
T2 定 0x6d0382 所在函数入口 VA 与其开头 0x80 字节，判断 ebp 是否为 this、0x5520 语义是不是"清零标志"。
T3 全 .text 扫描 lea reg,[reg+disp32] 后紧接着 call 的模式，disp32 属于集合
   {0x5518,0x551c,0x5520,0x5524,0x5528,0x552c,0x5530,0x5534,0x5538,0x553c,0x5540,0x5544,0x5546}，
   报出每个 (lea 地址, disp, call 目标)。这是"成员子对象构造器"的直接证据。
T4 判断 +0x551c 那个 0x10 字节成员（字段 +0/+4/+8/+9/+0xa/+0xc）的地址是否曾被取到别处：
   在 .text 扫描是否出现 [reg+0x551c] 的 read/write（mov/movzx/add 等，不含 lea ecx）。
T5 结论：分别给出 +0x5518 与 +0x551c 的定性，并说明 +0x552c 是否是 0x5518 子对象之后的第一个独立字段。

## 硬性纪律
- 禁止对整段 .text 开 detail=True 一次性 disasm；全段线性扫描只许用 disasm_lite 且必须 skipdata=True，
  或 64KB 分块。仅对命中地址单独开 detail。后台命令带 timeout。
- 每条 Bash 一次输出全部相关证据，禁止逐条单点命令试探。
- 所有数字必须实测。脚本落在 /home/t628/projects/ra2-campaign-forge/_r285/ 前缀 cardA_。
- 交付：cardA.txt（结论+证据）与 cardA.py（可复算脚本，带正控与反控自测，运行后逐项打 PASS/FAIL）。
- 正控：必须复现出 0x6cfe3c/0x6cfe6e 两处 [edi] 写与 0x6cfe42 的 call；反控：用 disp 0x5f5f5f 扫描必须得 0。
