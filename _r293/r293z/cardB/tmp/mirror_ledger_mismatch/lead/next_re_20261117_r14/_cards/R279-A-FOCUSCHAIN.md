R279-A-FOCUSCHAIN（执行卡 · t628 本机静态逆向 · 80 轮配额 · 一次取证）

# 目标
定出 0x4e1a00（Gadget 族虚表 +0x5c 槽实现者）返回节点的语义：它是焦点链、Z 序链、还是父容器链。
判据只能来自「返回值被喂给谁」，不能来自函数名或直觉。

# 已知事实（主会话已实测，引用即可，不要重跑）
- 二进制 /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size = 4825360
- 段表：.text VA=0x401000 vsize=0x3df38d；.rdata VA=0x7e1000 vsize=0x30074；.data VA=0x812000 vsize=0x367be4
  （.data 只有 raw 到 0x87e000 可读，其后视为不可读）
- 0x4e1a00 是 20 张 Gadget 派生 UI 控件虚表的 +0x5c 槽值（20/20 全同），函数无参数，ret 4（不是 ret）。
- 0x4e1a00 在 0x4e1a04 处 8a411c 读 [ecx+0x1c]；为 0 时循环 ff5004（call [eax+4]）沿链前行。
  注意 eax 是 [ecx] 即 vptr，所以「链下一节点」= 该对象 vptr 的 +4 槽返回值，不是内存字段 +4。
- 同族 0x4e1920（+0x34 槽）循环 ff5044 取 call [eax+0x44] 再 cmp eax,edi。
- 0x48e610（+0x44 槽）= 8b4124c3（mov eax,[ecx+0x24]; ret）。
- 20 张虚表基址：0x7e4f84 0x7e5054 0x7e528c 0x7e5e3c 0x7e608c 0x7e7fcc 0x7e8088 0x7e8118 0x7e81a4
  0x7e92bc 0x7e9384 0x7e9430 0x7ed10c 0x7ed21c 0x7f02bc 0x7f2f44 0x7f2fcc 0x7f3ea0 0x7f55dc 0x7f5b44

# 必须交付（写成一个脚本，一次跑完，全部数字实测）
1. 全 .text 普查所有间接调用站点 call dword ptr [reg+0x5c]（字节 ff 5x 5c，以及 mod=2 的 ff 9x/ff 5x 带 disp32 形式，
   自己解码，不要只认一种形态）。给出总站点数、按 (所在函数入口) 聚合的分布、以及 disp 字段的真实字节。
   分块扫描（<=64KB 一块，detail=True 只在块内，块用完即释放），严禁一次性对 4MB .text 开 detail 反汇编。
2. 对每个站点，判定 ecx/eax 等基址寄存器在该点前最近一次被装入的来源（取址 lea、字段 mov、或未定）。
   并且判定：该调用之后 <=16 条指令内，返回值 eax 被如何使用。分类为下列互斥档：
   (a) 直接作为参数压栈（push eax / mov [esp+k],eax）→ 必须给出被调函数地址；
   (b) 存入对象字段（mov [reg+disp],eax）→ 必须给出 disp；
   (c) 参与比较（cmp/test）→ 给出比较对象；
   (d) 立即覆盖或丢弃（下一次 mov eax,...）；
   (e) 未定（给原因）。
3. 聚焦判定：若 (a) 档的多数被调函数落在同一小集合，逐个给出这些函数的入口、前 12 条指令、
   函数内是否读 [arg+0x1c] 或 [arg+0x20] 或 [arg+0x2d]，以及是否写全局 0x8b3e90。
   0x8b3e90 是主会话已实测的「焦点全局」（0x4e19c0 置位时写它，0x4e19db 清位时清它，
   分别是 or ah,1 / and ah,0xfe 即 [obj+0x20] 的 bit8）。据此在三种候选语义中二选一定论：
   H-FOCUS（焦点链）/ H-ZORDER（Z 序链）/ H-PARENT（父容器链）。
   必须给出「哪一条观察排除另外两种」的理由，若证据不足以区分，明确写 UNRESOLVED 并列出还缺什么。
4. 反控（必须，否则整卡作废）：
   (a) 用同一普查脚本跑 call dword ptr [reg+0x60]（0x4886a0 所在槽），报站点数；
   (b) 用同一普查脚本跑 call dword ptr [reg+0x2c]（0x4e1570 所在槽），报站点数；
   (c) 负控：跑 call dword ptr [reg+0x5d]（奇数位移），站点数应为 0 或极少，说明脚本对位移敏感。
   三档数字必须互不相同且与已定位槽一致，用来证明普查器没有整体错位。
5. 自测：脚本内建断言（例如：0x4e1a00 函数体必须被本脚本独立定界出来且首指令地址 == 0x4e1a00，
   其 ret 必须解成 c2 04 00 而不是 c3；断言 20 张虚表的 +0x5c 槽 dword 全等于 0x4e1a00）。
   末行输出 TOTAL PASS=n FAIL=m。

# 硬性拒绝
- 禁止整段 .text 一次性 detail 反汇编；必须 <=64KB 分块并释放。
- 禁止预估或推断数字；每个数字必须来自脚本实测输出。
- 禁止修改仓库任何既有文件；只读 gamemd.exe；新文件只写 _r279/。
- 禁止反引号（卡面与输出文本里都不要出现反引号字符）。
- 禁止追查 harness / re-tool / server.py 源码，禁止元审计。
- 动态取证不在本卡范围。

# 输出
脚本 _r279/cardA.py，文本输出 _r279/cardA.txt。
每个结论行以 PASS 或 FAIL 开头；数字与地址一律十六进制带 0x 前缀。
