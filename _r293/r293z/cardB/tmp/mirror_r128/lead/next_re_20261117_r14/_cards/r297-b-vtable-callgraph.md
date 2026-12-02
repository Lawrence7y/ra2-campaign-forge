# R297-B — 七槽虚表操作函数的调用链与 +0x28 访问独立取证

身份：exec，家族 hy4，provider magpie-anthropic，model work/cn:hy4flash-free。

工作目录：/home/t628/projects/ra2-campaign-forge
只读语料：_r281_lead/insn.tsv（4 列制表符 p0=hex地址 p1=字节 p2=助记符 p3=操作数，1392706 行）
二进制：ra2bench/gamemd.exe（ImageBase 0x400000，.text RVA 0x1000 原始偏移 0x1000）
工具：python3 + pefile + capstone 5.0.7

防 OOM 红线：全段只用 insn.tsv 文本扫描；detail=True 只对 7 个入口各 32 字节窗口开启。

## 待回答问题

七个槽函数各自做什么（析构/取元素/比较/赋值等），静态调用者能否给出元素对象来源线索。

H1：至少一个槽函数有唯一可证语义且 >=2 个调用者 ecx 同源（来自 0xa8b238/0xa8b23c 或 0xabfda4 Items）。
H2：只能给地址和字节，无法安全区分语义，调用者来源也不明确。

## 上游锚点（仅定位，不重复验证）

虚表 0x7eed20，-1 槽 0x7eed1c = COL 0x806f28。
七槽：0x5d8900 0x5d8550 0x5d8730 0x5d8110 0x5d87e0 0x5d8140 0x5d8160。
0x5d5f30 有 cmp [eax+0x28],ecx；0x5d5e10 有 mov eax,[0xabfda4] 取 Items[0]；均不在七槽内。
0xa8b238 单例 +0x04 = MultiplayerGameMode*。

## T1 函数体取证

对七个槽函数，从入口扫到首个 ret：边界（入口、全部 ret、指令条数）、直接 call 目标去重排序、全部 +0x28 访问（地址+字节+指令+读/写）、全部全局地址 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4/0xa8b238/0xa8b23c 引用。
正控：0x5d5fe6 的 cmp [eax+0x28],ecx 必须被同一 +0x28 扫描器捕获为读。
反控：对随机七个同等大小函数做同样扫描，+0x28 写命中数应为 0。

## T2 调用链取证

全语料扫描所有直接 call 到七个入口的指令，给地址+字节+指令+所在函数起点（文件顺序入口到首个 ret 近似）；按调用者数量排序。
每个调用者函数体内 call 前 8 条指令内对 ecx 的赋值来源（mov ecx,reg / lea ecx,[...] / mov ecx,[imm] 等），标出是否指向 0xa8b238/0xa8b23c/0xabfda4。

## T3 PE 原始字节复核

七个槽函数入口各 32 字节，给十六进制串与 capstone 反汇编（detail 仅这七段开启），核对入口字节与 insn.tsv 一致。

## T4 最小安全描述与裁决

每槽一个最小安全描述（地址+可证字节特征+直接 callee 集合，不臆测函数名），给 H1/H2 裁决。
H1 必须给 >=2 个调用者 ecx 同源的具体地址与指令；H2 明确缺失证据类型。

## 纪律

一次脚本完成全部取证，脚本写 _r297/cardB.py，输出写 _r297/cardB.txt。
报告含正反控与脚本自测，每个 T 项独立小节。
卡面与报告禁止反引号字符；数字先实测再填。
不碰门禁脚本，不读 harness/server.py/re_guardian.py/re-tool 源码，不做动态取证。
