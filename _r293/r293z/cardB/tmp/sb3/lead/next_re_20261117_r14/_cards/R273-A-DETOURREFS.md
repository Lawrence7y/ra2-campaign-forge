# R273-A  .detour 节的外部引用性质判定（执行卡）

## 背景（已由主会话实测，可直接采信）
文件：/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
sha256 前 32 位 73201cc021497c9567742f718bf1dc78，文件大小 4825360 字节。
节表（VA / virtualsize / rawptr / rawsize）：
  .text   0x401000 / 0x3df38d / 0x1000   / 0x3e0000
  .rdata  0x7e1000 / 0x30074  / 0x3e1000 / 0x31000
  .data   0x812000 / 0x367be4 / 0x412000 / 0x6c000
  .rsrc   0xb7a000 / 0x18128  / 0x47e000 / 0x19000
  .detour 0xb93000 / 0x2718   / 0x497000 / 0x3000
EP RVA 0x3cd80f，即 VA 0x7cd80f（不在 .detour 内）。
DataDirectory 只有 4 项非零：DD1 导入 rva 0x7955c0 size 0x154（落 .detour，VA 0xb955c0）、
DD2 资源 rva 0x77a000、DD6 重定位 rva 0x3e1610 size 0x1c、DD12 IAT rva 0x3e1000 size 0x608。

主会话已用字节级扫描统计出：全文件 4825360 字节内，任意对齐位置的 dword 取值落在
[0xb93000, 0xb95718) 区间的共 61 处；其中 .text 59 处、.rsrc 2 处；按 4 字节对齐只数则 13 处。

## 你要回答的唯一问题
这 61 处到底是不是"指向 .detour 的指针"？请逐处判定其真实性质，并据此给出
.detour 是否被镜像内代码静态可达的结论。

## 方法（必须一次命令输出全部证据，禁止逐条试探）
用 python3 + capstone（本机已装 python3-capstone）流式处理，硬性要求：
  1. 严禁对整段 .text 开 detail=True 一次性 md.disasm()，必须用 md.disasm_lite()
     或 <=64KB 分块，逐块释放；只对命中地址单独开 detail。
  2. 对每个命中文件偏移 off，先换算 VA = off - PointerToRawData + VirtualAddress + 0x400000，
     再做"指令边界回溯"：从 VA-15 起在 <=16 字节内枚举所有可能的 x86 指令起点，
     要求整段解码到 VA 处正好落在一条指令的"立即数/位移"字段内（或落在数据区则判为数据）。
     回溯必须限定在同一节内且不得跨节。
  3. 每条命中输出一行 TSV：off, VA, 所在节, 命中值, 判定类别, 所属指令地址, 指令文本,
     立即数宽度(1/2/4), 该 VA 是否同时被 8 位或 16 位立即数解释也成立(歧义标记)。
     判定类别只能取：IMM32_IMMEDIATE / MEM_DISP32 / REL_CALL_TARGET / DATA_NONCODE / UNKNOWN。
  4. .rsrc 的 2 处按数据区判定，但要说明其上游资源目录项（给出资源类型 id 与偏移）。

## 正反控（必须做，写进结论）
  P1 正控：找一处确定是 imm32 的样例（例如 push dword 立即数）验证回溯器不会把
     "立即数"误判成 MEM_DISP32。
  P2 正控：用 0x402000 附近一条已知 call rel32 验证 REL 判定路径。
  N1 反控：把扫描目标区间换成 [0xb95718, 0xb95718+0x100)（.detour 尾部之后、超出节）,
     期望命中 0。
  N2 反控：把目标换成 .data 区间的某个不可能被引用的高地址区间，期望命中 0 或极少，
     并解释剩余命中为何存在。

## 交付物（全部写到 /home/t628/projects/ra2-campaign-forge/_r273/）
  m20_detour_refs.py    脚本本体（带正反控开关）
  m20_out.txt           全部 61 行 TSV + 汇总（各类别计数）
  m20_concl.txt         结论：.detour 是否被代码静态引用；若是，给出被引用的是哪个子块
                        （+0x0 头 / +0x40 DOS 桩 / +0x148 起 RVA 数组 / +0xd68 名表 / 其他）
## 纪律
只做静态；不得启动 gamemd.exe；不得修改任何文件；结论中每个数字必须来自本轮实测。
输出中文，数字带十六进制前缀与原值。
