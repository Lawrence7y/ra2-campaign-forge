# Card B · R410 结论：H1（+0x14 为字节率 bytes/sec）

结论与置信度：**H1，静态证据充分**。0x408610 输出 WAVE 结构的 `+0x14` 是 bytes/sec 量纲；唯一直接消费者 0x408560 用 RIFF `data` 块的**字节数**做分子、`+0x14` 做分母，得到毫秒。H2/H3/H4 均与实测指令流矛盾（见下）。

## 哈希与窗口（实测）

- exe `ra2bench/gamemd.exe`：`sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，`size=4825360`。
- PE `.text`：`RVA=0x1000`，`VA=0x401000`，`virtual_size=0x3df38d`，`raw_size=0x3e0000`；用于扫描的 `text_sha256=bf9d56aea20a9e52432bbc152e8ff08d334712955e2689455770b8333779908e`。
- `0x408540..0x4085b0`（112 B）：`sha256=68362ef075715bb8d5e89f7bf8b3b4cf5d73d4083ccc59c1f4399cff6d53085f`。
- `0x720870..0x720900`（脚本内键名沿用 `0x7208b0_0x7208f0`，144 B）：`sha256=20d3df1e1bd7819d0c124e755de392bc5e03ead8e091a4c46b29791600f0e766`。
- `0x408610..0x408800`（496 B）：`sha256=2076101d9d4c665e14f4977a163fbcab24c0a41bc1218cad82cf03e9740ff072`。
- `0x407c30..0x407c90`（96 B）：`sha256=76786ad9b1b8e5d088abbf5d73c22a2fa641fd338139d6f9dae6f1db8d009c66`。

正控：`0x408560` 入口 `56`（`push esi`），同窗口 SHA 与上面一致，`match=true`。
反控：错位 1 字节 `0x408541` 为 `49 dec ecx`，窗口 SHA `b50d007e455b393a00777f2bfbc84b4beadf7b30b7a2fc3ae51634a724660c82`，与正控明显不同。

## 最关键证据（逐条指令）

### 1. 0x408560 的被除数/除数/除法助手

`0x408540..0x4085b0` detail 反汇编中 `0x408560` 全体指令（节选，完整见 `evidence.json`）：

```text
00408560 56           push esi
00408561 8b7114       mov esi, dword ptr [ecx + 0x14]   ; 分母 = WAVE 结构 +0x14
00408564 85f6         test esi, esi
00408566 8bc2         mov eax, edx                      ; 被除数 = 入参 edx（调用点实测为 RIFF data 字节数）
00408568 7423         je 0x40858d
0040856a 57           push edi
0040856b 6a00         push 0
0040856d 99           cdq
0040856e 68e8030000   push 0x3e8                        ; ×1000
00408573 52           push edx
00408574 50           push eax
00408575 e846093c00   call 0x7c8ec0                     ; 64 位乘法助手
0040857a 8bc8         mov ecx, eax
0040857c 8bc6         mov eax, esi
0040857e 8bfa         mov edi, edx
00408580 99           cdq
00408581 52           push edx
00408582 50           push eax
00408583 57           push edi
00408584 51           push ecx
00408585 e8f60d3c00   call 0x7c9380                     ; 64 位除法助手
0040858a 5f           pop edi
0040858b 5e           pop esi
0040858c c3           ret
```

商 = `edx * 1000 / [ecx+0x14]`。0x7c9380 调用指令字节 `e8f60d3c00`（call +0x3c0df6）实测。

### 2. 唯一直接调用点及栈槽同源链

全 `.text` 以 `E8 rel32` 字节扫描，直接调用 `0x408560` 的点**仅一处**：`0x7208ce`，字节 `e88d7cceff`，指令 `call 0x408560`。间接调用扫描 `ff15/ff5x` 到 `0x408560` 命中 0；`disasm_lite` 交叉验证命中 0（与字节扫描一致）。

`0x720870..0x7208f2` 关键链（detail 反汇编，完整在 `evidence.json`）：

```text
007208af 8d542418   lea edx, [esp + 0x18]     ; WAVE 输出结构基址 = 0x408610 的 edx(ebx)
007208b3 51         push ecx                  ; ecx = &[esp+0x10]，0x408610 栈输出参数
007208b4 8d4c243c   lea ecx, [esp + 0x3c]     ; IStream* 包装器 = 0x408610 的 ecx
007208b8 e8537dceff call 0x408610             ; 解析 RIFF/WAVE；ret 4 弹出上面的 push
007208bd 85c0       test eax, eax
007208c1 8b6f18     mov ebp, dword ptr [edi + 0x18]
007208c4 8b542410   mov edx, dword ptr [esp + 0x10]  ; 分子 = 0x408610 写出的 DATA-size（字节数）
007208c8 8d4c2418   lea ecx, [esp + 0x18]     ; 分母容器 = 同一 WAVE 输出结构
007208cc 03ee       add ebp, esi
007208ce e88d7cceff call 0x408560             ; 计算 edx*1000/[ecx+0x14] → 毫秒
007208d3 6a00       push 0
007208d5 68e8030000 push 0x3e8
007208da 52         push edx
007208db 50         push eax
007208dc e89f8a0a00 call 0x7c9380             ; 结果再除以 1000（二次时间换算）
007208e1 8b5500     mov edx, dword ptr [ebp]
007208e4 89442414   mov dword ptr [esp + 0x14], eax
007208e8 db442414   fild dword ptr [esp + 0x14]
007208ec d99a84020000 fstp dword ptr [edx + 0x284]   ; 浮点毫秒值写入上层对象 +0x284
```

同源判定：`0x7208af` 把 `&[esp+0x18]` 放进 edx；`0x408610` 内 `mov ebx, edx`（`0x40861f`），所有 `+0x14` 写入以 ebx 为基；返回后 `0x7208c8` 再次 `lea ecx, [esp+0x18]`。`ret 4` 弹出 `0x7208b3` 的 push，不改变 `[esp+0x18]` 所指对象。故 `ecx+0x14` 与 `0x408610` 的 `ebx+0x14` 是同一槽。**H3 排除**。
注意：`0x7208c1` 的 `ebp=[edi+0x18]+esi` 是后来写浮点结果的另一对象，不是 0x408560 的 ecx 容器；调度卡提到“0x7208e1 mov edx,[ebp] 二级指针容器”属结果落点，不影响分母同源。

### 3. 分子是字节计数，不是帧计数

`0x408610` 内实测：

```text
00408743 8b4c2418   mov ecx, dword ptr [esp + 0x18]  ; RIFF data 块长（字节）
00408749 890a       mov dword ptr [edx], ecx         ; 写入栈输出参数 [esp+0x10]
```

`edx` 在 `ret 4` 后即 `0x7208c4` 读取的 `[esp+0x10]`，所以 0x408560 的 edx 是 `data` 块的**字节数**，不是帧索引、不是采样计数。**H2 排除**。

### 4. +0x14 是 WAV 位元率（bytes/sec）

`0x408610` 的三处写（字节均为 `894314`）：

```text
00408795 8b4608     mov eax, dword ptr [esi + 8]      ; fmt 块 nAvgBytesPerSec
00408798 894314     mov dword ptr [ebx + 0x14], eax
0040879b 8b4310     mov eax, dword ptr [ebx + 0x10]   ; bytes/sample
0040879e 0fafc2     imul eax, edx                     ; × nChannels
004087a1 8b4e04     mov ecx, dword ptr [esi + 4]      ; nSamplesPerSec
004087aa 0fafc1     imul eax, ecx                     ; × samples/sec → bytes/sec
004087b6 894314     mov dword ptr [ebx + 0x14], eax
004087c0 c1f802     sar eax, 2                        ; tag=1/2 的 4 倍率修正
004087c3 894314     mov dword ptr [ebx + 0x14], eax
```

`[esi+8]` 是 fmt 结构偏移 +8（WAVEFORMATEX `nAvgBytesPerSec`）；imul 链 `bytes/sample × channels × samples/sec` 的量纲是 bytes/sec，sar 2 仅做因子修正，不去掉 bytes/sample。与 R409 一致但此处独立复算。
`[ebx+4]` 的 tag 写点：`0x408760 mov [ebx+4],1`（tag=0x11）、`0x40877b mov [ebx+4],0`（tag=1）；final +0x14 由 `0x4087b0/0x4087b9/0x4087be` 条件决定是否 `sar eax,2`。

### 5. 0x407c63 的 `[esi+0x9c]` 存储

`0x407c4f mov edx, ebx; 0x407c51 call 0x408610; 0x407c5e mov edx,[edi]; 0x407c63 mov [esi+0x9c],edx`：`edx` 来自 `[edi]`，`edi=[esi+0x94]`，即 RIFF 输出**字节数**槽，与 0x7208 的 `[esp+0x10]` 角色一致。全 `.text` `disasm_lite` 扫到 `[esi+0x9c]` 读点 30+ 处（0x4076d8、0x407dd7、0x407dc9、0x409d36、0x41e5fc、0x425550 等，完整列表见 evidence），字节签名 `8b869c000000` 命中 30 处。没有一条直接指向 0x408610 的 `ebx+0x14`；这是上层对象的字节计数字段，不改变 H1 判定。

## 已排除解释

- **H2（帧率）**：分子来自 RIFF `data` 块字节长（`0x408743/0x408749`），分母 imul 链保留 bytes/sample 因子，无帧索引来源。
- **H3（不同源）**：0x7208 调用点的 `ecx=[esp+0x18]` 与 0x408610 的 `edx=[esp+0x18]→ebx` 栈槽同源；`ret 4` 不移动该槽。间接调用 0 命中，无第二条消费者路径。
- **H4（证据不足）**：入口字节、call 点、栈槽、imul 链、正反正控均已实测，足以区分。

## 仍缺证据 / 限制

- 未动态执行 gamemd.exe；毫秒→秒的二次 `0x7c9380 /1000` 语义由静态参数 `0x3e8` 推断，未做运行时采样。
- `out/reverse/symbols.json` 是 RTTI 类/vtable 表（988 classes，`text_sha256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`），对 0x408560/0x7208ce/0x7c9380 的地址级文字命中均 0，无函数名；不猜符号。
- 未追 `0x7c8ec0/0x7c9380` 助手内部实现；按调用约定推导 64 位乘除，属标准 cdecl 静态推断。
- 未追踪上层对象 `+0x284` 浮点值的最终用途（超出卡边界）。

## 产物

- `evidence.json`：`sha256=7c14dbfac107f88419bc5da88ca91196b6b952ed52cd8287a768e0a26de65c89`，5840 行。
- `trace_consumer.py`：`sha256=cc8afbf4d0b0b15484b375b80152b0966c6d4b17398c64cf7aede11b9d39d965`，350 行。
- `commands.log`：本轮命令与输出摘要。
