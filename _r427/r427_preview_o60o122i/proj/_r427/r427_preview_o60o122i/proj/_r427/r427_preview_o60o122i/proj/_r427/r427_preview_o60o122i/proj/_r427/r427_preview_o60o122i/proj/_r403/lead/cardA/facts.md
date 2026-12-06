# R403 Card A · 0x407b61 上层入口 IStream 来源与 vtable 读法（静态字节实证）

## 裁决：H1 —— IStream 来自调用者持有的对象字段，且有明确 vtable 读法

- 0x407b61 是 __thiscall：0x407b63 8bf1 mov esi, ecx（调用者对象 this）、0x407b66 8bfa mov edi, edx（第二参数）。**esi 稳定对象 = 调用者传入的 ecx**。
- 0x407c4c 8b4e7c mov ecx, [esi+0x7c]：call 0x408610 的 ecx（IStream*）来自稳定对象字段 +0x7c；该字段在此前由本函数填充（0x407b9b/0x407bcd/0x407c0d，失败路径 0x407b9b/0x407ba8 等），并非 HeapAlloc/CoCreate 直接结果，也不是全局指针。
- 0x407c6b 8b01 mov eax,[ecx] 装入 vtable，0x407c6e ff5028 call dword ptr [eax+0x28] 为明确虚方法调用；+0x24 未出现，+0x18 仅在 0x407c98 8b4618 mov eax,[esi+0x18]（稳定对象字段读取，不是 IStream 虚调用）。
- 反控：区间内 HeapAlloc/CoCreateStream 类分配点 0 个；间接调用 8 条（偏移分布 0x0×2、0x14×2、0x1c×1、0x28×1、全局 0x7e11e8/0x7e11ec×2）；虚偏移命中 0x28×1、0x24×0、0x18×1（后者为字段读取）。全 .text 中 call 0x408610 共 2 处：0x401837、0x407c51。

## 最关键的 5 条字节证据

| # | 地址 | hex | 反汇编 | 含义 |
|---|------|-----|--------|------|
| 1 | 0x407b63 | 8bf1 | mov esi, ecx | esi 稳定对象来自调用者 ecx（this） |
| 2 | 0x407c4c | 8b4e7c | mov ecx, dword ptr [esi+0x7c] | IStream* 取自稳定对象字段 +0x7c |
| 3 | 0x407c47/0x407c4f/0x407c51 | 57 / 8bd3 / e8ba090000 | push edi / mov edx, ebx / call 0x408610 | 栈输出槽=[esi+0x94]，edx=[esi+0x5c] 头，ecx=流对象 |
| 4 | 0x407c6b/0x407c6e | 8b01 / ff5028 | mov eax,[ecx] / call [eax+0x28] | vtable 装入后调用虚方法 +0x28 |
| 5 | 0x407c5e/0x407c63 | 8b17 / 89969c000000 | mov edx,[edi] / mov [esi+0x9c],edx | 返回 WAVEFORMATEX* 存入稳定对象 +0x9c |

## 区间细节（0x407b61 … 0x407ce3，fileoff 0x7b61，386 字节，sha256 73798ce481f5f0cdf3b1f4572a82527f178e2140aea237b264e4b06970cfa12b）

407b61 55            push ebp
407b62 56            push esi
407b63 8bf1          mov esi, ecx            ; this = caller ecx
407b65 57            push edi
407b66 8bfa          mov edi, edx            ; arg2
...
407b9b 8b4e7c        mov ecx, [esi+0x7c]     ; 流对象字段读取/清理
...
407c10 8b4e7c        mov ecx, [esi+0x7c]
407c1b 8b11          mov edx, [ecx]          ; vtable
407c1e ff5214        call [edx+0x14]         ; 虚方法 +0x14
407c29 8b4e7c        mov ecx, [esi+0x7c]
407c2e 8b01          mov eax, [ecx]          ; vtable
407c30 ff501c        call [eax+0x1c]         ; 虚方法 +0x1c
407c3b 8b4e7c        mov ecx, [esi+0x7c]
407c3e 8dbe94000000  lea edi, [esi+0x94]     ; 输出槽
407c44 8d5e5c        lea ebx, [esi+0x5c]     ; WAVE 头结构
407c47 57            push edi
407c48 c6410401      mov byte ptr [ecx+4], 1
407c4c 8b4e7c        mov ecx, [esi+0x7c]     ; ecx = IStream*
407c4f 8bd3          mov edx, ebx            ; edx = WAVE 头
407c51 e8ba090000    call 0x408610
407c56 85c0          test eax, eax
407c5e 8b17          mov edx, [edi]          ; 取出 BYTE* 输出
407c60 8b4e7c        mov ecx, [esi+0x7c]
407c63 89969c000000  mov [esi+0x9c], edx     ; 稳定对象保存 WAVEFORMATEX*
407c6b 8b01          mov eax, [ecx]          ; vtable 装入
407c6e ff5028        call [eax+0x28]         ; 虚方法 +0x28
407c71 8b4e34        mov ecx, [esi+0x34]
407c74 898698000000  mov [esi+0x98], eax     ; 返回值保存
407c98 8b4618        mov eax, [esi+0x18]     ; 稳定对象字段（非 IStream 虚调用）

## 反证与已排除解释

- **排除 H2（本函数创建/全局对象）**：入口 0x407b61–0x407ce3 无 HeapAlloc/CoCreateStream 类调用（direct calls 仅 0x4025b0、0x7c8e17、0x65ca80、0x4739f0、0x408610、0x408e70、0x408540、0x7c8ec0、0x408d50）；ecx 由 [esi+0x7c] 字段重复读取，最直接来源是调用者对象。两处 ff 15 [0x7e11e8/0x7e11ec] 是 CRT/全局函数指针调用，与 IStream 分配无关。
- **排除 H3**：虚调用确实存在且可读出偏移 +0x28（ff5028），另有 +0x14/+0x1c 属同一流对象；+0x24 在本区间 0 次命中，明确记为未观察到，不推断。
- 0x7208dc 实测为 call 0x7c9380（hex e89f8a0a00），**不是** R402 描述的 mov edx,[esi+0x9c]；R402 中“0x7208dc 读取后 free”的地址在该字节位置无法直接复现，需由 Card B/后续轮次复核正确地址（建议搜索 8b 96 9c 00 00 00 的实际位置）。本卡的“稳定对象 +0x9c 写入”结论不受影响。

## 产物与复算

- evidence.json：完整 PE 段表、区间逐条反汇编、ecx/edx 来源链、[esi+0x9c] 引用、间接调用、vtable 基址装入链、正反控计数、extra_probes。
- commands.log、forensic_a.py、stdout_summary.txt：一条命令复算 python3 _r403/lead/cardA/forensic_a.py。
- PE：ra2bench/gamemd.exe，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，image base 0x400000。本轮未启动 gamemd.exe，未做运行期推断。
