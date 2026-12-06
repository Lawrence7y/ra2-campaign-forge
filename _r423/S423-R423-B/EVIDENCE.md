# S423-R423-B　0x47af10 调用点 this 来源与对象传播静态取证

> 本文件为本代理唯一写入产物。轮次/耗时/OVERTIME 字段留空，供主会话从调度结果回填。
>
> 轮次预算：申请 80 轮；实际使用：**`（待主会话回填）`** 轮；耗时：**`（待主会话回填）`**；是否 OVERTIME：**`（待主会话回填）`**

---

## 0. 取证环境与输入校验

| 项 | 实测值 |
|---|---|
| 输入文件 | `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe` |
| sha256 实测 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| sha256 期望 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` |
| 匹配 | True |
| Machine | `0x14c`（i386） |
| ImageBase | `0x400000` |

段表（pefile 实测）：

```
.text    VA=0x00401000 VSize=0x3df38d RawPtr=0x1000   RawSize=0x3e0000
.rdata   VA=0x007e1000 VSize=0x30074  RawPtr=0x3e1000 RawSize=0x31000
.data    VA=0x00812000 VSize=0x367be4 RawPtr=0x412000 RawSize=0x6c000
.rsrc    VA=0x00b7a000 VSize=0x18128  RawPtr=0x47e000 RawSize=0x19000
.detour  VA=0x00b93000 VSize=0x2718   RawPtr=0x497000 RawSize=0x3000
```

取证方式：单条 `python3` 命令一次完成 sha256 + 段表 + 全 `.text` 扫描 + 每点回溯 + detail 单函数窗口 + 正反控；补充取证另起单条命令，全部实测、未预估。回溯窗口 ≤64B 或至函数入口（取较短）；detail=True 仅用于 `0x47af10`、`0x47aa30`、`0x47a9d0`、`0x47ae10` 等命中函数窗口。禁止启动 gamemd.exe。

---

## 1. 全 `.text` 指向 `0x47af10` 的直接 E8 调用点

总数 **21**（`E8 rel32`，目标=`call_va+5+rel == 0x47af10`）：

```
0x765098, 0x7650c8, 0x76517e, 0x765249, 0x765279, 0x765339,
0x765498, 0x7654c8, 0x76553e, 0x765597, 0x7655c8, 0x76957a,
0x769b3b, 0x769b5f, 0x778786, 0x778a7b, 0x779875, 0x779a85,
0x779cd5, 0x779f55, 0x77a127
```

---

## 2. 每调用点回溯逐指令、call 前最近 ecx 定义与 this 来源分类

回溯窗口起点 = `max(call-64B, 函数入口)`；入口识别未在 64B 内找到 `55 8b ec` 时标 `prologue=None`（说明：多处位于函数中段，严格按任务"至本函数入口或最近 0x40 字节内（取较短）"取 64B）。下表列出每点窗口全部指令（B=call 前、C=该 call 自身），并给出最近 ecx 定义。

### 2.1 `0x765098`（window 0x765058, prologue=None）
```
B 0x765058: in al, 0x92                        | e492
B 0x76505a: retf 0x8dff                        | caff8d
B 0x76505d: dec esp                            | 4c
B 0x76505e: and al, 0x58                       | 2458
B 0x765060: mov dword ptr [esp + 0x24], 0x7e1afc | c7442424fc1a7e00
B 0x765068: mov dword ptr [esp + 0x40], ebx    | 895c2440
B 0x76506c: mov dword ptr [esp + 0x44], ebx    | 895c2444
B 0x765070: mov dword ptr [esp + 0x48], ebx    | 895c2448
B 0x765074: mov byte ptr [esp + 0x4c], bl      | 885c244c
B 0x765078: mov dword ptr [esp + 0x50], ebx    | 895c2450
B 0x76507c: mov dword ptr [esp + 0x54], ebx    | 895c2454
B 0x765080: mov dword ptr [esp + 0x18], 0x7ea5f4 | c7442418f4a57e00
B 0x765088: call 0x47aa30                      | e8a359d1ff
B 0x76508d: push 1                             | 6a01
B 0x76508f: push 0x8481f0                      | 68f0818400
B 0x765094: lea ecx, [esp + 0x60]              | 8d4c2460
C 0x765098: call 0x47af10                      | e8735ed1ff
```
最近 ecx 定义=`0x765094: lea ecx,[esp+0x60]`；分类=**栈槽/ebp**。

### 2.2 `0x7650c8`（window 0x765088, prologue=None）
```
B 0x765088: call 0x47aa30      | e8a359d1ff
B 0x76508d: push 1             | 6a01
B 0x76508f: push 0x8481f0      | 68f0818400
B 0x765094: lea ecx, [esp+0x60]| 8d4c2460
B 0x765098: call 0x47af10      | e8735ed1ff
B 0x76509d: push ebx           | 53
B 0x76509e: lea ecx, [esp+0x5c]| 8d4c245c
B 0x7650a2: call 0x431f10      | e869ceccff
B 0x7650a7: test al, al        | 84c0
B 0x7650a9: jne 0x7650cd       | 7522
B 0x7650ab: lea ecx, [esp+0x58]| 8d4c2458
B 0x7650af: call 0x65d150      | e89c80efff
B 0x7650b4: lea ecx, [esp+0x58]| 8d4c2458
B 0x7650b8: call 0x4325c0      | e803d5ccff
B 0x7650bd: push 1             | 6a01
B 0x7650bf: push 0x8481f0      | 68f0818400
B 0x7650c4: lea ecx, [esp+0x60]| 8d4c2460
C 0x7650c8: call 0x47af10      | e8435ed1ff
```
最近 ecx 定义=`0x7650c4: lea ecx,[esp+0x60]`；分类=**栈槽/ebp**。

### 2.3 `0x76517e`（window 0x76513e, prologue=None）
```
B 0x76513e: dec esp                         | 4c
B 0x76513f: and al, 0x28                     | 2428
B 0x765141: call 0x527640                    | e8fa24dcff
B 0x765146: lea ecx, [esp+0x10]              | 8d4c2410
B 0x76514a: call 0x7b46f0                    | e8a1f50400
B 0x76514f: mov edx, dword ptr [esi+ebp*4+0x34]| 8b54ae34
B 0x765153: push ebx                         | 53
B 0x765154: lea eax, [esp+0x18]              | 8d442418
B 0x765158: push edx                         | 52
B 0x765159: push eax                         | 50
B 0x76515a: push edi                         | 57
B 0x76515b: lea ecx, [esp+0x28]              | 8d4c2428
B 0x76515f: call 0x527640                    | e8dc24dcff
B 0x765164: lea ecx, [esp+0xb0]              | 8d8c24b0000000
B 0x76516b: call 0x47aa30                    | e8c058d1ff
B 0x765170: push 2                           | 6a02
B 0x765172: push 0x8481f0                    | 68f0818400
B 0x765177: lea ecx, [esp+0xb8]              | 8d8c24b8000000
C 0x76517e: call 0x47af10                    | e88d5dd1ff
```
最近 ecx 定义=`0x765177: lea ecx,[esp+0xb8]`；分类=**栈槽/ebp**。

### 2.4 `0x765249`（window 0x765209, prologue=None）
```
B 0x765209: xor edx, dword ptr [ecx+0x4c8dffca] | 3391caff8d4c
B 0x76520f: and al, 0x54                     | 2454
B 0x765211: mov dword ptr [esp+0x20], 0x7e1afc| c7442420fc1a7e00
B 0x765219: mov dword ptr [esp+0x3c], ebx    | 895c243c
B 0x76521d: mov dword ptr [esp+0x40], ebx    | 895c2440
B 0x765221: mov dword ptr [esp+0x44], ebx    | 895c2444
B 0x765225: mov byte ptr [esp+0x48], bl      | 885c2448
B 0x765229: mov dword ptr [esp+0x4c], ebx    | 895c244c
B 0x76522d: mov dword ptr [esp+0x50], ebx    | 895c2450
B 0x765231: mov dword ptr [esp+0x14], 0x7ea5f4| c7442414f4a57e00
B 0x765239: call 0x47aa30                    | e8f257d1ff
B 0x76523e: push 1                           | 6a01
B 0x765240: push 0x8481f0                    | 68f0818400
B 0x765245: lea ecx, [esp+0x5c]              | 8d4c245c
C 0x765249: call 0x47af10                    | e8c25cd1ff
```
最近 ecx 定义=`0x765245: lea ecx,[esp+0x5c]`；分类=**栈槽/ebp**。

### 2.5 `0x765279`（window 0x765239, prologue=None）
```
B 0x765239: call 0x47aa30   | e8f257d1ff
B 0x76523e: push 1          | 6a01
B 0x765240: push 0x8481f0   | 68f0818400
B 0x765245: lea ecx,[esp+0x5c]| 8d4c245c
B 0x765249: call 0x47af10   | e8c25cd1ff
B 0x76524e: push ebx        | 53
B 0x76524f: lea ecx,[esp+0x58]| 8d4c2458
B 0x765253: call 0x431f10   | e8b8ccccff
B 0x765258: test al, al     | 84c0
B 0x76525a: jne 0x76527e    | 7522
B 0x76525c: lea ecx,[esp+0x54]| 8d4c2454
B 0x765260: call 0x65d150   | e8eb7eefff
B 0x765265: lea ecx,[esp+0x54]| 8d4c2454
B 0x765269: call 0x4325c0   | e852d3ccff
B 0x76526e: push 1          | 6a01
B 0x765270: push 0x8481f0   | 68f0818400
B 0x765275: lea ecx,[esp+0x5c]| 8d4c245c
C 0x765279: call 0x47af10   | e8925cd1ff
```
最近 ecx 定义=`0x765275: lea ecx,[esp+0x5c]`；分类=**栈槽/ebp**。

### 2.6 `0x765339`（window 0x7652f9, prologue=None）
```
B 0x7652f9: adc al, ch                       | 10e8
B 0x7652fb: int1                             | f1
B 0x7652fc: add al, 0                        | f30400
B 0x7652ff: push ebx                         | 53
B 0x765300: lea ecx, [esp+0x10]              | 8d4c2410
B 0x765304: push ebx                         | 53
B 0x765305: push ecx                         | 51
B 0x765306: push edi                         | 57
B 0x765307: lea ecx, [esp+0x24]              | 8d4c2424
B 0x76530b: call 0x527640                    | e83023dcff
B 0x765310: lea ecx, [esp+0xc]               | 8d4c240c
B 0x765314: call 0x7b46f0                    | e8d7f30400
B 0x765319: inc esi                          | 46
B 0x76531a: cmp esi, 4                       | 83fe04
B 0x76531d: jl 0x7652d4                      | 7cb5
B 0x76531f: lea ecx, [esp+0xac]              | 8d8c24ac000000
B 0x765326: call 0x47aa30                    | e80557d1ff
B 0x76532b: push 2                           | 6a02
B 0x76532d: push 0x8481f0                    | 68f0818400
B 0x765332: lea ecx, [esp+0xb4]              | 8d8c24b4000000
C 0x765339: call 0x47af10                    | e8d25bd1ff
```
最近 ecx 定义=`0x765332: lea ecx,[esp+0xb4]`；分类=**栈槽/ebp**。

### 2.7 `0x765498`（window 0x765458, prologue=None）
```
B 0x765458: in al, 0x8e                      | e48e
B 0x76545a: retf 0x8dff                      | caff8d
B 0x76545d: dec esp                          | 4c
B 0x76545e: and al, 0x4c                     | 244c
B 0x765460: mov dword ptr [esp+0x18], 0x7e1afc| c7442418fc1a7e00
B 0x765468: mov dword ptr [esp+0x34], ebx    | 895c2434
B 0x76546c: mov dword ptr [esp+0x38], ebx    | 895c2438
B 0x765470: mov dword ptr [esp+0x3c], ebx    | 895c243c
B 0x765474: mov byte ptr [esp+0x40], bl      | 885c2440
B 0x765478: mov dword ptr [esp+0x44], ebx    | 895c2444
B 0x76547c: mov dword ptr [esp+0x48], ebx    | 895c2448
B 0x765480: mov dword ptr [esp+0xc], 0x7ea5f4| c744240cf4a57e00
B 0x765488: call 0x47aa30                    | e8a355d1ff
B 0x76548d: push 1                           | 6a01
B 0x76548f: push 0x8481f0                    | 68f0818400
B 0x765494: lea ecx, [esp+0x54]              | 8d4c2454
C 0x765498: call 0x47af10                    | e8735ad1ff
```
最近 ecx 定义=`0x765494: lea ecx,[esp+0x54]`；分类=**栈槽/ebp**。

### 2.8 `0x7654c8`（window 0x765488, prologue=None）
```
B 0x765488: call 0x47aa30  | e8a355d1ff
B 0x76548d: push 1         | 6a01
B 0x76548f: push 0x8481f0  | 68f0818400
B 0x765494: lea ecx,[esp+0x54]| 8d4c2454
B 0x765498: call 0x47af10  | e8735ad1ff
B 0x76549d: push ebx       | 53
B 0x76549e: lea ecx,[esp+0x50]| 8d4c2450
B 0x7654a2: call 0x431f10  | e869caccff
B 0x7654a7: test al, al    | 84c0
B 0x7654a9: jne 0x7654cd   | 7522
B 0x7654ab: lea ecx,[esp+0x4c]| 8d4c244c
B 0x7654af: call 0x65d150  | e89c7cefff
B 0x7654b4: lea ecx,[esp+0x4c]| 8d4c244c
B 0x7654b8: call 0x4325c0  | e803d1ccff
B 0x7654bd: push 1         | 6a01
B 0x7654bf: push 0x8481f0  | 68f0818400
B 0x7654c4: lea ecx,[esp+0x54]| 8d4c2454
C 0x7654c8: call 0x47af10  | e8435ad1ff
```
最近 ecx 定义=`0x7654c4: lea ecx,[esp+0x54]`；分类=**栈槽/ebp**。

### 2.9 `0x76553e`（window 0x7654fe, prologue=None）
```
B 0x7654fe: or al, 0xe8                      | 0ce8
B 0x765500: sub al, 0xf1                     | 2cf1
B 0x765502: add al, 0                        | 0400
B 0x765504: mov edx, dword ptr [esi+0x44]    | 8b5644
B 0x765507: push ebx                         | 53
B 0x765508: lea eax, [esp+0xc]               | 8d44240c
B 0x76550c: push edx                         | 52
B 0x76550d: add esi, 0x48                    | 83c648
B 0x765510: push eax                         | 50
B 0x765511: push esi                         | 56
B 0x765512: lea ecx, [esp+0x1c]              | 8d4c241c
B 0x765516: call 0x527640                    | e82521dcff
B 0x76551b: lea ecx, [esp+8]                 | 8d4c2408
B 0x76551f: call 0x7b46f0                    | e8ccf10400
B 0x765524: lea ecx, [esp+0xa4]              | 8d8c24a4000000
B 0x76552b: call 0x47aa30                    | e80055d1ff
B 0x765530: push 2                           | 6a02
B 0x765532: push 0x8481f0                    | 68f0818400
B 0x765537: lea ecx, [esp+0xac]              | 8d8c24ac000000
C 0x76553e: call 0x47af10                    | e8cd59d1ff
```
最近 ecx 定义=`0x765537: lea ecx,[esp+0xac]`；分类=**栈槽/ebp**。

### 2.10 `0x765597`（window 0x765557, prologue=None）
```
B 0x765557: movsb byte ptr es:[edi], byte ptr [esi] | a4
B 0x765558: add byte ptr [eax], al             | 0000
B 0x76555a: add bh, al                         | 00c7
B 0x76555c: test byte ptr [esp], ah            | 8424a4
B 0x76555f: add byte ptr [eax], al             | 0000
B 0x765561: add byte ptr [eax+0x16], ch        | 006816
B 0x765564: jle 0x765566                       | 7e00
B 0x765566: call 0x431b80                      | e815c6ccff
B 0x76556b: lea ecx, [esp+0xc]                 | 8d4c240c
B 0x76556f: call 0x5256f0                      | e87c01dcff
B 0x765574: pop ebx                            | 5b
B 0x765575: pop esi                            | 5e
B 0x765576: add esp, 0xf4                      | 81c4f4000000
B 0x76557c: ret 4                              | c20400
B 0x76557f: nop                                | 90
B 0x765580: sub esp, 0x58                      | 83ec58
B 0x765583: lea ecx, [esp]                     | 8d4c2400
B 0x765587: call 0x47aa30                      | e8a454d1ff
B 0x76558c: push 1                             | 6a01
B 0x76558e: push 0x8481f0                      | 68f0818400
B 0x765593: lea ecx, [esp+8]                   | 8d4c2408
C 0x765597: call 0x47af10                      | e87459d1ff
```
最近 ecx 定义=`0x765593: lea ecx,[esp+8]`；分类=**栈槽/ebp**。

### 2.11 `0x7655c8`（window 0x765588, prologue=None）
```
B 0x765588: movsb byte ptr es:[edi], byte ptr [esi] | a4
B 0x765589: push esp                           | 54
B 0x76558a: sar edi, 1                         | d1ff
B 0x76558c: push 1                             | 6a01
B 0x76558e: push 0x8481f0                      | 68f0818400
B 0x765593: lea ecx, [esp+8]                   | 8d4c2408
B 0x765597: call 0x47af10                      | e87459d1ff
B 0x76559c: push 0                             | 6a00
B 0x76559e: lea ecx, [esp+4]                   | 8d4c2404
B 0x7655a2: call 0x431f10                      | e869c9ccff
B 0x7655a7: test al, al                        | 84c0
B 0x7655a9: jne 0x7655cd                       | 7522
B 0x7655ab: lea ecx, [esp]                     | 8d4c2400
B 0x7655af: call 0x65d150                      | e89c7befff
B 0x7655b4: lea ecx, [esp]                     | 8d4c2400
B 0x7655b8: call 0x4325c0                      | e803d0ccff
B 0x7655bd: push 1                             | 6a01
B 0x7655bf: push 0x8481f0                      | 68f0818400
B 0x7655c4: lea ecx, [esp+8]                   | 8d4c2408
C 0x7655c8: call 0x47af10                      | e84359d1ff
```
最近 ecx 定义=`0x7655c4: lea ecx,[esp+8]`；分类=**栈槽/ebp**。（窗口内未捕获 0x47aa30，但 256B 扩展窗口可见 0x765587，见 §3。）

### 2.12 `0x76957a`（window 0x76953a, prologue=None）
```
B 0x76953a: pop esi                           | 5e
B 0x76953b: ret 4                             | c20400
B 0x76953e: nop                               | 90
B 0x76953f: nop                               | 90
B 0x769540: mov eax, ecx                      | 8bc1
B 0x769542: cmp eax, 0x1d                     | 83f81d
B 0x769545: jbe 0x76954c                      | 7605
B 0x769547: mov eax, 0xff                     | b8ff000000
B 0x76954c: ret                               | c3
B 0x76954d: nop                               | 90
B 0x76954e: nop                               | 90
B 0x76954f: nop                               | 90
B 0x769550: sub esp, 0x158                    | 81ec58010000
B 0x769556: push ebx                          | 53
B 0x769557: push ebp                          | 55
B 0x769558: mov dword ptr [esp+0x6c], ecx     | 894c246c
B 0x76955c: push esi                          | 56
B 0x76955d: push edi                          | 57
B 0x76955e: mov esi, edx                      | 8bf2
B 0x769560: lea ecx, [esp+0xb8]               | 8d8c24b8000000
B 0x769567: call 0x47aa30                     | e8c414d1ff
B 0x76956c: lea ecx, [esp+0xb8]               | 8d8c24b8000000
B 0x769573: push 1                            | 6a01
B 0x769575: push 0x848be4                     | 68e48b8400
C 0x76957a: call 0x47af10                     | e89119d1ff
```
最近 ecx 定义=`0x76956c: lea ecx,[esp+0xb8]`；分类=**栈槽/ebp**。该点构造函数与调用点 ecx 字面同槽（`[esp+0xb8]`），中间无 push。

### 2.13 `0x769b3b`（window 0x769afb, prologue=None）
```
B 0x769afb: and al, 0x3c                  | 243c
B 0x769afd: lea ecx, [esp+0x3c]           | 8d4c243c
B 0x769b01: call dword ptr [edx+8]        | ff5208
B 0x769b04: lea ecx, [esp+0x48]           | 8d4c2448
B 0x769b08: inc edi                       | 47
B 0x769b09: add esi, 0xc                  | 83c60c
B 0x769b0c: call 0x7b46f0                 | e8dfab0400
B 0x769b11: lea ecx, [esp+0x38]           | 8d4c2438
B 0x769b15: call 0x7b46f0                 | e8d6ab0400
B 0x769b1a: mov eax, dword ptr [esp+0x3c] | 8b44243c
B 0x769b1e: lea ecx, [esp+0x3c]           | 8d4c243c
B 0x769b22: call dword ptr [eax+4]        | ff5004
B 0x769b25: test al, al                   | 84c0
B 0x769b27: jne 0x769a62                  | 0f8535ffffff
B 0x769b2d: push 2                        | 6a02
B 0x769b2f: push 0x848be4                 | 68e48b8400
B 0x769b34: lea ecx, [esp+0xc0]           | 8d8c24c0000000
C 0x769b3b: call 0x47af10                 | e8d013d1ff
```
最近 ecx 定义=`0x769b34: lea ecx,[esp+0xc0]`；分类=**栈槽/ebp**。

### 2.14 `0x769b5f`（window 0x769b1f, prologue=None）
```
B 0x769b1f: dec esp                     | 4c
B 0x769b20: and al, 0x3c                | 243c
B 0x769b22: call dword ptr [eax+4]      | ff5004
B 0x769b25: test al, al                 | 84c0
B 0x769b27: jne 0x769a62                | 0f8535ffffff
B 0x769b2d: push 2                      | 6a02
B 0x769b2f: push 0x848be4               | 68e48b8400
B 0x769b34: lea ecx,[esp+0xc0]          | 8d8c24c0000000
B 0x769b3b: call 0x47af10               | e8d013d1ff
B 0x769b40: lea ecx,[esp+0xb8]          | 8d8c24b8000000
B 0x769b47: push ecx                    | 51
B 0x769b48: lea ecx,[esp+0x7c]          | 8d4c247c
B 0x769b4c: call 0x526420               | e8cfc8dbff
B 0x769b51: lea ecx,[esp+0xb8]          | 8d8c24b8000000
B 0x769b58: push 2                      | 6a02
B 0x769b5a: push 0x848bc4               | 68c48b8400
C 0x769b5f: call 0x47af10               | e8ac13d1ff
```
最近 ecx 定义=`0x769b51: lea ecx,[esp+0xb8]`；分类=**栈槽/ebp**。

### 2.15 `0x778786`（window 0x778746, prologue=None）
```
B 0x778746: and al, 0x20              | 2420
B 0x778748: call 0x7b66c0             | e873df0300
B 0x77874d: lea ecx, [esp+0x68]       | 8d4c2468
B 0x778751: push 0x849f8c             | 688c9f8400
B 0x778756: call 0x47a9d0             | e87522d0ff
B 0x77875b: lea ecx, [esp+0x68]       | 8d4c2468
B 0x77875f: push ebx                  | 53
B 0x778760: call 0x431f10             | e8ab97cbff
B 0x778765: test al, al               | 84c0
B 0x778767: jne 0x77878b              | 7522
B 0x778769: lea ecx, [esp+0x68]       | 8d4c2468
B 0x77876d: call 0x65d150             | e8de49eeff
B 0x778772: lea ecx, [esp+0x68]       | 8d4c2468
B 0x778776: call 0x4325c0             | e8459ecbff
B 0x77877b: lea ecx, [esp+0x68]       | 8d4c2468
B 0x77877f: push 1                    | 6a01
B 0x778781: push 0x849f8c             | 688c9f8400
C 0x778786: call 0x47af10             | e88527d0ff
```
最近 ecx 定义=`0x77877b: lea ecx,[esp+0x68]`；分类=**栈槽/ebp**。

### 2.16 `0x778a7b`（window 0x778a3b, prologue=None）
```
B 0x778a3b: and al, 0x78                  | 2478
B 0x778a3d: call 0x47a9d0                 | e88e1fd0ff
B 0x778a42: xor edi, edi                  | 33ff
B 0x778a44: lea ecx, [esp+0x84]           | 8d8c2484000000
B 0x778a4b: push edi                      | 57
B 0x778a4c: call 0x431f10                 | e8bf94cbff
B 0x778a51: test al, al                   | 84c0
B 0x778a53: jne 0x778a80                  | 752b
B 0x778a55: lea ecx, [esp+0x84]           | 8d8c2484000000
B 0x778a5c: call 0x65d150                 | e8ef46eeff
B 0x778a61: lea ecx, [esp+0x84]           | 8d8c2484000000
B 0x778a68: call 0x4325c0                 | e8539bcbff
B 0x778a6d: lea ecx, [esp+0x84]           | 8d8c2484000000
B 0x778a74: push 1                        | 6a01
B 0x778a76: push 0x849f8c                 | 688c9f8400
C 0x778a7b: call 0x47af10                 | e89024d0ff
```
最近 ecx 定义=`0x778a6d: lea ecx,[esp+0x84]`；分类=**栈槽/ebp**。

### 2.17 `0x779875`（window 0x779835, prologue=None）
```
B 0x779835: add byte ptr [ebx+0x56], dl    | 005356
B 0x779838: mov esi, ecx                   | 8bf1
B 0x77983a: push 0x849f8c                  | 688c9f8400
B 0x77983f: lea ecx, [esp+0x4c]            | 8d4c244c
B 0x779843: call 0x47a9d0                  | e88811d0ff
B 0x779848: xor ebx, ebx                   | 33db
B 0x77984a: lea ecx, [esp+0x48]            | 8d4c2448
B 0x77984e: push ebx                       | 53
B 0x77984f: call 0x431f10                  | e8bc86cbff
B 0x779854: test al, al                    | 84c0
B 0x779856: jne 0x77987a                   | 7522
B 0x779858: lea ecx, [esp+0x48]            | 8d4c2448
B 0x77985c: call 0x65d150                  | e8ef38eeff
B 0x779861: lea ecx, [esp+0x48]            | 8d4c2448
B 0x779865: call 0x4325c0                  | e8568dcbff
B 0x77986a: lea ecx, [esp+0x48]            | 8d4c2448
B 0x77986e: push 1                         | 6a01
B 0x779870: push 0x849f8c                  | 688c9f8400
C 0x779875: call 0x47af10                  | e89616d0ff
```
最近 ecx 定义=`0x77986a: lea ecx,[esp+0x48]`；分类=**栈槽/ebp**。

### 2.18 `0x779a85`（window 0x779a45, prologue=None）
```
B 0x779a45: add byte ptr [ebx+0x56], dl    | 005356
B 0x779a48: mov esi, ecx                   | 8bf1
B 0x779a4a: push 0x849f8c                  | 688c9f8400
B 0x779a4f: lea ecx, [esp+0x4c]            | 8d4c244c
B 0x779a53: call 0x47a9d0                  | e8780fd0ff
B 0x779a58: xor ebx, ebx                   | 33db
B 0x779a5a: lea ecx, [esp+0x48]            | 8d4c2448
B 0x779a5e: push ebx                       | 53
B 0x779a5f: call 0x431f10                  | e8ac84cbff
B 0x779a64: test al, al                    | 84c0
B 0x779a66: jne 0x779a8a                   | 7522
B 0x779a68: lea ecx, [esp+0x48]            | 8d4c2448
B 0x779a6c: call 0x65d150                  | e8df36eeff
B 0x779a71: lea ecx, [esp+0x48]            | 8d4c2448
B 0x779a75: call 0x4325c0                  | e8468bcbff
B 0x779a7a: lea ecx, [esp+0x48]            | 8d4c2448
B 0x779a7e: push 1                         | 6a01
B 0x779a80: push 0x849f8c                  | 688c9f8400
C 0x779a85: call 0x47af10                  | e88614d0ff
```
最近 ecx 定义=`0x779a7a: lea ecx,[esp+0x48]`；分类=**栈槽/ebp**。

### 2.19 `0x779cd5`（window 0x779c95, prologue=None）
```
B 0x779c95: add byte ptr [ebx+0x56], dl    | 005356
B 0x779c98: mov esi, ecx                   | 8bf1
B 0x779c9a: push 0x849f8c                  | 688c9f8400
B 0x779c9f: lea ecx, [esp+0x54]            | 8d4c2454
B 0x779ca3: call 0x47a9d0                  | e8280dd0ff
B 0x779ca8: xor ebx, ebx                   | 33db
B 0x779caa: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779cae: push ebx                       | 53
B 0x779caf: call 0x431f10                  | e85c82cbff
B 0x779cb4: test al, al                    | 84c0
B 0x779cb6: jne 0x779cda                   | 7522
B 0x779cb8: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779cbc: call 0x65d150                  | e88f34eeff
B 0x779cc1: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779cc5: call 0x4325c0                  | e8f688cbff
B 0x779cca: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779cce: push 1                         | 6a01
B 0x779cd0: push 0x849f8c                  | 688c9f8400
C 0x779cd5: call 0x47af10                  | e83612d0ff
```
最近 ecx 定义=`0x779cca: lea ecx,[esp+0x50]`；分类=**栈槽/ebp**。

### 2.20 `0x779f55`（window 0x779f15, prologue=None）
```
B 0x779f15: add byte ptr [ebx+0x56], dl    | 005356
B 0x779f18: mov esi, ecx                   | 8bf1
B 0x779f1a: push 0x849f8c                  | 688c9f8400
B 0x779f1f: lea ecx, [esp+0x54]            | 8d4c2454
B 0x779f23: call 0x47a9d0                  | e8a80ad0ff
B 0x779f28: xor ebx, ebx                   | 33db
B 0x779f2a: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779f2f: call 0x431f10                  | e8dc7fcbff
B 0x779f34: test al, al                    | 84c0
B 0x779f36: jne 0x779f5a                   | 7522
B 0x779f38: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779f3c: call 0x65d150                  | e80f32eeff
B 0x779f41: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779f45: call 0x4325c0                  | e87686cbff
B 0x779f4a: lea ecx, [esp+0x50]            | 8d4c2450
B 0x779f4e: push 1                         | 6a01
B 0x779f50: push 0x849f8c                  | 688c9f8400
C 0x779f55: call 0x47af10                  | e8b60fd0ff
```
最近 ecx 定义=`0x779f4a: lea ecx,[esp+0x50]`；分类=**栈槽/ebp**。

### 2.21 `0x77a127`（window 0x77a0e7, prologue=None）
```
B 0x77a0e7: ror byte ptr [edi], 0x84      | c00f84
B 0x77a0ea: xchg esi, eax                 | 96
B 0x77a0eb: add eax, dword ptr [eax]      | 0300
B 0x77a0ed: add byte ptr [eax-0x74], ch   | 00688c
B 0x77a0f0: lahf                          | 9f
B 0x77a0f1: test byte ptr [eax], al       | 8400
B 0x77a0f3: lea ecx, [esp+0x60]           | 8d4c2460
B 0x77a0f7: call 0x47a9d0                 | e8d408d0ff
B 0x77a0fc: push ebx                      | 53
B 0x77a0fd: lea ecx, [esp+0x60]           | 8d4c2460
B 0x77a101: call 0x431f10                 | e80a7ecbff
B 0x77a106: test al, al                   | 84c0
B 0x77a108: jne 0x77a12c                  | 7522
B 0x77a10a: lea ecx, [esp+0x5c]           | 8d4c245c
B 0x77a10e: call 0x65d150                 | e83d30eeff
B 0x77a113: lea ecx, [esp+0x5c]           | 8d4c245c
B 0x77a117: call 0x4325c0                 | e8a484cbff
B 0x77a11c: push 1                        | 6a01
B 0x77a11e: push 0x849f8c                 | 688c9f8400
B 0x77a123: lea ecx, [esp+0x64]           | 8d4c2464
C 0x77a127: call 0x47af10                 | e8e40dd0ff
```
最近 ecx 定义=`0x77a123: lea ecx,[esp+0x64]`；分类=**栈槽/ebp**。

### 2.22 分类汇总（严格按"最近 ecx 定义指令"）

| this 来源分类 | 数量 |
|---|---|
| 来自 call 0x47aa30 返回值 eax（`mov ecx,eax` 且 eax 来自该 call） | **0** |
| 来自 `mov ecx,reg` 其他寄存器 | **0** |
| 来自栈槽/ebp（`lea ecx,[esp+...]`） | **21** |
| 来自常量或其他 | **0** |

关键约束：21 点均为 `lea ecx,[esp+X]`，无任何 `mov ecx,eax`；0x47aa30 的入口 `mov esi,ecx` + `mov eax,esi` + `ret`（见 §3.2）表明它返回构造对象指针，但调用点**未**将该 eax 直接送入 ecx，而是以栈槽传递。全 21 点在 256B 扩展窗口内 `mov ecx,eax` 且位于 0x47aa30 之后的数量 = **0**。禁止把"寄存器同名"当数据流等价：栈槽 [esp+X] 不是寄存器 eax。

---

## 3. 共现矩阵与对象传播深度

### 3.1 每调用点 64B 回溯窗口共现（4 列 0/1）

| call site | 0x47aa30 | 0x43ad00 | 0x43ad40 | 0x43ad80 |
|---|---|---|---|---|
| 0x765098 | 1 | 0 | 0 | 0 |
| 0x7650c8 | 1 | 0 | 0 | 0 |
| 0x76517e | 1 | 0 | 0 | 0 |
| 0x765249 | 1 | 0 | 0 | 0 |
| 0x765279 | 1 | 0 | 0 | 0 |
| 0x765339 | 1 | 0 | 0 | 0 |
| 0x765498 | 1 | 0 | 0 | 0 |
| 0x7654c8 | 1 | 0 | 0 | 0 |
| 0x76553e | 1 | 0 | 0 | 0 |
| 0x765597 | 1 | 0 | 0 | 0 |
| 0x7655c8 | 0 | 0 | 0 | 0 |
| 0x76957a | 1 | 0 | 0 | 0 |
| 0x769b3b | 0 | 0 | 0 | 0 |
| 0x769b5f | 0 | 0 | 0 | 0 |
| 0x778786 | 0 | 0 | 0 | 0 |
| 0x778a7b | 0 | 0 | 0 | 0 |
| 0x779875 | 0 | 0 | 0 | 0 |
| 0x779a85 | 0 | 0 | 0 | 0 |
| 0x779cd5 | 0 | 0 | 0 | 0 |
| 0x779f55 | 0 | 0 | 0 | 0 |
| 0x77a127 | 0 | 0 | 0 | 0 |

**合计：0x47aa30=11，0x43ad00=0，0x43ad40=0，0x43ad80=0。**

### 3.2 扩展至 256B 的槽传播分析（判断"同一对象"）

0x47aa30 入口（detail 实测，`ret` 前）：
```
0x47aa30: push esi                  | 56
0x47aa31: mov esi, ecx              | 8bf1
0x47aa33: call 0x431b20             | e8e870fbff
0x47aa38: mov byte ptr [esi+0x54], 0| c6465400
0x47aa3c: mov dword ptr [esi], 0x7e1668 | c70668167e00
0x47aa42: mov eax, esi              | 8bc6
0x47aa44: pop esi                   | 5e
0x47aa45: ret                       | c3
```
证实 0x47aa30 以 `this=ecx` 写入 vptr `0x7e1668`（与 R17 台账一致），返回 `eax=this`。

槽传播：`ctor ecx=[esp+A]` → `site ecx=[esp+X]`，中间 `push` 净变化 `net`，有效槽 `X-4*net`；若等于 A 则同一栈槽对象。实测：

| site | ctor call | A | site ecx | X | push | net | 有效槽 | 同槽 |
|---|---|---|---|---|---|---|---|---|
| 0x765098 | 0x765088 | 0x58 | 0x765094 | 0x60 | 2 | 2 | 0x58 | **是** |
| 0x7650c8 | 0x765088 | 0x58 | 0x7650c4 | 0x60 | 5 | 5 | 0x4c | 否（中间 0x765098 先调用 0x47af10 并 push 参数，stdcall ret 8 平衡假设下仍显示偏移） |
| 0x76517e | 0x76516b | 0xb0 | 0x765177 | 0xb8 | 2 | 2 | 0xb0 | **是** |
| 0x765249 | 0x765239 | 0x54 | 0x765245 | 0x5c | 2 | 2 | 0x54 | **是** |
| 0x765279 | 0x765239 | 0x54 | 0x765275 | 0x5c | 5 | 5 | 0x48 | 否（同上） |
| 0x765339 | 0x765326 | 0xac | 0x765332 | 0xb4 | 2 | 2 | 0xac | **是** |
| 0x765498 | 0x765488 | 0x4c | 0x765494 | 0x54 | 2 | 2 | 0x4c | **是** |
| 0x7654c8 | 0x765488 | 0x4c | 0x7654c4 | 0x54 | 5 | 5 | 0x40 | 否（同上） |
| 0x76553e | 0x76552b | 0xa4 | 0x765537 | 0xac | 2 | 2 | 0xa4 | **是** |
| 0x765597 | 0x765587 | 0x0 | 0x765593 | 0x8 | 2 | 2 | 0x0 | **是** |
| 0x7655c8 | 0x765587 | 0x0 | 0x7655c4 | 0x8 | 5 | 5 | -0xc | 否（同上） |
| 0x76957a | 0x769567 | 0xb8 | 0x76956c | 0xb8 | 0 | 0 | 0xb8 | **是**（字面同槽） |
| 其余 9 点 | 窗口内无 0x47aa30 | — | — | — | — | — | — | 未链接 |

汇总：8 点同槽、4 点不同槽（均因中间 `0x431f10`/`0x65d150`/`0x4325c0` 调用前的 push 使净 esp 变化 5，静态无法确认这些 stdcall 调用是否完全平衡）、9 点 256B 内未见 0x47aa30。关键 call 返回实测：`0x47af10` 为 `ret 8`（2 个参数）、`0x431f10` 为 `ret 4`（1 个参数）、`0x47aa30` 为 `ret`（无参数）、`0x65d150`/`0x4325c0` 为 `ret`（无参数）。由于 4 个"不同槽"案例中，每个 ctor 与第一个 site 已确证同槽，而第二个 site 的 `lea ecx,[esp+X]` 字面值与第一个 site 完全相同，第二个 site 很可能仍是**同一对象的再次调用**（中间只有对同一槽成员的访问 0x431f10/0x65d150/0x4325c0），但跨这些 call 的栈平衡属静态不确定，不强行闭合。

### 3.3 H2 路径：另一构造函数 `0x47a9d0`

9 个未见 0x47aa30 的站点中，8 个在前 64B 内出现 `call 0x47a9d0`（站点 `0x778786`、`0x778a7b`、`0x779875`、`0x779a85`、`0x779cd5`、`0x779f55`、`0x77a127`；另 `0x769b3b`、`0x769b5f` 无 0x47a9d0 但出现间接 `call [eax+4]`）。

`0x47a9d0` 入口 0x60B 内直接 call 目标：`0x431b20`（×2）、`0x47ae10`、`0x7b5440`；**不含** `0x47aa30`、**不含** `0x47af10`。但 `0x47a9d0` 自身写入同样的 vptr：

```
0x47a9e3: mov dword ptr [esi], 0x7e1668
0x47aa10: mov dword ptr [esi], 0x7e1668
```

即 H2 有静态证据：存在**独立构造路径** `0x47a9d0`（向同一 `this` 槽写 `0x7e1668`），其构造的对象被 0x47af10 使用；另有 `0x47ae10`（入口 `mov eax,[esp+4]` / `mov ebx,ecx`，调用 `0x431e80`，检查 `[ebx+0x54]`）为候选另一路径。

`0x43ad00`/`0x43ad40`/`0x43ad80` 在 21 个回溯窗口中命中数均为 **0**。

---

## 4. `0x47af10` 函数体复现（入口至首条 ret，detail=True）

```
0x47af10: push ebx                         | 53
0x47af11: push esi                         | 56
0x47af12: push edi                         | 57
0x47af13: mov esi, ecx                     | 8bf1
0x47af15: call 0x4325c0                    | e8a676fbff
0x47af1a: mov ebx, dword ptr [esp+0x10]    | 8b5c2410
0x47af1e: test ebx, ebx                    | 85db
0x47af20: jne 0x47af2d                     | 750b
0x47af22: mov eax, dword ptr [esi]         | 8b06        <<< R422 组1 vptr 读
0x47af24: push ebx                         | 53
0x47af25: push ebx                         | 53
0x47af26: push 2                           | 6a02
0x47af28: mov ecx, esi                     | 8bce
0x47af2a: call dword ptr [eax+0x40]        | ff5040      <<< R422 组1 间接调用
0x47af2d: mov al, byte ptr [esi+0x54]      | 8a4654
0x47af30: mov edi, dword ptr [esp+0x14]    | 8b7c2414
0x47af34: test al, al                      | 84c0
0x47af36: jne 0x47af53                     | 751b
0x47af38: cmp edi, 2                       | 83ff02
0x47af3b: je 0x47af53                      | 7416
0x47af3d: mov edx, dword ptr [esi]         | 8b16        <<< R422 组2 vptr 读
0x47af3f: push ebx                         | 53
0x47af40: mov ecx, esi                     | 8bce
0x47af42: call dword ptr [edx+8]           | ff5208      <<< R422 组2 间接调用
0x47af45: push edi                         | 57
0x47af46: mov ecx, esi                     | 8bce
0x47af48: call 0x431f70                    | e82370fbff
0x47af4d: pop edi                          | 5f
0x47af4e: pop esi                          | 5e
0x47af4f: pop ebx                          | 5b
0x47af50: ret 8                            | c20800
```

R422 两组 vptr 读后间接调用完全复现：字节 `8b06` / `ff5040` / `8b16` / `ff5208`；两个读都来自 `[esi]`，`esi=ecx`（0x47af13），即间接调用的对象就是传入的 `this`。

---

## 5. 结论表（H1 / H2 / H3）

| 假设 | 支持证据 | 仍缺证据 | 判定 |
|---|---|---|---|
| **H1**：0x47af10 的 this 与 0x47aa30 返回值 eax 同源 | 11/21 回溯窗口含 `call 0x47aa30`；扩展槽分析显示 8 点在 esp 调整后**同一栈槽**（含 0x76957a 字面同槽）；0x47aa30 入口确证 `mov [esi],0x7e1668` 并 `mov eax,esi; ret`；0x47af10 间接调用读同一 `[esi]` vptr | 21 点最近 ecx 定义**全部**是 `lea ecx,[esp+X]`，**无一** `mov ecx,eax`；256B 窗口内 `mov ecx,eax` 位于 ctor 之后的数量=0；4 点跨 stdcall call 的栈平衡静态不可证 | **部分支持**：存在 8 点强静态链接证据（同槽对象），但**不能**表述为"eax 直接传播"——传播经由栈槽，非寄存器 eax |
| **H2**：来自独立对象构造路径 | 8/21 点（0x769b3b、0x769b5f、0x778786、0x778a7b、0x779875、0x779a85、0x779cd5、0x779f55、0x77a127 中除前 2 点外 7 点）回溯含 `call 0x47a9d0`；`0x47a9d0` 自身在 `0x47a9e3`/`0x47aa10` 写 `0x7e1668` vptr，且不调用 0x47aa30/0x47af10；`0x47ae10` 为另一候选入口 | 未静态证明 `0x47a9d0` 构造的槽与 0x47af10 this 槽的 esp 调整一致性（含 `0x769b3b`/`0x769b5f` 的间接调用路径）；`0x47ae10` 是否完整构造未验证 | **部分支持**：H2 有独立构造写入同 vptr 的直接字节证据 |
| **H3**：静态证据不足、不能链接 | 寄存器传播直接证据=0；跨 stdcall 栈平衡不确定；入口 prologue 未在 64B 内定位（21 点） | 8 点同槽link 与 H2 独立构造证据构成反证 | **保留为边界**：对"eax 直接同源"与"跨 call 栈平衡"两项，静态证据不足，不能强行闭合 |

**对开局问题的直接回答：**

1. 21 个 0x47af10 直接调用点中，**存在 8 个**静态证据显示其 `this`（`lea ecx,[esp+X]`）与同一函数中 `call 0x47aa30` 的 `this`（`lea ecx,[esp+A]`）在 esp 调整后为**同一对象槽**；
2. **不存在**任何 `mov ecx,eax` 且 eax 来自 `call 0x47aa30` 的直接寄存器传播实例（0/21），因此若严格按调度卡"mov ecx,eax 且 eax 来自 call 0x47aa30"判据，H1 的**寄存器级**判据为 0；
3. 就"同一 [esp] 槽同时被 0x47aa30 和 0x47af10 使用"判据而言，H1 在 8 点获得证据——这是栈对象传播，不等价于 eax 返回值传播；
4. H2 的独立构造路径 `0x47a9d0` 被实测证实写同一 vptr `0x7e1668`，H2 不可排除；
5. H3 边界必须保留：跨 4 个 stdcall 调用点的栈平衡、跨基本块/跨函数边界的寄存器传播均无法用静态证据完全闭合。

---

## 6. 正反控（同命令输出）

正控字节（实测）：
```
pos 0x47af22 bytes=8b0653536a028bce    # mov eax,[esi]; push ebx; push ebx; push 2; mov ecx,esi
pos 0x47af3d bytes=8b16538bceff5208    # mov edx,[esi]; push ebx; mov ecx,esi; call [edx+8]
pos 0x47af2a bytes=ff50408a46548b7c    # call [eax+0x40]; mov al,[esi+0x54]; mov edi,[esp+0x14]
pos 0x47af42 bytes=ff5208578bcee823    # call [edx+8]; push edi; mov ecx,esi; call 0x431f70
```

反控：
```
neg wrong_anchor_0x47af23_is_start=False    # 错锚 0x47af23 不是指令起点
neg wrong_anchor_0x47af3e_is_start=False    # 错锚 0x47af3e 不是指令起点
neg 0x47af11 bytes=56578b prologue_558bec=False  # 0x47af11 为 push esi，非函数入口模式
neg E8_target_0x47af11_count=0              # 全 .text 无 E8 直接调用 0x47af11
```

---

## 7. 未触碰边界声明

本代理仅写入本文件；未修改 `R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE` 或任何业务、门禁、台账文件；未启动 gamemd.exe；未做运行期推断；所有符号/地址均来自二进制字节与反汇编实测，未猜测符号名或类名；所有反汇编采用流式窗口（detail=True 仅用于命中函数 ≤0x80B），未对整段 `.text` 开 detail。
