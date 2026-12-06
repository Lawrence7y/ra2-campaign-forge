# R298-A · 0x7c93e8 free body — SUMMARY_A

## VERDICT

FREE_BODY_VERDICT: REAL_GAME_ALLOCATOR

H1 成立：0x7c93e8 是一个自洽的、消费单一指针参数的释放例程，含临界区锁定/解锁、游戏自有堆表查询与块释放、以及回退到游戏全局堆句柄的 `HeapFree`；它不是通用 CRT `free` 包装。

## 精确函数体（0x7c93e8 起，线性 ret 边界，来自 insn.tsv）

```
0x7c93e8  56            push    esi
0x7c93e9  8b742408      mov     esi, dword ptr [esp + 8]     ; = 入口 [esp+4] = arg1_ptr
0x7c93ed  85f6          test    esi, esi
0x7c93ef  743d          je      0x7c942e                     ; 空指针 → 退出
0x7c93f1  6a09          push    9
0x7c93f3  e8fd450000    call    0x7cd9f5                     ; 进入临界区 #9
0x7c93f8  56            push    esi
0x7c93f9  e8bf630000    call    0x7cf7bd                     ; 游戏堆表查询（表基 0xb78b94/0xb78b98）
0x7c93fe  59            pop     ecx
0x7c93ff  85c0          test    eax, eax
0x7c9401  59            pop     ecx
0x7c9402  7413          je      0x7c9417                     ; 未命中 → 另一退出路径
0x7c9404  56            push    esi
0x7c9405  50            push    eax
0x7c9406  e8dd630000    call    0x7cf7e8                     ; 释放游戏堆块
0x7c940b  6a09          push    9
0x7c940d  e844460000    call    0x7cda56                     ; 离开临界区 #9（经 0x7e11ec）
0x7c9412  83c40c        add     esp, 0xc
0x7c9415  5e            pop     esi
0x7c9416  c3            ret
```

线性体：20 条指令，47 字节，结束于 0x7c9416。

### 分支越过首个 ret 的尾部（0x7c9417–0x7c942f，属于同一函数）

```
0x7c9417  6a09          push    9
0x7c9419  e838460000    call    0x7cda56                     ; 离开临界区 #9
0x7c941e  59            pop     ecx
0x7c941f  56            push    esi
0x7c9420  6a00          push    0
0x7c9422  ff359c8bb700  push    dword ptr [0xb78b9c]         ; 游戏全局堆句柄（.data BSS）
0x7c9428  ff157c127e00  call    dword ptr [0x7e127c]         ; KERNEL32.dll!HeapFree
0x7c942e  5e            pop     esi
0x7c942f  c3            ret
```

因此完整函数有两个 `ret` 出口（0x7c9416、0x7c942f），尾部含 1 处间接调用。

## 关键计数

| 项目 | 实测值 |
|---|---|
| 体指令数 / 字节数 | 20 / 47 |
| PE 逐地址字节比对数 / 不匹配数 | 20 / 0 |
| 参数槽读取 | 1：0x7c93e9，TSV `[esp+8]` → 入口 `[esp+4]` = arg1_ptr |
| 参数槽写入 | 0（仅 `push esi`/`pop esi` 的保存与恢复） |
| 直接 E8 调用 | 4：0x7cd9f5、0x7cf7bd、0x7cf7e8、0x7cda56 |
| 线性体内间接调用 | 0 |
| 完整函数间接调用 | 1：0x7c9428 → `KERNEL32.dll!HeapFree`（IAT 0x7e127c） |
| 全 T 语料直接调用 0x7c93e8 的调用点 | 172（172 个唯一地址） |
| 0x7c8b3d 本身是否在调用者列表中 | 否；但 stub 内部的调用指令 0x7c8b41 在列表中（是） |
| 伪造地址 0x7c93e9 的直接调用者 | 0 |
| 符号表命中 | 对 0x7c93e8 / 0x7c8b3d / 0x7c9442 / 四个直接 callee / 0x7e127c 均为 0 |

## 对照

- Stub 0x7c8b3d：原始字节 `ff742404e8a208000059c3`（4 条指令：push [esp+4] / call 0x7c93e8 / pop ecx / ret），与要求逐字节一致；调用目标 0x7c93e8 一致。
- 配对分配桥 0x7c9442：14 条指令，2 处直接调用（0x7c946e、0x7d06e8），与释放体无共享直接调用目标；但其 callee 0x7c946e 复用了 0x7cd9f5 / 0x7cda56（临界区 #9）以及 0x7cfb13，证明二者属于同一套游戏自有堆管理子系统，而非 CRT 通用路径。
- 关键区分证据：0x7cf7bd 遍历 0xb78b94/0xb78b98 的游戏堆表，0x7cf7e8 执行游戏块释放，0x7c9422 使用游戏全局堆句柄 0xb78b9c；通用 CRT `free` 不会有这些游戏特定表与全局变量。临界区 #9 的加解锁成对出现。

## SELFCHECK

```
CITED_ADDRESS_COUNT 20
PE_MISMATCH_COUNT 0
POS_CONTROL_STUB_BYTES_AND_TARGET True
POS_CONTROL_STUB_IS_CALLER True
NEG_CONTROL_FAKE_7c93e9_ZERO_CALLERS True
ARG_READ_COUNT 1 DIRECT_CALL_COUNT 4 WHOLE_T_CALLERS 172
SELFCHECK_PASS True
```

## SHA256

```
binary              73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
insn.tsv            3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
evidence.py         58f74b9ab3846a0edbba179e92f336e9103f9e3af16f85a0233f841353e94af1
result.txt          0938f4a6d023a0d154dd3a5a2da671400cb1a52b4cc35519890b0ca27062e878
```

产物：`_r298/cardA_free_body/result.txt`、`_r298/cardA_free_body/evidence.py`、本文件。未启动 gamemd.exe，未运行全段 capstone detail=True，未修改 invariants/FACT_INDEX/gate/四件套。
