# R402 Card A · 结论与裁决

## 0x408610 调用约定（由被调函数反汇编直接得出）

- `ecx` = IStream*（调用 `[ecx+0x28]/+0x24/+0x18]`）
- `edx` = 输出 WAVEFORMATEX 信息结构体（被调函数 `ebx=edx`，写 `[ebx+0/+4/+8/+0xc/+0x10/+0x14/+0x18]`）
- `[esp+4]`（call 后）= `BYTE** ppWAVE`；`0040862b mov [eax],edi` 先清零
- `eax` = 返回的 WAVEFORMATEX*（来自 `0x7c9430` CRT 分配器），失败返回 0

## 18 字节落点（决定性证据）

- `004086cd push 0x12; 004086cf call 0x7c9430; 004086d4 mov esi,eax`
- `004086db-004086e8` 清 `[esi+0..+0x10]` 共 18 字节
- `00408726 mov [esi+0x10],dx` 写 bits/sample
- `00408751/0x408782/0x40878e/0x408795/0x4087a1` 读 `[esi]` WAVEFORMATEX 字段，计算后写入 `[ebx+...]`（ebx=caller edx）
- `004087d6 push esi; 004087d7 call 0x7c93e8` 释放该堆缓冲

## 三处调用点

### 0x401837
- input_stream: ecx=esi (this, stream object)
- input_wave_by_ref: edx=lea [esp+0x14] <- 0x4085a0 zeroes 8 dwords/32 bytes at 0x401823
- output_ptr_slot: push ecx where ecx=lea [esp+0x10] -> after push, *[esp+4]=*[esp+0x10] in callee
- return_use: 0x40183c test eax; only null-check; 0x401845 writes [ebp+0x1c] derived from input WAVE dwords; 0x40186a stores [ebp+0x18] = [esp+0x1c]; no read of [esp+0x10] result pointer

### 0x407c51
- input_stream: ecx=[esi+0x7c] (stream member)
- input_wave_by_ref: edx=ebx=lea [esi+0x5c] (stable this+0x5c struct)
- output_ptr_slot: push edi where edi=lea [esi+0x94] (stable this+0x94)
- return_use: 0x407c56 test eax; 0x407c5e mov edx,[edi]; 0x407c63 mov [esi+0x9c],edx -> returned WAVEFORMATEX* stored in caller object at +0x9c

### 0x7208b8
- input_stream: ecx=lea [esp+0x3c] (stack stream-ish object, built via 0x473c50/0x473d10)
- input_wave_by_ref: edx=lea [esp+0x18] <- 0x4085a0 zeroes 32 bytes at 0x720897
- output_ptr_slot: push ecx where ecx=lea [esp+0x10]
- return_use: 0x7208bd test eax; 0x7208c4 mov edx,[esp+0x10] (result ptr); 0x7208c8 lea ecx,[esp+0x18]; 0x7208ce call 0x408560 (computes [ecx+0x14]); 0x7208da push edx; 0x7208db push eax; 0x7208dc call 0x7c9380 (CRT free/delete) -> result buffer freed after deriving its encoded size

## 裁决

- H1（写入调用者稳定对象）：0x407b61 成立——`00407c5e mov edx,[edi]`、`00407c63 mov [esi+0x9c],edx` 将返回的 WAVEFORMATEX* 存入调用者对象 +0x9c。
- H2（栈临时缓冲转存）：0x4016f0 与 0x7208b8 的输入 WAVE 头确为栈缓冲（`0x4085a0` 清零 32 字节），但没有立即 `rep movs` 复制 18 字节；0x7208b8 在 `0x7208ce call 0x408560` 后将结果 `0x7208dc call 0x7c9380` 释放。
- H3：不需要，证据已足以区分。

结论：三处入口共用同一约定——ecx=流对象、edx=WAVE 头缓冲引用、栈上传出指针槽；结果 WAVEFORMATEX 由 0x408610 在堆上分配并返回。0x407b61 保留到稳定对象，0x7208b8 读取后释放，0x4016f0 仅做空指针检查。18 字节结果不是调用者栈缓冲，也不是 rep movs 复制。
