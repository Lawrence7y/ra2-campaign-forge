#!/usr/bin/env python3
"""R402 Card A addendum: resolve argument roles, allocator and result consumers."""
import json
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BIN = "/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe"
OUT = "/home/t628/projects/ra2-campaign-forge/_r402/lead/cardA"
data = open(BIN, "rb").read()
pe = pefile.PE(data=data, fast_load=True)
md = Cs(CS_ARCH_X86, CS_MODE_32)


def off(va):
    for s in pe.sections:
        b = pe.OPTIONAL_HEADER.ImageBase + s.VirtualAddress
        if b <= va < b + s.SizeOfRawData:
            return s.PointerToRawData + va - b
    raise ValueError(hex(va))


def dis(lo, hi):
    return list(md.disasm(data[off(lo):off(lo) + hi - lo], lo))


def s(ins):
    return "%08x  %-20s %s %s" % (ins.address, ins.bytes.hex(),
                                  ins.mnemonic, ins.op_str)


D = {}
for name, lo, hi in [
    ("allocator_7c9430", 0x7C9430, 0x7C946E),
    ("allocator_sweep_7c946e", 0x7C946E, 0x7C94C0),
    ("free_7c93e8", 0x7C93E8, 0x7C9405),
    ("compute_408560", 0x408560, 0x408594),
    ("clear8_4085a0", 0x4085A0, 0x4085AE),
    ("site1", 0x401823, 0x401846),
    ("site2", 0x407C3B, 0x407C65),
    ("site3", 0x7208A0, 0x7208DD),
]:
    D[name] = [s(i) for i in dis(lo, hi)]

# HeapAlloc import address
pe.parse_data_directories(directories=[
    pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
iat = {}
for d in pe.DIRECTORY_ENTRY_IMPORT:
    for imp in d.imports:
        if imp.name and imp.name.decode() in ("HeapAlloc", "HeapFree"):
            iat[imp.name.decode()] = hex(pe.OPTIONAL_HEADER.ImageBase + imp.address)

result = {
    "purpose": "resolve 0x408610 argument roles, result allocation and consumers",
    "callee_signature": {
        "ecx": "IStream* pStream (vtable calls +0x28/+0x24/+0x18)",
        "edx": "output WAVEFORMATEX-info struct (ebx=edx, fields +0,+4,+8,+0xc,+0x10,+0x14,+0x18)",
        "stack_[esp+4]_after_call": "BYTE** ppOutWAVE: *ppOutWAVE=0 at 0x40862b; receives allocated WAVEFORMATEX",
        "return_eax": "allocated WAVEFORMATEX* from 0x7c9430, or 0 on failure",
    },
    "allocation_site": {
        "fallback_0x12": "004086cd 6a12 push 0x12; 004086cf e85c0d3c00 call 0x7c9430; 004086d4 8bf0 mov esi,eax",
        "fmt_ok": "004086ee 50 push eax; 004086ef e83c0d3c00 call 0x7c9430; 004086f8 8bf0 mov esi,eax",
        "wrapper": "0x7c9430 -> 0x7c9442 -> 0x7c946e -> 0x7cfb13 (CRT heap allocator)",
        "free": "004087d6 56 push esi; 004087d7 e80c0c3c00 call 0x7c93e8; 004087dc 83c404 add esp,4",
        "heapalloc_iat": iat,
    },
    "field_flow": {
        "fmt_zero_18_bytes": "004086db-004086e8: [edx+0..+0x10] zeroed (5 dwords+word=18 bytes, edx=esi=allocated)",
        "fmt_read": "00408721 mov dx,[esp+0x18]; 00408726 mov [esi+0x10],dx (bits per sample)",
        "data_chunk_consumption": "00408751 mov ax,[esi]; 00408782 mov cx,[esi+0xe]; 0040878e mov dx,[esi+2]; 00408795 mov eax,[esi+8]; 004087a1 mov ecx,[esi+4] -> written to [ebx+4/+0x10/+0xc/+0x14/+8] (ebx=caller edx)",
        "data_chunk_size": "0040879b-004087c3: [ebx+0x14] = channels*bits/8*sample_rate, sar 2 for formats 1/2",
    },
    "call_sites": {
        "0x401837": {
            "input_stream": "ecx=esi (this, stream object)",
            "input_wave_by_ref": "edx=lea [esp+0x14] <- 0x4085a0 zeroes 8 dwords/32 bytes at 0x401823",
            "output_ptr_slot": "push ecx where ecx=lea [esp+0x10] -> after push, *[esp+4]=*[esp+0x10] in callee",
            "return_use": "0x40183c test eax; only null-check; 0x401845 writes [ebp+0x1c] derived from input WAVE dwords; 0x40186a stores [ebp+0x18] = [esp+0x1c]; no read of [esp+0x10] result pointer",
        },
        "0x407c51": {
            "input_stream": "ecx=[esi+0x7c] (stream member)",
            "input_wave_by_ref": "edx=ebx=lea [esi+0x5c] (stable this+0x5c struct)",
            "output_ptr_slot": "push edi where edi=lea [esi+0x94] (stable this+0x94)",
            "return_use": "0x407c56 test eax; 0x407c5e mov edx,[edi]; 0x407c63 mov [esi+0x9c],edx -> returned WAVEFORMATEX* stored in caller object at +0x9c",
        },
        "0x7208b8": {
            "input_stream": "ecx=lea [esp+0x3c] (stack stream-ish object, built via 0x473c50/0x473d10)",
            "input_wave_by_ref": "edx=lea [esp+0x18] <- 0x4085a0 zeroes 32 bytes at 0x720897",
            "output_ptr_slot": "push ecx where ecx=lea [esp+0x10]",
            "return_use": "0x7208bd test eax; 0x7208c4 mov edx,[esp+0x10] (result ptr); 0x7208c8 lea ecx,[esp+0x18]; 0x7208ce call 0x408560 (computes [ecx+0x14]); 0x7208da push edx; 0x7208db push eax; 0x7208dc call 0x7c9380 (CRT free/delete) -> result buffer freed after deriving its encoded size",
        },
    },
    "verdict": {
        "H1": "SUPPORTED: 0x407c51 stores returned WAVEFORMATEX* into caller-stable object [esi+0x9c]; the 18-byte WAVEFORMATEX itself is heap-allocated inside 0x408610, not caller-stacked",
        "H2": "PARTIALLY: 0x401837/0x7208b8 use stack slots as input header and output ptr holder, but no immediate rep movs copy of the 18 bytes; 0x7208b8 consumes then frees the heap result",
        "H3": "not needed; evidence sufficient to distinguish",
        "answer": "Three callers share the same convention: pass IStream* in ecx, a WAVE chunk buffer by reference in edx, and a BYTE** output slot on stack; 0x408610 heap-allocates a WAVEFORMATEX and returns it. At 0x407b61 the result is retained in a stable audio object; at 0x7207f5 it is read/freed; at 0x4016f0 it is only null-checked. The 18-byte fmt result is a heap object, not a caller stack buffer and not copied with rep movs.",
    },
    "disassembly": D,
}

with open(OUT + "/analysis_addendum.json", "w") as f:
    json.dump(result, f, indent=2, ensure_ascii=False)

L = ["# R402 Card A · 结论与裁决", "",
     "## 0x408610 调用约定（由被调函数反汇编直接得出）", "",
     "- `ecx` = IStream*（调用 `[ecx+0x28]/+0x24/+0x18]`）",
     "- `edx` = 输出 WAVEFORMATEX 信息结构体（被调函数 `ebx=edx`，写 `[ebx+0/+4/+8/+0xc/+0x10/+0x14/+0x18]`）",
     "- `[esp+4]`（call 后）= `BYTE** ppWAVE`；`0040862b mov [eax],edi` 先清零",
     "- `eax` = 返回的 WAVEFORMATEX*（来自 `0x7c9430` CRT 分配器），失败返回 0", "",
     "## 18 字节落点（决定性证据）", "",
     "- `004086cd push 0x12; 004086cf call 0x7c9430; 004086d4 mov esi,eax`",
     "- `004086db-004086e8` 清 `[esi+0..+0x10]` 共 18 字节",
     "- `00408726 mov [esi+0x10],dx` 写 bits/sample",
     "- `00408751/0x408782/0x40878e/0x408795/0x4087a1` 读 `[esi]` WAVEFORMATEX 字段，计算后写入 `[ebx+...]`（ebx=caller edx）",
     "- `004087d6 push esi; 004087d7 call 0x7c93e8` 释放该堆缓冲", "",
     "## 三处调用点", ""]
for k, v in result["call_sites"].items():
    L += ["### %s" % k]
    for kk, vv in v.items():
        L.append("- %s: %s" % (kk, vv))
    L.append("")
L += ["## 裁决", "",
      "- H1（写入调用者稳定对象）：0x407b61 成立——`00407c5e mov edx,[edi]`、`00407c63 mov [esi+0x9c],edx` 将返回的 WAVEFORMATEX* 存入调用者对象 +0x9c。",
      "- H2（栈临时缓冲转存）：0x4016f0 与 0x7208b8 的输入 WAVE 头确为栈缓冲（`0x4085a0` 清零 32 字节），但没有立即 `rep movs` 复制 18 字节；0x7208b8 在 `0x7208ce call 0x408560` 后将结果 `0x7208dc call 0x7c9380` 释放。",
      "- H3：不需要，证据已足以区分。", "",
      "结论：三处入口共用同一约定——ecx=流对象、edx=WAVE 头缓冲引用、栈上传出指针槽；结果 WAVEFORMATEX 由 0x408610 在堆上分配并返回。0x407b61 保留到稳定对象，0x7208b8 读取后释放，0x4016f0 仅做空指针检查。18 字节结果不是调用者栈缓冲，也不是 rep movs 复制。", ""]
with open(OUT + "/VERDICT.md", "w") as f:
    f.write("\n".join(L))
print(json.dumps(result["verdict"], indent=2, ensure_ascii=False))
print("WROTE analysis_addendum.json VERDICT.md")
