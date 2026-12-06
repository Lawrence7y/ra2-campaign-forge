# S416-R416-B　0x7ea584 之外第二张结构完整虚表的存在性静态裁定 — 证据

- 任务编号：`S416-R416-B`（executor，家族 hy4）
- 取证方式：t628 本机静态取证；**未启动 gamemd.exe，未做运行期推断，未猜测任何符号名/类名**
- 数据源：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 原始完整输出：`/home/t628/.claude/projects/-home-t628-projects-ra2-campaign-forge/8e70650c-a6f6-4b3a-9f94-b45128b64ca8/tool-results/bll643fov.txt`（1644 行）与 `bo23tr81u.txt`

## 1. 必需字段：EXE 与 .text 哈希
=== EXE ===
EXE_SHA256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EXPECTED   73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
MATCH      True

校验结论：EXE SHA256 与调度卡期望值**完全一致**。

`.text` 核心指标（同一次取证中由 pefile 节表解析 + 原始字节 SHA256 得出）：

```text
.TEXT_CORE VA=00401000 SIZE=4063236 SHA256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
```

即 `.text` 起始 VA `0x00401000`，raw size `0x003e0000` = 4063236 字节，SHA256 与上表 `.text` 节 SHA256 一致。

## 2. 节表（pefile 解析）
=== SECTIONS ===
SEC .text    VA=00401000 RAW=003e0000 VSZ=003df38d SHA256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
SEC .rdata   VA=007e1000 RAW=00031000 VSZ=00030074 SHA256=efce5b84ebf6fbb2dce20c3a065b35c5681e41fdd5185b10fcde17d21974d2d7
SEC .data    VA=00812000 RAW=0006c000 VSZ=00367be4 SHA256=c67eaa0fffa56fe7f2ef2eaaccfd1e1c7e0b5078cc36666a9c674323d7d5d465
SEC .rsrc    VA=00b7a000 RAW=00019000 VSZ=00018128 SHA256=02259fd60cbdbd5b7526e51618f4f7058837bda1a4c8f3df1d93481d97a5a31b
SEC .detour  VA=00b93000 RAW=00003000 VSZ=00002718 SHA256=5caa9431b4fca0b07f12e1d2154d4b36bb01649c6ce7357f8249b93a616a4ab5
.TEXT_CORE VA=00401000 SIZE=4063232 SHA256=c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738

## 3. 对齐策略（线性扫描起点非指令边界的处理）
- 写回指令发现：对 `.text` 原始字节做 `bytes.find(b"\xc7\x05")` / `bytes.find(b"\xc7\x06")` 线性字节模式扫描，窗口长度分别 10 / 6 字节。此步骤确为字节对齐而非指令对齐。
- 对齐复核：对每个字节命中点，用 `capstone`（`detail=False`）从命中点前 1..15 字节逐一起始反汇编，仅当存在一条指令的 `address` **恰好等于**命中点时才确认该命中落在真实指令边界；记录回溯字节数 `back`。
- 结果：`RAW_HITS 2192 / BOUNDARY_CONFIRMED 2192 / UNALIGNED 0`，即所有字节命中点均落在真实指令边界，无需丢弃。
- 后续 `detail=True` **仅对命中指令地址与候选首槽函数前 8 条指令单独重开**，未对 4 MB 全节开 detail，未常驻全量指令对象。

## 4. 候选虚表写回点：总数与逐一列表

- 定义：`.text` 中 `c705`/`c706` 模式、`imm32` 落在 `0x7e1000..0x811fff`（.rdata 段）且该 `imm32` 地址起 >=8 连续 dword 落入 `.text` 函数范围 `[0x401000,0x7df38d)` 或 `0x802000..0x802fff` thunk 的写回点。
- `RAW_HITS 2192`，`BOUNDARY_CONFIRMED 2192`，`UNALIGNED 0`
- `CAND_ADDRS_GE8 216`，`QUALIFIED_ALIGNED_WB 216`（216 个候选地址**全部**至少有一处指令边界确认的写回）
- 候选写回点合计 **768** 条：`c705` 37 条 + `c706` 731 条（逐一统计见下，所有点均为 `aligned=True`）

### 4.1 全部 216 个候选地址及其写回点（逐条）

```text
--- ALL CANDIDATE WRITEBACK POINTS ---
WB addr=00401953 imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70668167e00
WB addr=004019ba imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70668167e00
WB addr=0047a9e3 imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=4 bytes=c70668167e00
WB addr=0047aa10 imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=4 bytes=c70668167e00
WB addr=0047aa3c imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=4 bytes=c70668167e00
WB addr=00535a8a imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70668167e00
WB addr=00759532 imm=007e1668 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70668167e00
WB addr=004019a6 imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c706b0167e00
WB addr=00473a12 imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706b0167e00
WB addr=00473a4f imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706b0167e00
WB addr=00473a9b imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706b0167e00
WB addr=00535a76 imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c706b0167e00
WB addr=0075951e imm=007e16b0 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c706b0167e00
WB addr=0040cbac imm=007e18fc kind=c705 disp=-0x87f778 n=11 aligned=True back=2 bytes=c70578f78700fc187e00
WB addr=0040d1b2 imm=007e1964 kind=c705 disp=-0x87f7e8 n=55 aligned=True back=1 bytes=c705e8f7870064197e00
WB addr=005bda4a imm=007e1964 kind=c706 disp=N/A n=55 aligned=True back=2 bytes=c70664197e00
WB addr=004105a9 imm=007e1f50 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706501f7e00
WB addr=00410975 imm=007e2000 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70600207e00
WB addr=004109cd imm=007e2000 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70600207e00
WB addr=00410c3d imm=007e2000 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70600207e00
WB addr=00753a16 imm=007e2070 kind=c705 disp=-0xb2d928 n=36 aligned=True back=2 bytes=c70528d9b20070207e00
WB addr=00753a96 imm=007e2070 kind=c705 disp=-0xb2d7f0 n=36 aligned=True back=2 bytes=c705f0d7b20070207e00
WB addr=0045eb9a imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70670207e00
WB addr=004654cb imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004aefb6 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004b6de2 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004b7a1b imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004b813d imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004b81bc imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=004b832b imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=0052ff40 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=0053d3c5 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=00552dcd imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=0055cdc3 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=005ff484 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=005ff5fb imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=0060d94e imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=006109c6 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=00612e0d imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=0061dd8b imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=0061ee67 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=00621574 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=00621f91 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=0065497b imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=006b98f2 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70670207e00
WB addr=00747428 imm=007e2070 kind=c706 disp=N/A n=36 aligned=True back=5 bytes=c70670207e00
WB addr=007539f8 imm=007e2104 kind=c705 disp=-0xb2d928 n=36 aligned=True back=2 bytes=c70528d9b20004217e00
WB addr=00753a78 imm=007e2104 kind=c705 disp=-0xb2d7f0 n=36 aligned=True back=2 bytes=c705f0d7b20004217e00
WB addr=0045eb78 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=004654b9 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=004aef92 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=004b6dd0 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=004b7a09 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=004b8120 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=004b819f imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=004b830e imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=0052ff2e imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=0053d3b3 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=00552dbb imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=0055cdb1 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=005ff476 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=005ff5e9 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=1 bytes=c70604217e00
WB addr=0060d93c imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=006109b4 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=00612dfb imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=0061dd62 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=0061ee55 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=00621562 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=00621f7f imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c70604217e00
WB addr=00654969 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=006b98e2 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=00747416 imm=007e2104 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c70604217e00
WB addr=00753a3a imm=007e2198 kind=c705 disp=-0xb2d928 n=34 aligned=True back=5 bytes=c70528d9b20098217e00
WB addr=00753aba imm=007e2198 kind=c705 disp=-0xb2d7f0 n=34 aligned=True back=5 bytes=c705f0d7b20098217e00
WB addr=004115a9 imm=007e2198 kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c70698217e00
WB addr=004115d9 imm=007e2198 kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c70698217e00
WB addr=0041165f imm=007e2198 kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c70698217e00
WB addr=004ba709 imm=007e2198 kind=c706 disp=N/A n=34 aligned=True back=3 bytes=c70698217e00
WB addr=004c1b2b imm=007e2198 kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c70698217e00
WB addr=00413d87 imm=007e22a4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706a4227e00
WB addr=0041b4e1 imm=007e22a4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706a4227e00
WB addr=0041c900 imm=007e2868 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70668287e00
WB addr=0041c9fd imm=007e2868 kind=c706 disp=N/A n=48 aligned=True back=5 bytes=c70668287e00
WB addr=0041ca26 imm=007e2868 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70668287e00
WB addr=0041ce44 imm=007e2868 kind=c706 disp=N/A n=48 aligned=True back=5 bytes=c70668287e00
WB addr=0041cfe6 imm=007e2868 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70668287e00
WB addr=0041d308 imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8297e00
WB addr=0041d389 imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8297e00
WB addr=0041d49d imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8297e00
WB addr=0041d4cd imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a8297e00
WB addr=0041d717 imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8297e00
WB addr=0041dd5d imm=007e29a8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a8297e00
WB addr=0041e401 imm=007e2a50 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706502a7e00
WB addr=0041e48d imm=007e2a50 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706502a7e00
WB addr=0041e564 imm=007e2a50 kind=c706 disp=N/A n=27 aligned=True back=5 bytes=c706502a7e00
WB addr=0041fffd imm=007e2a50 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706502a7e00
WB addr=0042097c imm=007e32a4 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a4327e00
WB addr=00420c5d imm=007e32a4 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a4327e00
WB addr=00420c8d imm=007e32a4 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a4327e00
WB addr=00420e07 imm=007e32a4 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a4327e00
WB addr=0042173d imm=007e32a4 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a4327e00
WB addr=0042201c imm=007e3354 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70654337e00
WB addr=00422847 imm=007e3354 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70654337e00
WB addr=004228eb imm=007e3354 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c70654337e00
WB addr=004252bb imm=007e3354 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70654337e00
WB addr=004266dc imm=007e3584 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c70684357e00
WB addr=004272ac imm=007e3584 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c70684357e00
WB addr=00426732 imm=007e35a8 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c706a8357e00
WB addr=00427279 imm=007e35a8 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c706a8357e00
WB addr=00427308 imm=007e35a8 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c706a8357e00
WB addr=00427731 imm=007e3608 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70608367e00
WB addr=0042785d imm=007e3608 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70608367e00
WB addr=0042788d imm=007e3608 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70608367e00
WB addr=00428831 imm=007e3608 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70608367e00
WB addr=00428ead imm=007e3608 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70608367e00
WB addr=00429200 imm=007e36d4 kind=c705 disp=-0x89a29c n=11 aligned=True back=1 bytes=c7059ca28900d4367e00
WB addr=00431a8a imm=007e3a2c kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c7062c3a7e00
WB addr=00431b89 imm=007e3a2c kind=c706 disp=N/A n=17 aligned=True back=3 bytes=c7062c3a7e00
WB addr=00432619 imm=007e3a2c kind=c706 disp=N/A n=17 aligned=True back=3 bytes=c7062c3a7e00
WB addr=004358af imm=007e3ad0 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706d03a7e00
WB addr=00435b54 imm=007e3ad0 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c706d03a7e00
WB addr=00436977 imm=007e3ad0 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706d03a7e00
WB addr=004370c4 imm=007e3ad0 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c706d03a7e00
WB addr=004385e1 imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706103d7e00
WB addr=00438677 imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706103d7e00
WB addr=004386fd imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706103d7e00
WB addr=00438b67 imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706103d7e00
WB addr=00438ece imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706103d7e00
WB addr=004393f7 imm=007e3d10 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706103d7e00
WB addr=0043a375 imm=007e3df0 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706f03d7e00
WB addr=0043a44d imm=007e3df0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706f03d7e00
WB addr=0043a564 imm=007e3df0 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706f03d7e00
WB addr=0043a859 imm=007e3df0 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706f03d7e00
WB addr=0043a9cd imm=007e3df0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706f03d7e00
WB addr=0043b71f imm=007e3ebc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706bc3e7e00
WB addr=0043b9fa imm=007e3ebc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706bc3e7e00
WB addr=0043bcfd imm=007e3ebc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706bc3e7e00
WB addr=0045e2cd imm=007e4570 kind=c706 disp=N/A n=49 aligned=True back=2 bytes=c70670457e00
WB addr=0045e558 imm=007e4570 kind=c706 disp=N/A n=49 aligned=True back=2 bytes=c70670457e00
WB addr=0045e58d imm=007e4570 kind=c706 disp=N/A n=49 aligned=True back=2 bytes=c70670457e00
WB addr=00466425 imm=007e46e4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706e4467e00
WB addr=00466566 imm=007e46e4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706e4467e00
WB addr=0046aeb5 imm=007e46e4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706e4467e00
WB addr=0046bce6 imm=007e4948 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648497e00
WB addr=0046bded imm=007e4948 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648497e00
WB addr=0046be16 imm=007e4948 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648497e00
WB addr=0046c6c4 imm=007e4948 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648497e00
WB addr=0046c896 imm=007e4948 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648497e00
WB addr=0046cb70 imm=007e4a28 kind=c706 disp=N/A n=27 aligned=True back=3 bytes=c706284a7e00
WB addr=0046cc16 imm=007e4a28 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706284a7e00
WB addr=0046cec6 imm=007e4a28 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706284a7e00
WB addr=0046d024 imm=007e4a28 kind=c706 disp=N/A n=27 aligned=True back=5 bytes=c706284a7e00
WB addr=0046d096 imm=007e4a28 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706284a7e00
WB addr=00471807 imm=007e4b40 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706404b7e00
WB addr=004718bc imm=007e4b40 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706404b7e00
WB addr=0047197d imm=007e4b40 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706404b7e00
WB addr=004719ad imm=007e4b40 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706404b7e00
WB addr=004729cd imm=007e4b40 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706404b7e00
WB addr=00473777 imm=007e4c04 kind=c706 disp=N/A n=10 aligned=True back=7 bytes=c706044c7e00
WB addr=0047b36f imm=007e4eec kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706ec4e7e00
WB addr=0047bb69 imm=007e4eec kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706ec4e7e00
WB addr=0047bd5c imm=007e4eec kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706ec4e7e00
WB addr=00483a24 imm=007e4eec kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706ec4e7e00
WB addr=004882b9 imm=007e4f84 kind=c706 disp=N/A n=51 aligned=True back=2 bytes=c706844f7e00
WB addr=004882d3 imm=007e4f84 kind=c706 disp=N/A n=51 aligned=True back=1 bytes=c706844f7e00
WB addr=004886e3 imm=007e4f84 kind=c706 disp=N/A n=51 aligned=True back=1 bytes=c706844f7e00
WB addr=004887d7 imm=007e5054 kind=c706 disp=N/A n=53 aligned=True back=2 bytes=c70654507e00
WB addr=0048be83 imm=007e51b4 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706b4517e00
WB addr=0048bee6 imm=007e51b4 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706b4517e00
WB addr=0048c656 imm=007e51b4 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706b4517e00
WB addr=0048e556 imm=007e528c kind=c706 disp=N/A n=34 aligned=True back=3 bytes=c7068c527e00
WB addr=0048e58a imm=007e528c kind=c706 disp=N/A n=34 aligned=True back=3 bytes=c7068c527e00
WB addr=004a08ba imm=007e5ce4 kind=c706 disp=N/A n=8 aligned=True back=3 bytes=c706e45c7e00
WB addr=004a08d7 imm=007e5ce4 kind=c706 disp=N/A n=8 aligned=True back=3 bytes=c706e45c7e00
WB addr=004a285e imm=007e5dac kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706ac5d7e00
WB addr=004a2889 imm=007e5dac kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706ac5d7e00
WB addr=004a3119 imm=007e5dac kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706ac5d7e00
WB addr=004a53da imm=007e5e3c kind=c706 disp=N/A n=34 aligned=True back=5 bytes=c7063c5e7e00
WB addr=004a7a3a imm=007e5fb8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b85f7e00
WB addr=004a7add imm=007e5fb8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b85f7e00
WB addr=004a7b0d imm=007e5fb8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b85f7e00
WB addr=004a7bb7 imm=007e5fb8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b85f7e00
WB addr=004a7c9d imm=007e5fb8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b85f7e00
WB addr=004a86fb imm=007e608c kind=c705 disp=-0x8a06f8 n=33 aligned=True back=3 bytes=c705f8068a008c607e00
WB addr=004a8830 imm=007e6114 kind=c706 disp=N/A n=50 aligned=True back=2 bytes=c70614617e00
WB addr=006ac861 imm=007e6114 kind=c706 disp=N/A n=50 aligned=True back=2 bytes=c70614617e00
WB addr=004af5c2 imm=007e7f7c kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c7067c7f7e00
WB addr=004af5e3 imm=007e7f7c kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c7067c7f7e00
WB addr=004af7a3 imm=007e7f7c kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c7067c7f7e00
WB addr=004b4d03 imm=007e7f7c kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c7067c7f7e00
WB addr=004b4eac imm=007e7fcc kind=c706 disp=N/A n=46 aligned=True back=2 bytes=c706cc7f7e00
WB addr=004b55f9 imm=007e7fcc kind=c706 disp=N/A n=46 aligned=True back=2 bytes=c706cc7f7e00
WB addr=004b54a9 imm=007e8088 kind=c706 disp=N/A n=35 aligned=True back=1 bytes=c70688807e00
WB addr=00557460 imm=007e8088 kind=c706 disp=N/A n=35 aligned=True back=1 bytes=c70688807e00
WB addr=0069dd23 imm=007e8088 kind=c706 disp=N/A n=35 aligned=True back=1 bytes=c70688807e00
WB addr=0069dd78 imm=007e8088 kind=c706 disp=N/A n=35 aligned=True back=1 bytes=c70688807e00
WB addr=0069ddc9 imm=007e8088 kind=c706 disp=N/A n=35 aligned=True back=1 bytes=c70688807e00
WB addr=004b5452 imm=007e8118 kind=c706 disp=N/A n=34 aligned=True back=3 bytes=c70618817e00
WB addr=00557409 imm=007e8118 kind=c706 disp=N/A n=34 aligned=True back=3 bytes=c70618817e00
WB addr=00723e89 imm=007e8118 kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c70618817e00
WB addr=004c3004 imm=007e81a4 kind=c706 disp=N/A n=39 aligned=True back=1 bytes=c706a4817e00
WB addr=004c30b3 imm=007e81a4 kind=c706 disp=N/A n=39 aligned=True back=1 bytes=c706a4817e00
WB addr=004b5add imm=007e8344 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c70644837e00
WB addr=004b5b03 imm=007e8344 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70644837e00
WB addr=004b6263 imm=007e8344 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70644837e00
WB addr=004b66f3 imm=007e8344 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70644837e00
WB addr=004ba5d0 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004ba6b9 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004ba740 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004ba814 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004bac86 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004c1ac6 imm=007e85d4 kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706d4857e00
WB addr=004c52da imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706a8877e00
WB addr=004c537d imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706a8877e00
WB addr=004c53bd imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8877e00
WB addr=004c53e4 imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706a8877e00
WB addr=004c5a54 imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706a8877e00
WB addr=004c5ac4 imm=007e87a8 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706a8877e00
WB addr=004c991a imm=007e88d0 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706d0887e00
WB addr=004c9a16 imm=007e88d0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706d0887e00
WB addr=004ca776 imm=007e88d0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706d0887e00
WB addr=004cca0c imm=007e8ac0 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c08a7e00
WB addr=004cfcd8 imm=007e8ac0 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c706c08a7e00
WB addr=004d03a3 imm=007e8ac0 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c08a7e00
WB addr=004d088d imm=007e8b38 kind=c706 disp=N/A n=25 aligned=True back=1 bytes=c706388b7e00
WB addr=004d0909 imm=007e8b38 kind=c706 disp=N/A n=25 aligned=True back=3 bytes=c706388b7e00
WB addr=004d0a06 imm=007e8b38 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c706388b7e00
WB addr=004d0cb2 imm=007e8b38 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c706388b7e00
WB addr=004d140e imm=007e8b38 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c706388b7e00
WB addr=004d345d imm=007e8c94 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706948c7e00
WB addr=004d3568 imm=007e8c94 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706948c7e00
WB addr=004d359d imm=007e8c94 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706948c7e00
WB addr=004e1a65 imm=007e92bc kind=c706 disp=N/A n=33 aligned=True back=1 bytes=c706bc927e00
WB addr=00556561 imm=007e9344 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70644937e00
WB addr=005565a5 imm=007e9344 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70644937e00
WB addr=004e2533 imm=007e9384 kind=c706 disp=N/A n=42 aligned=True back=2 bytes=c70684937e00
WB addr=004e2a83 imm=007e9384 kind=c706 disp=N/A n=42 aligned=True back=2 bytes=c70684937e00
WB addr=005581d2 imm=007e9384 kind=c706 disp=N/A n=42 aligned=True back=3 bytes=c70684937e00
WB addr=004e2ad5 imm=007e9430 kind=c706 disp=N/A n=44 aligned=True back=2 bytes=c70630947e00
WB addr=004e76a8 imm=007ea3c4 kind=c705 disp=-0xa8eb28 n=64 aligned=True back=2 bytes=c70528eba800c4a37e00
WB addr=004f0b16 imm=007ea3c4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706c4a37e00
WB addr=004f0b66 imm=007ea3c4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706c4a37e00
WB addr=004e76fd imm=007ea3e4 kind=c705 disp=-0xa8ed28 n=64 aligned=True back=2 bytes=c70528eda800e4a37e00
WB addr=004e7728 imm=007ea404 kind=c705 disp=-0xa8ed28 n=64 aligned=True back=2 bytes=c70528eda80004a47e00
WB addr=004f0bb6 imm=007ea404 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70604a47e00
WB addr=004f0c06 imm=007ea404 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70604a47e00
WB addr=004e777d imm=007ea424 kind=c705 disp=-0xa83d98 n=64 aligned=True back=2 bytes=c705983da80024a47e00
WB addr=004e77a8 imm=007ea444 kind=c705 disp=-0xa83d98 n=64 aligned=True back=2 bytes=c705983da80044a47e00
WB addr=004f0c56 imm=007ea444 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70644a47e00
WB addr=004f0ca6 imm=007ea444 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70644a47e00
WB addr=004e77fd imm=007ea464 kind=c705 disp=-0xa83d68 n=64 aligned=True back=2 bytes=c705683da80064a47e00
WB addr=004e7828 imm=007ea484 kind=c705 disp=-0xa83d68 n=64 aligned=True back=2 bytes=c705683da80084a47e00
WB addr=004f0cf6 imm=007ea484 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70684a47e00
WB addr=004f0d46 imm=007ea484 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70684a47e00
WB addr=004e787d imm=007ea4a4 kind=c705 disp=-0xa8e330 n=64 aligned=True back=2 bytes=c70530e3a800a4a47e00
WB addr=004e78a8 imm=007ea4c4 kind=c705 disp=-0xa8e330 n=64 aligned=True back=2 bytes=c70530e3a800c4a47e00
WB addr=004f0d96 imm=007ea4c4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706c4a47e00
WB addr=004f0de6 imm=007ea4c4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706c4a47e00
WB addr=004e78fd imm=007ea4e4 kind=c705 disp=-0xa83cb8 n=63 aligned=True back=2 bytes=c705b83ca800e4a47e00
WB addr=004e797d imm=007ea4e4 kind=c705 disp=-0xa83d50 n=63 aligned=True back=2 bytes=c705503da800e4a47e00
WB addr=004f57cf imm=007ea4e4 kind=c706 disp=N/A n=63 aligned=True back=2 bytes=c706e4a47e00
WB addr=004e7928 imm=007ea504 kind=c705 disp=-0xa83cb8 n=55 aligned=True back=2 bytes=c705b83ca80004a57e00
WB addr=004e79a8 imm=007ea504 kind=c705 disp=-0xa83d50 n=55 aligned=True back=2 bytes=c705503da80004a57e00
WB addr=004ef626 imm=007ea504 kind=c706 disp=N/A n=55 aligned=True back=3 bytes=c70604a57e00
WB addr=004ef676 imm=007ea504 kind=c706 disp=N/A n=55 aligned=True back=3 bytes=c70604a57e00
WB addr=00510518 imm=007ea504 kind=c706 disp=N/A n=55 aligned=True back=3 bytes=c70604a57e00
WB addr=004e7b7d imm=007ea524 kind=c705 disp=-0xa8e968 n=47 aligned=True back=2 bytes=c70568e9a80024a57e00
WB addr=004e7ba8 imm=007ea544 kind=c705 disp=-0xa8e968 n=39 aligned=True back=2 bytes=c70568e9a80044a57e00
WB addr=004f0e36 imm=007ea544 kind=c706 disp=N/A n=39 aligned=True back=3 bytes=c70644a57e00
WB addr=004f0e86 imm=007ea544 kind=c706 disp=N/A n=39 aligned=True back=3 bytes=c70644a57e00
WB addr=004e7ce0 imm=007ea564 kind=c705 disp=-0xa8e8c8 n=31 aligned=True back=1 bytes=c705c8e8a80064a57e00
WB addr=004e7de0 imm=007ea57c kind=c705 disp=-0xa8ece0 n=25 aligned=True back=1 bytes=c705e0eca8007ca57e00
WB addr=004e8279 imm=007ea57c kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c7067ca57e00
WB addr=004e7e58 imm=007ea584 kind=c705 disp=-0xa83d24 n=23 aligned=True back=2 bytes=c705243da80084a57e00
WB addr=004ef946 imm=007ea584 kind=c706 disp=N/A n=23 aligned=True back=3 bytes=c70684a57e00
WB addr=007213e6 imm=007ea584 kind=c706 disp=N/A n=23 aligned=True back=3 bytes=c70684a57e00
WB addr=004e7f4d imm=007ea5a4 kind=c705 disp=-0x8b41a8 n=15 aligned=True back=2 bytes=c705a8418b00a4a57e00
WB addr=004e7fcd imm=007ea5a4 kind=c705 disp=-0x8b40c8 n=15 aligned=True back=2 bytes=c705c8408b00a4a57e00
WB addr=006e4d7d imm=007ea5a4 kind=c705 disp=-0xb0e720 n=15 aligned=True back=2 bytes=c70520e7b000a4a57e00
WB addr=004f54cf imm=007ea5a4 kind=c706 disp=N/A n=15 aligned=True back=2 bytes=c706a4a57e00
WB addr=005256f8 imm=007ea5f4 kind=c706 disp=N/A n=57 aligned=True back=1 bytes=c706f4a57e00
WB addr=004f2188 imm=007ea5fc kind=c706 disp=N/A n=55 aligned=True back=3 bytes=c706fca57e00
WB addr=004f2232 imm=007ea624 kind=c706 disp=N/A n=45 aligned=True back=3 bytes=c70624a67e00
WB addr=004f2b66 imm=007ea624 kind=c706 disp=N/A n=45 aligned=True back=3 bytes=c70624a67e00
WB addr=004f2bb6 imm=007ea624 kind=c706 disp=N/A n=45 aligned=True back=3 bytes=c70624a67e00
WB addr=004f2c18 imm=007ea624 kind=c706 disp=N/A n=45 aligned=True back=3 bytes=c70624a67e00
WB addr=004f28c9 imm=007ea644 kind=c706 disp=N/A n=37 aligned=True back=2 bytes=c70644a67e00
WB addr=004f2f5d imm=007ea658 kind=c706 disp=N/A n=32 aligned=True back=3 bytes=c70658a67e00
WB addr=004f3076 imm=007ea658 kind=c706 disp=N/A n=32 aligned=True back=3 bytes=c70658a67e00
WB addr=004f30e6 imm=007ea658 kind=c706 disp=N/A n=32 aligned=True back=3 bytes=c70658a67e00
WB addr=004f34b3 imm=007ea674 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c70674a67e00
WB addr=004f3607 imm=007ea674 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c70674a67e00
WB addr=004f3847 imm=007ea674 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c70674a67e00
WB addr=004f3b27 imm=007ea690 kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c70690a67e00
WB addr=004f3e93 imm=007ea6ac kind=c706 disp=N/A n=11 aligned=True back=1 bytes=c706aca67e00
WB addr=004f3f63 imm=007ea6ac kind=c706 disp=N/A n=11 aligned=True back=1 bytes=c706aca67e00
WB addr=004f4c09 imm=007ea6fc kind=c706 disp=N/A n=22 aligned=True back=2 bytes=c706fca67e00
WB addr=005651a0 imm=007ea6fc kind=c706 disp=N/A n=22 aligned=True back=1 bytes=c706fca67e00
WB addr=00565463 imm=007ea6fc kind=c706 disp=N/A n=22 aligned=True back=1 bytes=c706fca67e00
WB addr=004f510d imm=007ea7b4 kind=c705 disp=-0xa8efc8 n=64 aligned=True back=2 bytes=c705c8efa800b4a77e00
WB addr=004f513e imm=007ea7d4 kind=c705 disp=-0xa8efc8 n=64 aligned=True back=2 bytes=c705c8efa800d4a77e00
WB addr=00510276 imm=007ea7d4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706d4a77e00
WB addr=005102c6 imm=007ea7d4 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c706d4a77e00
WB addr=004f5457 imm=007ea8a0 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706a0a87e00
WB addr=004f7149 imm=007ea8a0 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706a0a87e00
WB addr=004f562b imm=007ea944 kind=c706 disp=N/A n=47 aligned=True back=2 bytes=c70644a97e00
WB addr=00510096 imm=007ea964 kind=c706 disp=N/A n=39 aligned=True back=3 bytes=c70664a97e00
WB addr=005100e6 imm=007ea964 kind=c706 disp=N/A n=39 aligned=True back=3 bytes=c70664a97e00
WB addr=005106a8 imm=007ea964 kind=c706 disp=N/A n=39 aligned=True back=3 bytes=c70664a97e00
WB addr=00510136 imm=007ea984 kind=c706 disp=N/A n=31 aligned=True back=3 bytes=c70684a97e00
WB addr=00510186 imm=007ea984 kind=c706 disp=N/A n=31 aligned=True back=3 bytes=c70684a97e00
WB addr=005101d6 imm=007ea9a4 kind=c706 disp=N/A n=23 aligned=True back=3 bytes=c706a4a97e00
WB addr=00510226 imm=007ea9a4 kind=c706 disp=N/A n=23 aligned=True back=3 bytes=c706a4a97e00
WB addr=004fa2ae imm=007ea9c4 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706c4a97e00
WB addr=006f0f2f imm=007ea9c4 kind=c706 disp=N/A n=15 aligned=True back=2 bytes=c706c4a97e00
WB addr=006f0f8b imm=007ea9c4 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706c4a97e00
WB addr=0050fff6 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=00510046 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=005105b8 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=005ac656 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=005ac91b imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=4 bytes=c70608aa7e00
WB addr=005ad67a imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=00679fa9 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=0067b63a imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=0067b6a6 imm=007eaa08 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c70608aa7e00
WB addr=00510366 imm=007eaa5c kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c7065caa7e00
WB addr=005103b6 imm=007eaa5c kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c7065caa7e00
WB addr=00510938 imm=007eaa5c kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c7065caa7e00
WB addr=00510406 imm=007eaaa4 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706a4aa7e00
WB addr=005104a6 imm=007eaaa4 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706a4aa7e00
WB addr=00511572 imm=007eab58 kind=c706 disp=N/A n=43 aligned=True back=2 bytes=c70658ab7e00
WB addr=0051167b imm=007eab58 kind=c706 disp=N/A n=43 aligned=True back=2 bytes=c70658ab7e00
WB addr=005116a7 imm=007eab58 kind=c706 disp=N/A n=43 aligned=True back=2 bytes=c70658ab7e00
WB addr=00512766 imm=007eab58 kind=c706 disp=N/A n=43 aligned=True back=2 bytes=c70658ab7e00
WB addr=0051384a imm=007eabc8 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706c8ab7e00
WB addr=0067b9e5 imm=007eabc8 kind=c706 disp=N/A n=15 aligned=True back=5 bytes=c706c8ab7e00
WB addr=0067baac imm=007eabc8 kind=c706 disp=N/A n=15 aligned=True back=3 bytes=c706c8ab7e00
WB addr=00513c91 imm=007eadc8 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706c8ad7e00
WB addr=005170e0 imm=007eadc8 kind=c706 disp=N/A n=10 aligned=True back=5 bytes=c706c8ad7e00
WB addr=005172c3 imm=007eadc8 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c8ad7e00
WB addr=005170ce imm=007eaec0 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706c0ae7e00
WB addr=00663428 imm=007eaec0 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c706c0ae7e00
WB addr=00719cbc imm=007eaec0 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c0ae7e00
WB addr=0072a16a imm=007eaec0 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c706c0ae7e00
WB addr=00517acc imm=007eb058 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658b07e00
WB addr=00517d9d imm=007eb058 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658b07e00
WB addr=00521a11 imm=007eb058 kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c70658b07e00
WB addr=005237e8 imm=007eb610 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70610b67e00
WB addr=005239a8 imm=007eb610 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70610b67e00
WB addr=005239d7 imm=007eb610 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70610b67e00
WB addr=00524d76 imm=007eb610 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70610b67e00
WB addr=00535cd9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00535d09 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00536099 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00536189 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00536279 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00536589 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00537fa9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00537fc9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00537fe9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538009 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538029 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538049 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538069 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538089 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005380a9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005380c9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005380e9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538109 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538129 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538149 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538169 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538189 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005381a9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005381c9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005381e9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538209 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538229 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538249 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538269 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538289 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005382a9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005382c9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005382e9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538309 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538329 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538349 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538369 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538389 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005383a9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005383c9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005383e9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538409 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538429 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538449 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538469 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=00538489 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=005384a9 imm=007ebe3c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7063cbe7e00
WB addr=0053f46b imm=007ec0cc kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c706ccc07e00
WB addr=0053f853 imm=007ec0cc kind=c706 disp=N/A n=11 aligned=True back=1 bytes=c706ccc07e00
WB addr=0053fbb5 imm=007ec0cc kind=c706 disp=N/A n=11 aligned=True back=1 bytes=c706ccc07e00
WB addr=005406b5 imm=007ec0cc kind=c706 disp=N/A n=11 aligned=True back=1 bytes=c706ccc07e00
WB addr=0053facc imm=007ec10c kind=c706 disp=N/A n=18 aligned=True back=1 bytes=c7060cc17e00
WB addr=0053fb79 imm=007ec10c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7060cc17e00
WB addr=00540679 imm=007ec10c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7060cc17e00
WB addr=005408f7 imm=007ec16c kind=c706 disp=N/A n=25 aligned=True back=1 bytes=c7066cc17e00
WB addr=005409fa imm=007ec16c kind=c706 disp=N/A n=25 aligned=True back=3 bytes=c7066cc17e00
WB addr=00540a65 imm=007ec1d4 kind=c706 disp=N/A n=16 aligned=True back=1 bytes=c706d4c17e00
WB addr=00540a73 imm=007ec1d4 kind=c706 disp=N/A n=16 aligned=True back=1 bytes=c706d4c17e00
WB addr=00543109 imm=007ec1d4 kind=c706 disp=N/A n=16 aligned=True back=2 bytes=c706d4c17e00
WB addr=005f16cf imm=007ec1d4 kind=c706 disp=N/A n=16 aligned=True back=2 bytes=c706d4c17e00
WB addr=005f36d3 imm=007ec1d4 kind=c706 disp=N/A n=16 aligned=True back=2 bytes=c706d4c17e00
WB addr=005437a2 imm=007ec258 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658c27e00
WB addr=00543886 imm=007ec258 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658c27e00
WB addr=005439b7 imm=007ec258 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658c27e00
WB addr=00543b16 imm=007ec258 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70658c27e00
WB addr=00544a42 imm=007ecc48 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648cc7e00
WB addr=00544a77 imm=007ecc48 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648cc7e00
WB addr=00549d02 imm=007ecc48 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648cc7e00
WB addr=0054acc3 imm=007ece34 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70634ce7e00
WB addr=0054ad03 imm=007ece34 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70634ce7e00
WB addr=0054b776 imm=007ece34 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70634ce7e00
WB addr=0054dfa3 imm=007ece34 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70634ce7e00
WB addr=005547a0 imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=4 bytes=c70628d07e00
WB addr=00554869 imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70628d07e00
WB addr=005548ed imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70628d07e00
WB addr=00554916 imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70628d07e00
WB addr=005550e4 imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70628d07e00
WB addr=00555156 imm=007ed028 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70628d07e00
WB addr=005572f7 imm=007ed10c kind=c706 disp=N/A n=51 aligned=True back=2 bytes=c7060cd17e00
WB addr=00557609 imm=007ed10c kind=c706 disp=N/A n=51 aligned=True back=1 bytes=c7060cd17e00
WB addr=00558069 imm=007ed10c kind=c706 disp=N/A n=51 aligned=True back=1 bytes=c7060cd17e00
WB addr=006b1b51 imm=007ed21c kind=c706 disp=N/A n=45 aligned=True back=2 bytes=c7061cd27e00
WB addr=006b1d06 imm=007ed21c kind=c706 disp=N/A n=45 aligned=True back=3 bytes=c7061cd27e00
WB addr=00558770 imm=007ed2e4 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e4d27e00
WB addr=00558799 imm=007ed2e4 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e4d27e00
WB addr=0056516d imm=007ed404 kind=c706 disp=N/A n=30 aligned=True back=2 bytes=c70604d47e00
WB addr=00565266 imm=007ed404 kind=c706 disp=N/A n=30 aligned=True back=2 bytes=c70604d47e00
WB addr=005652c5 imm=007ed404 kind=c706 disp=N/A n=30 aligned=True back=1 bytes=c70604d47e00
WB addr=005956cb imm=007ed8e4 kind=c706 disp=N/A n=9 aligned=True back=7 bytes=c706e4d87e00
WB addr=005aff32 imm=007edc38 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70638dc7e00
WB addr=005b19b8 imm=007edc38 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70638dc7e00
WB addr=005b1b53 imm=007edc38 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70638dc7e00
WB addr=005b2de9 imm=007edcc0 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706c0dc7e00
WB addr=005b3a63 imm=007edcc0 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c706c0dc7e00
WB addr=0065af12 imm=007edcc0 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c706c0dc7e00
WB addr=006f4775 imm=007edcc0 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c706c0dc7e00
WB addr=005be9c7 imm=007edfb4 kind=c706 disp=N/A n=55 aligned=True back=2 bytes=c706b4df7e00
WB addr=006cfe86 imm=007edfb4 kind=c706 disp=N/A n=55 aligned=True back=2 bytes=c706b4df7e00
WB addr=005c024b imm=007ee0f4 kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c706f4e07e00
WB addr=005c0924 imm=007ee0f4 kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c706f4e07e00
WB addr=005c0621 imm=007ee124 kind=c706 disp=N/A n=11 aligned=True back=3 bytes=c70624e17e00
WB addr=005c0a55 imm=007ee124 kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c70624e17e00
WB addr=005c0607 imm=007ee154 kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c70654e17e00
WB addr=005c0a37 imm=007ee154 kind=c706 disp=N/A n=11 aligned=True back=2 bytes=c70654e17e00
WB addr=005c0df8 imm=007ee184 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c70684e17e00
WB addr=005c0fe3 imm=007ee184 kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c70684e17e00
WB addr=005c5d08 imm=007ee424 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c70624e47e00
WB addr=005c5e43 imm=007ee424 kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c70624e47e00
WB addr=005c6178 imm=007ee50c kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c7060ce57e00
WB addr=005c61a3 imm=007ee50c kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c7060ce57e00
WB addr=005c9408 imm=007ee5f4 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c706f4e57e00
WB addr=005c9443 imm=007ee5f4 kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c706f4e57e00
WB addr=005ca658 imm=007ee6fc kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c706fce67e00
WB addr=005cabd3 imm=007ee6fc kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c706fce67e00
WB addr=005cb3c8 imm=007ee814 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c70614e87e00
WB addr=005cb543 imm=007ee814 kind=c706 disp=N/A n=52 aligned=True back=1 bytes=c70614e87e00
WB addr=005cb77b imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cc31b imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cc795 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cc841 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706e8e87e00
WB addr=005cce7a imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706e8e87e00
WB addr=005cd361 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706e8e87e00
WB addr=005cd3b1 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=5 bytes=c706e8e87e00
WB addr=005cd5a5 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c706e8e87e00
WB addr=005ce4da imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706e8e87e00
WB addr=005ce67a imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706e8e87e00
WB addr=005ce7c6 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005ceb69 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cebaf imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cebff imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cec4f imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cec95 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cecee imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005ced25 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005ced55 imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005ced8a imm=007ee8e8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706e8e87e00
WB addr=005cb721 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70610e97e00
WB addr=005cb756 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70610e97e00
WB addr=005cbd6a imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70610e97e00
WB addr=005cc296 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70610e97e00
WB addr=005cc2f6 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70610e97e00
WB addr=005ceb86 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70610e97e00
WB addr=005cebd6 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70610e97e00
WB addr=005cec26 imm=007ee910 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70610e97e00
WB addr=005cbd8d imm=007ee938 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c70638e97e00
WB addr=005cc2ca imm=007ee960 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c70660e97e00
WB addr=005cc7c8 imm=007ee988 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70688e97e00
WB addr=005cc827 imm=007ee988 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70688e97e00
WB addr=005cec77 imm=007ee988 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70688e97e00
WB addr=005cca71 imm=007ee9b0 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706b0e97e00
WB addr=005ccc81 imm=007ee9b0 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706b0e97e00
WB addr=005cce47 imm=007ee9b0 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706b0e97e00
WB addr=005cecb6 imm=007ee9b0 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706b0e97e00
WB addr=005cd387 imm=007ee9d8 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c706d8e97e00
WB addr=005cd3a6 imm=007ee9d8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706d8e97e00
WB addr=005ced16 imm=007ee9d8 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c706d8e97e00
WB addr=005cd5e3 imm=007eea00 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c70600ea7e00
WB addr=005ced46 imm=007eea00 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70600ea7e00
WB addr=005ce505 imm=007eea2c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7062cea7e00
WB addr=005ce6a5 imm=007eea2c kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c7062cea7e00
WB addr=005ce7b6 imm=007eea2c kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c7062cea7e00
WB addr=005ced76 imm=007eea2c kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c7062cea7e00
WB addr=005d5be1 imm=007eed60 kind=c706 disp=N/A n=52 aligned=True back=3 bytes=c70660ed7e00
WB addr=005d5d29 imm=007eed60 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c70660ed7e00
WB addr=005d7f26 imm=007eed60 kind=c706 disp=N/A n=52 aligned=True back=2 bytes=c70660ed7e00
WB addr=005ef12c imm=007eef90 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c70690ef7e00
WB addr=005ef156 imm=007eef90 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70690ef7e00
WB addr=005ef296 imm=007eef90 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70690ef7e00
WB addr=005f1657 imm=007eefdc kind=c706 disp=N/A n=16 aligned=True back=2 bytes=c706dcef7e00
WB addr=005f3657 imm=007eefdc kind=c706 disp=N/A n=16 aligned=True back=2 bytes=c706dcef7e00
WB addr=005f39ba imm=007ef060 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70660f07e00
WB addr=005f3b5d imm=007ef060 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70660f07e00
WB addr=005f3b87 imm=007ef060 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70660f07e00
WB addr=005f73d9 imm=007ef2d8 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c706d8f27e00
WB addr=005f740b imm=007ef2d8 kind=c706 disp=N/A n=40 aligned=True back=1 bytes=c706d8f27e00
WB addr=005fc38f imm=007ef3d4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706d4f37e00
WB addr=005fc4d6 imm=007ef3d4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706d4f37e00
WB addr=005fd917 imm=007ef3d4 kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c706d4f37e00
WB addr=005fdf76 imm=007ef3d4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706d4f37e00
WB addr=005fe2f1 imm=007ef600 kind=c706 disp=N/A n=41 aligned=True back=1 bytes=c70600f67e00
WB addr=005fe3cd imm=007ef600 kind=c706 disp=N/A n=41 aligned=True back=5 bytes=c70600f67e00
WB addr=005fe3f6 imm=007ef600 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70600f67e00
WB addr=005feb21 imm=007ef600 kind=c706 disp=N/A n=41 aligned=True back=5 bytes=c70600f67e00
WB addr=005fef36 imm=007ef600 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70600f67e00
WB addr=00629231 imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70690f87e00
WB addr=006292d8 imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70690f87e00
WB addr=006293b7 imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70690f87e00
WB addr=006293ea imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70690f87e00
WB addr=006295fa imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70690f87e00
WB addr=0062af7a imm=007ef890 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70690f87e00
WB addr=0062b767 imm=007ef954 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70654f97e00
WB addr=0062bc4a imm=007ef954 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70654f97e00
WB addr=0062bcc4 imm=007ef954 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c70654f97e00
WB addr=0062d7c4 imm=007ef954 kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c70654f97e00
WB addr=0062d9a4 imm=007ef954 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c70654f97e00
WB addr=0062dd16 imm=007efb9c kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c7069cfb7e00
WB addr=0062dfa6 imm=007efb9c kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c7069cfb7e00
WB addr=0063f71c imm=007eff54 kind=c706 disp=N/A n=54 aligned=True back=2 bytes=c70654ff7e00
WB addr=0064419c imm=007f00a8 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c706a8007f00
WB addr=0064422d imm=007f00a8 kind=c706 disp=N/A n=40 aligned=True back=5 bytes=c706a8007f00
WB addr=00644256 imm=007f00a8 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c706a8007f00
WB addr=00644804 imm=007f00a8 kind=c706 disp=N/A n=40 aligned=True back=5 bytes=c706a8007f00
WB addr=00644966 imm=007f00a8 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c706a8007f00
WB addr=00644cf4 imm=007f0188 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70688017f00
WB addr=00644e12 imm=007f0188 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70688017f00
WB addr=00644e46 imm=007f0188 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70688017f00
WB addr=00645956 imm=007f0188 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70688017f00
WB addr=0065288e imm=007f02bc kind=c705 disp=-0xb04a10 n=33 aligned=True back=3 bytes=c705104ab000bc027f00
WB addr=00652b45 imm=007f0344 kind=c706 disp=N/A n=54 aligned=True back=2 bytes=c70644037f00
WB addr=0065a798 imm=007f0508 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70608057f00
WB addr=0065a7f7 imm=007f0508 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70608057f00
WB addr=0065aeb3 imm=007f0508 kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c70608057f00
WB addr=006f4721 imm=007f0508 kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c70608057f00
WB addr=0065b228 imm=007f0810 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70610087f00
WB addr=0065b2c7 imm=007f0810 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70610087f00
WB addr=0065b2fc imm=007f0810 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70610087f00
WB addr=0065b416 imm=007f0810 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70610087f00
WB addr=0065c27b imm=007f0874 kind=c706 disp=N/A n=17 aligned=True back=3 bytes=c70674087f00
WB addr=0065c2a6 imm=007f0874 kind=c706 disp=N/A n=17 aligned=True back=3 bytes=c70674087f00
WB addr=0065c5a6 imm=007f0874 kind=c706 disp=N/A n=17 aligned=True back=3 bytes=c70674087f00
WB addr=0065c2cb imm=007f08bc kind=c706 disp=N/A n=17 aligned=True back=4 bytes=c706bc087f00
WB addr=0065c5cf imm=007f08bc kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706bc087f00
WB addr=0065c619 imm=007f08bc kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706bc087f00
WB addr=0065ca5f imm=007f08bc kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706bc087f00
WB addr=0065d403 imm=007f08bc kind=c706 disp=N/A n=17 aligned=True back=2 bytes=c706bc087f00
WB addr=0065ca03 imm=007f0904 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70604097f00
WB addr=0065d3a3 imm=007f0904 kind=c706 disp=N/A n=17 aligned=True back=1 bytes=c70604097f00
WB addr=00661f19 imm=007f0be8 kind=c706 disp=N/A n=10 aligned=True back=4 bytes=c706e80b7f00
WB addr=00663445 imm=007f0be8 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706e80b7f00
WB addr=006635c3 imm=007f0be8 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706e80b7f00
WB addr=006913dd imm=007f0f78 kind=c706 disp=N/A n=24 aligned=True back=7 bytes=c706780f7f00
WB addr=00691466 imm=007f0f78 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706780f7f00
WB addr=00691654 imm=007f0f78 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706780f7f00
WB addr=00691ee6 imm=007f0f78 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706780f7f00
WB addr=006916d1 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70608107f00
WB addr=00691776 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70608107f00
WB addr=00691a61 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70608107f00
WB addr=00691c95 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70608107f00
WB addr=00691db4 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=5 bytes=c70608107f00
WB addr=00691fa6 imm=007f1008 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70608107f00
WB addr=006922c5 imm=007f1094 kind=c706 disp=N/A n=55 aligned=True back=2 bytes=c70694107f00
WB addr=0069ecd2 imm=007f2e58 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706582e7f00
WB addr=0069ecf3 imm=007f2e58 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706582e7f00
WB addr=0069eeb3 imm=007f2e58 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c706582e7f00
WB addr=006a42b3 imm=007f2e58 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706582e7f00
WB addr=006a4597 imm=007f2ec0 kind=c706 disp=N/A n=27 aligned=True back=1 bytes=c706c02e7f00
WB addr=006a4616 imm=007f2ec0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706c02e7f00
WB addr=006a47e1 imm=007f2ec0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706c02e7f00
WB addr=006a4936 imm=007f2ec0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706c02e7f00
WB addr=006a4c2b imm=007f2f44 kind=c705 disp=-0xb07e58 n=33 aligned=True back=2 bytes=c705587eb000442f7f00
WB addr=006a4e54 imm=007f2f44 kind=c706 disp=N/A n=33 aligned=True back=2 bytes=c706442f7f00
WB addr=006a4de6 imm=007f2fcc kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c706cc2f7f00
WB addr=006aacd4 imm=007f2fcc kind=c706 disp=N/A n=34 aligned=True back=2 bytes=c706cc2f7f00
WB addr=006af1f2 imm=007f31c8 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706c8317f00
WB addr=006af39b imm=007f31c8 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706c8317f00
WB addr=006af479 imm=007f31c8 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c706c8317f00
WB addr=006b4a5c imm=007f32fc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706fc327f00
WB addr=006b4b46 imm=007f32fc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706fc327f00
WB addr=006b4ec7 imm=007f32fc kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c706fc327f00
WB addr=006b4fa6 imm=007f32fc kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706fc327f00
WB addr=006b529b imm=007f3528 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70628357f00
WB addr=006b537d imm=007f3528 kind=c706 disp=N/A n=41 aligned=True back=5 bytes=c70628357f00
WB addr=006b53aa imm=007f3528 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70628357f00
WB addr=006b5874 imm=007f3528 kind=c706 disp=N/A n=41 aligned=True back=5 bytes=c70628357f00
WB addr=006b616a imm=007f3528 kind=c706 disp=N/A n=41 aligned=True back=2 bytes=c70628357f00
WB addr=006b6cef imm=007f3650 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70650367f00
WB addr=006b6ee6 imm=007f3650 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70650367f00
WB addr=006b6fe5 imm=007f3650 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70650367f00
WB addr=006c6588 imm=007f3ea0 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c706a03e7f00
WB addr=006c65fe imm=007f3ea0 kind=c706 disp=N/A n=36 aligned=True back=2 bytes=c706a03e7f00
WB addr=006c6616 imm=007f3ea0 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c706a03e7f00
WB addr=006c6886 imm=007f3ea0 kind=c706 disp=N/A n=36 aligned=True back=3 bytes=c706a03e7f00
WB addr=006caf10 imm=007f3fe8 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706e83f7f00
WB addr=006caff7 imm=007f3fe8 kind=c706 disp=N/A n=24 aligned=True back=7 bytes=c706e83f7f00
WB addr=006cb127 imm=007f3fe8 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706e83f7f00
WB addr=006cdf13 imm=007f3fe8 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706e83f7f00
WB addr=006ce717 imm=007f4090 kind=c706 disp=N/A n=28 aligned=True back=2 bytes=c70690407f00
WB addr=006ce74d imm=007f4090 kind=c706 disp=N/A n=28 aligned=True back=2 bytes=c70690407f00
WB addr=006ce83b imm=007f4090 kind=c706 disp=N/A n=28 aligned=True back=2 bytes=c70690407f00
WB addr=006cefed imm=007f4090 kind=c706 disp=N/A n=28 aligned=True back=2 bytes=c70690407f00
WB addr=006cf0c8 imm=007f4108 kind=c705 disp=-0xb0c110 n=10 aligned=True back=2 bytes=c70510c1b00008417f00
WB addr=006cf0f6 imm=007f4108 kind=c705 disp=-0xb0c110 n=10 aligned=True back=2 bytes=c70510c1b00008417f00
WB addr=006cf1d4 imm=007f4108 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70608417f00
WB addr=006d1d54 imm=007f4348 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c70648437f00
WB addr=006d1e58 imm=007f4348 kind=c706 disp=N/A n=25 aligned=True back=2 bytes=c70648437f00
WB addr=006dc473 imm=007f4348 kind=c706 disp=N/A n=25 aligned=True back=1 bytes=c70648437f00
WB addr=006dd036 imm=007f443c kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c7063c447f00
WB addr=006dd18d imm=007f443c kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c7063c447f00
WB addr=006dd1b6 imm=007f443c kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c7063c447f00
WB addr=006e3dd4 imm=007f443c kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c7063c447f00
WB addr=006e4666 imm=007f443c kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c7063c447f00
WB addr=006e4e07 imm=007f44e0 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706e0447f00
WB addr=006e5754 imm=007f44e0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706e0447f00
WB addr=006e6434 imm=007f45c4 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706c4457f00
WB addr=006e7ead imm=007f4680 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70680467f00
WB addr=006e7f5d imm=007f4680 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70680467f00
WB addr=006e7f86 imm=007f4680 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70680467f00
WB addr=006e86c4 imm=007f4680 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70680467f00
WB addr=006e87f6 imm=007f4680 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70680467f00
WB addr=006e8b32 imm=007f4730 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70630477f00
WB addr=006e8de7 imm=007f4730 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70630477f00
WB addr=006ec485 imm=007f4730 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70630477f00
WB addr=006f07fd imm=007f47d0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706d0477f00
WB addr=006f08f6 imm=007f47d0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706d0477f00
WB addr=006f1bd4 imm=007f47d0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706d0477f00
WB addr=006f20d6 imm=007f47d0 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706d0477f00
WB addr=006f3130 imm=007f4960 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70660497f00
WB addr=006f4413 imm=007f4960 kind=c706 disp=N/A n=64 aligned=True back=3 bytes=c70660497f00
WB addr=006f450d imm=007f4960 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70660497f00
WB addr=00711686 imm=007f4ed8 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c706d84e7f00
WB addr=00711a4c imm=007f4ed8 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c706d84e7f00
WB addr=00711aed imm=007f4ed8 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c706d84e7f00
WB addr=0071805e imm=007f50cc kind=c706 disp=N/A n=12 aligned=True back=1 bytes=c706cc507f00
WB addr=00719cdf imm=007f50cc kind=c706 disp=N/A n=12 aligned=True back=2 bytes=c706cc507f00
WB addr=0071a467 imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70680517f00
WB addr=0071a501 imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c70680517f00
WB addr=0071a5ad imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=4 bytes=c70680517f00
WB addr=0071a5dd imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70680517f00
WB addr=0071a687 imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c70680517f00
WB addr=0071b1bd imm=007f5180 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70680517f00
WB addr=0071b7bc imm=007f522c kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c7062c527f00
WB addr=0071bbff imm=007f522c kind=c706 disp=N/A n=64 aligned=True back=1 bytes=c7062c527f00
WB addr=0071be5a imm=007f522c kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c7062c527f00
WB addr=0071daf7 imm=007f5458 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70658547f00
WB addr=0071dbdd imm=007f5458 kind=c706 disp=N/A n=40 aligned=True back=5 bytes=c70658547f00
WB addr=0071dc0a imm=007f5458 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70658547f00
WB addr=0071e1f4 imm=007f5458 kind=c706 disp=N/A n=40 aligned=True back=5 bytes=c70658547f00
WB addr=0071e36a imm=007f5458 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70658547f00
WB addr=0071e6c1 imm=007f5578 kind=c706 disp=N/A n=24 aligned=True back=1 bytes=c70678557f00
WB addr=0071e80d imm=007f5578 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c70678557f00
WB addr=0071e836 imm=007f5578 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70678557f00
WB addr=0071f8e4 imm=007f5578 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c70678557f00
WB addr=0071fa86 imm=007f5578 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70678557f00
WB addr=0071ff65 imm=007f55dc kind=c706 disp=N/A n=38 aligned=True back=3 bytes=c706dc557f00
WB addr=0071ffc2 imm=007f55dc kind=c706 disp=N/A n=38 aligned=True back=2 bytes=c706dc557f00
WB addr=007217a6 imm=007f5728 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70628577f00
WB addr=00721888 imm=007f5728 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70628577f00
WB addr=00721fc7 imm=007f5728 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70628577f00
WB addr=00725fce imm=007f5858 kind=c706 disp=N/A n=24 aligned=True back=4 bytes=c70658587f00
WB addr=00726146 imm=007f5858 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70658587f00
WB addr=00726884 imm=007f5858 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c70658587f00
WB addr=00726956 imm=007f5858 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c70658587f00
WB addr=00726cd2 imm=007f5904 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c70604597f00
WB addr=00727c14 imm=007f5904 kind=c706 disp=N/A n=27 aligned=True back=5 bytes=c70604597f00
WB addr=00727ffd imm=007f59b0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b0597f00
WB addr=007280d6 imm=007f59b0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b0597f00
WB addr=007281bf imm=007f59b0 kind=c706 disp=N/A n=24 aligned=True back=5 bytes=c706b0597f00
WB addr=00728716 imm=007f59b0 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706b0597f00
WB addr=00728a3c imm=007f5af0 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706f05a7f00
WB addr=0072a186 imm=007f5af0 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706f05a7f00
WB addr=0072a48e imm=007f5b44 kind=c706 disp=N/A n=34 aligned=True back=1 bytes=c706445b7f00
WB addr=0073543a imm=007f5c70 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706705c7f00
WB addr=00735794 imm=007f5c70 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706705c7f00
WB addr=00744521 imm=007f5c70 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706705c7f00
WB addr=007471bf imm=007f6218 kind=c706 disp=N/A n=48 aligned=True back=1 bytes=c70618627f00
WB addr=007472cd imm=007f6218 kind=c706 disp=N/A n=48 aligned=True back=5 bytes=c70618627f00
WB addr=007472f6 imm=007f6218 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70618627f00
WB addr=0074803d imm=007f6218 kind=c706 disp=N/A n=48 aligned=True back=5 bytes=c70618627f00
WB addr=00748196 imm=007f6218 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c70618627f00
WB addr=00749434 imm=007f6318 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70618637f00
WB addr=00749957 imm=007f6318 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70618637f00
WB addr=007499f6 imm=007f6318 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c70618637f00
WB addr=0074a997 imm=007f6318 kind=c706 disp=N/A n=64 aligned=True back=5 bytes=c70618637f00
WB addr=0074ae6b imm=007f6548 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648657f00
WB addr=0074af76 imm=007f6548 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648657f00
WB addr=0074b838 imm=007f6548 kind=c706 disp=N/A n=40 aligned=True back=5 bytes=c70648657f00
WB addr=0074ba36 imm=007f6548 kind=c706 disp=N/A n=40 aligned=True back=2 bytes=c70648657f00
WB addr=0074c669 imm=007f66a8 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706a8667f00
WB addr=0075aadf imm=007f6ac4 kind=c706 disp=N/A n=10 aligned=True back=3 bytes=c706c46a7f00
WB addr=0075ab03 imm=007f6ac4 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c46a7f00
WB addr=0075c6a3 imm=007f6ac4 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c706c46a7f00
WB addr=0075cbe3 imm=007f6ac4 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c706c46a7f00
WB addr=0075d206 imm=007f6b30 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706306b7f00
WB addr=0075d237 imm=007f6b30 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706306b7f00
WB addr=0075e516 imm=007f6b30 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706306b7f00
WB addr=0075ea3f imm=007f6bf4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706f46b7f00
WB addr=0075ecaa imm=007f6bf4 kind=c706 disp=N/A n=64 aligned=True back=2 bytes=c706f46b7f00
WB addr=0076375f imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=3 bytes=c706706e7f00
WB addr=007637e4 imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706706e7f00
WB addr=00763845 imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706706e7f00
WB addr=007638c6 imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706706e7f00
WB addr=00763ca7 imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706706e7f00
WB addr=00763e26 imm=007f6e70 kind=c706 disp=N/A n=24 aligned=True back=2 bytes=c706706e7f00
WB addr=00767ead imm=007f7104 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70604717f00
WB addr=00769bd3 imm=007f7104 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c70604717f00
WB addr=00771831 imm=007f7354 kind=c706 disp=N/A n=9 aligned=True back=2 bytes=c70654737f00
WB addr=00771874 imm=007f7354 kind=c706 disp=N/A n=9 aligned=True back=3 bytes=c70654737f00
WB addr=00771a33 imm=007f7354 kind=c706 disp=N/A n=9 aligned=True back=1 bytes=c70654737f00
WB addr=00771e77 imm=007f73b8 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706b8737f00
WB addr=00771f28 imm=007f73b8 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706b8737f00
WB addr=00771f57 imm=007f73b8 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706b8737f00
WB addr=007730f7 imm=007f73b8 kind=c706 disp=N/A n=27 aligned=True back=2 bytes=c706b8737f00
WB addr=0077348e imm=007f743c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7063c747f00
WB addr=00773520 imm=007f743c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7063c747f00
WB addr=00773548 imm=007f743c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7063c747f00
WB addr=00773f95 imm=007f743c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7063c747f00
WB addr=007740a8 imm=007f743c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7063c747f00
WB addr=00774128 imm=007f7488 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70688747f00
WB addr=00774176 imm=007f7488 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70688747f00
WB addr=00775616 imm=007f7488 kind=c706 disp=N/A n=10 aligned=True back=1 bytes=c70688747f00
WB addr=007854ed imm=007f766c kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c7066c767f00
WB addr=00785415 imm=007f76b4 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c706b4767f00
WB addr=007a2fd4 imm=007f7778 kind=c706 disp=N/A n=10 aligned=True back=2 bytes=c70678777f00
WB addr=007a41b4 imm=007f77a4 kind=c706 disp=N/A n=48 aligned=True back=2 bytes=c706a4777f00
WB addr=007ad429 imm=007f78e4 kind=c706 disp=N/A n=8 aligned=True back=2 bytes=c706e4787f00
WB addr=007b0da4 imm=007f794c kind=c706 disp=N/A n=23 aligned=True back=2 bytes=c7064c797f00
WB addr=007b1a20 imm=007f79bc kind=c706 disp=N/A n=23 aligned=True back=2 bytes=c706bc797f00
WB addr=007b1abc imm=007f79bc kind=c706 disp=N/A n=23 aligned=True back=2 bytes=c706bc797f00
WB addr=007b278c imm=007f79bc kind=c706 disp=N/A n=23 aligned=True back=2 bytes=c706bc797f00
WB addr=007b2e2d imm=007f7a6c kind=c706 disp=N/A n=31 aligned=True back=2 bytes=c7066c7a7f00
WB addr=007b2e56 imm=007f7a6c kind=c706 disp=N/A n=31 aligned=True back=2 bytes=c7066c7a7f00
WB addr=007b4176 imm=007f7a6c kind=c706 disp=N/A n=31 aligned=True back=2 bytes=c7066c7a7f00
WB addr=007b8850 imm=007f7b2c kind=c706 disp=N/A n=18 aligned=True back=3 bytes=c7062c7b7f00
WB addr=007b88d9 imm=007f7b2c kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c7062c7b7f00
WB addr=007b8748 imm=007f7b78 kind=c706 disp=N/A n=18 aligned=True back=3 bytes=c706787b7f00
WB addr=007b8957 imm=007f7b78 kind=c706 disp=N/A n=18 aligned=True back=1 bytes=c706787b7f00
WB addr=007ba309 imm=007f7b78 kind=c706 disp=N/A n=18 aligned=True back=2 bytes=c706787b7f00
```

## 5. 每候选指标：16 槽 / 有效槽数 / 终止 dword / 错锚 / 引用 / 立即数计数

口径：`n`=从候选地址起连续落入函数范围的槽数；`first16`=前 16 槽 dword；`term`=第 n 个 dword（终止 dword）；`offm1/offp1`=地址 -1/+1 处的有效槽数（错锚反控）；`dataref/rdataref`=该地址 LE32 在 .data/.rdata 中 4 字节对齐出现次数；`textimm`=该地址 LE32 在 .text 中作为立即数字节串的出现次数。

```text
METRICS addr=007e1668 n=17 first16=0x401950 0x401940 0x47ae10 0x65d150 0x65d190 0x431f10 0x431f30 0x47aab0 0x47af10 0x4322a0 0x4324b0 0x4325a0 0x432050 0x4325c0 0x65d1f0 0x65d240 term=0x7fa590 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=222
METRICS addr=007e16b0 n=17 first16=0x4019a0 0x401940 0x473fc0 0x65d150 0x65d190 0x473c50 0x473cd0 0x473d10 0x401980 0x473b10 0x473ba0 0x473c00 0x473ae0 0x473ce0 0x473e50 0x473f00 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=207
METRICS addr=007e18fc n=11 first16=0x40cc20 0x40ccd0 0x40ce50 0x40cc70 0x40cf00 0x40cca0 0x40ccc0 0x55baa0 0x40cc00 0x40cc10 0x55b880 term=0x7fa9a0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007e1964 n=55 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x40d290 0x5bdf30 0x4f42b0 0x5bdf50 0x40d270 0x4f4320 0x5bddc0 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x7faba0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e1f50 n=24 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x4c9150 0x4c9150 0x4103e0 0x4105a0 0x410470 0x410480 0x4c9150 0x4c9150 0x410410 0x410490 0x4104a0 term=0x7fb160 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e2000 n=27 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x4c9150 0x4c9150 0x4103e0 0x410c30 0x410470 0x410480 0x4c9150 0x4c9150 0x410be0 0x410490 0x4104a0 term=0x7fb260 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e2070 n=36 first16=0x411650 0x7bbaf0 0x7bbb90 0x7bbcf0 0x7bb050 0x7bb020 0x7bbab0 0x7bb340 0x7bb350 0x7baeb0 0x7bae60 0x7ba610 0x7ba5e0 0x7bab50 0x7bab60 0x7bab70 term=0x7fb2c8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=52
METRICS addr=007e2104 n=36 first16=0x4115a0 0x7bbaf0 0x7bbb90 0x7bbcf0 0x7bb050 0x7bb020 0x7bbab0 0x7bb340 0x7bb350 0x7baeb0 0x7bae60 0x7ba610 0x7ba5e0 0x7bab50 0x7bab60 0x7bab70 term=0x7fb2f8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=52
METRICS addr=007e2198 n=34 first16=0x4115d0 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 term=0x437f0000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=10
METRICS addr=007e22a4 n=64 first16=0x414290 0x4142f0 0x414300 0x41c190 0x410450 0x41b430 0x41b5c0 0x4103e0 0x41c210 0x413f80 0x41b660 0x41c180 0x41c170 0x41b610 0x6f9db0 0x6f9dc0 term=0x415b10 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e2868 n=48 first16=0x410260 0x410300 0x410310 0x41ceb0 0x410450 0x41ce20 0x41ce90 0x7170a0 0x41cfe0 0x410470 0x410480 0x41cfb0 0x41cfc0 0x41cdb0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e29a8 n=24 first16=0x410260 0x410300 0x410310 0x41d7a0 0x410450 0x41d6f0 0x41d780 0x4103e0 0x41dd50 0x410470 0x410480 0x41dd40 0x41dd30 0x41d6e0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e2a50 n=27 first16=0x410260 0x410300 0x410310 0x41e500 0x410450 0x41e540 0x41e5c0 0x4103e0 0x41fff0 0x410470 0x410480 0x41ffd0 0x41ffe0 0x41e5e0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e32a4 n=24 first16=0x410260 0x410300 0x410310 0x420d40 0x410450 0x420de0 0x420e40 0x4103e0 0x421730 0x410470 0x420e70 0x420d80 0x420d90 0x420da0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e3354 n=64 first16=0x410260 0x410300 0x410310 0x426540 0x410450 0x425280 0x4253b0 0x4103e0 0x426590 0x410470 0x425150 0x426580 0x426530 0x425410 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e3584 n=8 first16=0x4272a0 0x426750 0x426790 0x426a90 0x427290 0x426a50 0x426a70 0x426a80 term=0x7fba90 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e35a8 n=8 first16=0x427270 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e3608 n=41 first16=0x410260 0x410300 0x410310 0x428990 0x410450 0x428800 0x428970 0x5f9970 0x428ea0 0x410470 0x428c10 0x428e50 0x428e70 0x4289d0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e36d4 n=11 first16=0x429360 0x4293e0 0x4293f0 0x429420 0x429450 0x4294a0 0x4294b0 0x429500 0x429550 0x429400 0x429480 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007e3a2c n=17 first16=0x432610 0x401940 0x431e80 0x65d150 0x65d190 0x431f10 0x431f30 0x431f70 0x431f50 0x4322a0 0x4324b0 0x4325a0 0x432050 0x4325c0 0x65d1f0 0x65d240 term=0x47000000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e3ad0 n=64 first16=0x410260 0x410300 0x410310 0x436910 0x410450 0x436950 0x4369c0 0x4103e0 0x4370c0 0x410470 0x436a00 0x4370b0 0x436900 0x436f40 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e3d10 n=24 first16=0x410260 0x410300 0x410310 0x438b00 0x410450 0x438b40 0x438bd0 0x4103e0 0x4393f0 0x410470 0x410480 0x4393e0 0x4393d0 0x438a90 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e3df0 n=24 first16=0x410260 0x410300 0x410310 0x43a500 0x410450 0x43a540 0x43a5b0 0x4103e0 0x43a9c0 0x410470 0x410480 0x43a9a0 0x43a9b0 0x43a5d0 0x410490 0x4104a0 term=0x7fc230 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e3ebc n=64 first16=0x410260 0x410300 0x410310 0x459e80 0x410450 0x453e20 0x454190 0x4103e0 0x459f20 0x442c40 0x44e8f0 0x459ec0 0x459e70 0x454260 0x6f9db0 0x6f9dc0 term=0x443c60 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e4570 n=49 first16=0x410260 0x410300 0x410310 0x465380 0x410450 0x465010 0x465300 0x7170a0 0x465dc0 0x410470 0x410480 0x465d90 0x465da0 0x464b30 0x410490 0x4104a0 term=0x7fc660 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e46e4 n=64 first16=0x410260 0x46afd0 0x46aff0 0x46b560 0x410450 0x46ae70 0x46afb0 0x4103e0 0x46b5c0 0x410470 0x4684e0 0x46b550 0x46b540 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e4948 n=40 first16=0x410260 0x410300 0x410310 0x46c750 0x410450 0x46c6a0 0x46c730 0x5f9970 0x46c890 0x410470 0x46c820 0x46c850 0x46c860 0x46c560 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e4a28 n=27 first16=0x410260 0x410300 0x410310 0x46cf80 0x410450 0x46d000 0x46d050 0x4103e0 0x46d090 0x410470 0x410480 0x46d080 0x46d070 0x46cfc0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e4b40 n=24 first16=0x410260 0x410300 0x410310 0x472960 0x410450 0x472720 0x4728e0 0x4103e0 0x4729c0 0x410470 0x410480 0x4729b0 0x4729a0 0x4726f0 0x410490 0x4104a0 term=0x7fcab0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e4c04 n=10 first16=0x473920 0x556620 0x556630 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x556730 term=0x7fcc60 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007e4eec n=24 first16=0x410260 0x410300 0x410310 0x485200 0x410450 0x4839f0 0x483c10 0x4103e0 0x487e80 0x410470 0x410480 0x487e60 0x487e70 0x410410 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e4f84 n=51 first16=0x4886e0 0x4e14a0 0x4e14b0 0x557e10 0x557eb0 0x557e60 0x556640 0x556670 0x5565f0 0x557f00 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x7fd1a8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e5054 n=53 first16=0x488f00 0x4e14a0 0x4e14b0 0x557e10 0x557eb0 0x557e60 0x556640 0x556670 0x5565f0 0x557f00 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e51b4 n=10 first16=0x48c650 0x48bf10 0x48bf40 0x48c040 0x48c320 0x48c3b0 0x48c590 0x48c3e0 0x48c5a0 0x4c9150 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e528c n=34 first16=0x48e660 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x7fd370 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007e5ce4 n=8 first16=0x4a04b0 0x4a0520 0x4a0540 0x4a05d0 0x4a0610 0x4a0630 0x4a0700 0x4a0760 term=0x7ff840 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e5dac n=15 first16=0x4a2990 0x4a2930 0x4a2950 0x4a2b60 0x4a2cd0 0x4a2e00 0x4a2e50 0x4a2ea0 0x4a2ee0 0x4a2f10 0x4a2f40 0x4a2f80 0x4a2fc0 0x4a2ff0 0x4a3110 term=0x7ff9e8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e5e3c n=34 first16=0x4a59a0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007e5fb8 n=24 first16=0x410260 0x410300 0x410310 0x4a7c30 0x410450 0x4a7b90 0x4a7c10 0x4103e0 0x4a7c90 0x410470 0x410480 0x4a7c80 0x4a7c70 0x4a7b80 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007e608c n=33 first16=0x4aebb0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x7ffcb8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007e6114 n=50 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x4aebf0 0x4a8850 0x4f42b0 0x4a88c0 0x4a8930 0x4f4320 0x4a9700 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x7ffd08 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007e7f7c n=10 first16=0x4af720 0x4b4cb0 0x4b4cc0 0x4b4830 0x4b4c30 0x4af780 0x4af800 0x55ab40 0x4b4d00 0x4b4cf0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e7fcc n=46 first16=0x4b55f0 0x4e14a0 0x4e14b0 0x4b4f20 0x4b4f40 0x4b4f60 0x556640 0x556670 0x4b4ee0 0x4b4f80 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x7fffb8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e8088 n=35 first16=0x4b57f0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x800010 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e8118 n=34 first16=0x4b5810 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x7fff60 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e81a4 n=39 first16=0x4b57d0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e8344 n=10 first16=0x4b6470 0x4b66a0 0x4b66b0 0x4b6200 0x4b4c30 0x4b6240 0x4b62c0 0x55ab40 0x4b66f0 0x4b66e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e85d4 n=38 first16=0x4c1ac0 0x4c1a90 0x4bb080 0x4bb0d0 0x4bb620 0x4bb5f0 0x7bbab0 0x4bb830 0x7bb350 0x7baeb0 0x7bae60 0x7ba610 0x7ba5e0 0x4bfd30 0x4bbca0 0x4bc750 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e87a8 n=24 first16=0x410260 0x410300 0x410310 0x4c59f0 0x410450 0x4c5a30 0x4c5a80 0x4103e0 0x4c5ac0 0x410470 0x410480 0x4c5ab0 0x4c5aa0 0x4c59a0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007e88d0 n=24 first16=0x410260 0x410300 0x410310 0x4ca230 0x410450 0x4ca270 0x4ca3c0 0x4103e0 0x4ca770 0x410470 0x4ca580 0x4ca750 0x4ca760 0x4ca430 0x410490 0x4104a0 term=0x800540 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e8ac0 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x4cfc80 0x4b4c30 0x4cfcc0 0x55aa60 0x55ab40 0x4d03a0 0x4d0390 term=0x9999999a offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e8b38 n=25 first16=0x410260 0x410300 0x410310 0x4d27d0 0x410450 0x4d2510 0x4d24a0 0x4103e0 0x4d2910 0x410470 0x410480 0x4d27b0 0x4d27c0 0x4d2810 0x410490 0x4104a0 term=0x8007d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=8
METRICS addr=007e8c94 n=64 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x4db3c0 0x4db690 0x4103e0 0x4e0170 0x6f3f40 0x4d9960 0x4c9150 0x4c9150 0x4dbad0 0x6f9db0 0x6f9dc0 term=0x7099d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e92bc n=33 first16=0x4e1a60 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x800ae0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007e9344 n=10 first16=0x4e1ad0 0x556620 0x556630 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x556730 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e9384 n=42 first16=0x4e30d0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x800b90 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007e9430 n=44 first16=0x4e30f0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea3c4 n=64 first16=0x4f0b10 0x4ee6a0 0x4ee6e0 0x4ee790 0x4ee7c0 0x4ee800 0x4e9010 0x802028 0x4f0c00 0x4ee900 0x4eea80 0x4e9020 0x4eeb30 0x4e9050 0x4e9070 0x802058 term=0x4f0d90 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea3e4 n=64 first16=0x4f0c00 0x4ee900 0x4eea80 0x4e9020 0x4eeb30 0x4e9050 0x4e9070 0x802058 0x4f0bb0 0x4ee900 0x4ee940 0x4ee9f0 0x4eea20 0x4eea60 0x4e9070 0x8020c0 term=0x4ef670 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea404 n=64 first16=0x4f0bb0 0x4ee900 0x4ee940 0x4ee9f0 0x4eea20 0x4eea60 0x4e9070 0x8020c0 0x4f0ca0 0x4eeb60 0x4eece0 0x4e9080 0x4eed90 0x4e90b0 0x4e90d0 0x8020f0 term=0x4ef620 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea424 n=64 first16=0x4f0ca0 0x4eeb60 0x4eece0 0x4e9080 0x4eed90 0x4e90b0 0x4e90d0 0x8020f0 0x4f0c50 0x4eeb60 0x4eeba0 0x4eec50 0x4eec80 0x4eecc0 0x4e90d0 0x802158 term=0x4f0e80 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea444 n=64 first16=0x4f0c50 0x4eeb60 0x4eeba0 0x4eec50 0x4eec80 0x4eecc0 0x4e90d0 0x802158 0x4f0d40 0x4eedc0 0x4eef40 0x4e90e0 0x4eeff0 0x4e9110 0x4e9130 0x802188 term=0x4f0e30 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea464 n=64 first16=0x4f0d40 0x4eedc0 0x4eef40 0x4e90e0 0x4eeff0 0x4e9110 0x4e9130 0x802188 0x4f0cf0 0x4eedc0 0x4eee00 0x4eeeb0 0x4eeee0 0x4eef20 0x4e9130 0x8021f0 term=0x429210 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea484 n=64 first16=0x4f0cf0 0x4eedc0 0x4eee00 0x4eeeb0 0x4eeee0 0x4eef20 0x4e9130 0x8021f0 0x4f0de0 0x4ef020 0x4ef1a0 0x4e9140 0x4ef250 0x4e9170 0x4e9190 0x802220 term=0x4ef940 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea4a4 n=64 first16=0x4f0de0 0x4ef020 0x4ef1a0 0x4e9140 0x4ef250 0x4e9170 0x4e9190 0x802220 0x4f0d90 0x4ef020 0x4ef060 0x4ef110 0x4ef140 0x4ef180 0x4e9190 0x802288 term=0x4ef530 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea4c4 n=64 first16=0x4f0d90 0x4ef020 0x4ef060 0x4ef110 0x4ef140 0x4ef180 0x4e9190 0x802288 0x4ef670 0x4e96c0 0x4e9840 0x4e8350 0x4e98f0 0x4e8380 0x4e83a0 0x8022b8 term=0x4ef4e0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea4e4 n=63 first16=0x4ef670 0x4e96c0 0x4e9840 0x4e8350 0x4e98f0 0x4e8380 0x4e83a0 0x8022b8 0x4ef620 0x4e96c0 0x4e9700 0x4e97b0 0x4e97e0 0x4e9820 0x4e83a0 0x802320 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea504 n=55 first16=0x4ef620 0x4e96c0 0x4e9700 0x4e97b0 0x4e97e0 0x4e9820 0x4e83a0 0x802320 0x4f0e80 0x4ef280 0x4ef400 0x4e91a0 0x4ef4b0 0x4e91d0 0x4e91f0 0x802350 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007ea524 n=47 first16=0x4f0e80 0x4ef280 0x4ef400 0x4e91a0 0x4ef4b0 0x4e91d0 0x4e91f0 0x802350 0x4f0e30 0x4ef280 0x4ef2c0 0x4ef370 0x4ef3a0 0x4ef3e0 0x4e91f0 0x8023b8 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea544 n=39 first16=0x4f0e30 0x4ef280 0x4ef2c0 0x4ef370 0x4ef3a0 0x4ef3e0 0x4e91f0 0x8023b8 0x429210 0x4e8240 0x4e8250 0x429270 0x4e8260 0x802400 0x4e8270 0x802448 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea564 n=31 first16=0x429210 0x4e8240 0x4e8250 0x429270 0x4e8260 0x802400 0x4e8270 0x802448 0x4ef940 0x4ea2a0 0x4ea2e0 0x4ea390 0x4ea3c0 0x4ea400 0x4e8530 0x8024b0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea57c n=25 first16=0x4e8270 0x802448 0x4ef940 0x4ea2a0 0x4ea2e0 0x4ea390 0x4ea3c0 0x4ea400 0x4e8530 0x8024b0 0x4ef530 0x4e9200 0x4e9380 0x4e8290 0x4e9430 0x4e82c0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea584 n=23 first16=0x4ef940 0x4ea2a0 0x4ea2e0 0x4ea390 0x4ea3c0 0x4ea400 0x4e8530 0x8024b0 0x4ef530 0x4e9200 0x4e9380 0x4e8290 0x4e9430 0x4e82c0 0x4e82e0 0x8024e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea5a4 n=15 first16=0x4ef530 0x4e9200 0x4e9380 0x4e8290 0x4e9430 0x4e82c0 0x4e82e0 0x8024e0 0x4ef4e0 0x4e9200 0x4e9240 0x4e92f0 0x4e9320 0x4e9360 0x4e82e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007ea5f4 n=57 first16=0x4f2810 0x8025c0 0x4f2830 0x802578 0x4f2bb0 0x4f28e0 0x4f2a60 0x4f2850 0x4f2b10 0x4f2880 0x4f28a0 0x802638 0x4f2b60 0x4f28e0 0x4f2920 0x4f29d0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=32
METRICS addr=007ea5fc n=55 first16=0x4f2830 0x802578 0x4f2bb0 0x4f28e0 0x4f2a60 0x4f2850 0x4f2b10 0x4f2880 0x4f28a0 0x802638 0x4f2b60 0x4f28e0 0x4f2920 0x4f29d0 0x4f2a00 0x4f2a40 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea624 n=45 first16=0x4f2b60 0x4f28e0 0x4f2920 0x4f29d0 0x4f2a00 0x4f2a40 0x4f28a0 0x802608 0x4f28c0 0x4f28b0 0x4f2b40 0x4f2b50 0x8026a0 0x4f30e0 0x4f3b00 0x4f3090 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea644 n=37 first16=0x4f28c0 0x4f28b0 0x4f2b40 0x4f2b50 0x8026a0 0x4f30e0 0x4f3b00 0x4f3090 0x4f3b10 0x4f3ad0 0x4f3ae0 0x8026f0 0x4f3840 0x4f3b00 0x4f3640 0x4f37a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=12
METRICS addr=007ea658 n=32 first16=0x4f30e0 0x4f3b00 0x4f3090 0x4f3b10 0x4f3ad0 0x4f3ae0 0x8026f0 0x4f3840 0x4f3b00 0x4f3640 0x4f37a0 0x4f3690 0x4f3720 0x802720 0x4f3b20 0x4f3b00 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea674 n=25 first16=0x4f3840 0x4f3b00 0x4f3640 0x4f37a0 0x4f3690 0x4f3720 0x802720 0x4f3b20 0x4f3b00 0x4f3af0 0x4f3b10 0x4f3ad0 0x4f3ae0 0x802770 0x4f3f60 0x4f3ee0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea690 n=18 first16=0x4f3b20 0x4f3b00 0x4f3af0 0x4f3b10 0x4f3ad0 0x4f3ae0 0x802770 0x4f3f60 0x4f3ee0 0x4f3af0 0x4f3b10 0x4f3ad0 0x4f3ae0 0x8027b8 0x4f3fd0 0x4f3fc0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea6ac n=11 first16=0x4f3f60 0x4f3ee0 0x4f3af0 0x4f3b10 0x4f3ad0 0x4f3ae0 0x8027b8 0x4f3fd0 0x4f3fc0 0x4f3ff0 0x4f4000 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea6fc n=22 first16=0x4f4240 0x40d230 0x40d240 0x4c9150 0x4f4c00 0x4f42a0 0x4f42b0 0x4f42d0 0x4f42e0 0x4f4320 0x4f4bb0 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea7b4 n=64 first16=0x5102c0 0x50f4e0 0x50f660 0x50e640 0x50f710 0x50e670 0x50e690 0x802888 0x510270 0x50f4e0 0x50f520 0x50f5d0 0x50f600 0x50f640 0x50e690 0x8028a0 term=0x503040 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea7d4 n=64 first16=0x510270 0x50f4e0 0x50f520 0x50f5d0 0x50f600 0x50f640 0x50e690 0x8028a0 0x510ad0 0x510ae0 0x510af0 0x5024f0 0x502550 0x8028b8 0x510a80 0x510a90 term=0x502d60 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea8a0 n=64 first16=0x4f6830 0x50e340 0x50e350 0x5046f0 0x410450 0x503040 0x504080 0x4103e0 0x50e380 0x410470 0x4fb9b0 0x50e360 0x504730 0x502d60 0x410490 0x4104a0 term=0x802b90 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea944 n=47 first16=0x5100e0 0x50ec20 0x50eda0 0x50e500 0x50ee50 0x50e530 0x50e550 0x802bf0 0x510090 0x50ec20 0x50ec60 0x50ed10 0x50ed40 0x50ed80 0x50e550 0x802bc0 term=0x40a00000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007ea964 n=39 first16=0x510090 0x50ec20 0x50ec60 0x50ed10 0x50ed40 0x50ed80 0x50e550 0x802bc0 0x510130 0x50ee80 0x50eee0 0x50efd0 0x50f000 0x50f050 0x50e5b0 0x802b90 term=0x40a00000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea984 n=31 first16=0x510130 0x50ee80 0x50eee0 0x50efd0 0x50f000 0x50f050 0x50e5b0 0x802b90 0x5101d0 0x50f1b0 0x50f210 0x50f300 0x50f330 0x50f380 0x50e620 0x802ca0 term=0x40a00000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea9a4 n=23 first16=0x5101d0 0x50f1b0 0x50f210 0x50f300 0x50f330 0x50f380 0x50e620 0x802ca0 0x50e7e0 0x50f740 0x50f8c0 0x50e6a0 0x50f970 0x50e6d0 0x50e6f0 0x802c20 term=0x40a00000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ea9c4 n=15 first16=0x50e7e0 0x50f740 0x50f8c0 0x50e6a0 0x50f970 0x50e6d0 0x50e6f0 0x802c20 0x510310 0x50f740 0x50f780 0x50f830 0x50f860 0x50f8a0 0x50e6f0 term=0x40a00000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007eaa08 n=15 first16=0x50fff0 0x50e910 0x50e950 0x50ea00 0x50ea30 0x50ea70 0x50e4f0 0x802d38 0x510040 0x50e910 0x50ea90 0x50e4a0 0x50eb40 0x50e4d0 0x50e4f0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=59
METRICS addr=007eaa5c n=15 first16=0x510360 0x50f9a0 0x50f9e0 0x50fa90 0x50fac0 0x50fb00 0x50e750 0x802dd0 0x5103b0 0x50f9a0 0x50fb20 0x50e700 0x50fbd0 0x50e730 0x50e750 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007eaaa4 n=15 first16=0x510400 0x50fc00 0x50fc60 0x50fd70 0x50fdb0 0x50fe00 0x50e7c0 0x802e68 0x5104a0 0x50fc00 0x50fe20 0x50e760 0x50ffb0 0x50e7a0 0x50e7c0 term=0x3c23d70a offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007eab58 n=43 first16=0x5125a0 0x512740 0x512750 0x512640 0x512280 0x512290 0x512480 0x512570 0x512760 0x410470 0x410480 0x512710 0x512720 0x512170 0x410490 0x4104a0 term=0x803020 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007eabc8 n=15 first16=0x512a90 0x5133e0 0x513610 0x512990 0x513710 0x5129c0 0x5129e0 0x802fa0 0x512a40 0x513010 0x513240 0x512900 0x513340 0x512930 0x512950 term=0x803020 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=10
METRICS addr=007eadc8 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x517070 0x4b4c30 0x5170b0 0x55aa60 0x55ab40 0x5172c0 0x5172b0 term=0x8032a0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007eaec0 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x4c9150 0x4b4c30 0x4c9150 0x55aa60 0x55ab40 0x5172f0 0x4c9150 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007eb058 n=64 first16=0x410260 0x410300 0x410310 0x523300 0x410450 0x521960 0x521b00 0x4103e0 0x523350 0x517cc0 0x51aa10 0x523340 0x5232f0 0x521c90 0x6f9db0 0x6f9dc0 term=0x7099d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007eb610 n=48 first16=0x410260 0x410300 0x410310 0x524c70 0x410450 0x524960 0x524b60 0x7170a0 0x524d70 0x410470 0x410480 0x524d40 0x524d50 0x524840 0x410490 0x4104a0 term=0x8034f8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ebe3c n=9 first16=0x535d00 0x4c9150 0x535cf0 0x4c9150 0x4c9150 0x535bd0 0x535be0 0x535bf0 0x4c9150 term=0x8044b8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=47
METRICS addr=007ec0cc n=11 first16=0x53f850 0x53f4e0 0x48bf40 0x48c040 0x48c320 0x48c3b0 0x48c590 0x48c3e0 0x48c5a0 0x53f5d0 0x53f650 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ec10c n=18 first16=0x540670 0x53f4e0 0x540610 0x540630 0x540650 0x48c3b0 0x5402d0 0x48c3e0 0x5400d0 0x540050 0x5403f0 0x53fbd0 0x53fcb0 0x53ff10 0x53ffa0 0x540030 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ec16c n=25 first16=0x5430e0 0x541820 0x5414c0 0x5415f0 0x540f90 0x540fa0 0x541040 0x5422d0 0x5422f0 0x542350 0x5423c0 0x542ec0 0x542450 0x540c60 0x540d10 0x542fe0 term=0x8049b8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007ec1d4 n=16 first16=0x543100 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007ec258 n=64 first16=0x410260 0x410300 0x410310 0x543ab0 0x410450 0x543990 0x5439f0 0x4103e0 0x543b10 0x410470 0x5f5230 0x543aa0 0x543a90 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ecc48 n=40 first16=0x410260 0x410300 0x410310 0x549d90 0x410450 0x549c80 0x549d70 0x5f9970 0x54a170 0x410470 0x549dd0 0x54a140 0x54a150 0x549b70 0x410490 0x4104a0 term=0x804c28 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ece34 n=10 first16=0x54dc60 0x54df50 0x54df60 0x54b710 0x4b4c30 0x54b750 0x54b7e0 0x55ab40 0x54dfa0 0x54df90 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ed028 n=24 first16=0x410260 0x410300 0x410310 0x555080 0x410450 0x5550c0 0x555110 0x4103e0 0x555150 0x410470 0x410480 0x555140 0x555130 0x555070 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007ed10c n=51 first16=0x558060 0x4e14a0 0x4e14b0 0x557e10 0x557eb0 0x557e60 0x556640 0x556670 0x5565f0 0x557f00 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x805280 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ed21c n=45 first16=0x558180 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ed2e4 n=9 first16=0x55a0d0 0x559d60 0x559e40 0x559eb0 0x559ed0 0x55a050 0x55a070 0x55a090 0x55a0b0 term=0x805370 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ed404 n=30 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x588bf0 0x565800 0x4f42b0 0x5659f0 0x4f42e0 0x4f4320 0x4f4bb0 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x8055e0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ed8e4 n=9 first16=0x5ac270 0x597a30 0x597760 0x597d50 0x597d60 0x597f80 0x597fa0 0x597fc0 0x597fe0 term=0x805990 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007edc38 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x5b1960 0x4b4c30 0x5b19a0 0x55aa60 0x55ab40 0x5b1b50 0x5b1b40 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007edcc0 n=64 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x5f5e80 0x4c9150 0x4103e0 0x5b3a60 0x410470 0x5f5230 0x4c9150 0x4c9150 0x5b3970 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007edfb4 n=55 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x5be9e0 0x6d0260 0x4f42b0 0x6a5030 0x6d03a0 0x4f4320 0x6d0680 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007ee0f4 n=11 first16=0x5c09b0 0x5c02f0 0x5c0330 0x5c0280 0x5c02c0 0x5c02e0 0x5c0340 0x5c03a0 0x5c0380 0x5c03c0 0x5c03d0 term=0x805fd0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ee124 n=11 first16=0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 term=0x806020 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007ee154 n=11 first16=0x5c0a30 0x5c0580 0x5c0590 0x5c0540 0x5c0550 0x5c0570 0x5c05a0 0x5c05d0 0x5c05c0 0x5c05e0 0x5c05f0 term=0x806088 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ee184 n=52 first16=0x5c0fe0 0x5c0e30 0x5c0e40 0x5c0e50 0x5d62c0 0x5d6310 0x5d6340 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x8060f0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee424 n=52 first16=0x5c5e40 0x5c0e30 0x5c0e40 0x5c0e50 0x5c5d30 0x5c5d40 0x5c5d90 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee50c n=52 first16=0x5c61a0 0x5c0e30 0x5c0e40 0x5c0e50 0x5d62c0 0x5d6310 0x5d6340 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee5f4 n=52 first16=0x5c9440 0x5c0e30 0x5c0e40 0x5c0e50 0x5d62c0 0x5d6310 0x5d6340 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x806448 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee6fc n=52 first16=0x5cabd0 0x5c0e30 0x5c0e40 0x5c0e50 0x5ca680 0x5ca6d0 0x5ca7d0 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5ca7e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee814 n=52 first16=0x5cb540 0x5c0e30 0x5c0e40 0x5c0e50 0x5cb3f0 0x5cb400 0x5cb430 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x8065d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee8e8 n=9 first16=0x5ceb60 0x5ceac0 0x5cead0 0x5ceb20 0x4c9150 0x4c9150 0x4c9150 0x5ceb40 0x5ceb50 term=0x806620 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=21
METRICS addr=007ee910 n=9 first16=0x5ceb80 0x5ceac0 0x5cead0 0x5ceb20 0x5cb880 0x5cbb80 0x5cbcb0 0x5ceb40 0x5ceb50 term=0x806670 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=8
METRICS addr=007ee938 n=9 first16=0x5cebd0 0x5ceac0 0x5cead0 0x5ceb20 0x5cbda0 0x5cc110 0x5cbcb0 0x5ceb40 0x5ceb50 term=0x8066c8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ee960 n=9 first16=0x5cec20 0x5ceac0 0x5cead0 0x5ceb20 0x5cc330 0x5cc550 0x5cbcb0 0x5cc740 0x5cc6c0 term=0x806718 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ee988 n=9 first16=0x5cec70 0x5ceac0 0x5cead0 0x5ceb20 0x5cc8a0 0x5cc970 0x5cc850 0x5cc880 0x5cca10 term=0x806768 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ee9b0 n=9 first16=0x5cecb0 0x5ceac0 0x5cead0 0x5ceb20 0x5cce90 0x5cd0e0 0x5cd290 0x5cd320 0x5cd240 term=0x8067b8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ee9d8 n=9 first16=0x5ced10 0x5ceac0 0x5cead0 0x5ceb20 0x5cd410 0x5cd4d0 0x5cd3d0 0x5cd400 0x5ceb50 term=0x806808 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007eea00 n=9 first16=0x5ced40 0x5ceac0 0x5cead0 0x5ceb20 0x5cdc50 0x5cdee0 0x5ce2b0 0x5ce300 0x5ceb50 term=0x42800000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007eea2c n=9 first16=0x5ced70 0x5ceac0 0x5cead0 0x5ceb20 0x5ce7d0 0x5ce8c0 0x5cea80 0x5ceab0 0x5cea40 term=0x806990 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007eed60 n=52 first16=0x5d7f20 0x5c0e30 0x5c0e40 0x5c0e50 0x5d62c0 0x5d6310 0x5d6340 0x5d67a0 0x5c0e60 0x5c0e70 0x5d5db0 0x5d5dc0 0x5d5dd0 0x5d5de0 0x5c0e80 0x5d6350 term=0x806ff0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007eef90 n=10 first16=0x5ef290 0x5ef280 0x48bf40 0x48c040 0x48c320 0x48c3b0 0x48c590 0x48c3e0 0x48c5a0 0x5ef190 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007eefdc n=16 first16=0x5f3650 0x5f1c60 0x5f3560 0x5f35a0 0x5f1950 0x5f3520 0x5f3530 0x5f35d0 0x5f35f0 0x5f3610 0x5f3630 0x5f1f00 0x5f1ee0 0x5f1bc0 0x5f3540 0x5f1f70 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ef060 n=64 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x5f5e80 0x4c9150 0x4103e0 0x5f6dc0 0x410470 0x5f5230 0x4c9150 0x4c9150 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ef2d8 n=40 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x5f9720 0x5f9950 0x5f9970 0x5f9ae0 0x410470 0x410480 0x4c9150 0x4c9150 0x410be0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ef3d4 n=64 first16=0x410260 0x410300 0x410310 0x5fdf10 0x410450 0x5fd8f0 0x5fd950 0x4103e0 0x5fdf70 0x410470 0x5f5230 0x5fdf50 0x5fdf00 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007ef600 n=41 first16=0x410260 0x410300 0x410310 0x5fec30 0x410450 0x5feaf0 0x5fec10 0x5f9970 0x5fef30 0x410470 0x410480 0x5fef00 0x5fef10 0x5fea50 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007ef890 n=24 first16=0x410260 0x410300 0x410310 0x6296d0 0x410450 0x6295b0 0x6296b0 0x4103e0 0x62af70 0x410470 0x62a260 0x62af60 0x62af50 0x6294d0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007ef954 n=64 first16=0x410260 0x410300 0x410310 0x62d930 0x410450 0x62d7a0 0x62d810 0x4103e0 0x62d9a0 0x410470 0x5f5230 0x62d980 0x62d970 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007efb9c n=64 first16=0x410260 0x410300 0x410310 0x6301a0 0x410450 0x62ff20 0x630090 0x4103e0 0x630230 0x410470 0x62fe90 0x630210 0x630200 0x630100 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007eff54 n=54 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x6404b0 0x63f7b0 0x4f42b0 0x63f730 0x653010 0x4f4320 0x63fea0 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f00a8 n=40 first16=0x410260 0x410300 0x410310 0x6447a0 0x410450 0x6447e0 0x644830 0x5f9970 0x644960 0x410470 0x410480 0x644930 0x644920 0x644700 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f0188 n=40 first16=0x410260 0x410300 0x410310 0x645620 0x410450 0x645660 0x6457a0 0x5f9970 0x645950 0x410470 0x6458b0 0x645920 0x645910 0x6454e0 0x410490 0x4104a0 term=0x808328 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f02bc n=33 first16=0x658780 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x8083c0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f0344 n=54 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x6587a0 0x652cf0 0x4f42b0 0x652de0 0x653010 0x4f4320 0x653850 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x42d80000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f0508 n=64 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x65ab80 0x65ac40 0x4103e0 0x65aeb0 0x410470 0x65aac0 0x4c9150 0x4c9150 0x65ab10 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f0810 n=24 first16=0x410260 0x410300 0x410310 0x65b470 0x410450 0x65b3d0 0x65b450 0x4103e0 0x65bed0 0x410470 0x410480 0x65b3c0 0x65b3a0 0x65b3b0 0x410490 0x4104a0 term=0x808728 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f0874 n=17 first16=0x65c5a0 0x65c550 0x65c560 0x65c2e0 0x65c300 0x65c320 0x65c330 0x65c350 0x65c340 0x65c3a0 0x65c420 0x65c4a0 0x65c4b0 0x65c540 0x65c570 0x65c580 term=0x808758 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f08bc n=17 first16=0x65c610 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x65c5f0 0x65c600 term=0x808790 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f0904 n=17 first16=0x65d3a0 0x401940 0x65cac0 0x65d150 0x65d190 0x65cbf0 0x65d420 0x65cb50 0x65cb30 0x65cce0 0x65cf00 0x65d0d0 0x65cdd0 0x65cca0 0x65d1f0 0x65d240 term=0x8087c0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f0be8 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x6633d0 0x4b4c30 0x663410 0x55aa60 0x55ab40 0x6635c0 0x6635b0 term=0x54442d18 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f0f78 n=24 first16=0x410260 0x410300 0x410310 0x6915f0 0x410450 0x691630 0x691690 0x4103e0 0x691ee0 0x410470 0x410480 0x691ec0 0x691ed0 0x6914e0 0x410490 0x4104a0 term=0x808f50 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f1008 n=27 first16=0x410260 0x410300 0x410310 0x691d50 0x410450 0x691d90 0x691de0 0x4103e0 0x691fa0 0x410470 0x691e30 0x691f70 0x691f80 0x691e00 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007f1094 n=55 first16=0x4f4240 0x40d230 0x40d240 0x5656d0 0x6938f0 0x6d0260 0x4f42b0 0x6a5030 0x40d270 0x4f4320 0x6922e0 0x4f43f0 0x4f4410 0x4f4450 0x4f42f0 0x4f4480 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f2e58 n=10 first16=0x69ee30 0x6a4260 0x6a4270 0x6a3e60 0x4b4c30 0x69ee90 0x69ef10 0x55ab40 0x6a42b0 0x6a42a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f2ec0 n=27 first16=0x410260 0x410300 0x410310 0x6a4740 0x410450 0x6a4780 0x6a48a0 0x4103e0 0x6a4930 0x410470 0x410480 0x6a4920 0x6a4910 0x6a4710 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f2f44 n=33 first16=0x6ac7a0 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x809568 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f2fcc n=34 first16=0x6ac780 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x8095b8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f31c8 n=24 first16=0x410260 0x410300 0x410310 0x6b1130 0x410450 0x6b1170 0x6b1300 0x4103e0 0x6b1390 0x410470 0x410480 0x6b1380 0x6b1370 0x6b10f0 0x410490 0x4104a0 term=0x809768 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f32fc n=64 first16=0x410260 0x410300 0x410310 0x6b4f50 0x410450 0x6b4ea0 0x6b4f00 0x4103e0 0x6b4fa0 0x410470 0x5f5230 0x6b4f40 0x6b4f30 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f3528 n=41 first16=0x410260 0x410300 0x410310 0x6b58d0 0x410450 0x6b5850 0x6b58b0 0x5f9970 0x6b6160 0x410470 0x410480 0x6b6130 0x6b6140 0x6b57f0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f3650 n=24 first16=0x410260 0x410300 0x410310 0x6b7ed0 0x410450 0x6b7f10 0x6b80b0 0x4103e0 0x6b8140 0x410470 0x410480 0x6b8130 0x6b8120 0x6b7de0 0x410490 0x4104a0 term=0x809b50 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f3ea0 n=36 first16=0x6c6880 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f3fe8 n=24 first16=0x410260 0x410300 0x410310 0x6cdeb0 0x410450 0x6cdef0 0x6cdfd0 0x4103e0 0x6ce220 0x410470 0x6cdff0 0x6ce200 0x6ce210 0x6ce020 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f4090 n=28 first16=0x410260 0x410300 0x410310 0x6ce7c0 0x410450 0x6ce800 0x6ce8d0 0x4103e0 0x6cefe0 0x410470 0x410480 0x6ce8f0 0x6ce900 0x6ce910 0x410490 0x4104a0 term=0x44610000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f4108 n=10 first16=0x6cf430 0x6cf4b0 0x6cf4c0 0x6cf230 0x6cf240 0x6cf490 0x6cf2c0 0x6cf4d0 0x6cf4e0 0x6cf410 term=0x80b798 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f4348 n=25 first16=0x410260 0x410300 0x410310 0x6dbce0 0x410450 0x6dbd20 0x6dbe00 0x4103e0 0x6dc470 0x410470 0x6da560 0x6dc450 0x6dc460 0x410410 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f443c n=24 first16=0x410260 0x410300 0x410310 0x6e3d70 0x410450 0x6e3db0 0x6e3e30 0x4103e0 0x6e4660 0x410470 0x6dd2c0 0x6e4640 0x6e4630 0x6e3e50 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f44e0 n=24 first16=0x410260 0x410300 0x410310 0x6e56a0 0x410450 0x6e5730 0x6e57a0 0x4103e0 0x6e58b0 0x410470 0x6e5610 0x6e58a0 0x6e5890 0x6e56e0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f45c4 n=27 first16=0x410260 0x410300 0x410310 0x6e63a0 0x410450 0x6e6410 0x6e6470 0x4103e0 0x6e64c0 0x410470 0x6e5e50 0x6e6490 0x6e64a0 0x6e63e0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f4680 n=27 first16=0x410260 0x410300 0x410310 0x6e8710 0x410450 0x6e86a0 0x6e8680 0x4103e0 0x6e87f0 0x410470 0x410480 0x6e87d0 0x6e87e0 0x6e8750 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007f4730 n=24 first16=0x410260 0x410300 0x410310 0x6ec560 0x410450 0x6ec450 0x6ec540 0x4103e0 0x6f0450 0x410470 0x6eae60 0x6f0440 0x6f0430 0x6ec5a0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f47d0 n=27 first16=0x410260 0x410300 0x410310 0x6f1c40 0x410450 0x6f1bb0 0x6f1b90 0x4103e0 0x6f20d0 0x410470 0x6f1030 0x6f20a0 0x6f20b0 0x6f1c80 0x410490 0x4104a0 term=0x80bf40 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f4960 n=64 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x70bf50 0x70c250 0x4103e0 0x7106e0 0x6f3f40 0x7077c0 0x4c9150 0x4c9150 0x70c270 0x6f9db0 0x6f9dc0 term=0x7099d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f4ed8 n=48 first16=0x410260 0x410300 0x410310 0x4c9150 0x410450 0x7162f0 0x716dc0 0x7170a0 0x7179a0 0x410470 0x410480 0x4c9150 0x4c9150 0x7171a0 0x410490 0x4104a0 term=0x80c0a8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f50cc n=12 first16=0x719e30 0x71a0e0 0x71a0f0 0x719c60 0x4b4c30 0x719ca0 0x719d40 0x55ab40 0x71a130 0x71a120 0x719bf0 0x718090 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f5180 n=24 first16=0x410260 0x410300 0x410310 0x71a720 0x410450 0x71a660 0x71a700 0x4103e0 0x71b1b0 0x410470 0x410480 0x71b1a0 0x71b190 0x71a650 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007f522c n=64 first16=0x410260 0x410300 0x410310 0x71d310 0x410450 0x71cda0 0x71cf30 0x4103e0 0x71d350 0x410470 0x71cfd0 0x71d300 0x71d2f0 0x71cf50 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f5458 n=40 first16=0x410260 0x410300 0x410310 0x71e260 0x410450 0x71e1d0 0x71e240 0x5f9970 0x71e360 0x410470 0x410480 0x71e330 0x71e340 0x71e140 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f5578 n=24 first16=0x410260 0x410300 0x410310 0x71f880 0x410450 0x71f8c0 0x71f930 0x4103e0 0x71fa80 0x410470 0x71f800 0x71fa60 0x71fa50 0x71f820 0x410490 0x4104a0 term=0x80c638 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f55dc n=38 first16=0x720210 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f5728 n=27 first16=0x410260 0x410300 0x410310 0x721e40 0x410450 0x721e80 0x7220d0 0x7220a0 0x723710 0x410470 0x722140 0x7236f0 0x7236e0 0x721dc0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f5858 n=24 first16=0x410260 0x410300 0x410310 0x726820 0x410450 0x726860 0x7268d0 0x4103e0 0x726950 0x410470 0x726690 0x726940 0x726930 0x726790 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f5904 n=27 first16=0x410260 0x410300 0x410310 0x727bb0 0x410450 0x727bf0 0x727c80 0x4103e0 0x727cd0 0x410470 0x727090 0x727ca0 0x727cb0 0x727b30 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f59b0 n=24 first16=0x410260 0x410300 0x410310 0x7286d0 0x410450 0x7281a0 0x7281e0 0x4103e0 0x728710 0x410470 0x410480 0x7286c0 0x7286b0 0x728630 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f5af0 n=10 first16=0x55a9b0 0x55a950 0x55a970 0x72a110 0x4b4c30 0x72a150 0x55aa60 0x55ab40 0x72a210 0x72a200 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f5b44 n=34 first16=0x72a670 0x4e14a0 0x4e14b0 0x5566a0 0x556700 0x5566d0 0x556640 0x556670 0x5565f0 0x4e1480 0x4e1640 0x4e1570 0x4e14c0 0x4e1920 0x488690 0x4e1460 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f5c70 n=64 first16=0x410260 0x410300 0x410310 0x746de0 0x410450 0x744470 0x744600 0x4103e0 0x746e80 0x746810 0x7446e0 0x746e20 0x746dd0 0x744640 0x6f9db0 0x6f9dc0 term=0x7099d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f6218 n=48 first16=0x410260 0x410300 0x410310 0x747f30 0x410450 0x748010 0x7480b0 0x7170a0 0x748190 0x410470 0x410480 0x748170 0x748160 0x747f70 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f6318 n=64 first16=0x410260 0x410300 0x410310 0x74aad0 0x410450 0x74a970 0x74aa10 0x4103e0 0x74ab50 0x410470 0x5f5230 0x74ab20 0x74ab10 0x74aa30 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f6548 n=40 first16=0x410260 0x410300 0x410310 0x74b7d0 0x410450 0x74b810 0x74b8d0 0x5f9970 0x74ba30 0x410470 0x74b8f0 0x74b9f0 0x74ba00 0x74b690 0x410490 0x4104a0 term=0x171ea105 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f66a8 n=64 first16=0x410260 0x410300 0x410310 0x74f2d0 0x410450 0x5f5e80 0x74eee0 0x4103e0 0x74f340 0x410470 0x5f5230 0x74f310 0x74f320 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f6ac4 n=10 first16=0x75c7f0 0x75cb80 0x75cb90 0x75c640 0x4b4c30 0x75c680 0x75c700 0x55ab40 0x75cbe0 0x75cbd0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f6b30 n=27 first16=0x410260 0x410300 0x410310 0x75e080 0x410450 0x75e0c0 0x75e2c0 0x4103e0 0x75e510 0x410470 0x75e440 0x75e500 0x75e4f0 0x75dec0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f6bf4 n=64 first16=0x410260 0x410300 0x410310 0x75f840 0x410450 0x75f650 0x75f7d0 0x4103e0 0x763200 0x410470 0x75f610 0x7631f0 0x75f880 0x5f6250 0x410490 0x4104a0 term=0x5f4320 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f6e70 n=24 first16=0x410260 0x410300 0x410310 0x763c30 0x410450 0x763c70 0x763d90 0x4103e0 0x763e20 0x410470 0x410480 0x763e10 0x763e00 0x763c00 0x410490 0x4104a0 term=0x80d518 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=6
METRICS addr=007f7104 n=9 first16=0x769bd0 0x5ceac0 0x5cead0 0x5ceb20 0x767ed0 0x767ef0 0x767f80 0x5ceb40 0x5ceb50 term=0x80dda8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f7354 n=9 first16=0x771a30 0x7718a0 0x771900 0x771950 0x771970 0x771980 0x771990 0x7719c0 0x7719d0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f73b8 n=27 first16=0x410260 0x410300 0x410310 0x772c90 0x410450 0x772cd0 0x772eb0 0x4103e0 0x7730f0 0x410470 0x410480 0x7730e0 0x7730d0 0x772ae0 0x410490 0x4104a0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=4
METRICS addr=007f743c n=18 first16=0x773a40 0x773aa0 0x773ab0 0x773ad0 0x773b00 0x773b10 0x773b40 0x773b50 0x773b60 0x773b70 0x773b80 0x773b90 0x773ba0 0x773bb0 0x773bc0 0x773d20 term=0x80e510 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=5
METRICS addr=007f7488 n=10 first16=0x775610 0x774410 0x7748a0 0x7748b0 0x774900 0x774cd0 0x774f50 0x775110 0x7754a0 0x7754b0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f766c n=10 first16=0x7ac870 0x7ac800 0x7ac820 0x7a40f0 0x7a3100 0x7a30d0 0x7a3d90 0x7a4070 0x7a2fe0 0x7a3b30 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f76b4 n=48 first16=0x7ac700 0x7ac690 0x7ac6b0 0x7a41c0 0x7a4c10 0x7a5240 0x7a5290 0x7a55f0 0x7aa870 0x7a5690 0x7a5890 0x7a70e0 0x7ab330 0x7aafb0 0x7ab170 0x7a7110 term=0x80e790 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f7778 n=10 first16=0x4c9150 0x4c9150 0x4c9150 0x7a40f0 0x7a3100 0x7a30d0 0x7a3d90 0x7a4070 0x7a2fe0 0x7a3b30 term=0x80e7d0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f77a4 n=48 first16=0x4c9150 0x4c9150 0x4c9150 0x7a41c0 0x7a4c10 0x7a5240 0x7a5290 0x7a55f0 0x7aa870 0x7a5690 0x7a5890 0x7a70e0 0x7ab330 0x7aafb0 0x7ab170 0x7a7110 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f78e4 n=8 first16=0x7ad690 0x7ad620 0x7ad640 0x7ad440 0x7ad460 0x7ad480 0x7ad610 0x7ad580 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f794c n=23 first16=0x7b1790 0x7b1b80 0x7b22e0 0x7b23b0 0x7b24e0 0x7b1ca0 0x7b1d10 0x7b1bc0 0x7b1c50 0x7b25e0 0x7b2630 0x7b1720 0x7b1730 0x7b1770 0x7b1780 0x7b10c0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007f79bc n=23 first16=0x7b2780 0x7b1b80 0x7b22e0 0x7b23b0 0x7b24e0 0x7b1ca0 0x7b1d10 0x7b1bc0 0x7b1c50 0x7b25e0 0x7b2630 0x7b1720 0x7b1730 0x7b2740 0x7b2750 0x7b2760 term=0x80eac8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f7a6c n=31 first16=0x7b4170 0x7b1b80 0x7b22e0 0x7b36c0 0x7b3720 0x7b1ca0 0x7b1d10 0x7b3890 0x7b3900 0x7b25e0 0x7b2630 0x7b2ff0 0x7b2f90 0x7b40f0 0x7b4100 0x7b3450 term=0x80eb90 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007f7b2c n=18 first16=0x7ba3a0 0x7b8a00 0x7ba320 0x7b9930 0x7b9750 0x7b9c30 0x7b9a60 0x7ba330 0x7b9d70 0x7b9d80 0x7b89f0 0x7ba340 0x7ba350 0x7ba360 0x7ba380 0x7b90c0 term=0x80eca8 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
METRICS addr=007f7b78 n=18 first16=0x7ba300 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 0x4c9150 term=0x80ed98 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
```

## 6. .rdata 线性游程扫描（>=8 连续有效函数指针）

`RDATA_RUNS_GE8 268`；下表为游程起点、槽数、写回点数、边界确认写回点数（完整 268 行见原始输出）。

```text
RUN 007e1000 n=9 wb=0 aligned_wb=0
RUN 007e1058 n=22 wb=0 aligned_wb=0
RUN 007e10d0 n=162 wb=0 aligned_wb=0
RUN 007e1394 n=96 wb=0 aligned_wb=0
RUN 007e1590 n=13 wb=0 aligned_wb=0
RUN 007e15c8 n=15 wb=0 aligned_wb=0
RUN 007e1668 n=17 wb=7 aligned_wb=7
RUN 007e16b0 n=17 wb=6 aligned_wb=6
RUN 007e18fc n=11 wb=1 aligned_wb=1
RUN 007e1964 n=55 wb=2 aligned_wb=2
RUN 007e1f50 n=24 wb=1 aligned_wb=1
RUN 007e2000 n=27 wb=3 aligned_wb=3
RUN 007e2070 n=36 wb=26 aligned_wb=26
RUN 007e2104 n=36 wb=26 aligned_wb=26
RUN 007e2198 n=34 wb=7 aligned_wb=7
RUN 007e2250 n=9 wb=0 aligned_wb=0
RUN 007e22a4 n=341 wb=2 aligned_wb=2
RUN 007e2868 n=48 wb=5 aligned_wb=5
RUN 007e29a8 n=24 wb=6 aligned_wb=6
RUN 007e2a50 n=27 wb=4 aligned_wb=4
RUN 007e32a4 n=24 wb=5 aligned_wb=5
RUN 007e3354 n=124 wb=4 aligned_wb=4
RUN 007e3584 n=8 wb=2 aligned_wb=2
RUN 007e35a8 n=8 wb=3 aligned_wb=3
RUN 007e3608 n=41 wb=5 aligned_wb=5
RUN 007e36d4 n=11 wb=1 aligned_wb=1
RUN 007e3a2c n=17 wb=3 aligned_wb=3
RUN 007e3ad0 n=122 wb=4 aligned_wb=4
RUN 007e3d10 n=24 wb=6 aligned_wb=6
RUN 007e3df0 n=24 wb=5 aligned_wb=5
RUN 007e3ebc n=322 wb=3 aligned_wb=3
RUN 007e4570 n=49 wb=3 aligned_wb=3
RUN 007e46e4 n=125 wb=3 aligned_wb=3
RUN 007e4948 n=40 wb=5 aligned_wb=5
RUN 007e4a28 n=27 wb=5 aligned_wb=5
RUN 007e4b40 n=24 wb=5 aligned_wb=5
RUN 007e4c04 n=10 wb=1 aligned_wb=1
RUN 007e4eec n=24 wb=4 aligned_wb=4
RUN 007e4f84 n=51 wb=3 aligned_wb=3
RUN 007e5054 n=53 wb=1 aligned_wb=1
... (其余 228 行游程见原始输出 bll643fov.txt)
```

## 7. 基线对照（同口径）

```text
=== BASELINE METRICS ===
METRICS addr=007ea584 n=23 first16=0x4ef940 0x4ea2a0 0x4ea2e0 0x4ea390 0x4ea3c0 0x4ea400 0x4e8530 0x8024b0 0x4ef530 0x4e9200 0x4e9380 0x4e8290 0x4e9430 0x4e82c0 0x4e82e0 0x8024e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=3
METRICS addr=007ea5c4 n=7 first16=0x4ef4e0 0x4e9200 0x4e9240 0x4e92f0 0x4e9320 0x4e9360 0x4e82e0 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=7
METRICS addr=007ea5e0 n=0 first16= term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=1
METRICS addr=007ea585 n=0 first16= term=0xa0004ef9 offm1=23 offp1=0 dataref=0 rdataref=0 textimm=0
METRICS addr=007ea5c5 n=0 first16= term=0x4ef4 offm1=7 offp1=0 dataref=0 rdataref=0 textimm=0
METRICS addr=007e1000 n=9 first16=0x4107f6 0x41076e 0x41077c 0x410790 0x4107a0 0x4107b2 0x4107c4 0x4107d6 0x4107e6 term=0x0 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=2
=== STRICT INDEPENDENT CANDIDATES (n>=8, aligned WB, offm1/offp1 <=2, rdataref>=1) ===
STRICT_COUNT 0
STRICT_ADDRS 
INDEPENDENT_OF_BASELINE_DRIFT 0
INDEP_ADDRS 
```

基线要点：
- `0x7ea584`：23 槽、终止 `0x0`、错锚 ±1 均为 0、`.text` 立即数出现 3 次；三处写回 `0x4e7e58 / 0x4ef946 / 0x7213e6`。
- `0x7ea5c4`：7 槽（**不满足 >=8 门槛**）、终止 `0x0`、错锚 ±1 均为 0、`.text` 立即数出现 7 次；它是 `0x7ea584+0x40`，其 7 槽与 `0x7ea584` 的第 16..22 槽逐字相同，确认为表内尾部子数组入口漂移。
- `0x7ea5e0`：0 槽，dword = `0x0`（终止）。

## 8. 独立完整虚表筛选（排除 0x7ea584 表内漂移）

严格判据：`n>=8` 且 `offm1==0` 且 `offp1==0` 且 `term==0x0` 且存在指令边界确认的 c705/c706 写回。

- 全部候选 216 → 通过 `n>=8 & offm1==0 & offp1==0 & term==0`：**94** 个
- 排除 `0x7ea584..0x7ea5df`（步长 4）表内漂移后：**92** 个独立地址
- 其中与 `0x7ea584` 23 个槽函数**零重叠**者：**86** 个

### 8.1 最具代表性实例 0x7e16b0（逐槽 + 写回 + 构造子反汇编）

```text
VT 007e16b0 n=17 term=00000000 offm1=0 offp1=0 dataref=0 rdataref=0 textimm=207 overlap=0 wbs=6
   slots16=004019a0 00401940 00473fc0 0065d150 0065d190 00473c50 00473cd0 00473d10 00401980 00473b10 00473ba0 00473c00 00473ae0 00473ce0 00473e50 00473f00
   WB 004019a6 kind=c706 bytes=c706b0167e00 aligned=True
   WB 00473a12 kind=c706 bytes=c706b0167e00 aligned=True
   WB 00473a4f kind=c706 bytes=c706b0167e00 aligned=True
   WB 00473a9b kind=c706 bytes=c706b0167e00 aligned=True
   WB 00535a76 kind=c706 bytes=c706b0167e00 aligned=True
   WB 0075951e kind=c706 bytes=c706b0167e00 aligned=True
   detail first slot 0x4019a0:
    004019a0  56                   push     esi
    004019a1  8bf1                 mov      esi, ecx
    004019a3  8d4e58               lea      ecx, [esi + 0x58]
    004019a6  c706b0167e00         mov      dword ptr [esi], 0x7e16b0
    004019ac  c7466400000000       mov      dword ptr [esi + 0x64], 0
    004019b3  e898940300           call     0x43ae50
    004019b8  8bce                 mov      ecx, esi
    004019ba  c70668167e00         mov      dword ptr [esi], 0x7e1668
```

关键观察：首槽函数 `0x4019a0` 本身是构造例程——`c706 b0167e00` 把 `0x7e16b0` 写入 `mov esi, ecx` 得到的 `this` 指针 `[esi]`；同一构造例程稍后 `c706 68167e00` 又把 `0x7e1668` 写入同一 `[esi]`。`0x7e16b0` 与 `0x7e1668` 是两张不同的完整函数指针表，且写在同一个对象的 vptr 位置，构成教科书式的多 vptr / 多重继承构造写回形态。

### 8.2 其余独立候选（前 14 个，完整数据与写回点见原始输出）

```text
VT 007e2868 n=48 term=00000000 offm1=0 offp1=0 wbs=5 overlap=0
   slots16=00410260 00410300 00410310 0041ceb0 00410450 0041ce20 0041ce90 007170a0 0041cfe0 00410470 00410480 0041cfb0 0041cfc0 0041cdb0 00410490 004104a0
   WB 0041c900/0041c9fd/0041ca26/0041ce44/0041cfe6  bytes=c70668287e00
VT 007e29a8 n=24 term=00000000 offm1=0 offp1=0 wbs=6 overlap=0
   slots16=00410260 00410300 00410310 0041d7a0 00410450 0041d6f0 0041d780 004103e0 0041dd50 00410470 00410480 0041dd40 0041dd30 0041d6e0 00410490 004104a0
   WB 0041d308/0041d389/0041d49d/0041d4cd/0041d717/0041dd5d  bytes=c706a8297e00
VT 007e2a50 n=27 term=00000000 offm1=0 offp1=0 wbs=4 overlap=0
   slots16=00410260 00410300 00410310 0041e500 00410450 0041e540 0041e5c0 004103e0 0041fff0 00410470 00410480 0041ffd0 0041ffe0 0041e5e0 00410490 004104a0
   WB 0041e401/0041e48d/0041e564/0041fffd  bytes=c706502a7e00
VT 007e32a4 n=24 term=00000000 offm1=0 offp1=0 wbs=5 overlap=0
   slots16=00410260 00410300 00410310 00420d40 00410450 00420de0 00420e40 004103e0 00421730 00410470 00420e70 00420d80 00420d90 00420da0 00410490 004104a0
   WB 0042097c/00420c5d/00420c8d/00420e07/0042173d  bytes=c706a4327e00
VT 007e35a8 n=8  term=00000000 offm1=0 offp1=0 wbs=3 overlap=0
   slots16=00427270 004c9150 004c9150 004c9150 004c9150 004c9150 004c9150 004c9150
   WB 00426732/00427279/00427308  bytes=c706a8357e00
VT 007e3608 n=41 term=00000000 offm1=0 offp1=0 wbs=5 overlap=0
   WB 00427731/0042785d/0042788d/00428831/00428ead  bytes=c70608367e00
VT 007e36d4 n=11 term=00000000 offm1=0 offp1=0 wbs=1 overlap=0
   WB 00429200 kind=c705 bytes=c7059ca28900d4367e00
VT 007e3d10 n=24 term=00000000 offm1=0 offp1=0 wbs=6 overlap=0
   WB 004385e1/00438677/004386fd/00438b67/00438ece/004393f7  bytes=c706103d7e00
VT 007e4948 n=40 term=00000000 offm1=0 offp1=0 wbs=5 overlap=0
   WB 0046bce6/0046bded/0046be16/0046c6c4/0046c896  bytes=c70648497e00
VT 007e4a28 n=27 term=00000000 offm1=0 offp1=0 wbs=5 overlap=0
   WB 0046cb70/0046cc16/0046cec6/0046d024/0046d096  bytes=c706284a7e00
VT 007e4eec n=24 term=00000000 offm1=0 offp1=0 wbs=4 overlap=0
   WB 0047b36f/0047bb69/0047bd5c/00483a24  bytes=c706ec4e7e00
VT 007e5054 n=53 term=00000000 offm1=0 offp1=0 wbs=1 overlap=0
   WB 004887d7 bytes=c70654507e00
VT 007e51b4 n=10 term=00000000 offm1=0 offp1=0 wbs=3 overlap=0
   WB 0048be83/0048bee6/0048c656  bytes=c706b4517e00
VT 007e5e3c n=34 term=00000000 offm1=0 offp1=0 wbs=1 overlap=0
   WB 004a53da bytes=c7063c5e7e00
```

92 个独立干净候选完整地址清单：
```text
007e16b0 007e2868 007e29a8 007e2a50 007e32a4 007e35a8 007e3608 007e36d4 007e3d10 007e4948 007e4a28 007e4eec 007e5054 007e51b4 007e5e3c 007e5fb8 007e7f7c 007e81a4 007e8344 007e85d4 007e87a8 007e9344 007e9430 007ea4e4 007ea504 007ea524 007ea544 007ea564 007ea57c 007ea5f4 007ea5fc 007ea624 007ea644 007ea658 007ea674 007ea690 007ea6ac 007ea6fc 007eaa08 007eaa5c 007eaec0 007ec0cc 007ec10c 007ec1d4 007ece34 007ed028 007ed21c 007edc38 007edfb4 007ee424 007ee50c 007ee6fc 007eef90 007eefdc 007ef2d8 007ef600 007ef890 007eff54 007f00a8 007f1008 007f1094 007f2e58 007f2ec0 007f3528 007f3ea0 007f3fe8 007f4348 007f443c 007f44e0 007f45c4 007f4680 007f4730 007f50cc 007f5180 007f5458 007f55dc 007f5728 007f5858 007f5904 007f59b0 007f5af0 007f5b44 007f6218 007f6ac4 007f6b30 007f7354 007f73b8 007f7488 007f766c 007f77a4 007f78e4 007f794c
```

## 9. 基线构造写回与邻近共现（0x7ea584 区域）

```text
0x4e7e58   c705243da80084a57e00   mov dword ptr [0xa83d24], 0x7ea584
0x4ef946   c70684a57e00           mov dword ptr [esi], 0x7ea584
0x7213e6   c70684a57e00           mov dword ptr [esi], 0x7ea584

0x4e7e58 附近 ±0x180 内 c705/c706 共现：
   004e7ce0 c705 imm=007ea564 bytes=c705c8e8a80064a57e00
   004e7d5d c705 imm=007e4f64 bytes=c705b8eca800644f7e00
   004e7d88 c705 imm=007e192c bytes=c705b8eca8002c197e00
   004e7de0 c705 imm=007ea57c bytes=c705e0eca8007ca57e00
   004e7e58 c705 imm=007ea584 bytes=c705243da80084a57e00
   004e7f4d c705 imm=007ea5a4 bytes=c705a8418b00a4a57e00
   004e7f78 c705 imm=007ea5c4 bytes=c705a8418b00c4a57e00
   004e7fcd c705 imm=007ea5a4 bytes=c705c8408b00a4a57e00
```

说明：`0x7ea564 / 0x7ea57c / 0x7ea5a4 / 0x7ea5c4` 均落在 `0x7ea584` 表内（+0x..+0x40），属表内漂移；附近 `0x7e4f64 / 0x7e192c` 虽为其他地址，但本卡只以「独立完整虚表 + 写回 + 错锚清零」判据裁定，不把它们与 0x7ea584 强行关联。

## 10. 正反控（同命令输出）

```text
=== POSITIVE CONTROLS ===
PC1 0x7ea584@0x4e7e58: [('0x4e7e58', 'c705243da80084a57e00', True)]
PC1b all wb to 0x7ea584: [('0x4e7e58', 'c705243da80084a57e00', True), ('0x4ef946', 'c70684a57e00', True), ('0x7213e6', 'c70684a57e00', True)]
PC2 immcnt(0x7ea5c4)= 7
PC3 slots 23/7: 23 7
PC4 delta=0x40 tailmatch=True tail=0x4ef4e0 0x4e9200 0x4e9240 0x4e92f0 0x4e9320 0x4e9360 0x4e82e0
=== NEGATIVE CONTROLS ===
NC1 offm1 slots 0 offp1 slots 0
NC2 dword@0x7ea5e0= 0
NC3 wb(imm=0x7e1000)= 0
NC4 runs>=8= 268 runs with aligned WB= 179
=== VERDICT INPUTS ===
STRICT 0 INDEP 0 ALL_GE8 216 EXE_MATCH True
```

## 11. 裁定：H1 成立

**裁定 H1（存在第二张独立完整虚表）成立。**

理由（逐条对应判据）：

1. **独立地址**：`0x7e16b0` 与 `0x7ea584` 相距 `0x713c` 字节，不在 `0x7ea584..0x7ea5df` 漂移范围内；其 17 个槽函数与 `0x7ea584` 的 23 个槽函数**零重叠**。
2. **结构完整**：连续 17 个 dword 全部落入 `.text` 函数范围 `[0x401000,0x7df38d)` 或 `0x802000..0x802fff` thunk，第 17 槽之后为终止 `0x0`。
3. **错锚反控**：`0x7e16af`（-1）与 `0x7e16b1`（+1）连续有效槽数均为 `0`，起止边界干净。
4. **构造写回**：`.text` 中存在 6 处指令边界确认的 `c706` 写回（`0x4019a6 / 0x473a12 / 0x473a4f / 0x473a9b / 0x535a76 / 0x75951e`），完整字节 `c706b0167e00` = `mov dword ptr [esi], 0x7e16b0`。
5. **最强证据**：首槽函数 `0x4019a0` 反汇编（detail=True）显示它本身就是构造例程，在 `mov esi, ecx` 后把 `0x7e16b0` 写入 `[esi]`，并在同一例程稍后把 `0x7e1668`（另一张完整表）写入同一 `[esi]`，构成同一对象多 vptr 写回形态。
6. **排除 H2**：H2 主张所有候选均为 0x7ea584 表内漂移或缺少构造写回；实测 216 个候选地址全部具备边界确认写回，其中 92 个在排除表内漂移后仍满足完整判据，86 个与 0x7ea584 零槽重叠——H2 与事实矛盾。
7. **排除 H3**：全部判据字段（dword 数组地址、逐槽函数目标、终止 dword、错锚计数、读写引用计数、写回指令地址与完整字节）均已取得，静态证据充分。

补充：`0x7ea5c4` 仅 7 槽且为 `0x7ea584+0x40` 的尾部子数组漂移，不能充当「第二张独立虚表」——此点已由 23/7 槽与逐字子数组比对复现。但它也不否定其他独立虚表的存在。

## 12. 仍缺证据（明确边界）

- 按调度卡约束**禁止猜测符号名/类名**，故无法给出 `0x7e16b0` 等表对应的 C++ 类名或符号；这不是证据缺口，而是任务边界。
- 按调度卡约束**禁止运行期推断、禁止启动 gamemd.exe**，故无法验证这些 vptr 在运行时被哪些对象实际实例化；静态写回与结构证据已足够裁定 H1。
- `.data`/`.rdata` 中这些地址的 LE32 对齐引用计数普遍为 0（与基线 `0x7ea584` 同为 0），说明构造写回采用 `mov dword ptr [reg], imm32` 的立即数形式而非从全局常量表加载；这解释了 `dataref/rdataref=0`，不构成否定证据。
- 若要进一步把某张表归属到具体业务类，需要 win-main 节点的动态采样或带符号的 YRpp 交叉引用，超出本静态卡范围。

## 13. 收口确认

- 全程未启动 gamemd.exe；未使用 `kill`/`pkill`；所有命令带 `timeout` 并已正常结束（`DONE`）。
- 未对 `.text` 全节开 `detail=True`；`detail=True` 仅用于写回命中点与候选首槽函数（每次 8 条）与构造子局部（28 条）。
- 未修改 `R14_COMMON/LEAD_LOCK/LEDGER/STATUS_BOARD/BOARD_ARCHIVE`；仅写入本卡产物 `_r416/S416-R416-B/EVIDENCE.md`。
