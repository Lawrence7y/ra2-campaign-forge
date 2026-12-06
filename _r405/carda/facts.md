# R405 Card A · 0x407b61 双 vtable 常数静态取证

- 二进制：`/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- SHA256：`73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- ImageBase：`0x400000`；capstone 5.0.7，pefile 2024.8.26

## 裁决

**H1** — 两个常数均落在可读数据段，各自 0x40 字节全部为指向可执行段的 dword，两个表内容不同且地址相距 0xF254（>0x1000），支持两套不同 vtable；symbols.json 显式标注 0x7f0904=RawFileClass、0x7e16b0=CCFileClass。

## 最关键地址 + hex 证据

- `0x407bb3` hex=`e85f123c0083c404` — positive control site (call)
- `0x407bc2` hex=`e8b94e2500eb0233` — positive control site (call)
- `0x407bcd` hex=`89467c741c8b1055` — positive control site (mov)
- `0x407bf5` hex=`e81d123c0083c404` — positive control site (call)
- `0x407c04` hex=`e8e7bd0600eb0233` — positive control site (call)
- `0x407c0d` hex=`89467c8b4e7c3bcd` — positive control site (mov)
- vtable `0x7f0904` sec=`.rdata` head16=`a0d3650040194000c0ca650050d16500` slot0x28=`0x65cf00` — 0x65cf00:56 push esi | 0x65cf01:8bf1 mov esi, ecx | 0x65cf03:57 push edi
- vtable `0x7e16b0` sec=`.rdata` head16=`a019400040194000c03f470050d16500` slot0x28=`0x473ba0` — 0x473ba0:8b4158 mov eax, dword ptr [ecx + 0x58] | 0x473ba3:85c0 test eax, eax | 0x473ba5:8b442408 mov eax, dword ptr [esp + 8]
- 两表地址差 `0xf254`（十进制 62036）；0x40 内不同槽索引 `[0, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]`；slot 0x28 相同 = `False`

## 写入点 [esi+0x7c] 与调用

- `0x407ba8` bytes=`896e7c` `mov dword ptr [esi + 0x7c], ebp`
- `0x407bcd` bytes=`89467c` `mov dword ptr [esi + 0x7c], eax`
- `0x407beb` bytes=`896e7c` `mov dword ptr [esi + 0x7c], ebp`
- `0x407c0d` bytes=`89467c` `mov dword ptr [esi + 0x7c], eax`
- call `0x407b82` bytes=`ff15e8117e00` `call dword ptr [0x7e11e8]`
- call `0x407b8b` bytes=`e820aaffff` `call 0x4025b0`
- call `0x407b95` bytes=`ff15ec117e00` `call dword ptr [0x7e11ec]`
- call `0x407ba6` bytes=`ff10` `call dword ptr [eax]`
- call `0x407bb3` bytes=`e85f123c00` `call 0x7c8e17`
- call `0x407bc2` bytes=`e8b94e2500` `call 0x65ca80`
- call `0x407bd7` bytes=`ff5214` `call dword ptr [edx + 0x14]`
- call `0x407be9` bytes=`ff10` `call dword ptr [eax]`
- call `0x407bf5` bytes=`e81d123c00` `call 0x7c8e17`
- call `0x407c04` bytes=`e8e7bd0600` `call 0x4739f0`
- call `0x407c1e` bytes=`ff5214` `call dword ptr [edx + 0x14]`
- call `0x407c30` bytes=`ff501c` `call dword ptr [eax + 0x1c]`
- call `0x407c51` bytes=`e8ba090000` `call 0x408610`
- call `0x407c6e` bytes=`ff5028` `call dword ptr [eax + 0x28]`

## 交叉引用 / 正反控

- `0x7f0904` lite-operand=0，.text 裸 dword=4，全文件裸 dword=4，全段 dword 引用=4
- `0x7e16b0` lite-operand=14，.text 裸 dword=207，全文件裸 dword=207，全段 dword 引用=207
- `0x7f0914` lite-operand=0，.text 裸 dword=0，全文件裸 dword=0，全段 dword 引用=0
- `0x7e16c0` lite-operand=0，.text 裸 dword=0，全文件裸 dword=0，全段 dword 引用=0
- 正控：6 个调度卡地址全部在反汇编窗口中 = `True`，hex 全部实测 = `True`
- 正控细分：mov 写入点 `['0x407bcd', '0x407c0d']`（0x407bcd / 0x407c0d）；call 点 `['0x407bb3', '0x407bc2', '0x407bf5', '0x407c04']`（分配 0x7c8e17 ×2 + 构造 0x65ca80 / 0x4739f0 ×2）
- 反控：0x7f0914 / 0x7e16c0 的 lite 计数 = `{'0x7f0914': 0, '0x7e16c0': 0}`

## 符号命中（仅显式）

- `0x7f0904` literal_in_symbols=True，exact_int_hits=0，string_hits=1
- `0x7e16b0` literal_in_symbols=True，exact_int_hits=0，string_hits=1
- `0x7f0914` literal_in_symbols=False，exact_int_hits=0，string_hits=0
- `0x7e16c0` literal_in_symbols=False，exact_int_hits=0，string_hits=0

## 已排除 / 仍缺

- 排除：两常数均位于可读数据段 .rdata 且各自 0x40 槽目标全部落在可执行 .text，未被误读为 vtable（H2 排除）。
- 排除：两表地址差 0xF254，不相邻；slot 0x28 目标不同（0x65cf00 vs 0x473ba0）；symbols.json 明确归属两个不同类 RawFileClass / CCFileClass，不支持相邻子对象或多接口布局（H3 排除）。
- 仍缺：接口身份已由 symbols.json 显式确定（RawFileClass / CCFileClass），但 C++ 语义层的方法名/签名在 symbols.json 中未给出 vfunc[10] 名称，仅给出静态槽目标函数地址。
- 仍缺：无运行期类型信息（RTTI/COM QueryInterface 轨迹），本轮禁止运行期推断。

## 补充实测（调用点 / 构造子 / slot 字节 / 符号片段）

- call-site `0x407c5e` bytes=`8b17` `mov edx, dword ptr [edi]`
- call-site `0x407c60` bytes=`8b4e7c` `mov ecx, dword ptr [esi + 0x7c]`
- call-site `0x407c63` bytes=`89969c000000` `mov dword ptr [esi + 0x9c], edx`
- call-site `0x407c69` bytes=`6a01` `push 1`
- call-site `0x407c6b` bytes=`8b01` `mov eax, dword ptr [ecx]`
- call-site `0x407c6d` bytes=`55` `push ebp`
- call-site `0x407c6e` bytes=`ff5028` `call dword ptr [eax + 0x28]`
- ctor `0x65ca80` expect=0x7f0904 immediate_hits=1 raw40=8bc183caff33c98950108950148b5424
- ctor `0x4739f0` expect=0x7e16b0 immediate_hits=2 raw40=568bf1e8387000006a006a008d4e58e8
- slot0x28 `0x7f092c` bytes=`00cf6500` dword=`0x65cf00` index=10
- slot0x28 `0x7e16d8` bytes=`a03b4700` dword=`0x473ba0` index=10
- SYMSNIP 0x7f0904 path=`/classes/RawFileClass/vtable_va` match=`7F0904` snippet=`007F0904`
- SYMSNIP 0x7e16b0 path=`/classes/CCFileClass/vtable_va` match=`7E16B0` snippet=`007E16B0`
- CLASS 0x7e16b0 -> `CCFileClass` kind=V vfunc_count=17 bases=['CCFileClass', 'CDFileClass', 'BufferIOFileClass', 'RawFileClass', 'FileClass'] vfunc[10]=00473BA0 TD=00815E58 COL=007FA590
- CLASS 0x7f0904 -> `RawFileClass` kind=V vfunc_count=17 bases=['RawFileClass', 'FileClass'] vfunc[10]=0065CF00 TD=00815DF8 COL=00808790
- 0x7f0904 rawref `0x65ca05` context_hex=`90909090909090568bf1c70604097f00ff151c097f0084c0742a8b46`
- 0x7f0904 rawref `0x65caaa` context_hex=`89481c6689481e884820c70004097f00c20400909090909090909090`
- 0x7f0904 rawref `0x65d3a5` context_hex=`90909090909090568bf1c70604097f00ff151c097f0084c0742a8b46`
- 0x7f0904 rawref `0x6c77cb` context_hex=`7c2466c644246800c744244804097f00e8ec52f9ff8d4c24446a01e8`

## 复算命令

```bash
python3 /home/t628/projects/ra2-campaign-forge/_r405/carda/forensic_a.py
```
