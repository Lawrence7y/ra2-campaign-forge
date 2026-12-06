# R209-S18 执行卡 A 结论（全部数值实测）

目标 `ra2bench/gamemd.exe`，4825360 B，sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`。

## 1. 资源段普查

| Type | leaves | 声明字节 | 无文件 backing 的 leaf |
|---|---:|---:|---:|
| id:1 | 1 | 308 | 0 |
| id:3 | 7 | 5528 | 0 |
| id:4 | 1 | 150 | 0 |
| id:5 | 98 | 85578 | 0 |
| id:12 | 1 | 20 | 0 |
| id:14 | 4 | 122 | 0 |
| id:16 | 1 | 1032 | 0 |

字符串表（Word 长度前缀 UTF-16LE，对本二进制按 Type `id:5` 实测：leaf 98、字节 85578）：解码字符串 **581**、含 `CLSID` **0**。
正控 1（字符串 >= 100）：**PASS**（实测 581）。

## 2. 资源文本 GUID

资源 leaf 中 `{8-4-4-4-12}` GUID：出现 0 次、唯一 **0** 个；整段 `.rsrc` 裸扫 ascii 0 / utf16 0；整镜像裸扫 ascii 0 / utf16 0。
`CLSID` 字面量：整镜像 ascii 8 / utf16 0，`.rsrc` ascii 0 / utf16 0。

## 3. 注册函数 78 个 rclsid

`mov esi,[0x7e15d8]` 命中 1 处；模板区间 `0x6bc43f..0x6bd7a6` 内 `call esi` **78** 处；恢复 rclsid **78** 个（唯一 VA 78，唯一 GUID 78）。
正控 2（78 且互异）：**PASS**。

| # | call | rclsid VA | GUID | pUnk push 来源 |
|---:|---|---|---|---|
| 1 | 0x6bc445 | 0x7e9520 | `{B45A4A81-86DA-11D1-B706-00A024DDAFD1}` | static_imm:0xa8e8c8 |
| 2 | 0x6bc482 | 0x7e9540 | `{B48FA168-646F-11D2-9B74-00104B972FE8}` | reg:eax |
| 3 | 0x6bc4bf | 0x7e9720 | `{0E272DCD-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 4 | 0x6bc4fc | 0x7e95e0 | `{5AF2CE7B-0634-11D2-ACA4-006008055BB5}` | reg:eax |
| 5 | 0x6bc539 | 0x7e9740 | `{0E272DCE-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 6 | 0x6bc576 | 0x7e9570 | `{0CF2BCE7-36E4-11D2-B8D8-006008C809ED}` | reg:eax |
| 7 | 0x6bc5b3 | 0x7e9580 | `{D7F754C6-391C-11D2-9B64-00104B972FE8}` | reg:eax |
| 8 | 0x6bc5f0 | 0x7e9950 | `{CF56B38A-240D-11D2-817C-006008055BB5}` | reg:eax |
| 9 | 0x6bc62d | 0x7e9930 | `{C1BF99CE-1A8C-11D2-8175-006008055BB5}` | reg:eax |
| 10 | 0x6bc66a | 0x7e9940 | `{B825CB22-200E-11D2-9FA9-0060089AD458}` | reg:eax |
| 11 | 0x6bc6a7 | 0x7e98f0 | `{6F9C48F0-1207-11D2-8174-006008055BB5}` | reg:eax |
| 12 | 0x6bc6e4 | 0x7e9910 | `{C53DD372-151E-11D2-8175-006008055BB5}` | reg:eax |
| 13 | 0x6bc721 | 0x7e9920 | `{C53DD373-151E-11D2-8175-006008055BB5}` | reg:eax |
| 14 | 0x6bc75e | 0x7e9750 | `{0B4CA41C-B3A7-11D1-B457-006097C6A979}` | reg:eax |
| 15 | 0x6bc79b | 0x7e9900 | `{FFDAC848-1517-11D2-8175-006008055BB5}` | reg:eax |
| 16 | 0x6bc7d8 | 0x7e9730 | `{54822258-D8A8-11D1-B462-006097C6A979}` | reg:eax |
| 17 | 0x6bc815 | 0x7e9850 | `{F73125BA-1054-11D2-8172-006008055BB5}` | reg:eax |
| 18 | 0x6bc852 | 0x7e98d0 | `{94112424-E403-11D3-8E6E-005004AAB2FB}` | reg:eax |
| 19 | 0x6bc88f | 0x7e98e0 | `{70DE3921-1E26-11D5-8F95-00A024834B9C}` | reg:eax |
| 20 | 0x6bc8cc | 0x7e9860 | `{0679E981-AD9D-11D3-BE16-00104B62A16C}` | reg:eax |
| 21 | 0x6bc909 | 0x7e9870 | `{335AAFE4-2DA6-11D5-BE22-00104B62A16C}` | reg:eax |
| 22 | 0x6bc946 | 0x7e9880 | `{0679E982-AD9D-11D3-BE16-00104B62A16C}` | reg:eax |
| 23 | 0x6bc983 | 0x7e9890 | `{5230C9A8-846A-47EC-BDA2-7E95445E1D49}` | reg:eax |
| 24 | 0x6bc9c0 | 0x7e98a0 | `{1D016B81-B24B-11D3-BE16-00104B62A16C}` | reg:eax |
| 25 | 0x6bc9fd | 0x7e98b0 | `{0679E983-AD9D-11D3-BE16-00104B62A16C}` | reg:eax |
| 26 | 0x6bca3a | 0x7e98c0 | `{4104D740-D507-11D3-8C38-00A0C933BE44}` | reg:eax |
| 27 | 0x6bca77 | 0x7e9810 | `{4F0EC393-0A55-11D2-ACA7-006008055BB5}` | reg:eax |
| 28 | 0x6bcab4 | 0x7e9790 | `{2EBB6D66-0D4D-11D2-8172-006008055BB5}` | reg:eax |
| 29 | 0x6bcaf1 | 0x7e9650 | `{0E272DC1-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 30 | 0x6bcb2e | 0x7e9800 | `{4F0EC392-0A55-11D2-ACA7-006008055BB5}` | reg:eax |
| 31 | 0x6bcb6b | 0x7e97e0 | `{C02D1590-0A2A-11D2-ACA7-006008055BB5}` | reg:eax |
| 32 | 0x6bcba8 | 0x7e97f0 | `{C02D1591-0A2A-11D2-ACA7-006008055BB5}` | reg:eax |
| 33 | 0x6bcbe5 | 0x7e97a0 | `{42F3A646-0789-11D2-ACA5-006008055BB5}` | reg:eax |
| 34 | 0x6bcc22 | 0x7e97b0 | `{42F3A647-0789-11D2-ACA5-006008055BB5}` | reg:eax |
| 35 | 0x6bcc5f | 0x7e97c0 | `{54F6E432-09ED-11D2-ACA5-006008055BB5}` | reg:eax |
| 36 | 0x6bcc9c | 0x7e97d0 | `{54F6E433-09ED-11D2-ACA5-006008055BB5}` | reg:eax |
| 37 | 0x6bccd9 | 0x7e9760 | `{0E272DCF-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 38 | 0x6bcd16 | 0x7e9780 | `{D1DBA64E-0778-11D2-ACA5-006008055BB5}` | reg:eax |
| 39 | 0x6bcd53 | 0x7e9770 | `{61DE341E-0774-11D2-ACA5-006008055BB5}` | reg:eax |
| 40 | 0x6bcd90 | 0x7e9590 | `{DCBD42EA-0546-11D2-ACA4-006008055BB5}` | reg:eax |
| 41 | 0x6bcdcd | 0x7e95c0 | `{AE8B33DB-061C-11D2-ACA4-006008055BB5}` | reg:eax |
| 42 | 0x6bce0a | 0x7e95b0 | `{AE8B33D9-061C-11D2-ACA4-006008055BB5}` | reg:eax |
| 43 | 0x6bce47 | 0x7e95a0 | `{AE8B33D8-061C-11D2-ACA4-006008055BB5}` | reg:eax |
| 44 | 0x6bce84 | 0x7e95d0 | `{5AF2CE77-0634-11D2-ACA4-006008055BB5}` | reg:eax |
| 45 | 0x6bcec1 | 0x7e95f0 | `{5AF2CE7A-0634-11D2-ACA4-006008055BB5}` | reg:eax |
| 46 | 0x6bcefe | 0x7e9600 | `{5AF2CE79-0634-11D2-ACA4-006008055BB5}` | reg:eax |
| 47 | 0x6bcf3b | 0x7e9610 | `{5AF2CE78-0634-11D2-ACA4-006008055BB5}` | reg:eax |
| 48 | 0x6bcf78 | 0x7e96f0 | `{0E272DCA-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 49 | 0x6bcfb5 | 0x7e96a0 | `{0E272DC6-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 50 | 0x6bcff2 | 0x7e9660 | `{0E272DC2-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 51 | 0x6bd02f | 0x7e9680 | `{0E272DC4-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 52 | 0x6bd06c | 0x7e9670 | `{0E272DC3-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 53 | 0x6bd0a9 | 0x7e9620 | `{AE8B33DA-061C-11D2-ACA4-006008055BB5}` | reg:eax |
| 54 | 0x6bd0e6 | 0x7e9630 | `{1DD43928-046B-11D2-ACA4-006008055BB5}` | reg:eax |
| 55 | 0x6bd123 | 0x7e9560 | `{D9D4A910-87C6-11D1-B707-00A024DDAFD1}` | reg:eax |
| 56 | 0x6bd160 | 0x7e9a30 | `{4A582741-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 57 | 0x6bd19d | 0x7e9ac0 | `{92612C46-F71F-11D1-AC9F-006008055BB5}` | reg:eax |
| 58 | 0x6bd1da | 0x7e9a40 | `{4A582742-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 59 | 0x6bd217 | 0x7e9ad0 | `{B7B49766-E576-11D3-9BD9-00104B972FE8}` | reg:eax |
| 60 | 0x6bd254 | 0x7e9a50 | `{4A582743-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 61 | 0x6bd291 | 0x7e9a60 | `{4A582744-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 62 | 0x6bd2ce | 0x7e9a70 | `{4A582745-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 63 | 0x6bd30b | 0x7e9a80 | `{4A582746-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 64 | 0x6bd348 | 0x7e9a90 | `{4A582747-9839-11D1-B709-00A024DDAFD1}` | reg:eax |
| 65 | 0x6bd385 | 0x7e9aa0 | `{55D141B8-DB94-11D1-AC98-006008055BB5}` | reg:eax |
| 66 | 0x6bd3c2 | 0x7e9ab0 | `{2BEA74E1-7CCA-11D3-BE14-00104B62A16C}` | reg:eax |
| 67 | 0x6bd3ff | 0x7e96e0 | `{0E272DC9-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 68 | 0x6bd43c | 0x7e9820 | `{34ECD9A8-0AB0-11D2-ACA7-006008055BB5}` | reg:eax |
| 69 | 0x6bd479 | 0x7e9840 | `{A8C54DA4-0F7B-11D2-8172-006008055BB5}` | reg:eax |
| 70 | 0x6bd4b6 | 0x7e9830 | `{9FD219CA-0F7B-11D2-8172-006008055BB5}` | reg:eax |
| 71 | 0x6bd4f3 | 0x7e9700 | `{0E272DCC-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 72 | 0x6bd530 | 0x7e9710 | `{703E044B-0FB1-11D2-8172-006008055BB5}` | reg:eax |
| 73 | 0x6bd56d | 0x7e96c0 | `{0E272DC8-9C0F-11D1-B709-00A024DDAFD1}` | reg:eax |
| 74 | 0x6bd5aa | 0x7e96d0 | `{703E044A-0FB1-11D2-8172-006008055BB5}` | reg:eax |
| 75 | 0x6bd5e7 | 0x7e9960 | `{BA093524-4CF4-11D2-BC26-00104B8FB04D}` | reg:eax |
| 76 | 0x6bd624 | 0x7e9980 | `{241AB316-4CF5-11D2-BC26-00104B8FB04D}` | reg:eax |
| 77 | 0x6bd661 | 0x7e9990 | `{1C470B0E-69D7-11D2-B8F2-006008C809ED}` | reg:eax |
| 78 | 0x6bd69e | 0x7e99a0 | `{623C7584-74E7-11D2-B8F5-006008C809ED}` | reg:eax |

pUnk 来源统计：`{'static_imm:0xa8e8c8': 1, 'reg:eax': 77}`。

## 4. 交集

资源串表唯一 GUID 0 个，rclsid 唯一 GUID 78 个：**命中 0 / 未命中 78**。
- 资源中不存在任何 GUID 文本，故无命中项可取类名。

未命中前 10 个及其是否为有意义 CLSID（实测 `data4[2]==00 && data4[3]∈SET`，并给版本半字节）：

- `{B45A4A81-86DA-11D1-B706-00A024DDAFD1}` — 结构命中，version_nibble=1，data4[3]=0xa0 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{B48FA168-646F-11D2-9B74-00104B972FE8}` — 结构命中，version_nibble=1，data4[3]=0x10 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{0E272DCD-9C0F-11D1-B709-00A024DDAFD1}` — 结构命中，version_nibble=1，data4[3]=0xa0 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{0E272DCE-9C0F-11D1-B709-00A024DDAFD1}` — 结构命中，version_nibble=1，data4[3]=0xa0 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{D7F754C6-391C-11D2-9B64-00104B972FE8}` — 结构命中，version_nibble=1，data4[3]=0x10 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{94112424-E403-11D3-8E6E-005004AAB2FB}` — 结构命中，version_nibble=1，data4[3]=0x50 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{70DE3921-1E26-11D5-8F95-00A024834B9C}` — 结构命中，version_nibble=1，data4[3]=0xa0 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{0679E981-AD9D-11D3-BE16-00104B62A16C}` — 结构命中，version_nibble=1，data4[3]=0x10 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{335AAFE4-2DA6-11D5-BE22-00104B62A16C}` — 结构命中，version_nibble=1，data4[3]=0x10 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。
- `{0679E982-AD9D-11D3-BE16-00104B62A16C}` — 结构命中，version_nibble=1，data4[3]=0x10 ⇒ 是合法 CLSID 结构（仅未以文本形式出现在资源中）。

符合该结构判据的 rclsid：35/78。

## 5. 0xa8e8c8 鉴定

`0xa8e8c8` 落在 `.data` 虚拟尾段（超出文件 backing）：`pe185.dw`=None，虚拟零填充读取=0x0；既 `dw(0xa8e8c8)` 不等于 77 张工厂 vt 的任何一张，地址本身也不是 vt。
77 张 vt `0x7f3768..0x7f3e88` 步长 `0x18`；`dw(vt-4)` → COL → `dw(COL+0xc)+8` 取名，命名成功 77/77；首表 `0x7f3768`→`.?AV?$TClassFactory@VCStreamClass@@@@`，末表 `0x7f3e88`→`.?AV?$TClassFactory@VAlphaShapeClass@@@@`。

指向 `0xa8e8c8` 的 dword：`.text` 2 处 `0x4e7ce2, 0x6bc436`；`.rdata` 0 处 ``。
首段 `call esi`=0x6bc445：rclsid=`{B45A4A81-86DA-11D1-B706-00A024DDAFD1}`，pUnk 来源=`static_imm:0xa8e8c8`（静态立即数 `0xa8e8c8`，非 eax）。

## 6. 自测与反控

| 用例 | 实测 | 结论 |
|---|---|---|
| 正控1 Word 前缀字符串 >= 100 | 581 | PASS |
| 正控2 rclsid==78 且 GUID 互异 | 78 / 78 | PASS |
| 反控 .data 对齐窗口形似 GUID | 候选 3764 / 唯一 2620（扫描 27648 窗口，13.61%） | 单靠字节无法区分真实 CLSID 表 |

## 7. 「注册顺序 = 字符串表顺序」是否可作证据

**不能。** 实测该二进制资源目录的字符串表是 id:5（98 leaf / 85578 字节，Word 前缀 UTF-16LE 解码 581 条），但资源 leaf 与整镜像均不存在 `{8-4-4-4-12}` GUID 文本（ascii/utf16 均为 0），因此不存在可与 78 个 rclsid 对齐的 GUID 字符串序，更谈不上「注册顺序 = 字符串表顺序」的实测依据。注册顺序的唯一静态证据是 `0x6bc43f..0x6bd7a6` 内 78 个 `call esi` 站点（间距/顺序可直接测量），它与任何资源字符串序均无法建立对应关系。

## 8. 方法约束

- 注册函数切片 `0x6bb9a0..0x6bd8a2` 仅用 `disasm_lite(detail=False)`；`detail=True` 仅用于 0x6bc42a 起 32 B 与指针上下文 <= 40 B 的小片。
- 资源子目录偏移按「相对资源目录起点」解释（绝对 VA = `0xb7a000 + off`）。
- 所有数字来自本次运行；不确定项写 `not_determined`。
