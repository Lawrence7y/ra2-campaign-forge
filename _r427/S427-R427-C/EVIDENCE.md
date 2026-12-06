## 0. SHA256
- expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- actual:   `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- match:    True

ImageBase: 0x00400000

## 1. sections
| name | VA | VSize | RawPtr | RawSize | characteristics |
|---|---|---|---|---|---|
| .text | 0x00401000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x60000020 |
| .rdata | 0x007e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x40000040 |
| .data | 0x00812000 | 0x367be4 | 0x412000 | 0x6c000 | 0xc0000040 |
| .rsrc | 0x00b7a000 | 0x18128 | 0x47e000 | 0x19000 | 0x40000040 |
| .detour | 0x00b93000 | 0x2718 | 0x497000 | 0x3000 | 0xc0000040 |

## 2. 0x7e1668 起 20 dword
| idx | VA | bytes | LE value | section | note |
|---|---|---|---|---|---|
| 0 | 0x007e1668 | 50194000 | 0x00401950 (4200784) | .rdata | base |
| 1 | 0x007e166c | 40194000 | 0x00401940 (4200768) | .rdata |  |
| 2 | 0x007e1670 | 10ae4700 | 0x0047ae10 (4697616) | .rdata | **+8** |
| 3 | 0x007e1674 | 50d16500 | 0x0065d150 (6672720) | .rdata |  |
| 4 | 0x007e1678 | 90d16500 | 0x0065d190 (6672784) | .rdata |  |
| 5 | 0x007e167c | 101f4300 | 0x00431f10 (4398864) | .rdata |  |
| 6 | 0x007e1680 | 301f4300 | 0x00431f30 (4398896) | .rdata |  |
| 7 | 0x007e1684 | b0aa4700 | 0x0047aab0 (4696752) | .rdata |  |
| 8 | 0x007e1688 | 10af4700 | 0x0047af10 (4697872) | .rdata |  |
| 9 | 0x007e168c | a0224300 | 0x004322a0 (4399776) | .rdata |  |
| 10 | 0x007e1690 | b0244300 | 0x004324b0 (4400304) | .rdata |  |
| 11 | 0x007e1694 | a0254300 | 0x004325a0 (4400544) | .rdata |  |
| 12 | 0x007e1698 | 50204300 | 0x00432050 (4399184) | .rdata |  |
| 13 | 0x007e169c | c0254300 | 0x004325c0 (4400576) | .rdata |  |
| 14 | 0x007e16a0 | f0d16500 | 0x0065d1f0 (6672880) | .rdata |  |
| 15 | 0x007e16a4 | 40d26500 | 0x0065d240 (6672960) | .rdata |  |
| 16 | 0x007e16a8 | 70ca6500 | 0x0065ca70 (6670960) | .rdata | **+0x40** |
| 17 | 0x007e16ac | 90a57f00 | 0x007fa590 (8365456) | .rdata |  |
| 18 | 0x007e16b0 | a0194000 | 0x004019a0 (4200864) | .rdata |  |
| 19 | 0x007e16b4 | 40194000 | 0x00401940 (4200768) | .rdata |  |

+0x40 item: VA=0x007e16a8 bytes=70ca6500 LE=0x0065ca70
+8    item: VA=0x007e1670 bytes=10ae4700 LE=0x0047ae10

### E8 target-hit scan over .text (dword VALUE is a call target)
.text range VA=0x00401000..0x007e038d; raw 0x1000 size 0x3e0000
raw E8 opcode count: 81715; distinct computed targets: 20187
| idx | dword VA | dword value | raw E8 sites | re-disasm confirmed call sites | E8-hit |
|---|---|---|---|---|---|
| 0 | 0x007e1668 | 0x00401950 | 0 | 0 | NO |
| 1 | 0x007e166c | 0x00401940 | 0 | 0 | NO |
| 2 | 0x007e1670 | 0x0047ae10 | 7 | 7 | YES |
| 3 | 0x007e1674 | 0x0065d150 | 11 | 11 | YES |
| 4 | 0x007e1678 | 0x0065d190 | 5 | 5 | YES |
| 5 | 0x007e167c | 0x00431f10 | 29 | 29 | YES |
| 6 | 0x007e1680 | 0x00431f30 | 0 | 0 | NO |
| 7 | 0x007e1684 | 0x0047aab0 | 2 | 2 | YES |
| 8 | 0x007e1688 | 0x0047af10 | 21 | 21 | YES |
| 9 | 0x007e168c | 0x004322a0 | 1 | 1 | YES |
| 10 | 0x007e1690 | 0x004324b0 | 1 | 1 | YES |
| 11 | 0x007e1694 | 0x004325a0 | 1 | 1 | YES |
| 12 | 0x007e1698 | 0x00432050 | 1 | 1 | YES |
| 13 | 0x007e169c | 0x004325c0 | 27 | 27 | YES |
| 14 | 0x007e16a0 | 0x0065d1f0 | 1 | 1 | YES |
| 15 | 0x007e16a4 | 0x0065d240 | 1 | 1 | YES |
| 16 | 0x007e16a8 | 0x0065ca70 | 0 | 0 | NO |
| 17 | 0x007e16ac | 0x007fa590 | 0 | 0 | NO |
| 18 | 0x007e16b0 | 0x004019a0 | 0 | 0 | NO |
| 19 | 0x007e16b4 | 0x00401940 | 0 | 0 | NO |

E8-hit dword indices (confirmed call sites exist): [2, 3, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15]; count=13
+0x40 idx16 in E8-hit set: False
+8    idx2  in E8-hit set: True
+8 dword 0x0047ae10 confirmed sites: ['0x473a1f', '0x473a6b', '0x473eb9', '0x473f71', '0x473fcc', '0x47a9e9', '0x47aa1e']
+0x40 dword 0x0065ca70 confirmed sites: []

## 3. positive and negative controls
positive 0x47af2a bytes: ff5040
positive 0x47af42 bytes: ff5208
misanchor 0x007e1669: bytes=19400040 LE=0x40004019
  +8  at 0x007e1671: bytes=ae470050 LE=0x500047ae
  +0x40 at 0x007e16a9: bytes=ca650090 LE=0x900065ca
  != correct +8 0x0047ae10: True; != correct +0x40 0x0065ca70: True
misanchor 0x007e166a: bytes=40004019 LE=0x19400040
  +8  at 0x007e1672: bytes=470050d1 LE=0xd1500047
  +0x40 at 0x007e16aa: bytes=650090a5 LE=0xa5900065
  != correct +8 0x0047ae10: True; != correct +0x40 0x0065ca70: True

## 4. disassembly window 0x47af00 (0x80 bytes, detail only this small window)
0x0047af00: 00c2                 add      dl, al
0x0047af02: 0400                 add      al, 0
0x0047af04: 90                   nop      
0x0047af05: 90                   nop      
0x0047af06: 90                   nop      
0x0047af07: 90                   nop      
0x0047af08: 90                   nop      
0x0047af09: 90                   nop      
0x0047af0a: 90                   nop      
0x0047af0b: 90                   nop      
0x0047af0c: 90                   nop      
0x0047af0d: 90                   nop      
0x0047af0e: 90                   nop      
0x0047af0f: 90                   nop      
0x0047af10: 53                   push     ebx
0x0047af11: 56                   push     esi
0x0047af12: 57                   push     edi
0x0047af13: 8bf1                 mov      esi, ecx
0x0047af15: e8a676fbff           call     0x4325c0
0x0047af1a: 8b5c2410             mov      ebx, dword ptr [esp + 0x10]
    reg source detail: dst=reg:ebx src=mem:[esp]+disp:0x10(signed 16)
0x0047af1e: 85db                 test     ebx, ebx
0x0047af20: 750b                 jne      0x47af2d
0x0047af22: 8b06                 mov      eax, dword ptr [esi]
    reg source detail: dst=reg:eax src=mem:[esi]+disp:0x0(signed 0)
0x0047af24: 53                   push     ebx
0x0047af25: 53                   push     ebx
0x0047af26: 6a02                 push     2
0x0047af28: 8bce                 mov      ecx, esi
0x0047af2a: ff5040               call     dword ptr [eax + 0x40]
    call operand detail: mem:[eax]+disp:0x40(signed 64)
0x0047af2d: 8a4654               mov      al, byte ptr [esi + 0x54]
    reg source detail: dst=reg:al src=mem:[esi]+disp:0x54(signed 84)
0x0047af30: 8b7c2414             mov      edi, dword ptr [esp + 0x14]
    reg source detail: dst=reg:edi src=mem:[esp]+disp:0x14(signed 20)
0x0047af34: 84c0                 test     al, al
0x0047af36: 751b                 jne      0x47af53
0x0047af38: 83ff02               cmp      edi, 2
0x0047af3b: 7416                 je       0x47af53
0x0047af3d: 8b16                 mov      edx, dword ptr [esi]
    reg source detail: dst=reg:edx src=mem:[esi]+disp:0x0(signed 0)
0x0047af3f: 53                   push     ebx
0x0047af40: 8bce                 mov      ecx, esi
0x0047af42: ff5208               call     dword ptr [edx + 8]
    call operand detail: mem:[edx]+disp:0x8(signed 8)
0x0047af45: 57                   push     edi
0x0047af46: 8bce                 mov      ecx, esi
0x0047af48: e82370fbff           call     0x431f70
0x0047af4d: 5f                   pop      edi
0x0047af4e: 5e                   pop      esi
0x0047af4f: 5b                   pop      ebx
0x0047af50: c20800               ret      8
0x0047af53: 53                   push     ebx
0x0047af54: 8bce                 mov      ecx, esi
0x0047af56: e8256ffbff           call     0x431e80
0x0047af5b: 57                   push     edi
0x0047af5c: 8bce                 mov      ecx, esi
0x0047af5e: e80d70fbff           call     0x431f70
0x0047af63: 5f                   pop      edi
0x0047af64: 5e                   pop      esi
0x0047af65: 5b                   pop      ebx
0x0047af66: c20800               ret      8
0x0047af69: 90                   nop      
0x0047af6a: 90                   nop      
0x0047af6b: 90                   nop      
0x0047af6c: 90                   nop      
0x0047af6d: 90                   nop      
0x0047af6e: 90                   nop      
0x0047af6f: 90                   nop      
0x0047af70: 81ec44020000         sub      esp, 0x244
0x0047af76: 53                   push     ebx
0x0047af77: 55                   push     ebp
0x0047af78: 8be9                 mov      ebp, ecx
0x0047af7a: 56                   push     esi
0x0047af7b: 85ed                 test     ebp, ebp
0x0047af7d: 57                   push     edi

## 5. focused call instruction bytes and base-register provenance (within 0x40 bytes before call)

0x0047af2a: bytes=ff5040 call dword ptr [eax + 0x40]
  operand: mem:[eax]+disp:0x40(signed 64)
  base register: eax; disp=0x40 (signed 64)
  prov 0x0047af22: 8b06             mov eax, dword ptr [esi] | src=mem:[esi]+disp:0x0(signed 0)
  last write before call: 0x0047af22
  concrete base parsed: None (not statically resolved)
  source is mem:[esi]+disp:0x0(signed 0) -> base is a runtime pointer, NOT statically 0x007e1668
  indirect call target NOT statically resolvable to a fixed VA from this window

0x0047af42: bytes=ff5208 call dword ptr [edx + 8]
  operand: mem:[edx]+disp:0x8(signed 8)
  base register: edx; disp=0x8 (signed 8)
  prov 0x0047af3d: 8b16             mov edx, dword ptr [esi] | src=mem:[esi]+disp:0x0(signed 0)
  last write before call: 0x0047af3d
  concrete base parsed: None (not statically resolved)
  source is mem:[esi]+disp:0x0(signed 0) -> base is a runtime pointer, NOT statically 0x007e1668
  indirect call target NOT statically resolvable to a fixed VA from this window

## 6. offset arithmetic and equality
+0x40 = dword index 16 (base + 16*4 = 0x7e16a8); +8 = dword index 2 (base + 2*4 = 0x7e1670)
+0x40 content 0x0065ca70 vs 0x47af2a indirect target: 不可判定（间接目标无法静态解析为固定 VA）
+8    content 0x0047ae10 vs 0x47af42 indirect target: 不可判定（间接目标无法静态解析为固定 VA）
+0x40 VA 0x007e16a8 (idx16) in 13-item E8-hit set: False
+8    VA 0x007e1670 (idx2)  in 13-item E8-hit set: True
base-register caveat: eax/edx both loaded from [esi] (esi=ecx at 0x47af13). Per task card this is NOT accepted as proof that the call base equals 0x7e1668.

### supplementary byte observation at 0x47ae10 (the +8 dword value), no symbol inference
0x0047ae10: 8b442404             mov      eax, dword ptr [esp + 4]
0x0047ae14: 81ec04010000         sub      esp, 0x104
0x0047ae1a: 53                   push     ebx
0x0047ae1b: 55                   push     ebp
0x0047ae1c: 56                   push     esi
0x0047ae1d: 57                   push     edi
0x0047ae1e: 8bd9                 mov      ebx, ecx
0x0047ae20: 50                   push     eax
0x0047ae21: e85a70fbff           call     0x431e80
0x0047ae26: 8a4354               mov      al, byte ptr [ebx + 0x54]
0x0047ae29: 84c0                 test     al, al
0x0047ae2b: 0f85bf000000         jne      0x47aef0
NOTE: whether runtime [esi] holds 0x7e1668 is not statically proved here; do not upgrade.

## 7. conclusion table
| hypothesis | support | remaining gap |
|---|---|---|
| H1 | 不支持：两条 call 的间接目标均无法静态解析为固定 VA，故无法证明与两个表项 dword 精确相等 | 需可解析的基址来源及目标值相等证据 |
| H2 | 保留：+0x40=idx16、+8=idx2 的算术对应成立；目标相等证据缺失（仅 +8 表值是已确认 E8 调用目标，+0x40 表值不是） | 需静态解析 [eax+0x40] / [edx+8] 的实际目标 |
| H3 | 字节证据充分（20 dword、正反控、E8 命中集均已实测），『字节不足』义项不成立；仅在『无目标值相等证据』这一狭义条件下可条件性保留 | 同 H2 |

同表不同偏移静态共现: 不成立（无精确值相等证据；只有算术索引对应与 +8 表值为 E8 调用目标的间接观察）

符号升格: 未进行。全程仅使用 VA/字节/寄存器/disp，未推断符号名或类名。

## 8. metadata placeholders
- actual_rounds: <to be filled by main session>
- elapsed_seconds: <to be filled by main session>
- script_elapsed_seconds: 0.605
- OVERTIME: <to be filled by main session>
