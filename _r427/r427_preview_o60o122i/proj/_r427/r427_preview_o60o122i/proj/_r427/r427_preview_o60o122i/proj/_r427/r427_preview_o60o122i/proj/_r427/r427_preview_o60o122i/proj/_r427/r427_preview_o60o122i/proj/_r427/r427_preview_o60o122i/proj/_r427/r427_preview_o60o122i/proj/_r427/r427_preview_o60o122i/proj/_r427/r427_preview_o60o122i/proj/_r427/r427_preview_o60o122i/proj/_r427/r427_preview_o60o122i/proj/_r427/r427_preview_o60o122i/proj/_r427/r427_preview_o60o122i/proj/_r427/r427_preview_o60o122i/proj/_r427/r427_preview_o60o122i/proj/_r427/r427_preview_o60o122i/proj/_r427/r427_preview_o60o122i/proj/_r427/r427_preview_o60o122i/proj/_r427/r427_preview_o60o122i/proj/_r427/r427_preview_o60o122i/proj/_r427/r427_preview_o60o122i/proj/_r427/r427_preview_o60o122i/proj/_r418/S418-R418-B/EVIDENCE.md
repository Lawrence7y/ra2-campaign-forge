# S418-R418-B 静态取证 EVIDENCE

## 0 输入与完整性
EXE: ra2bench/gamemd.exe
EXE_size: 4825360
EXE_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
EXPECT_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256_match: True
ImageBase: 0x400000

## 1 节表（pefile 实测）
name | VA | RVA | VSize | RawOff | RawSize | Chars
.text | 0x401000 | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x60000020
.rdata | 0x7e1000 | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x40000040
.data | 0x812000 | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 | 0xc0000040
.rsrc | 0xb7a000 | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 | 0x40000040
.detour | 0xb93000 | 0x793000 | 0x2718 | 0x497000 | 0x3000 | 0xc0000040
.text bytes scanned: 0x401000 .. 0x7e0fff, length=4063232
random .rdata probe 0x7e1000 section: .rdata

## 2 正控 / 反控（同命令输出）
POS write @0x4019a6: bytes=c706b0167e00 mnemonic=mov op=dword ptr [esi], 0x7e16b0
POS write @0x4019ba: bytes=c70668167e00 mnemonic=mov op=dword ptr [esi], 0x7e1668
POS 0x4019a0 writes(c706/c705): [(4200870, 'c706b0167e00', 'dword ptr [esi], 0x7e16b0', '0x4019a0'), (4200890, 'c70668167e00', 'dword ptr [esi], 0x7e1668', '0x4019a0')]
POS 0x401950 writes(c706/c705): [(4200787, 'c70668167e00', 'dword ptr [esi], 0x7e1668', '0x401950')]
POS 0x401950 first c706 writeback: (4200787, 'c70668167e00', 'dword ptr [esi], 0x7e1668', '0x401950')
POS table[0x7e1668] slot0: 0x401950 equals_0x401950=True
POS table[0x7e16b0] slot0: 0x4019a0
POS 0x4019a0 range: ('0x4019a0', '0x4019db') insn_count=17
POS 0x401950 range: ('0x401950', '0x401974') insn_count=12
NEG misalign 0x7e16b1 consecutive_valid=0 (<=2 expected) first6=['0x40004019', '0xc0004019', '0x5000473f', '0x900065d1', '0x500065d1', '0xd000473c']
NEG misalign 0x7e1669 consecutive_valid=0 (<=2 expected) first6=['0x40004019', '0x10004019', '0x500047ae', '0x900065d1', '0x100065d1', '0x3000431f']
NEG 0x7e1000 c706/c705 writeback points=0 (0 expected); raw LE32 in .text=2

## 3 两函数逐指令摘要（detail=True，窗口 0x4000，首 ret 截断）
--- 0x4019a0 ---
0x004019a0  56                    push     esi  []
0x004019a1  8bf1                  mov      esi, ecx  []
0x004019a3  8d4e58                lea      ecx, [esi + 0x58]  []
0x004019a6  c706b0167e00          mov      dword ptr [esi], 0x7e16b0  [WRITE]
0x004019ac  c7466400000000        mov      dword ptr [esi + 0x64], 0  []
0x004019b3  e898940300            call     0x43ae50  []
0x004019b8  8bce                  mov      ecx, esi  []
0x004019ba  c70668167e00          mov      dword ptr [esi], 0x7e1668  [WRITE]
0x004019c0  e8bb010300            call     0x431b80  []
0x004019c5  f644240801            test     byte ptr [esp + 8], 1  []
0x004019ca  7409                  je       0x4019d5  []
0x004019cc  56                    push     esi  []
0x004019cd  e86b713c00            call     0x7c8b3d  []
0x004019d2  83c404                add      esp, 4  []
0x004019d5  8bc6                  mov      eax, esi  []
0x004019d7  5e                    pop      esi  []
0x004019d8  c20400                ret      4  [RET]
--- 0x401950 ---
0x00401950  56                    push     esi  []
0x00401951  8bf1                  mov      esi, ecx  []
0x00401953  c70668167e00          mov      dword ptr [esi], 0x7e1668  [WRITE]
0x00401959  e822020300            call     0x431b80  []
0x0040195e  f644240801            test     byte ptr [esp + 8], 1  []
0x00401963  7409                  je       0x40196e  []
0x00401965  56                    push     esi  []
0x00401966  e8d2713c00            call     0x7c8b3d  []
0x0040196b  83c404                add      esp, 4  []
0x0040196e  8bc6                  mov      eax, esi  []
0x00401970  5e                    pop      esi  []
0x00401971  c20400                ret      4  [RET]

## 4 两表逐槽交叉表
table | idx | slot_va | slot_value | section | shared_by_value | same_index_equal | calljmp_hit_count | first_hits | first_mnemonics
0x7e16b0 | 0 | 0x7e16b0 | 0x4019a0 | .text | False | False | 0 |  | push,mov,lea,mov
0x7e16b0 | 1 | 0x7e16b4 | 0x401940 | .text | True | True | 0 |  | mov,ret,nop,nop,nop,nop
0x7e16b0 | 2 | 0x7e16b8 | 0x473fc0 | .text | False | False | 14 | 0x545373,0x5453c9,0x54541e,0x5592d7 | mov,mov,push
0x7e16b0 | 3 | 0x7e16bc | 0x65d150 | .text | True | True | 11 | 0x7650af,0x765260,0x7654af,0x7655af | push,mov,mov,call,mov,push
0x7e16b0 | 4 | 0x7e16c0 | 0x65d190 | .text | True | True | 5 | 0x5bb4ce,0x5e842a,0x5fba2d,0x694208 | push,mov,mov,call,mov
0x7e16b0 | 5 | 0x7e16c4 | 0x473c50 | .text | False | False | 75 | 0x40126c,0x45f08a,0x45fb48,0x45fd0e | push,push,mov,mov,cmp
0x7e16b0 | 6 | 0x7e16c8 | 0x473cd0 | .text | False | False | 0 |  | mov,test,je,mov,ret
0x7e16b0 | 7 | 0x7e16cc | 0x473d10 | .text | False | False | 15 | 0x401300,0x52db59,0x52dd16,0x52e88c | sub,push,push,mov,push,mov
0x7e16b0 | 8 | 0x7e16d0 | 0x401980 | .text | False | False | 0 |  | push,mov,mov,mov,push,mov
0x7e16b0 | 9 | 0x7e16d4 | 0x473b10 | .text | False | False | 44 | 0x40131d,0x40138b,0x4014f0,0x4b6cb7 | push,push,mov,push,xor,mov
0x7e16b0 | 10 | 0x7e16d8 | 0x473ba0 | .text | False | False | 5 | 0x5b3dd2,0x641fc4,0x699584,0x699644 | mov,test,mov,je
0x7e16b0 | 11 | 0x7e16dc | 0x473c00 | .text | False | False | 26 | 0x4b6c92,0x4b6ca9,0x4b6d58,0x4b6d76 | push,push,mov,mov,test,je
0x7e16b0 | 12 | 0x7e16e0 | 0x473ae0 | .text | False | False | 11 | 0x538cf5,0x539003,0x55d949,0x55d964 | push,mov,mov,test,je,push
0x7e16b0 | 13 | 0x7e16e4 | 0x473ce0 | .text | False | False | 42 | 0x48cf1c,0x49beb9,0x49c04d,0x49c67b | push,mov,lea,test,je,push
0x7e16b0 | 14 | 0x7e16e8 | 0x473e50 | .text | False | False | 0 |  | sub,push,push,push,xor,mov
0x7e16b0 | 15 | 0x7e16ec | 0x473f00 | .text | False | False | 0 |  | sub,push,push,mov,push,push
0x7e16b0 | 16 | 0x7e16f0 | 0x473ab0 | .text | False | False | 0 |  | mov,sub,test,jne
0x7e1668 | 0 | 0x7e1668 | 0x401950 | .text | False | False | 0 |  | push,mov,mov
0x7e1668 | 1 | 0x7e166c | 0x401940 | .text | True | True | 0 |  | mov,ret,nop,nop,nop,nop
0x7e1668 | 2 | 0x7e1670 | 0x47ae10 | .text | False | False | 7 | 0x473a1f,0x473a6b,0x473eb9,0x473f71 | mov,sub,push,push
0x7e1668 | 3 | 0x7e1674 | 0x65d150 | .text | True | True | 11 | 0x7650af,0x765260,0x7654af,0x7655af | push,mov,mov,call,mov,push
0x7e1668 | 4 | 0x7e1678 | 0x65d190 | .text | True | True | 5 | 0x5bb4ce,0x5e842a,0x5fba2d,0x694208 | push,mov,mov,call,mov
0x7e1668 | 5 | 0x7e167c | 0x431f10 | .text | False | False | 29 | 0x473c15,0x473ca2,0x473d2d,0x47ae42 | mov,test,je,mov,ret
0x7e1668 | 6 | 0x7e1680 | 0x431f30 | .text | False | False | 1 | 0x473cda | mov,test,je,mov,test
0x7e1668 | 7 | 0x7e1684 | 0x47aab0 | .text | False | False | 2 | 0x473e2b,0x473e40 | mov,push,call
0x7e1668 | 8 | 0x7e1688 | 0x47af10 | .text | False | False | 21 | 0x765098,0x7650c8,0x76517e,0x765249 | push,push,push,mov,call
0x7e1668 | 9 | 0x7e168c | 0x4322a0 | .text | False | False | 1 | 0x473b84 | sub,push,mov,push,xor,mov
0x7e1668 | 10 | 0x7e1690 | 0x4324b0 | .text | False | False | 1 | 0x473bf3 | push,push,push,mov,xor,cmp
0x7e1668 | 11 | 0x7e1694 | 0x4325a0 | .text | False | False | 1 | 0x473c48 | mov,test,je,mov,test
0x7e1668 | 12 | 0x7e1698 | 0x432050 | .text | False | False | 1 | 0x473b07 | sub,push,mov,push,xor,mov
0x7e1668 | 13 | 0x7e169c | 0x4325c0 | .text | False | False | 27 | 0x473cfc,0x47af15,0x764ab7,0x764e10 | push,mov,mov,test,je
0x7e1668 | 14 | 0x7e16a0 | 0x65d1f0 | .text | False | False | 1 | 0x473e5e | mov,sub,lea,push,push
0x7e1668 | 15 | 0x7e16a4 | 0x65d240 | .text | False | False | 1 | 0x473f14 | sub,push,mov,mov,cmp
0x7e1668 | 16 | 0x7e16a8 | 0x65ca70 | .text | False | False | 0 |  | ret,nop,nop,nop,nop,nop
raw call/jmp byte candidates=341 detail-verified hits=341
shared_by_intersection_count=3 shared_values=0x401940,0x65d150,0x65d190

## 5 .text 全节 c706/c705 写点（逐点验证指令边界）
all c706 occurrences=2030 verified=2030
all c705 occurrences=1971 verified=1971
table | raw_hits | verified | address | boundary_ok | owner | op
0x7e16b0 | 6 | 6 | - | - | - | -
0x7e16b0 | - | 0x4019a6 | True | 0x4019a0 | dword ptr [esi], 0x7e16b0
0x7e16b0 | - | 0x473a12 | True | other | dword ptr [esi], 0x7e16b0
0x7e16b0 | - | 0x473a4f | True | other | dword ptr [esi], 0x7e16b0
0x7e16b0 | - | 0x473a9b | True | other | dword ptr [esi], 0x7e16b0
0x7e16b0 | - | 0x535a76 | True | other | dword ptr [esi], 0x7e16b0
0x7e16b0 | - | 0x75951e | True | other | dword ptr [esi], 0x7e16b0
0x7e1668 | 7 | 7 | - | - | - | -
0x7e1668 | - | 0x401953 | True | 0x401950 | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x4019ba | True | 0x4019a0 | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x47a9e3 | True | other | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x47aa10 | True | other | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x47aa3c | True | other | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x535a8a | True | other | dword ptr [esi], 0x7e1668
0x7e1668 | - | 0x759532 | True | other | dword ptr [esi], 0x7e1668
writes_to_0x7e16b0=['0x4019a6', '0x473a12', '0x473a4f', '0x473a9b', '0x535a76', '0x75951e']
writes_to_0x7e1668=['0x401953', '0x4019ba', '0x47a9e3', '0x47aa10', '0x47aa3c', '0x535a8a', '0x759532']
owners_b0=['0x4019a0', 'other'] owners_68=['0x401950', '0x4019a0', 'other']

## 6 非共享槽函数入口 32 字节表引用统计
table | idx | func | first32_hex | raw_LE32_refs | imm_operand_refs
0x7e16b0 | 0 | 0x4019a0 | 568bf18d4e58c706b0167e00c7466400000000e8989403008bcec70668167e00 | 0x4019a8->0x7e16b0,0x4019bc->0x7e1668 | 0x4019a6->0x7e16b0/mov,0x4019ba->0x7e1668/mov
0x7e16b0 | 2 | 0x473fc0 | 8b442404c741680000000050e83f6e0000c20400909090909090909090909090 | NONE | NONE
0x7e16b0 | 5 | 0x473c50 | 53568bf1bb01000000395e6875078ac35e5bc204008b068bceff501884c0740a | NONE | NONE
0x7e16b0 | 6 | 0x473cd0 | 8b415885c07403b001c3e951e2fbff90568bf18d4e5885c974096a006a00e80d | NONE | NONE
0x7e16b0 | 7 | 0x473d10 | 83ec1053568bf1578b06ff5034f6442420020f851101000033db8bce53e8dee1 | NONE | NONE
0x7e16b0 | 8 | 0x401980 | 568bf18b4c24088b06518bceff50088b44240c8b16508bceff521c5ec2080090 | NONE | NONE
0x7e16b0 | 9 | 0x473b10 | 53568bf15732db8b06ff501884c0750f8b166a018bceff521c85c07402b3018b | NONE | NONE
0x7e16b0 | 10 | 0x473ba0 | 8b415885c08b442408744283e800740d83e802750f8b415c894164eb07c74164 | NONE | NONE
0x7e16b0 | 11 | 0x473c00 | 51568bf18b465885c074068b465c5e59c36a008bcee8f6e2fbff84c075288b16 | NONE | NONE
0x7e16b0 | 12 | 0x473ae0 | 568bf18b465885c07411578b3eff5704506a006a0d8bceff57405f8b44240c8b | NONE | NONE
0x7e16b0 | 13 | 0x473ce0 | 568bf18d4e5885c974096a006a00e80d70fcff8bcec7466400000000e8bfe8fb | NONE | NONE
0x7e16b0 | 14 | 0x473e50 | 83ec7053565733ff8bf1897c240ce88d931e008bd83bdf0f85890000008b1657 | NONE | NONE
0x7e16b0 | 15 | 0x473f00 | 83ec7053558b6c247c565733ff8bf155897c2414e827931e008ad884db0f8587 | NONE | NONE
0x7e16b0 | 16 | 0x473ab0 | 8a410483ec0884c07518a1d0c181008d4c240050c7442404304c7e00ff15304c | NONE | NONE
0x7e1668 | 0 | 0x401950 | 568bf1c70668167e00e822020300f644240801740956e8d2713c0083c4048bc6 | 0x401955->0x7e1668 | 0x401953->0x7e1668/mov
0x7e1668 | 2 | 0x47ae10 | 8b44240481ec04010000535556578bd950e85a70fbff8a435484c00f85bf0000 | NONE | NONE
0x7e1668 | 5 | 0x431f10 | 8a412984c07405b001c204006a00e8cdac2200c2040090909090909090909090 | NONE | NONE
0x7e1668 | 6 | 0x431f30 | 8a412584c0740a8a412984c07403b001c38b511433c083faff0f95c0c3909090 | NONE | NONE
0x7e1668 | 7 | 0x47aab0 | 8b44240450e8b674fbffc20400909090568b3510e4890085f67423578b46048b | NONE | NONE
0x7e1668 | 8 | 0x47af10 | 5356578bf1e8a676fbff8b5c241085db750b8b0653536a028bceff50408a4654 | NONE | NONE
0x7e1668 | 9 | 0x4322a0 | 83ec08568bf15733ff8b06897c240cff501884c075228b166a018bceff521c85 | NONE | NONE
0x7e1668 | 10 | 0x4324b0 | 5153568bf133db385e290f84c30000008b442414885c240b2bc3740d83e80275 | NONE | NONE
0x7e1668 | 11 | 0x4325a0 | 8a412584c0740b8a412984c074048b4148c3e919ab2200909090909090909090 | NONE | NONE
0x7e1668 | 12 | 0x432050 | 83ec08568bf15733ff8b06897c240cff501884c0752a8b166a028bceff521c85 | NONE | NONE
0x7e1668 | 13 | 0x4325c0 | 568bf18a462984c0743de801f8ffff8a462684c0742b8b465085c074198b068b | NONE | NONE
0x7e1668 | 14 | 0x65d1f0 | 8b491483ec3c8d4424085051ff1528117e0085c074318d5424048d442400528d | NONE | NONE
0x7e1668 | 15 | 0x65d240 | 83ec3c568bf18b461483f8ff744e8d4c240c5150ff1528117e0085c0743e8b44 | NONE | NONE
0x7e1668 | 16 | 0x65ca70 | c20c00909090909090909090909090908bc183caff33c98950108950148b5424 | NONE | NONE
non_shared_total=28 with_any_ref=2

## 7 假设判定
H1_write_sets_differ=True ctor_writes_differ=True slot0_differs=True mutually_exclusive_write_sources=False
H1_exclusive_b0_sources=[] H1_exclusive_68_sources=['0x401950']
H2_b0_only_in_4019a0=False seq4019a0=[(4200870, 'c706b0167e00', 'dword ptr [esi], 0x7e16b0', '0x4019a0'), (4200890, 'c70668167e00', 'dword ptr [esi], 0x7e1668', '0x4019a0')] seq401950=[(4200787, 'c70668167e00', 'dword ptr [esi], 0x7e1668', '0x401950')]
H3_static_insufficient=True
VERDICT=H3
REASON=静态证据不足以在 H1/H2 间唯一判定。

## 8 仍缺证据
1. 无运行期对象分配/析构轨迹，无法确认两表绑定的实际对象类型与生命周期终点。
2. 无 RTTI / 类名 / 符号表交叉验证，禁止猜测类名，只能报告地址与写点。
3. call/jmp 为静态直接引用验证，未排除通过寄存器间接跳入非共享槽。
4. 非共享槽仅检查入口 32 字节，更深函数体未逐条展开。
5. .text 全扫描仅覆盖 C7 06/C7 05 立即数写回，未覆盖 mov [reg],eax 等寄存器中转写回。

METHOD: sha256+pefile; 全 .text bytes.find 粗扫, 命中点 detail=True 单指令复核; 函数窗口 0x4000 detail 且首 ret 截断; 未对整节开 detail; 无 gamemd.exe 启动。
