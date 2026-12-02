# R233 跨家族审计卡 a2（deepseek 只读，禁执行类动作）

## 环境
- /home/t628/projects/ra2-campaign-forge，二进制 ra2bench/gamemd.exe（PE32, ImageBase 0x400000）。
- 只读脚本可用：sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r232_r17'); import lib
  提供 bytes_at/dword/u16/u8/cstr/sec_of/off_of/insn_at/cfg/extent/fmt/e8_sites/stream_sites/EM_STARTS/TEXT_VA0/TEXT_VA1/SECS/DATA。
- 严禁 md.detail=True、严禁整段 md.disasm()、严禁修改任何文件。只允许读与打印。

## 待审结论（请逐条判 TRUE / PARTIAL / FALSE，并给独立复算命令 ONE-SHOT 一次跑完）
C1  F1（mov dword ptr [mem], imm32 直写字面虚表地址）命中 symbols.json 的 954 个虚表里的 952 个，站点数恰 4616。
C2  F2（mov reg, imm32 装入 .rdata 地址，随后同寄存器被 mov dword ptr [mem], reg 存入）严格口径（遇到同寄存器被重定义即停）覆盖 47 个虚表、只有 19 个虚表在 F2 里出现；
    并且 F1 并 F2 恰好覆盖 954/954，唯二仅被 F2 覆盖的是 0x7f7a1c 与 0x7f7aec。
C3  0x7f7a1c 的写入站点恰为 0x7b19de（[esi+8]）、0x7b19f3（[esi+0x20]）、0x7b1a0e（[esi+0x38]），装载点 0x7b19c8；
    0x7f7aec 的写入站点恰为 0x7b2ddd（[esi+0x3f338]）、0x7b2e08（[esi+0x3f550]），装载点 0x7b2dba。
C4  0x7b19c0 这个函数在 0x7b1a20 处把自己的虚表 0x7f79bc 写入 [esi]，因此 0x7f7a1c 是它写入的某个成员子对象的虚表，不是「未构造的虚表」。
C5  0x87ca60 / 0x87ca64 / 0x87ca68 / 0x87ca54 / 0x87ca48 的静态引用数分别是 11 / 6 / 6 / 1 / 2；0x87ca58 与 0x87ca5c 引用数为 0。
C6  0x87ca60 的 11 处引用里读 5 处（0x7cd2f3 sub、0x7cd360 sub、0x7d2a28 add、0x7d4f1c mov ecx、0x7d4f44 mov ecx）、写 6 处（0x7d4d99、0x7d4dad、0x7d4ef5、0x7d4f24、0x7d4f4c、0x7d4f67）。
C7  0x87ca60 静态初值 0x7080（=28800 秒）、0x87ca64 = 1、0x87ca68 = 0xfffff1f0（=-3600）、0x87ca6c 起内联 ASCII "PST"、0x87caac 起内联 ASCII "PDT"、
    0x87caf0 的 dword 指向 0x87caac、0x87caf4 为 0。
C8  0x7d29b2 是 mktime 类函数：arg1 减 0x76c（1900）后限 0x46..0x8a（70..138）、按 0x87d5b0 的月度天数表取值、imul 0x16d（365）与两次 imul 0x3c（60）、
    加常量 0x7c558180、把 [0x87ca60] 当秒数偏置加上、仅当 arg6==1 或（arg6==-1 且 [0x87ca64]!=0 且 dst 生效）时再加 [0x87ca68]。
C9  0xb78850 与 0xb78860 在文件镜像里没有原始字节（.data VirtualSize 0x367be4 远大于 SizeOfRawData 0x6c000，位于 BSS 尾部），因此它们的静态初值为 0。
C10 0xb78860 在整个 .text 里恰有 4 处访问，全部是同一条写指令族的 byte ptr [eax+0xb78860]（0x7d37e1 mov dl / 0x7d37fe and 0 / 0x7d382b mov cl / 0x7d384b and 0），零读点。
C11 0xb78850 在整个 .text 里恰有 3 处引用，全部是 mov edi, 0xb78850（0x7d35b1 / 0x7d35fb / 0x7d36bc）。

## 额外要求
D1 指出上面哪条结论的证据链最弱，并给出一个能推翻它的最小实验（只描述，不执行）。
D2 独立核对 C7 的 0x87ca60 = 0x7080 是否应解释为「UTC 与本地时间差的秒数」，用 0x7d29b2 里该值的加减方向（加还是减）给出判定依据。
D3 若发现卡面数字与实测不符，直接给实测值与站点清单。

## 输出纪律
写入 _r233_r17/audit_ds/VERDICT.md，stdout 同步打印。每条给 TRUE/PARTIAL/FALSE + 一行证据。不要用反引号。
