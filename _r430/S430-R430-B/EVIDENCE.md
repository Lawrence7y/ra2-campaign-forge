=== S430-R430-B 单次取证开始 (t628 static only) ===
[SHA256] measured = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
[SHA256] expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
[SHA256] MATCH    = True
[EXE] size = 4825360 bytes
[SECTION TABLE]
  .text    VA=0x00001000 VSize=0x003df38d RawPtr=0x00001000 RawSize=0x003e0000
  .rdata   VA=0x003e1000 VSize=0x00030074 RawPtr=0x003e1000 RawSize=0x00031000
  .data    VA=0x00412000 VSize=0x00367be4 RawPtr=0x00412000 RawSize=0x0006c000
  .rsrc    VA=0x0077a000 VSize=0x00018128 RawPtr=0x0047e000 RawSize=0x00019000
  .detour  VA=0x00793000 VSize=0x00002718 RawPtr=0x00497000 RawSize=0x00003000
[.text] RVA=0x1000 RAW=0x1000 Size=0x3e0000 ImageBase=0x400000

## 1. 六个写站点 12B raw hex + 单指令 detail 解码

### 写站点 0x47aaee
RAW12=c70510e4890000000000b91c
INS bytes=c70510e4890000000000 size=10
INS mnemonic=mov op_str=dword ptr [0x89e410], 0
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 2, "size": 4, "access": 0, "fmt": "imm:0x0", "reg": null, "imm": 0, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=imm:0x0 width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

### 写站点 0x47ac98
RAW12=893510e48900eb6e8b0185c0
INS bytes=893510e48900 size=6
INS mnemonic=mov op_str=dword ptr [0x89e410], esi
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 1, "size": 4, "access": 1, "fmt": "reg:esi", "reg": "esi", "imm": null, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=reg:esi width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

### 写站点 0x47acf6
RAW12=893510e48900eb108b0185c0
INS bytes=893510e48900 size=6
INS mnemonic=mov op_str=dword ptr [0x89e410], esi
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 1, "size": 4, "access": 1, "fmt": "reg:esi", "reg": "esi", "imm": null, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=reg:esi width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

### 写站点 0x47ad79
RAW12=893510e489005f5ec38b0185
INS bytes=893510e48900 size=6
INS mnemonic=mov op_str=dword ptr [0x89e410], esi
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 1, "size": 4, "access": 1, "fmt": "reg:esi", "reg": "esi", "imm": null, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=reg:esi width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

### 写站点 0x47aded
RAW12=893d10e489005f5ec3c70510
INS bytes=893d10e48900 size=6
INS mnemonic=mov op_str=dword ptr [0x89e410], edi
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 1, "size": 4, "access": 1, "fmt": "reg:edi", "reg": "edi", "imm": null, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=reg:edi width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

### 写站点 0x47adf6
RAW12=c70510e48900000000005ec3
INS bytes=c70510e4890000000000 size=10
INS mnemonic=mov op_str=dword ptr [0x89e410], 0
  OP {"type": 3, "size": 4, "access": 2, "fmt": "mem:[- + -*1 +0x89e410]", "reg": null, "imm": null, "mem": {"base": null, "index": null, "scale": 1, "disp": 9036816}}
  OP {"type": 2, "size": 4, "access": 0, "fmt": "imm:0x0", "reg": null, "imm": 0, "mem": null}
STORE=True dst_base=None dst_disp=9036816 src=imm:0x0 width=4 REF89=[(0, 'abs_disp')] IS_89_WRITE=True

## 2. 逐站点向前(地址递减)0x200 源寄存器定义链 + 一层基址追
[说明] 追踪对象 = 写指令的值源寄存器 srcreg (esi/edi); 若值为 imm 则追 dst_base

### trace 0x47aaee (src=imm:0x0 dst_base=None -> trace None)
WINDOW=[0x47a8ee,0x47aaee) sync_off=0 insn_count=222
TRACE=N/A (写值为立即数, 无源寄存器)

### trace 0x47ac98 (src=reg:esi dst_base=None -> trace esi)
WINDOW=[0x47aa98,0x47ac98) sync_off=0 insn_count=195
DEF 0x0047aac1 bytes=8b3510e48900 mov esi, dword ptr [0x89e410] ; ops=reg:esi ; mem:[- + -*1 +0x89e410]
DEF 0x0047aae7 bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047aafd bytes=5e pop esi ; ops=reg:esi
DEF 0x0047ab4d bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ab75 bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047abc3 bytes=8d742414 lea esi, [esp + 0x14] ; ops=reg:esi ; mem:[esp + -*1 +0x14]
DEF 0x0047abcf bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac0d bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac7a bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
-- chase: mov esi,[reg+disp] 一层基址 --
  chase@0x47aac1: [- + -*1 +0x89e410] base2=None disp=9036816
    prior-def: NONE in 0x200 window
-- special: mov esi,[reg+disp] / mov esi,[reg+disp] --
  SPECIAL 0x47aac1 bytes=8b3510e48900 esi, dword ptr [0x89e410] base=None disp=9036816
    -> 绝对地址 [0x89e410] tbl_near=[]
CLASS=H3 REASON=mov esi,eax ; r2 在 0x200 窗口内无定义

### trace 0x47acf6 (src=reg:esi dst_base=None -> trace esi)
WINDOW=[0x47aaf6,0x47acf6) sync_off=0 insn_count=190
DEF 0x0047aafd bytes=5e pop esi ; ops=reg:esi
DEF 0x0047ab4d bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ab75 bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047abc3 bytes=8d742414 lea esi, [esp + 0x14] ; ops=reg:esi ; mem:[esp + -*1 +0x14]
DEF 0x0047abcf bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac0d bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac7a bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
DEF 0x0047acd4 bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
-- chase: mov esi,[reg+disp] 一层基址 --
-- special: mov esi,[reg+disp] / mov esi,[reg+disp] --
  NONE
CLASS=H3 REASON=mov esi,eax ; r2 在 0x200 窗口内无定义

### trace 0x47ad79 (src=reg:esi dst_base=None -> trace esi)
WINDOW=[0x47ab79,0x47ad79) sync_off=0 insn_count=187
DEF 0x0047abc3 bytes=8d742414 lea esi, [esp + 0x14] ; ops=reg:esi ; mem:[esp + -*1 +0x14]
DEF 0x0047abcf bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac0d bytes=8bf7 mov esi, edi ; ops=reg:esi ; reg:edi
DEF 0x0047ac7a bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
DEF 0x0047acd4 bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
DEF 0x0047ad35 bytes=5e pop esi ; ops=reg:esi
DEF 0x0047ad5c bytes=8bf0 mov esi, eax ; ops=reg:esi ; reg:eax
-- chase: mov esi,[reg+disp] 一层基址 --
-- special: mov esi,[reg+disp] / mov esi,[reg+disp] --
  NONE
CLASS=H3 REASON=mov esi,eax ; r2 在 0x200 窗口内无定义

### trace 0x47aded (src=reg:edi dst_base=None -> trace edi)
WINDOW=[0x47abed,0x47aded) sync_off=0 insn_count=205
DEF 0x0047abfb bytes=bf745e8100 mov edi, 0x815e74 ; ops=reg:edi ; imm:0x815e74
DEF 0x0047ac07 bytes=2bf9 sub edi, ecx ; ops=reg:edi ; reg:ecx
DEF 0x0047ac0f bytes=8bfa mov edi, edx ; ops=reg:edi ; reg:edx
DEF 0x0047ac1a bytes=4f dec edi ; ops=reg:edi
DEF 0x0047ad34 bytes=5f pop edi ; ops=reg:edi
DEF 0x0047ad52 bytes=8bf9 mov edi, ecx ; ops=reg:edi ; reg:ecx
DEF 0x0047ad7f bytes=5f pop edi ; ops=reg:edi
DEF 0x0047ad92 bytes=5f pop edi ; ops=reg:edi
DEF 0x0047adcf bytes=8b3e mov edi, dword ptr [esi] ; ops=reg:edi ; mem:[esi + -*1 +0x0]
-- chase: mov edi,[reg+disp] 一层基址 --
  chase@0x47adcf: [esi + -*1 +0x0] base2=esi disp=0
    prior-def 0x47ad92: pop edi
-- special: mov esi,[reg+disp] / mov edi,[reg+disp] --
  SPECIAL 0x47adc1 bytes=8b3510e48900 esi, dword ptr [0x89e410] base=None disp=9036816
    -> 绝对地址 [0x89e410] tbl_near=[]
  SPECIAL 0x47adcf bytes=8b3e edi, dword ptr [esi] base=esi disp=0
    -> 基址寄存器 esi (需 chase)
CLASS=? REASON=mov edi,[esi +0x0] 需 chase

### trace 0x47adf6 (src=imm:0x0 dst_base=None -> trace None)
WINDOW=[0x47abf6,0x47adf6) sync_off=0 insn_count=206
TRACE=N/A (写值为立即数, 无源寄存器)

## 3. 写点 ±0x100 内 0x7e1668 写编码共现 + 构造点距离
[empirical disp set from mov reg,[reg+disp]] = [0, 9036816]
[known construct points decode]
  KNOWN@0x47aa30 = push esi bytes=56
  KNOWN@0x47a9e3 = mov dword ptr [esi], 0x7e1668 bytes=c70668167e00
  KNOWN@0x47aa3c = mov dword ptr [esi], 0x7e1668 bytes=c70668167e00

### 0x47aaee
PAT c70668167e00 count=2 hits=['0x47aa10', '0x47aa3c']
   decode@0x47aa10 = mov dword ptr [esi], 0x7e1668
   decode@0x47aa3c = mov dword ptr [esi], 0x7e1668
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=2 hits=['0x47aa10', '0x47aa3c']
DIST to 0x47aa30 = +0xbe (w-known)
DIST to 0x47a9e3 = +0x10b (w-known)
DIST to 0x47aa3c = +0xb2 (w-known)

### 0x47ac98
PAT c70668167e00 count=0 hits=[]
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=0 hits=[]
DIST to 0x47aa30 = +0x268 (w-known)
DIST to 0x47a9e3 = +0x2b5 (w-known)
DIST to 0x47aa3c = +0x25c (w-known)

### 0x47acf6
PAT c70668167e00 count=0 hits=[]
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=0 hits=[]
DIST to 0x47aa30 = +0x2c6 (w-known)
DIST to 0x47a9e3 = +0x313 (w-known)
DIST to 0x47aa3c = +0x2ba (w-known)

### 0x47ad79
PAT c70668167e00 count=0 hits=[]
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=0 hits=[]
DIST to 0x47aa30 = +0x349 (w-known)
DIST to 0x47a9e3 = +0x396 (w-known)
DIST to 0x47aa3c = +0x33d (w-known)

### 0x47aded
PAT c70668167e00 count=0 hits=[]
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=0 hits=[]
DIST to 0x47aa30 = +0x3bd (w-known)
DIST to 0x47a9e3 = +0x40a (w-known)
DIST to 0x47aa3c = +0x3b1 (w-known)

### 0x47adf6
PAT c70668167e00 count=0 hits=[]
PAT c70068167e00 count=0 hits=[]
COOCC_BEFORE_0x100 count=0 hits=[]
DIST to 0x47aa30 = +0x3c6 (w-known)
DIST to 0x47a9e3 = +0x413 (w-known)
DIST to 0x47aa3c = +0x3ba (w-known)

## 4. 结论表 (H1/H2/H3, 不强行闭合、不升格符号)
| site | width | dst_disp | src | cls | coocc_before | H1-supported | reason |
|---|---|---|---|---|---|---|---|
| 0x47aaee | 4 | +0x89e410 | imm:0x0 | H1_IMM | 2 | YES | 写值为 imm 0, 无源寄存器可追 |
| 0x47ac98 | 4 | +0x89e410 | reg:esi | H3 | 0 | - | mov esi,eax ; r2 在 0x200 窗口内无定义 |
| 0x47acf6 | 4 | +0x89e410 | reg:esi | H3 | 0 | - | mov esi,eax ; r2 在 0x200 窗口内无定义 |
| 0x47ad79 | 4 | +0x89e410 | reg:esi | H3 | 0 | - | mov esi,eax ; r2 在 0x200 窗口内无定义 |
| 0x47aded | 4 | +0x89e410 | reg:edi | ? | 0 | - | mov edi,[esi +0x0] 需 chase |
| 0x47adf6 | 4 | +0x89e410 | imm:0x0 | H1_IMM | 0 | NO | 写值为 imm 0, 无源寄存器可追 |
AGGREGATE={"H1": 0, "H1_IMM": 2, "H2": 0, "H3": 3, "?": 1}
COOCC_AGG: sites_with_before_0x100 = 1/6
### 源寄存器语义补充(基于 section6 call-return 链):
  - 0x47ac98 esi <- eax(call 0x7c8e17 ret) @0x47ac7a; 前置 mov [esi],0 / mov [esi+4],eax -> 新分配对象, 0x89e410 为全局槽, esi=堆/工厂返回指针, 非 vptr 写
  - 0x47acf6 esi <- eax(call 0x7c8e17 ret) @0x47acd4; 同构对象构造
  - 0x47ad79 esi <- eax(call 0x7c8e17 ret) @0x47ad5c; 同构对象构造
  - 0x47aded edi <- [esi] @0x47adcf, esi <- [0x89e410] @0x47adc1; 全局槽取回对象再取首字段 -> H2 型全局对象引用路径
  - 0x47aaee/0x47adf6 写 0 为全局槽清空, 无 vptr 写入证据; 0x7e1668 精确编码共现见 section3 实测
  => H1(全部为 vptr 写)被否定: 6 点均为对全局槽 0x89e410 的指针写入/清空, 非对对象 vptr 写入
  => H2 部分成立: edi 路径经全局槽 0x89e410 取回对象(0x47aded); esi 路径经 call 返回(0x47ac98/acf6/ad79)
  => H3 保留: 3 处 esi 来自 call 0x7c8e17 返回值, 静态不可判定其最终指向栈或全局对象
STILL_MISSING:
  - 无符号表/类型信息，无法把 0x89e410 升格为具体 vtable 或函数名
  - 0x200 窗口外的寄存器定义（函数入口参数、前序基本块）未追踪
  - [ebp/esp+disp] 栈槽加载仅证明槽位置，不证明指针最终指向栈对象还是全局对象
  - 0x7e1668/0x7e3a2c 表窗口边界未由外部台账给定；tbl_near 使用 ±0x100 分析启发式，非事实

## 5. 正反控 + 9 处读站点
POS 0x47aaee: mov dword ptr [0x89e410], 0 bytes=c70510e4890000000000
POS_is_89e410_write=True
NEG 0x47aaef: add eax, 0x89e410 bytes=0510e48900
NEG_is_same_write=False
TOTAL PAT89(10e48900) occurrences in .text = 15
  imm@0x47aac3 insn@0x47aac1 bytes=8b3510e48900 mov esi, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47aaf0 insn@0x47aaee bytes=c70510e4890000000000 mov dword ptr [0x89e410], 0 | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47ac8d insn@0x47ac8b bytes=8b0d10e48900 mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47ac9a insn@0x47ac98 bytes=893510e48900 mov dword ptr [0x89e410], esi | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47aceb insn@0x47ace9 bytes=8b0d10e48900 mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47acf8 insn@0x47acf6 bytes=893510e48900 mov dword ptr [0x89e410], esi | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47ad6e insn@0x47ad6c bytes=8b0d10e48900 mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47ad7b insn@0x47ad79 bytes=893510e48900 mov dword ptr [0x89e410], esi | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47adc3 insn@0x47adc1 bytes=8b3510e48900 mov esi, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47adef insn@0x47aded bytes=893d10e48900 mov dword ptr [0x89e410], edi | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47adf8 insn@0x47adf6 bytes=c70510e4890000000000 mov dword ptr [0x89e410], 0 | REF89=0:abs_disp | WRITE | cands=2
  imm@0x47ae32 insn@0x47ae31 bytes=a110e48900 mov eax, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=1
  imm@0x47ae51 insn@0x47ae4f bytes=8b2d10e48900 mov ebp, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x47b022 insn@0x47b020 bytes=8b1d10e48900 mov ebx, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=2
  imm@0x52c3a9 insn@0x52c3a8 bytes=a110e48900 mov eax, dword ptr [0x89e410] | REF89=1:abs_disp | READ | cands=1
READ_SITES count=9 (写入集合之外, 不计入写)
  READ insn@0x47aac1 imm@0x47aac3 mov esi, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b3510e48900
  READ insn@0x47ac8b imm@0x47ac8d mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b0d10e48900
  READ insn@0x47ace9 imm@0x47aceb mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b0d10e48900
  READ insn@0x47ad6c imm@0x47ad6e mov ecx, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b0d10e48900
  READ insn@0x47adc1 imm@0x47adc3 mov esi, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b3510e48900
  READ insn@0x47ae31 imm@0x47ae32 mov eax, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=a110e48900
  READ insn@0x47ae4f imm@0x47ae51 mov ebp, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b2d10e48900
  READ insn@0x47b020 imm@0x47b022 mov ebx, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=8b1d10e48900
  READ insn@0x52c3a8 imm@0x52c3a9 mov eax, dword ptr [0x89e410] | REF89=1:abs_disp | bytes=a110e48900

## 6. 补充取证: esi 源 eax 链 + 0x7e1668 对象字段写编码

### eax chain for mov esi,eax @0x47ac7a
  EAXDEF 0x47abaf xor eax, eax bytes=33c0
  EAXDEF 0x47abcd mov eax, ecx bytes=8bc1
  EAXDEF 0x47abda xor eax, eax bytes=33c0
  EAXDEF 0x47ac29 lea eax, [esp + 0x18] bytes=8d442418

### eax chain for mov esi,eax @0x47acd4
  EAXDEF 0x47ac29 lea eax, [esp + 0x18] bytes=8d442418
  EAXDEF 0x47aca0 mov eax, dword ptr [ecx] bytes=8b01
  EAXDEF 0x47aca8 mov eax, dword ptr [ecx] bytes=8b01

### eax chain for mov esi,eax @0x47ad5c
  EAXDEF 0x47aca0 mov eax, dword ptr [ecx] bytes=8b01
  EAXDEF 0x47aca8 mov eax, dword ptr [ecx] bytes=8b01
  EAXDEF 0x47acd6 lea eax, [esp + 0x18] bytes=8d442418
  EAXDEF 0x47acfe mov eax, dword ptr [ecx] bytes=8b01
  EAXDEF 0x47ad06 mov eax, dword ptr [ecx] bytes=8b01
  EAXDEF 0x47ad30 xor eax, eax bytes=33c0

### 0x7e1668/0x7e3a2c 地址引用粗扫 (bytes.find, 构造区间)
  TABLE 0x7e1668 refs in [0x47a800,0x47ae00] count=3 hits=['0x47a9e5', '0x47aa12', '0x47aa3e']
    at 0x47a9e5 bytes=68167e00e8
    at 0x47aa12 bytes=68167e00e8
    at 0x47aa3e bytes=68167e008b
  TABLE 0x7e3a2c refs in [0x47a800,0x47ae00] count=0 hits=[]

### 构造族窗口 0x47abc0..0x47ad10 逐条
  0x47abc0 bytes=fff2 push edx
  0x47abc2 bytes=ae scasb al, byte ptr es:[edi]
  0x47abc3 bytes=8d742414 lea esi, [esp + 0x14]
  0x47abc7 bytes=f7d1 not ecx
  0x47abc9 bytes=2bf9 sub edi, ecx
  0x47abcb bytes=8bd6 mov edx, esi
  0x47abcd bytes=8bc1 mov eax, ecx
  0x47abcf bytes=8bf7 mov esi, edi
  0x47abd1 bytes=8bfa mov edi, edx
  0x47abd3 bytes=c1e902 shr ecx, 2
  0x47abd6 bytes=f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
  0x47abd8 bytes=8bc8 mov ecx, eax
  0x47abda bytes=33c0 xor eax, eax
  0x47abdc bytes=83e103 and ecx, 3
  0x47abdf bytes=f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
  0x47abe1 bytes=8d7c2414 lea edi, [esp + 0x14]
  0x47abe5 bytes=83c9ff or ecx, 0xffffffff
  0x47abe8 bytes=f2ae repne scasb al, byte ptr es:[edi]
  0x47abea bytes=f7d1 not ecx
  0x47abec bytes=49 dec ecx
  0x47abed bytes=8a4c0c13 mov cl, byte ptr [esp + ecx + 0x13]
  0x47abf1 bytes=80f93a cmp cl, 0x3a
  0x47abf4 bytes=7431 je 0x47ac27
  0x47abf6 bytes=80f95c cmp cl, 0x5c
  0x47abf9 bytes=742c je 0x47ac27
  0x47abfb bytes=bf745e8100 mov edi, 0x815e74
  0x47ac00 bytes=83c9ff or ecx, 0xffffffff
  0x47ac03 bytes=f2ae repne scasb al, byte ptr es:[edi]
  0x47ac05 bytes=f7d1 not ecx
  0x47ac07 bytes=2bf9 sub edi, ecx
  0x47ac09 bytes=8d542414 lea edx, [esp + 0x14]
  0x47ac0d bytes=8bf7 mov esi, edi
  0x47ac0f bytes=8bfa mov edi, edx
  0x47ac11 bytes=8bd1 mov edx, ecx
  0x47ac13 bytes=83c9ff or ecx, 0xffffffff
  0x47ac16 bytes=f2ae repne scasb al, byte ptr es:[edi]
  0x47ac18 bytes=8bca mov ecx, edx
  0x47ac1a bytes=4f dec edi
  0x47ac1b bytes=c1e902 shr ecx, 2
  0x47ac1e bytes=f3a5 rep movsd dword ptr es:[edi], dword ptr [esi]
  0x47ac20 bytes=8bca mov ecx, edx
  0x47ac22 bytes=83e103 and ecx, 3
  0x47ac25 bytes=f3a4 rep movsb byte ptr es:[edi], byte ptr [esi]
  0x47ac27 bytes=6a02 push 2
  0x47ac29 bytes=8d442418 lea eax, [esp + 0x18]
  0x47ac2d bytes=68f8c88100 push 0x81c8f8
  0x47ac32 bytes=50 push eax
  0x47ac33 bytes=e8d8f93400 call 0x7ca610
  0x47ac38 bytes=83c40c add esp, 0xc
  0x47ac3b bytes=85c0 test eax, eax
  0x47ac3d bytes=7571 jne 0x47acb0
  0x47ac3f bytes=8b0d14e48900 mov ecx, dword ptr [0x89e414]
  0x47ac45 bytes=85c9 test ecx, ecx
  0x47ac47 bytes=0f84c1000000 je 0x47ad0e
  0x47ac4d bytes=ba78000000 mov edx, 0x78
  0x47ac52 bytes=b301 mov bl, 1
  0x47ac54 bytes=e877d40200 call 0x4a80d0
  0x47ac59 bytes=83f8ff cmp eax, -1
  0x47ac5c bytes=0f8eac000000 jle 0x47ad0e
  0x47ac62 bytes=8a0d14e48900 mov cl, byte ptr [0x89e414]
  0x47ac68 bytes=6a08 push 8
  0x47ac6a bytes=80c141 add cl, 0x41
  0x47ac6d bytes=884c2418 mov byte ptr [esp + 0x18], cl
  0x47ac71 bytes=e8a1e13400 call 0x7c8e17
  0x47ac76 bytes=8d542418 lea edx, [esp + 0x18]
  0x47ac7a bytes=8bf0 mov esi, eax
  0x47ac7c bytes=52 push edx
  0x47ac7d bytes=e886a73500 call 0x7d5408
  0x47ac82 bytes=894604 mov dword ptr [esi + 4], eax
  0x47ac85 bytes=c70600000000 mov dword ptr [esi], 0
  0x47ac8b bytes=8b0d10e48900 mov ecx, dword ptr [0x89e410]
  0x47ac91 bytes=83c408 add esp, 8
  0x47ac94 bytes=85c9 test ecx, ecx
  0x47ac96 bytes=7508 jne 0x47aca0
  0x47ac98 bytes=893510e48900 mov dword ptr [0x89e410], esi
  0x47ac9e bytes=eb6e jmp 0x47ad0e
  0x47aca0 bytes=8b01 mov eax, dword ptr [ecx]
  0x47aca2 bytes=85c0 test eax, eax
  0x47aca4 bytes=7466 je 0x47ad0c
  0x47aca6 bytes=8bc8 mov ecx, eax
  0x47aca8 bytes=8b01 mov eax, dword ptr [ecx]
  0x47acaa bytes=85c0 test eax, eax
  0x47acac bytes=75f8 jne 0x47aca6
  0x47acae bytes=eb5c jmp 0x47ad0c
  0x47acb0 bytes=0fbe4c2414 movsx ecx, byte ptr [esp + 0x14]
  0x47acb5 bytes=83e941 sub ecx, 0x41
  0x47acb8 bytes=85c9 test ecx, ecx
  0x47acba bytes=7e52 jle 0x47ad0e
  0x47acbc bytes=ba78000000 mov edx, 0x78
  0x47acc1 bytes=e80ad40200 call 0x4a80d0
  0x47acc6 bytes=83f802 cmp eax, 2
  0x47acc9 bytes=7543 jne 0x47ad0e
  0x47accb bytes=6a08 push 8
  0x47accd bytes=b301 mov bl, 1
  0x47accf bytes=e843e13400 call 0x7c8e17
  0x47acd4 bytes=8bf0 mov esi, eax
  0x47acd6 bytes=8d442418 lea eax, [esp + 0x18]
  0x47acda bytes=50 push eax
  0x47acdb bytes=e828a73500 call 0x7d5408
  0x47ace0 bytes=894604 mov dword ptr [esi + 4], eax
  0x47ace3 bytes=c70600000000 mov dword ptr [esi], 0
  0x47ace9 bytes=8b0d10e48900 mov ecx, dword ptr [0x89e410]
  0x47acef bytes=83c408 add esp, 8
  0x47acf2 bytes=85c9 test ecx, ecx
  0x47acf4 bytes=7508 jne 0x47acfe
  0x47acf6 bytes=893510e48900 mov dword ptr [0x89e410], esi
  0x47acfc bytes=eb10 jmp 0x47ad0e
  0x47acfe bytes=8b01 mov eax, dword ptr [ecx]
  0x47ad00 bytes=85c0 test eax, eax
  0x47ad02 bytes=7408 je 0x47ad0c
  0x47ad04 bytes=8bc8 mov ecx, eax
  0x47ad06 bytes=8b01 mov eax, dword ptr [ecx]
  0x47ad08 bytes=85c0 test eax, eax
  0x47ad0a bytes=75f8 jne 0x47ad04
  0x47ad0c bytes=8931 mov dword ptr [ecx], esi

## 占位字段（主会话从调度结果回填）
实际轮次=__FILL__
脚本实测耗时=1.14 s
OVERTIME=__FILL__
=== 取证结束 ===
