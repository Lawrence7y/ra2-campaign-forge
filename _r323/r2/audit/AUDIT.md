# R323-R2 独立审计结论

## 轮次与边界

- requested turns: 80
- actual harness turns: unavailable
- OVERTIME: NO
- 未启动 gamemd.exe；未使用整量 detail 反汇编；仅单次流式读取 TSV 与有界 PE 读取。
- 仅写入 _r323/r2/audit/ 下三个审计产物，未修改 R14_COMMON、LEAD_LOCK、LEDGER、STATUS_BOARD、BOARD_ARCHIVE。

## 总判定

- 主条目 C0、A1、A2、A3、A4、B1、B2、B3、B4、V1：AGREE 10，DISAGREE 0，UNSUPPORTED 0。
- 子条目（三条例外）：AGREE 0，DISAGREE 4，UNSUPPORTED 1。
- 全量合计：AGREE 10，DISAGREE 4，UNSUPPORTED 1。
- V1：A H2 与 B H1 均获静态字节与解码行支持；B 的槽运行时目标保持未决。

## 判定表

| 条目 | 判定 | 复核要点 |
| --- | --- | --- |
| C0 | AGREE | corpus 与 PE 哈希吻合；物理行数 1392706；解析失败 0；6 个执行者交付文件 CR=0、反引号=0。 |
| A1 | AGREE | 0x7d13f8 严格 ret 归属 0x7d13f7..0x7d140a，恰好 3 行；0x7d13fc 为第二条指令；全语料直接调用 0x7d13fc 为 0。 |
| A2 | AGREE | call 0x7d13f8 两处：0x7d13bf、0x7d144a；PE 0x7d144a 字节 e8a9ffffff 解码为 0x7d13f8。 |
| A3 | AGREE | 0x7d4881/0x7d4a6e/0x7d58f6 均 call 0x7d140b；PE raw32 分别 0xffcb85e8/0xffc998e8/0xffbb10e8；0x7d48a0/0x7d4b26/0x7d596b 分别位于各自相同 ret 归属内。 |
| A4 | AGREE | 规则层同意：未由解码行证明的运行时对象身份、构造器、正同族声明一律 DISAGREE。执行者未作正向运行时声明；H2 明确否定 H1。 |
| B1 | AGREE | 0x7c9442 体 0x7c9441..0x7c946d 共 16 行；0x7c946e 体 0x7c946d..0x7c94bb 共 30 行；0x7c94b3 为 ff1578127e00 call dword ptr [0x7e1278]。 |
| B2 | AGREE | 0x7c944d e81c000000 解码 0x7c946e；0x7c9461 e882720000 解码 0x7d06e8；PE off 0x3c944d/0x3c9461 字节一致。 |
| B3 | AGREE | PE 0x7e1278（.rdata, off 0x3e1278）字节 700c4100640c4100，raw32=0x00410c70，不等于 0x7d06e8；运行时槽目标 UNSUPPORTED。 |
| B4 | AGREE | 0x7d06e8 体 0x7d06e7..0x7d06ff 共 11 行；0x7d06f5 为 ffd0 call eax，来源 0x7d06e8 的 mov eax,[0xb782c8]，解析目标静态不可得。 |
| V1 | AGREE | A H2：0x7d13fc 仅为 0x7d13f8 体内的 field-0x50 写指令，间接经 0x7d144a/0x7d140b 链使用；B H1：绝对槽地址与 retry callback 由字节和解码行精确锁定。 |

## 三条例外子条目

| 子条目 | 判定 | 证据 |
| --- | --- | --- |
| A4 运行时对象身份 | DISAGREE | 无对象身份解码行；不采信正向声明。 |
| A4 构造器链接 | DISAGREE | 0x7d13fc 无直接调用点；仅 0x7d13f8 helper 被调用。 |
| A4 正同族声明 | DISAGREE | H2 静态调用图只支持间接共享，不支持 H1 同族构造器链。 |
| B3 raw32 等于 0x7d06e8 | DISAGREE | raw32=0x00410c70，且 0x410c70 不是语料中的指令边界。 |
| B3 运行时槽目标 | UNSUPPORTED | 静态语料与 PE 不能决定运行时槽内容。 |

## 输入与控制

- corpus: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
  - sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
  - 物理行数: 1392706，解析失败: 0
- PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
  - sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
  - image base: 0x400000，magic: 0x10b，section 数: 5
- PE 锚点：
  - 0x7d13fc raw32 0xc7405020
  - 0x7d144a raw32 0xffffa9e8，call 0x7d13f8
  - 0x7d4881 raw32 0xffcb85e8，call 0x7d140b
  - 0x7d4a6e raw32 0xffc998e8，call 0x7d140b
  - 0x7d58f6 raw32 0xffbb10e8，call 0x7d140b
  - 0x7c944d off 0x3c944d：e81c000000
  - 0x7c9461 off 0x3c9461：e882720000
  - 0x7c94b3 off 0x3c94b3：ff1578127e00
  - 0x7e1278 off 0x3e1278：700c4100640c4100
- 正对照：0x7d13fc、0x7d13f8、0x7d140b、0x7d4881、0x7d48a0、0x7d4a6e、0x7d4b26、0x7d58f6、0x7d596b、0x7c9442、0x7c946e、0x7c94b3、0x7c944d、0x7c9461、0x7d06e8、0x7d06f5 均命中。
- 负对照：0x7d13fa、0x7d13fd、0x7d48a1、0x7d596c、0x7e1279、0x7d06e9、0xdeadbeef、0xface 均 absent；0x7d140c 存在，仅用于区分非入口。
- 引用计数：0x7e1278 共 6 行（5 call + 1 jmp），0x7d06e8 共 3 行 call。

## 产物

| 文件 | 行数 | sha256 | CR | 反引号 |
| --- | ---: | --- | ---: | ---: |
| _r323/r2/audit/evidence.py | 476 | 1d1d5742462a971047ca81077f3609151ff450e2bcbbe35960de9fde785ec478 | 0 | 0 |
| _r323/r2/audit/result.txt | 223 | 6ac29a4abba6f411215b8aa5a153c1a83e953cb250eaa3a6b4046c9fff81f50d | 0 | 0 |
| _r323/r2/audit/AUDIT.md | 见文件 | 见文件 | 0 | 0 |

evidence.py 单次流式读取 TSV，一次写出全部 result.txt；result.txt 为逐条复核的完整明细。
