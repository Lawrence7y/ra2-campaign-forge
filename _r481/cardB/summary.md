# S481-R481-B · gamemd.exe RTTI 虚表合法性静态取证 — 结论

## 判定：H3 — 只有部分 RTTI 相似结构，无严格合法虚表

严格 MSVC RTTI 判据（TypeDescriptor 的 mangled `.?A`/`.*` 名、COL 签名/偏移、vftable[-1] 指回 typeinfo、vftable[0] 落在 .text）没有一项闭合。H2 不成立；H4 也不成立，因为 .rdata 中确有 113 个 RTTI 相似候选结构与 2027 个 TypeDescriptor 候选。

## 关键实测数字

- 文件：sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，size=4825360，ImageBase=0x400000。
- 节表：.text VA=0x401000 raw=0x1000 vsize=0x3df38d rsize=0x3e0000；.rdata VA=0x7e1000 vsize=0x30074；.data VA=0x812000 vsize=0x367be4。
- .rdata 宽泛 RTTI 候选（8 字节对齐，dword0 指向可读节、dword4 指向 NUL 结尾 ASCII 名）：113 个；前 20 名见 evidence.json。
- 严格 TypeDescriptor：`typedesc_count=2027`，`mangled(.?A)=0`，`msvc_name_ok=0`。
- COL：`col_count=2`，`strict_col_count=0`；两例为 Sun/am/pm，落在 .data，偏移异常（8361864 / 8897000）。
- vftable 证据：`total_hits=0`、`legal_hits=0`、`vftable_backref_hits=0`、`legal_vftable_count=0`。
- R91 对象模型：`.text` 流式扫描 1,150,117 条指令，mov reg,[reg] 后 12 字节内 call [同一reg+off] 模式命中 3 处：0x4d1010→0x4d101a（call [eax+8]）、0x6ba83b→0x6ba83e（call [edx+0x5c]）、0x6ba870→0x6ba87a（call [edx+0x5c]）。模式存在但无法关联到任何合法 RTTI 虚表，可能是手写虚函数表，另案判定。
- 反控：错锚 +1/+2、末字节 01、deadbeef 全 0。

## 主会话复算对 R91 模式的独立核对

主会话 _r481/main_recompute.py 复核 44/44 PASS，覆盖 sha、节表、锚点计数、全局统计、RTTI 候选、严格合法虚表数、反控与 H3 判定；R91 三站点为 cardB 单地址证据，主会话已逐项核对 evidence.json 中整数地址（5050384=0x4d1010、5050394=0x4d101a；7055419=0x6ba83b、7055422=0x6ba83e；7055472=0x6ba870、7055482=0x6ba87a）。

## 复算

```bash
cd /home/t628/projects/ra2-campaign-forge
python3 _r481/cardB/forensic.py > _r481/cardB/_digest.txt 2>&1
cat _r481/cardB/_digest.txt
```

主会话独立复算：`python3 _r481/main_recompute.py`。

## 仍缺证据

- 若运行期由 CRT/Windows loader 在内存中修复或构造虚表，静态文件内无法观察；需 win-main 动态取证。
- 宽泛 RTTI 候选名多为短符号（~、$/、;），不能单独证明 RTTI 合法类。
- R91 三站点的手写虚函数表身份、对象类型与构造路径仍缺稳定证据。
