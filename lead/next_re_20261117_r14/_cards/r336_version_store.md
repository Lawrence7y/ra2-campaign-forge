# R336 静态取证卡 B：GetVersion 位存储与 HeapCreate 标志关系

申请 80 轮。仅做 t628 本机静态取证，禁止启动 gamemd、禁止动态推断、禁止整段 .text detail 反汇编（全段 disasm_lite/64KB 分块，命中单点 detail），禁止修改四件套/门禁/FACT_INDEX。

问题：R335 提示 0x7cd80f..0x7cd90b strict 体含 GetVersion，疑似输出位写入 0xb781d0/0xb781cc/0xb781c8。它们是否进入 0x7cf6b1 的 HeapCreate flags 或 0x7d1386 初始化？区分观察：若 strict 体写出这些全局后，0x7cf6b1 或 0x7d1386 的 strict 体存在读取这些地址并直接用于 push/cmp/mov 到 HeapCreate 参数或配置字段，支持关联；若两体没有读址，且全.text引用集不交，则否定直接关联，只能算间接共享全局。

一次命令交付：用 Python pefile+capstone 脚本一次输出：(1) 0x7cd80f..0x7cd90b 精确函数体逐指令，重点 GetVersion import 解析、EAX 位拆分、写 0xb781d0/0xb781cc/0xb781c8 的指令字节；(2) 0x7cf6b1..0x7cf6ec strict 体和 0x7d1386 可界定 strict 体的逐指令，列出所有对上述三地址的读取及参数使用；(3) 全 .text disasm_lite 扫描命中这三个地址的读写位置，给命中地址、原始字节、读写方向和所在函数边界；(4) 正负控：正控显示 strict 体内部一条真实写址字节，负控显示 0x401000 起始 16 字节不是 GetVersion 序列；(5) 最终正文写入 /home/t628/projects/ra2-campaign-forge/_r336/CARD_B_VERSION_STORE.md，全文不得有反引号，结尾给可复算命令摘要、语料 sha256、命中数、结论和仍未排除解释。

 dividends: 交付时只给最终报告路径、关键命中地址、结论和未决项；不要分散-file输出。
