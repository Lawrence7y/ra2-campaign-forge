# R296u 静态本体证据：桥 0x7c9442 共享重试体与分配释放边界断代

轮次 R296u。两问两判；一手证据由两张 work/cn:hy4flash-free 免费执行卡以单次 TSV 流式扫描加有界 PE seek 产出，跨家族只读审计与 lead 规则 D 独立复算。未启动 gamemd.exe、未整段 detail 反汇编、无后台残留、未改门禁或 FACT_INDEX。

## 语料与哈希

TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476，ImageBase 0x400000。E8/E9 解码行共 71538（E8 68245、E9 3293）。

## Q1：0x7c9442 是否私有单调用者薄壳

判词 H2：不是。精确 rel32 解码目标等于 0x7c9442 的直接调用恰两处：0x7c8e1d 字节 e820060000（薄壳 0x7c8e17，push 1 后 push [esp+8]），以及新增 0x7c943a 字节 e803000000（0x7c9430 push [0xb782c4]、0x7c9436 push [esp+8]，首参是 0 而非 1，所在 11 行体 0x7c9430 至 0x7c9441）。伪目标 0x7c9443 零命中。

ret 界 0x7c9442 至 0x7c946d 共 16 行，首行 cmp [esp+4],-0x20，首 ret c3；直接 call 仅 0x7c946e（0x7c944d，e81c000000）与 0x7d06e8（0x7c9461，e882720000）各一，间接 call 0。[esp+4] 引用三次（0x7c9442 cmp、0x7c9449 push、0x7c945d push），[esp+8] 引用一次（0x7c9457 cmp 0x7c946e 返回值），其后 0x7c9469 jne 0x7c9449 构成重试回路。PE 16 字节锚点：0x7c9442 = 837c2404e07722ff742404e81c000000，0x7c941f = 566a00ff359c8bb700ff157c127e005e，0x7c945d = ff742404e88272000085c05975de33c0；三个 +1 负控均不同。

## Q2：0x7c8b3d 与 0x7c8e17 是否静态配对

判词 H1：静态证据不配对。0x7c8b3d 精确直接调用者 4498 个且地址互异，0x7c8e17 为 2832 个且地址互异，交集 0；伪目标 0x7c8b3e 零命中。近似函数代理所有者重叠 659 个，但没有任一所有者同时占两侧调用者 50% 以上，不成共享主导调用者。

0x7c8b3d 的 ret 界体四行：0x7c8b3d push [esp+4]，0x7c8b41 call 0x7c93e8，0x7c8b46 pop ecx，0x7c8b47 ret；0x7c8e17 的体六行：push 1、push [esp+8]、call 0x7c9442、pop、pop、ret。两体互不直接调用，参数形状分别为 1/1 与 2/2 push/pop；唯一锚点边是正控 0x7c8e1d 到 0x7c9442。PE 16 字节锚点：0x7c8b3d = ff742404e8a208000059c3558bec81ec，0x7c8e17 = 6a01ff742408e8200600005959c3558b，+1 负控均不同。运行期释放成功、堆状态与对象身份未推断，留 win-main。

## 交付与复算

- 免费执行卡 #1581（#1581 hy4flash-free/exec，请求 80 轮，harness 回收 16 轮 181 秒，无 OVERTIME；卡内自述 12 轮）交付 _r296u/cardA/evidence.py、result.txt（sha256 bd50b4cf49c881cf4ed14658cc71ad45738976e16f5df8af476d5bc3f187ff39，正文哈希 64e52ed9ab8cfb6b11500495247083cae498ac4b13404a4cfb87a6cffe6d4bcb）、SUMMARY_A.md，判 H2。
- 免费执行卡 #1582（请求 80 轮，回收 18 轮 373 秒，无 OVERTIME；卡内自述 13 轮）交付 _r296u/cardB/evidence.py、result.txt（sha256 9db6038e383bfa3568c67b1055a2230fc0f4487bafe80ace348115aa6e729c59，正文哈希 47b3701fb6abbf212e50db59ce649e25e7f6806f1ced5b0bbf20aa9e73b9855f）、SUMMARY_B.md，判 H1。
- 跨家族审计 #1583（deepseek/audit，请求 50 轮，回收 23 轮 220 秒，无 OVERTIME）交付 _r296u/audit/audit_out.txt，P1 至 P8 全 PASS；按规则 D 结论不直接采信。
- lead 脚本 _r296u/lead/ruleD_recompute.py 一次流式扫描 + pefile 有界读，42/42 PASS，结果 _r296u/lead/ruleD_result.txt sha256 0f6719aaef11d9dad9ff8f913ab08cda0cde724ebef04bdfd5debe95b778e6b3。其中一次修正为 Card B 正文哈希作用域应为去掉最后一行（结果正文哈希行），不是去掉两行。
- 门禁复测 canonical check_disc.py：exit 1，仍仅 C16 与 C16b 两 FAIL；C11b 仍 NOTE，12 个永不 FAIL id 未变。未改门禁与 FACT_INDEX。

## 边界

静态只证调用面、字节锚点与函数体操作数；0x7c9442 两调用者运行期是否都进入重试、0x7c8b3d 与 0x7c8e17 是否在运行期构成分配释放配对，均留 win-main 动态。
