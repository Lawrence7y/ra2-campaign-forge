# R336 跨家族审计：HeapAlloc 使用者与版本位存储结论

轮次上限 65，role=audit。只读复核，不修改任何文件；禁止启动 gamemd、禁止动态推断、禁止整段 detail 反汇编。请用一条 Python 命令同时复算并输出正反控与结论。

复核对象：/home/t628/projects/ra2-campaign-forge/_r336/CARD_A_HEAP_USER.md 和 CARD_B_VERSION_STORE.md。

必须独立核验的命题：
1 0x7cf77f 严格体 0x7cf77f..0x7cf795 共 5 行，0x7cf78c 调 KERNEL32.dll HeapAlloc，0x7cf794 把 EAX 写入 0xb78b98；
2 0x7cf6b1 严格体 0x7cf6b1..0x7cf6ed 共 20 行，0x7cf6c2 调 HeapCreate 且 0x7cf6ca 写 0xb78b9c，0x7cf6d1 唯一解码调用 0x7cf77f；
3 0x7cf6ed..0x7cf762 共 38 行，0x7cf6ff 读 0xb78b98，0x7cf70c lea esi,[eax+0xc]，0x7cf735 add esi,0x14，0x7cf743/0x7cf74b/0x7cf751 把 0xb78b98 和 0xb78b9c 压入 HeapFree 调用路径；
4 0x7cd80f..0x7cd869 共 26 行，0x7cd835 调 GetVersion，0x7cd84d/0x7cd858/0x7cd861 写三个版本全局；0x7cf6b1、0x7d1386 起始 29 行不引用这三个全局；
5 主会话曾把 e8a9000000 原始字节命中数报为 2，其中 0x7d28ae 解码成 call 0x7d295c 而非 0x7cf77f；审计必须指出这类原始字节同值造成的歧义。

输出：逐命题 PASS 或 FAIL，列关键地址、字节、行数、PE 导入解析、正反控和最终 H1/H2/H3 裁定；不得直接采信卡文。
