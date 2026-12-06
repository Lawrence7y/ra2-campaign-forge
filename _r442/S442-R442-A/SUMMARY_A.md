# S442-R442-A SUMMARY_A

- SHA256 校验: True；正控 a3/8935 写识别: True/True；反控 0xB78B8C 命中=4 (False)
- 桶计数: READ90=20, WRITE90=1, READ88=6, WRITE88=1, OTHER=1
- 簇 A 函数: 0x7cfa00..0x7cfb00 [window_truncated] R=['S88', 'S90'] W=[] chain=3; 0x7cfb00..0x7cfb13 [ret_then_push_ebp] R=[] W=['S88', 'S90'] chain=0
- 簇 B 函数: 0x7d02b0..0x7d038f [ret_then_push_ebp] R=['S88', 'S90'] W=['S90'] chain=3; 0x7d038f..0x7d048b [window_truncated] R=[] W=[] chain=0
- **判定: H1**
- 实际轮次: `__ROUND__`；OVERTIME: `__OVERTIME__`（主会话回填）。
