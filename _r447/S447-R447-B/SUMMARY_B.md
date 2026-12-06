# S447-R447-B SUMMARY (static t628 only)

VERDICT_KEY: H2

## 判定依据
- producer has an E8 allocator call: YES
- producer writes EAX to a global slot: NO
- consumer reads that same global slot: NO
- consumer has clear/release sequence before first ret: NO
- 0x7CD9F5 internal E8 targets: 0x7C9430, 0x7CD917, 0x7CD9F5, 0x7C93E8, 0x7CDA56
- 0x7CDA56 internal E8 targets: none
- 0x7CD9F5 writes to watched globals: none
- 0x7CDA56 reads from watched globals: none
- Direct call 0x7CD9F5->0x7CDA56 / 0x7CDA56->0x7CD9F5: True / False

## 三条可复算字节锚点
1. 0x7CD9F5 entry 55 8b ec 8b 45 08 56 83 ; body 97 bytes, first ret 0x7CDA55 c3
2. 0x7CDA56 entry 55 8b ec 8b 45 08 ff 34 ; first ret @0x7CDA6A c3
3. fake slot 0xB78B8E literal byte count = 0 ; 0x7CF7E8 E8 xref = 3 (R446 expects 3)

## 边界
纯静态字节证据；不推断运行期对象身份/符号名/类名。运行期配对身份须 win-main 动态卡。

ACTUAL_ROUNDS: <TO_BE_FILLED_BY_LEAD>
OVERTIME: <TO_BE_FILLED_BY_LEAD>
