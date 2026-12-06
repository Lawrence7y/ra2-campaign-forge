# R310 Card B Summary

## Verdict

H2. The four reserved dwords do not equal or address the second table installed at +0x50.

Observed values: 0x00b78238, 0x00b78268, 0x00b78280, 0x00b78250. Second-table base: 0x0087cb20. H1 requires every dword to equal the base or fall in the base+0x00..base+0x7f range; that condition is false here.

Scope: static operand-token, PE byte and strict-body evidence only. No runtime claim and no table-semantics claim beyond the stated predicate.

## Raw dword table

| Slot VA | File offset | Raw LE bytes | Numeric value | Target file offset | Target first 16 bytes |
|---|---|---|---|---|---|
| 0x0087c2ac | 0x47c2ac | 3882b700 | 0x00b78238 | not_file_backed | not_file_backed |
| 0x0087c2cc | 0x47c2cc | 6882b700 | 0x00b78268 | not_file_backed | not_file_backed |
| 0x0087c2dc | 0x47c2dc | 8082b700 | 0x00b78280 | not_file_backed | not_file_backed |
| 0x0087c2ec | 0x47c2ec | 5082b700 | 0x00b78250 | not_file_backed | not_file_backed |

## Operand rows and strict bodies

- Token predicate: hexadecimal VA token with no adjacent [0-9A-Fa-f] character. Full regex and every row are in result.txt.
- Second-table base 0x87cb20 operand hits: 3.
- Reserved-slot-value operand hits: 0 total.
- Reserved-slot-address operand hits: 12 total.
- Strict body 0x7d13f8..0x7d140a: 4 rows.
- Strict body 0x7d140b..0x7d1471: 38 rows.

## Controls

- 0x7d13fc mov dword ptr [eax+0x50], 0x87cb20: PASS.
- 0x7d1403 mov dword ptr [eax+0x14], 1: PASS.
- PE bytes match TSV bytes for all strict-body rows: PASS.
- Fake address 0x0087cb21 has zero token-boundary operand hits: PASS.
- Fake address 0x0087c2ad has zero token-boundary operand hits: PASS.
- Three corpus hashes match Card A: PASS.
- TSV row count 1,392,706: PASS.
- Deliverables are LF only, zero CR and zero backticks.

## Hashes

- TSV SHA-256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE SHA-256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Symbols SHA-256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Turn accounting

- Requested budget: 80 turns.
- Actual turns used by this executor: not exposed; no invented count is reported.

