# R295F-A SUMMARY_A

verdict: H2. 0x5d7655 on the 0x5d7c7a back edge reads absolute slot -0xb8, not saved-edx -0xb0. The slot matches the 0x5d75aa store of the ecx-derived esi by absolute offset identity only.

controls: positive PASS, negative PASS, skip PASS, backedge-target PASS, selftest PASS, overall PASS.

key measurements:

| item | value |
|---|---|
| saved-edx 0x5d759a depth | 0x11c |
| saved-edx absolute slot | -0xb0 |
| saved-esi 0x5d75aa depth | 0x120 |
| saved-esi absolute slot | -0xb8 |
| linear depth at 0x5d7655 | 0x124 |
| back-edge depth at 0x5d7655 | 0x124 |
| back-edge absolute slot | -0xb8 |
| linear minus back-edge | +0x0 |
| read minus saved-edx | -0x8 |
| read minus saved-esi | +0x0 |

H1 mapping: if the measured back-edge slot equals -0xb0 and depth equals 0x11c, judge H1. Measured X is slot -0xb8 at depth 0x124, hence H2.

No runtime writer-reader pairing is claimed from static adjacency.
