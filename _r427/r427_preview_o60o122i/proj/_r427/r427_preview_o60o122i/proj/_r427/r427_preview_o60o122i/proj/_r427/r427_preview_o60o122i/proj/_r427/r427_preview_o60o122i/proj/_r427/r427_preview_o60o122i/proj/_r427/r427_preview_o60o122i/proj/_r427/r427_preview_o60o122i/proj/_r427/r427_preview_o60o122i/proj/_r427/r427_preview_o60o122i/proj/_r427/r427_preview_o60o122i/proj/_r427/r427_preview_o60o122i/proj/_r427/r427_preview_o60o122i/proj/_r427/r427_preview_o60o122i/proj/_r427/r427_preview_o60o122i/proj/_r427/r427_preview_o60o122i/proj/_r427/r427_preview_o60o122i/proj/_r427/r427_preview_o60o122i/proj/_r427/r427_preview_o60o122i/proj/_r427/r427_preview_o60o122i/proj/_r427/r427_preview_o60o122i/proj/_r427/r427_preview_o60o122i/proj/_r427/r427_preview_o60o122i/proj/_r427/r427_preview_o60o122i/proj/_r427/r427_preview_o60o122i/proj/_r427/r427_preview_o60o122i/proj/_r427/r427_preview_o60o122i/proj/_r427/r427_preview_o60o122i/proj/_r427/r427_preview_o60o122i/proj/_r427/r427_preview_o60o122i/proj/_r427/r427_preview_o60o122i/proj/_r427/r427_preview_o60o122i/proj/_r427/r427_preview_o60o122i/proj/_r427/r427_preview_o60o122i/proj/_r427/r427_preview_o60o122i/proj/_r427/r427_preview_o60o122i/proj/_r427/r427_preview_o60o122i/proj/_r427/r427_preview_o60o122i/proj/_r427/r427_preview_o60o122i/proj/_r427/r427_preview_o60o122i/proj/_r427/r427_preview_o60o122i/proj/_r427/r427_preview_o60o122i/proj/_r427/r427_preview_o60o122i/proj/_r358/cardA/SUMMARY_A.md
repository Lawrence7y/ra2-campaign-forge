# R358 Card A summary

VERDICT: H2

## Hashes and controls

| item | value |
| --- | --- |
| TSV sha256 | 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e |
| PE sha256 | 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 |
| prior sha256 | 6be360ee6ef187c5da25d3f5bc898fb78364d78649dd1047f2e05ce74dda548e |
| TSV physical lines | 1392706 |
| parse failures | 0 |
| image base | 00400000 |
| all controls pass | True |
| requested turns | 80 |
| actual turns | 8 |

Decision basis: top-3 cluster bases 6, cluster count 9, max distinct cluster bases written in one ret-bounded window 1, window 0077c83d-0077c87d.

## Complete 18-base table

| VA | bucket8 | neighbor within 0x40 | section | operand rows | absolute writes | call/lea rows | call/lea in window |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x00b73708 | 0x00b73708 | 0x00b73710 | .data:uninit | 17 | 1 | 0 | 0 |
| 0x00b73710 | 0x00b73710 | 0x00b73708 | .data:uninit | 7 | 0 | 0 | 0 |
| 0x00b73aa8 | 0x00b73aa8 | 0x00b73ab0 | .data:uninit | 89 | 1 | 0 | 0 |
| 0x00b73ab0 | 0x00b73ab0 | 0x00b73aa8 | .data:uninit | 30 | 0 | 0 | 0 |
| 0x00b76188 | 0x00b76188 | 0x00b76190 | .data:uninit | 17 | 1 | 0 | 0 |
| 0x00b76190 | 0x00b76190 | 0x00b76188 | .data:uninit | 7 | 0 | 0 | 0 |
| 0x00b76520 | 0x00b76520 | 0x00b76528 | .data:uninit | 93 | 1 | 0 | 0 |
| 0x00b76528 | 0x00b76528 | 0x00b76520 | .data:uninit | 50 | 0 | 0 | 0 |
| 0x00b76980 | 0x00b76980 | 0x00b76988 | .data:uninit | 114 | 4 | 0 | 0 |
| 0x00b76988 | 0x00b76988 | 0x00b76980 | .data:uninit | 38 | 0 | 0 | 0 |
| 0x00b76ad0 | 0x00b76ad0 | 0x00b76ad8 | .data:uninit | 37 | 1 | 0 | 0 |
| 0x00b76ad8 | 0x00b76ad8 | 0x00b76ad0 | .data:uninit | 20 | 0 | 0 | 0 |
| 0x00b777a0 | 0x00b777a0 | 0x00b777a8 | .data:uninit | 31 | 1 | 0 | 0 |
| 0x00b777a8 | 0x00b777a8 | 0x00b777a0 | .data:uninit | 10 | 0 | 0 | 0 |
| 0x00b77820 | 0x00b77820 | 0x00b77828 | .data:uninit | 17 | 1 | 0 | 0 |
| 0x00b77828 | 0x00b77828 | 0x00b77820 | .data:uninit | 7 | 0 | 0 | 0 |
| 0x00b779b0 | 0x00b779b0 | 0x00b779b8 | .data:uninit | 65 | 2 | 0 | 0 |
| 0x00b779b8 | 0x00b779b8 | 0x00b779b0 | .data:uninit | 28 | 0 | 0 | 0 |

## Clusters and writer rows

Cluster count 9; sizes 2,2,2,2,2,2,2,2,2.

Cluster 0 bases 0x00b73708,0x00b73710.
Window 0077c83d-0077c87d writes 1 distinct cluster bases: 0x00b73708.
- addr 0077c869, bytes c7050837b70000000000, mnemonic mov, operands dword ptr [0xb73708], 0, target 0x00b73708, normalized dword ptr [GLOBAL], IMM

Cluster 1 bases 0x00b73aa8,0x00b73ab0.
Window 0077c8fd-0077c93d writes 1 distinct cluster bases: 0x00b73aa8.
- addr 0077c929, bytes c705a83ab70000000000, mnemonic mov, operands dword ptr [0xb73aa8], 0, target 0x00b73aa8, normalized dword ptr [GLOBAL], IMM

Cluster 2 bases 0x00b76188,0x00b76190.
Window 0077c89d-0077c8dd writes 1 distinct cluster bases: 0x00b76188.
- addr 0077c8c9, bytes c7058861b70000000000, mnemonic mov, operands dword ptr [0xb76188], 0, target 0x00b76188, normalized dword ptr [GLOBAL], IMM

Cluster 3 bases 0x00b76520,0x00b76528.
Window 0077ba1d-0077ba36 writes 1 distinct cluster bases: 0x00b76520.
- addr 0077ba25, bytes c7052065b70000000000, mnemonic mov, operands dword ptr [0xb76520], 0, target 0x00b76520, normalized dword ptr [GLOBAL], IMM

Cluster 4 bases 0x00b76980,0x00b76988.
Window 0077c95d-0077c99d writes 1 distinct cluster bases: 0x00b76980.
- addr 0077c989, bytes c7058069b70000000000, mnemonic mov, operands dword ptr [0xb76980], 0, target 0x00b76980, normalized dword ptr [GLOBAL], IMM
Window 0079cee1-0079d100 writes 1 distinct cluster bases: 0x00b76980.
- addr 0079cf0c, bytes c7058069b70000000000, mnemonic mov, operands dword ptr [0xb76980], 0, target 0x00b76980, normalized dword ptr [GLOBAL], IMM
Window 0079e88a-0079e9d6 writes 1 distinct cluster bases: 0x00b76980.
- addr 0079e8b6, bytes c7058069b70000000000, mnemonic mov, operands dword ptr [0xb76980], 0, target 0x00b76980, normalized dword ptr [GLOBAL], IMM
Window 0079ee87-0079f024 writes 1 distinct cluster bases: 0x00b76980.
- addr 0079eef6, bytes c7058069b70000000000, mnemonic mov, operands dword ptr [0xb76980], 0, target 0x00b76980, normalized dword ptr [GLOBAL], IMM

Cluster 5 bases 0x00b76ad0,0x00b76ad8.
Window 0077ce6d-0077cead writes 1 distinct cluster bases: 0x00b76ad0.
- addr 0077ce99, bytes c705d06ab70000000000, mnemonic mov, operands dword ptr [0xb76ad0], 0, target 0x00b76ad0, normalized dword ptr [GLOBAL], IMM

Cluster 6 bases 0x00b777a0,0x00b777a8.
Window 0077c36d-0077c3ad writes 1 distinct cluster bases: 0x00b777a0.
- addr 0077c399, bytes c705a077b70000000000, mnemonic mov, operands dword ptr [0xb777a0], 0, target 0x00b777a0, normalized dword ptr [GLOBAL], IMM

Cluster 7 bases 0x00b77820,0x00b77828.
Window 0077c7dd-0077c81d writes 1 distinct cluster bases: 0x00b77820.
- addr 0077c809, bytes c7052078b70000000000, mnemonic mov, operands dword ptr [0xb77820], 0, target 0x00b77820, normalized dword ptr [GLOBAL], IMM

Cluster 8 bases 0x00b779b0,0x00b779b8.
Window 0077c9bd-0077c9fd writes 1 distinct cluster bases: 0x00b779b0.
- addr 0077c9e9, bytes c705b079b70000000000, mnemonic mov, operands dword ptr [0xb779b0], 0, target 0x00b779b0, normalized dword ptr [GLOBAL], IMM
Window 0079d2e7-0079d4da writes 1 distinct cluster bases: 0x00b779b0.
- addr 0079d320, bytes c705b079b70000000000, mnemonic mov, operands dword ptr [0xb779b0], 0, target 0x00b779b0, normalized dword ptr [GLOBAL], IMM

## Fake controls

- fake base 0x00b73709 exact operand rows 0, expected 0: True
- fake cluster threshold 24, max observed cluster 2, unreachable: True
- fake writer mnemonic fake_mov_abs matches 0 rows: True

Static evidence only. No runtime claim, branch-taken claim, object/class name, or inference beyond the emitted rows is made.
