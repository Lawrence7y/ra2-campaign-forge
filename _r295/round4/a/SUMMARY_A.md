SUMMARY A R295 ROUND4

Verdict: H2.

The six triples are not aliases: six distinct pushed label pointers, six distinct NUL terminated label strings (Battle, ManBattle, Siege, Unholy, FreeForAll, Cooperative in ascending call VA order), and six distinct vtable pointers with six distinct slot0 and slot1 dwords.

H2 is selected because the clean identical-template hypothesis is not uniformly true. T1 has lea edx source [esp+0xc] while its vtable immediate is stored at [esp+0x10], and it has an extra lea ecx [esp+0xc] before the 0x7b4630 call. T2 through T6 use lea edx source at the same offset as the vtable store (0x10, 0x14, 0x18, 0x1c, 0x20) and lea ecx [esp+8] before 0x7b4630. In addition, 0x830bf0 is an interior pointer into the Siege string at 0x830bec, demonstrating that pointer position must be checked per triple.

Key numbers: six direct E8 calls to 0x5d7590 at 0x5d7d5a 0x5d7d86 0x5d7db2 0x5d7dde 0x5d7e0a 0x5d7e36, bounded by ret 0x5d7cd6 and ret 0x5d7e49. Corpus lines 1392706. Script sha256 15a3dbef25e1edb83c039158032542e33e9de30554ba8621bea8bbddb471a64f.

Controls: fabricated caller 0x12345670 has zero corpus lines; fabricated label 0x12345678 has zero mapped PE bytes; fabricated vtable 0x7eeec0 has zero mov immediate stores in the body.

Full evidence including all 12-instruction windows, raw label bytes, vtable dwords and the stdout sha256 is in cardA.txt.
