# S371 R371 Card B - SUMMARY

## Verdict

H3 (mixed/undecidable globally), with a per-address split:

- 0x77B8C0 -> H1 string-like
- 0x77C9C0 -> H2 binary/opaque
- 0x77CED0 -> H2 binary/opaque

The content test does not support a uniform character-conversion interpretation
for all three pushed addresses. Only 0x77B8C0 starts with coherent UTF-16LE
text at the exact pushed byte; the other two addresses contain opaque binary
structures at the exact byte. No object model is claimed from resource structure.

## Hash asserts (exact ends)

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- image base 0x400000
- resource directory RVA 0x77a000 size 0x18128 section .rsrc
- independently parsed leaf count 113, leaf size sum 92738 (0x16a42), within directory

## Containment (recomputed; all exactly one match)

- 0x77b8c0 -> type 16, name 1, lang 1033, leaf RVA 0x77b5f0, leaf size 0x408, offset 0x2d0
- 0x77c9c0 -> type 3, name 4, lang 1033, leaf RVA 0x77c370, leaf size 0x8a8, offset 0x650
- 0x77ced0 -> type 14, name 161, lang 1033, leaf RVA 0x77cec0, leaf size 0x14, offset 0x10

All three containment results equal the R370 cardA prior result exactly.

## 64-byte windows at exact pushed RVAs

0x77b8c0:
- raw offset 0x47f8c0
- hex64 65006e0061006d0065000000530075006e002e00650078006500000020000000010050007200690076006100740065004200750069006c006400000066002300
- printable decode e.n.a.m.e...S.u.n...e.x.e... .....P.r.i.v.a.t.e.B.u.i.l.d...f.#.
- UTF-16LE decode ename|Sun.exe| |.PrivateBuild|f#
- window hist: total 64, printable ascii 27, zero-interleaved pairs 27, zero 36, high 0, other 1
- whole-leaf hist: total 1032, printable ascii 416, zero-interleaved pairs 414, zero 571, high 6, other 39
- content: UTF-16LE text starting with e.n.a.m.e, Sun.exe, PrivateBuild; coherent character sequence in helper-handled range

0x77c9c0:
- raw offset 0x4809c0
- hex64 6a255e909e9e33ca976626921b182f923eec000000000000000000003c7d166157e44ec79e9ee7be8641d28aec8b709627599b000000000000000058d75fec60
- printable decode j%^...3..f&.../.>...........<}.aW.N......A....p.'Y.........X._.[0x60] (byte 0x60, escaped as \x60 in result.json)
- UTF-16LE decode .........|||||............|||...
- window hist: total 64, printable ascii 20, zero-interleaved pairs 0, zero 18, high 23, other 3
- whole-leaf hist: total 2216, printable ascii 603, zero-interleaved pairs 155, zero 844, high 602, other 167
- content: high-byte-dominated icon image data; no coherent character sequence at exact address

0x77ced0:
- raw offset 0x480ed0
- hex64 00000600000000002800000010000000200000000100040000000000c00000000000000000000000000000000000000000000000000080000080000000808000
- printable decode ........(....... ...............................................
- UTF-16LE decode |.||(|.| |..||.||||||||||||..|..
- window hist: total 64, printable ascii 2, zero-interleaved pairs 2, zero 53, high 5, other 4
- whole-leaf hist: total 20, printable ascii 1, zero-interleaved pairs 0, zero 10, high 0, other 9
- content: 20-byte structure with 10 zeros and two 0x08 field values, consistent with an opaque count/pointer table; no readable text

## Fake controls (all pass)

- RVA 0x779999 matches 0 leaves
- fake tuple (16, 999, 1033) matches 0 leaves
- fake sentinel substring NEVER_APPEARS_R371_CARD_B_SENTINEL not found in any decode window

## Symbols crosscheck

Symbols JSON has no textual occurrence of any of the three pushed RVAs in 0077b8c0 / 0x77b8c0 / 77B8C0 spellings. Informational only; not used for the verdict.

## Reasoning for verdict

H1 requires readable characters at the exact pushed address and a string-consistent resource context. Type 16 (RT_VERSION) leaf at 0x77b8c0 supplies UTF-16LE text at the exact byte, satisfying H1 for that address. Types 3 (RT_ICON) and 14 (RT_GROUP_ICON) leaves at 0x77c9c0 and 0x77ced0 are binary data/structures with zero UTF-16LE pairs at the exact window, satisfying H2 for those addresses. Because the three materially differ, static content alone cannot support a single interpretation for all three; the correct global label is H3.

Artifacts:
- evidence.py 17356 bytes
- evidence.txt 14172 bytes
- result.json 216810 bytes
All LF only, zero CR, zero backticks in the three deliverables.

actual_harness_turns 6
