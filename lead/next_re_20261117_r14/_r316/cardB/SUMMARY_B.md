# R316 Card B Summary: callers and globals of 0x7d4a10

VERDICT=H1

## Corpus
- insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e match=PASS
- gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 match=PASS
- symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 match=PASS
- TSV physical rows=1392706

## Caller / entry
- Concrete direct call xref: row 7dc703 bytes=e80883ffff call 0x7d4a10, enclosing function start 0x7dc6fa, nearest earlier ret 0x7dc6f9.
- Exact-token hits for 0x7d4a10 in whole TSV: 1; for 0x7d4a0e: 0.

## Globals and switch
- Strict body 0x7d4a10..7d4b91 contains 138 rows; global rows: 7d4a47 mov ebx, dword ptr [0xb782e4], 7d4a4d mov edi, 0xb782e4, 7d4a54 mov ebx, dword ptr [0xb782e0], 7d4a5a mov edi, 0xb782e0, 7d4a61 mov ebx, dword ptr [0xb782e8], 7d4a67 mov edi, 0xb782e8, 7d4a8b mov ebx, dword ptr [0xb782dc], 7d4a91 mov edi, 0xb782dc.
- Selector X=[ebp+8] loaded at 7d4a16; decoded branches: X==2 -> 0xb782dc (7d4a8b/7d4a91); X==15 -> 0xb782e8 (7d4a61/7d4a67); X==21 -> 0xb782e0 (7d4a54/7d4a5a); X==22 -> 0xb782e4 (7d4a47/7d4a4d); X==4,8,11 -> call 0x7d140b path at 7d4a6e; default -> 0x7d4b8d.
- Each selected global dword is read into ebx and its address loaded into edi; no write to any of the four globals occurs inside the strict body.
- The four globals sit in the uninitialized tail of .data (BSS): no on-disk bytes, so no distinct on-disk values to report.

## PE anchors
- 0x7d4a10 RVA=0x3d4a10 file_offset=0x3d4a10 bytes16=55 8b ec 83 ec 0c 8b 45 08 83 65 fc 00 48 53 56
- 0x7d4a0e RVA=0x3d4a0e file_offset=0x3d4a0e bytes16=04 00 55 8b ec 83 ec 0c 8b 45 08 83 65 fc 00 48
- 0x7d4a16 RVA=0x3d4a16 file_offset=0x3d4a16 bytes16=8b 45 08 83 65 fc 00 48 53 56 48 57 74 67 48 48
- 0xb782dc RVA=0x7782dc file_offset=0x7782dc bytes16=
- 0xb782e0 RVA=0x7782e0 file_offset=0x7782e0 bytes16=
- 0xb782e4 RVA=0x7782e4 file_offset=0x7782e4 bytes16=
- 0xb782e8 RVA=0x7782e8 file_offset=0x7782e8 bytes16=

## Controls
- POS-B1=PASS
- POS-B2=FAIL (no decoded cmp involving [ebp+8]; selector is decoded by mov+dec/sub+je, which does not satisfy the literal control)
- NEG-B1=FAIL (exact call/jmp xref count=1)
- NEG-B2=PASS (exact 0x7d4a11 operand count=0)

## Not established
- No literal cmp [ebp+8] mnemonic; selector decoded by mov+dec/sub+je.
- PE globals are in uninitialized .data tail (BSS): their initial runtime value is not present on disk.
- No whole-image relocation/table scan; no reachability proof for the caller's enclosing function.

