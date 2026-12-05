# Card A Summary: field 0x50 writer and esi caller provenance

## Verdict

H2 is the supported hypothesis. In family 1 the last esi definition before the 0x50 load at 0x7d4b26 is the second definition at 0x7d4aa4 (mov esi, dword ptr [ebp + 8]), so the field-0x50 base there is a caller-supplied pointer from the stack argument, not the earlier eax-return object. The single-provenance claim of H1 fails for family 1. H1 holds only for family 2, where 0x7d596b uses the sole esi definition at 0x7d58fb (mov esi, eax) with eax being the return of call 0x7d140b. H3 is rejected: the decoded corpus resolves both provenance chains. No runtime execution-order or constructor claim is made.

## Inputs and controls

Requested turns: 80. Actual harness turn counter is not exported in this environment; this executor used 8 tool-call turns (one reconnaissance, two script writes, one script edit, four shell checks, of which two failed before producing evidence).

TSV: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected-hash match True, physical lines 1392706, parsed rows 1392706, parse failures 0.
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected-hash match True, image base 0x400000.
Negative controls: five fake addresses 0x7d4a74, 0x7d4aa5, 0x7d4b27, 0x7d58fc, 0x7d596c each have zero exact rows; all seven selected real addresses have exactly one exact row each; both output files have zero CR bytes and zero backtick bytes.
Positive controls: both hashes match, row count matches, parse failures zero, each target row is unique, PE dword0 anchors agree with the first four decoded bytes at every anchor.

## Owner bounds and decoded intervals

Family 1 owner interval 0x7d4a10..0x7d4b8e contains 135 decoded rows; ret rows in interval: 0. Family 2 owner interval 0x7d58f0..0x7d5a2a contains 99 decoded rows; ret rows in interval: 0. The intervals are therefore strictly the card-supplied address bounds; no ret boundary row exists in either window.

Family 1 esi census before the target: 2 writes, at 0x7d4a73 (mov esi, eax, source eax) and 0x7d4aa4 (mov esi, dword ptr [ebp + 8], source stack argument). Last definition before 0x7d4b26 is 0x7d4aa4. Decoded esi writes between that definition and the target load: 0. The 0x50 load at 0x7d4b26 is 8b5650 mov edx, dword ptr [esi + 0x50]. Other esi uses in this interval are at 0x7d4a75, 0x7d4aef, 0x7d4af8, 0x7d4afd, 0x7d4b00, 0x7d4b5c, 0x7d4b80 and 0x7d4b88.

Family 2 esi census before the target: 1 write, at 0x7d58fb (mov esi, eax, source eax). Last definition before 0x7d596b is 0x7d58fb. Decoded esi writes between that definition and the target load: 0. The 0x50 load at 0x7d596b is 8b7e50 mov edi, dword ptr [esi + 0x50].

Caveat: the no-intervening-write result is limited to decoded rows inside the strict owner intervals; no claim is made about execution order or about esi state across calls outside those intervals.

## Caller reach and eax definitions

Whole-corpus direct call or jmp flow into the two owner intervals: 19 rows total. Direct calls reaching owner entries: 2, namely 0x7dc703 (e80883ffff, call 0x7d4a10) and 0x7cd904 (e8e77f0000, call 0x7d58f0). These are the only direct call sites to the two owner entries in the corpus.

Eight-row address window before 0x7d4a73: one eax-producing row, 0x7d4a6e (e898c9ffff, call 0x7d140b), classified as call return. Eight-row address window before 0x7d58fb: one eax-producing row, 0x7d58f6 (e810bbffff, call 0x7d140b), classified as call return. Both families thus obtain an initial esi from the same call return, but family 1 overwrites it at 0x7d4aa4 before the target 0x50 load. Constructor attribution for call 0x7d140b is not established by this evidence and is not claimed.

## PE anchors

VA, RVA, file offset, 32 raw bytes, little-endian dword0:
0x7d4a73, 0x3d4a73, 0x3d4a73, 8bf0ff7650ff7508e8120100008bf85983c708598b1feb1d8b1ddc82b700bfdc, 76fff08b.
0x7d4aa4, 0x3d4aa4, 0x3d4aa4, 8b75085983fb017516837dfc000f84d400000053e8998fffff59e9c800000033, 5908758b.
0x7d4b26, 0x3d4b26, 0x3d4b26, 8b565083c00c836402fc008b1598cb87008b3d9ccb87004103fa3bcf7ce2eb02, 8350568b.
0x7d58fb, 0x3d58fb, 0x3d58fb, 8bf0ff7650ff7508e8260100005985c0590f840f0100008b580885db895d080f, 76fff08b.
0x7d596b, 0x3d596b, 0x3d596b, 8b7e5083c10c836439fc008b3d98cb87008b1d9ccb87004203df3bd37ce28b5d, 83507e8b.

## Artifacts

_r330/cardA/evidence.py streams the TSV once and writes all evidence to _r330/cardA/result.txt in one write. No gamemd.exe execution, no whole-text detail disassembly, no modification of shared ledgers or lock files.
