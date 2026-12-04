# R298FN2 Static Evidence - generic memcpy helper and cursor consumer classifier

## Open questions and discriminating observations

Q1: What is the direct callee at 0x7ca090 reached from allocator-side writer 0x7cf7e8 at 0x7cfad6, and is it a memcpy-like range mover, an allocator/construction helper, or an unrelated utility. Discriminator: rep movsd plus byte-tail copy patterns, allocator import thunk calls, vtable literal stores and 0x5518 writes inside the ret-bounded strict body, plus the decoded E8 in-edge census into the target.

Q2: What is the strict body at 0x7cbe1c that reads both helper-family cursor globals 0xb78bc0 and 0xb78bbc, and is it a cursor writer in the 0x7c970c family, an unrelated read-only consumer, or a thin forwarder. Discriminator: read versus write classification of each cursor operand, direct call targets, in-edge source set, and rep movs or allocator structure inside the body.

## Inputs, all hashes measured

- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 rows.
- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- IAT slots resolved in prior verified work: 0x7e127c HeapFree, 0x7e1278 HeapAlloc, 0x7e12a0 HeapSize, 0x7e1190 HeapDestroy.
- E8 displacement decoded with little-endian signed 32-bit arithmetic from the first five bytes of each corpus bytes field. This was corrected after a false-negative self-control: parsing the hex text as big-endian produced zero known in-edges; the corrected decoder produces the known edge 0x7cfad6 to 0x7ca090 and passes all 23 lead assertions.

## Q1: 0x7ca090 is a widely shared memcpy-like range mover

Strict body 0x7ca090 through first ret 0x7ca1ee: 113 decoded corpus rows, 351 instruction bytes. Entry bytes 55 8b ec 57 56 8b 75 0c 8b 4d 10 8b 7d 08 8b c1 8b d1. The body loads source pointer into esi from [ebp+0xc], length into ecx from [ebp+0x10], destination pointer into edi from [ebp+8], then performs four rep movsd dword ptr es:[edi], dword ptr [esi] blocks at 0x7ca0c3, 0x7ca120, 0x7ca146 and 0x7ca160, each with bytes f3 a5, interleaved with byte-tail copies such as mov al, byte ptr [esi] and mov byte ptr [edi], al at 0x7ca102 and 0x7ca104, and unrolled dword copies such as mov dword ptr [edi+ecx*4-0x1c], eax at 0x7ca190.

Pattern counts: 4 rep movsd sites, 12 esi or edi operand uses in the selected pattern census, 1 direct E8 call, 0 indirect calls through known IAT slots, 0 vtable literal stores of 0x7e195c, 0x7edfac or 0x7f108c, 0 writes with operand 0x5518, 0 sub esp patterns. The single E8 in the body is not an allocator import thunk. PE 16-byte anchor at 0x7ca090 is 558bec57568b750c8b4d108b7d088bc1, and PE 16-byte anchor at 0x7cfad6 is e8b5a5ffff8b450883c40cff0d948bb7.

Exact decoded E8 in-edges into 0x7ca090: 188, all unique sources. The known allocator-writer edge at 0x7cfad6 with bytes e8 b5 a5 ff ff is present. Fake target 0x7ca091 has 0 exact E8 in-edges. Indirect call in-edges naming 0x7ca090 are 0. Source bodies at the 188 sites are not ret-bounded function entries under the exact-address convention, so no source-body table was produced. Verdict Q1: H1. This is the generic runtime memcpy helper, not an allocator and not a vtable or field initializer. The allocator-side writer 0x7cf7e8 calls it as a range mover, which does not transfer allocator semantics to the callee.

## Q2: 0x7cbe1c is a read-only cursor consumer in the helper family, not a writer or forwarder

Strict body 0x7cbe1c through first ret 0x7cbeae: 48 decoded corpus rows, 147 instruction bytes. Entry bytes 57 e8 9f 00 00 00 6a 01 5f 39 3d 04 82 b7 00. It calls 0x7cbec1 at 0x7cbe1d, then contains conditional paths with two indirect calls through 0x7e11a4 at 0x7cbe31 and 0x7e11b0 at 0x7cbe38, and global writes to 0xb78200 and byte 0xb781fc that are outside the cursor pair.

Cursor references inside the body: 0x7cbe56 mov eax, dword ptr [0xb78bc0] bytes a1 c0 8b b7 00; 0x7cbe5f mov ecx, dword ptr [0xb78bbc] bytes 8b 0d bc 8b b7 00; 0x7cbe78 cmp esi, dword ptr [0xb78bc0] bytes 3b 35 c0 8b b7 00. All three are reads. Cursor writes inside the body: 0. The body iterates esi from ecx minus 4 down to the base at 0xb78bc0, with backward branch 0x7cbe7e bytes 73 ed to 0x7cbe6d, loads eax from [esi] at 0x7cbe6d bytes 8b 06 and makes indirect call eax at 0x7cbe73 bytes ff d0. This is a reverse traversal of a function-pointer range held by the cursor pair.

Direct E8 calls inside the strict body target 0x7cbec1, 0x7cbed3 twice and 0x7cbeca; none targets 0x7c970c or its adjacent wrapper 0x7c978a. Exact decoded E8 in-edges into 0x7cbe1c: 4, from 0x7cbde4 bytes e8 33 00 00 00, 0x7cbdf5 bytes e8 22 00 00 00, 0x7cbe04 bytes e8 13 00 00 00 and 0x7cbe13 bytes e8 04 00 00 00. Fake target 0x7cbe1d has 0 exact E8 in-edges. Pattern counts: 0 rep movs, 0 vtable literal stores, 0 writes with operand 0x5518, 0 sub esp, 1 backward branch. Forks 0x7cbe81 and 0x7cbe92 both call 0x7cbed3 with string-like arguments 0x815dc0, 0x815dd0, 0x815dd4 and 0x815ddc.

The whole-corpus operand census has 10 references to 0xb78bc0 and 6 to 0xb78bbc. The 0xb78bc0 sites are 0x7c9712, 0x7c971d, 0x7c973f, 0x7c975b, 0x7c9761, 0x7c97a9, 0x7c97b7, 0x7c97c0, 0x7cbe56 and 0x7cbe78. The 0xb78bbc sites are 0x7c9724, 0x7c9755, 0x7c976c, 0x7c9778, 0x7c97c5 and 0x7cbe5f. Fake globals 0xb78bc1 and 0xb78bbd have 0 references. The 0x7c970c body writes the pair at 0x7c9761, 0x7c976c and 0x7c9778 while 0x7cbe1c only reads it. Verdict Q2: H2 as defined in the card, an unrelated utility that reuses the cursor pair as a read-only range; the stronger structural statement is that it is a reverse function-pointer dispatch walker over the same base and end globals, sharing the cursor storage but not the call family and not the write role of 0x7c970c.

## Verification and provenance

- Free executor card task 1762, _r298/cardA/: verdict H1 for 0x7ca090, 188 exact E8 in-edges with 0x7cfad6 present, 4 rep movsd sites, 21 actual turns of the requested 80, result sha256 15185adf4ec8d95167718941294c1a11f8b4b1c90096d81d7b6d4330bf4a1a77.
- Free executor card task 1763, _r298/cardB/: verdict H2 for 0x7cbe1c, 4 exact E8 in-edges, 3 cursor reads and 0 cursor writes, 6 actual tool turns at summary write of the requested 80, result sha256 9e08108910ef69b48706140a4f734297f00c32afbfb5a333493107a03f206eba.
- Free auditor card task 1764, _cards/R298FN2-AUD.md: dispatched and tracked in this session, but no output file was produced before the wait returned; treat as not delivered, with no [OVERTIME] marker captured. All of its requested computations are covered by the two independent lead recomputation methods below, so no unaudited child claim is promoted.
- Lead script _r298/lead_recompute.py: 23/23 assertions PASS, result sha256 6b6e20560f3c6a4f6bea5ad69d22e840a0628dbbf719d3ca6f5bf0740db45814. It covers input hashes, row count, four strict bodies, E8 in-edges, both cursor censuses, PE anchors and positive and negative controls. An earlier version of this script failed its positive control because E8 bytes were parsed as big-endian hex text rather than little-endian signed rel32; the corrected decoder is the one used for all numbers in this document.
- Independent lead method cross-check: a second streaming byte-regex pass recomputed 188 edges into 0x7ca090, 4 into 0x7cbe1c, 0 into both fake targets, 10 references to 0xb78bc0 and 6 to 0xb78bbc, with body-B cursor reads at 0x7cbe56, 0x7cbe5f and 0x7cbe78. Both methods agree.
- No gamemd.exe launch, no whole-text detail disassembly, no dynamic claim, no gate or FACT_INDEX edit, no meta-audit. The only OOM event was the first lead script attempt, which retained all 1.39 million parsed corpus rows and was killed; the replacement keeps only bounded windows. No orphan process remains.
