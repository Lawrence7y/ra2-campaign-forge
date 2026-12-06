# R483 Card B — Independent vtable/RTTI and call-chain cross-check for S1

Round: 483. Work dir: /home/t628/projects/ra2-campaign-forge. All output under _r483/cardB/.
Target binary: ra2bench/gamemd.exe. Capstone 5.0.7 + pefile available.
Explicitly request 80 agent turns. Deliver once results are reproducible; do not spend turns on single-point probes.

## Question
Independently of Card A, decide whether the R482 S1 prologue immediates 0x7e8b38/0x7e8b1c/0x7e8b14/0x7e8b0c and the subsequent call [eax+8] chain constitute a C++ compiler vtable, a hand-written indirect-call table, or plain data. Establish object identity by tracing where edi comes from (the object base receiving the four pointer writes) and whether the [edi+0x40] lea seed feeds the call.

## Required single-pass forensic script
Write _r483/cardB/forensic.py (self-contained, stdlib+capstone+pefile) that in one run:
1. Read the binary, compute sha256, parse sections with pefile.
2. Starting from function entry candidates that contain the four immediate-write instructions (scan .text for the exact byte patterns c707388b7e00, c747041c8b7e00, c74708148b7e00, c7470c0c8b7e00), find all matches and their containing function boundaries by scanning backward for a ret-aligned prologue and forward for ret. Report the common containing function start if the four writes co-occur.
3. From that function start, disassemble linearly forward up to 0x400 bytes with lite mode, then detail-decode only the window around the four writes and the call site. Track edi provenance: list all writes to edi before 0x4d0fa5 and whether any is a lea of a stack/heap object; report whether the object is stack-resident.
4. Check RTTI rigorously via pefile + bytes:
   - find COL (Complete Object Locator) candidates: dword signature 0 in .rdata followed by dword offset-to-type-descriptor, dword +0x10, dword vftable address within .rdata;
   - for each candidate, read the mangled name at TypeDescriptor+8 and require a plausible leading '?_' pattern with strlen < 200;
   - count strict RTTI vtables whose vftable address equals any of 0x7e8b38/1c/14/0c or whose entries include those addresses.
5. Enumerate every E8 call in .text whose target is the function containing the four writes (lite linear scan, exact target calculation), report the count and up to 20 call sites. This gives the object's construction callers.
6. Cross-check the call chain at 0x4d1010/0x4d101a: decode [eax] load and call [eax+8] with detail; check whether the four-object layout (offsets 0,4,8,0xc) is consistent with slots 0/1/2/3 and which slot offset +8 selects.
7. Positive control: known-good RTTI candidate from another region if one exists, or IAT thunk count. Negative controls: wrong anchor +1/+2 at the four addresses, deadbeef pattern, same scan applied to .text where no RTTI expected; assert zero.
8. Print a compact JSON evidence.json with keys: file, sections, function_containing_writes, edi_provenance, rtti, callers, call_chain, controls, assertions, verdict. Write _r483/cardB/summary.md with measured numbers only.

## OOM / one-pass rules
- NEVER open detail=True over the whole .text. Use cs.disasm_lite with 64KB chunks; detail only on single targeted addresses.
- One command runs the script and prints the full JSON plus self-test results. No iterative single-point probing.
- No dynamic execution, no gamemd.exe launch, no writes outside _r483/cardB/.
- If evidence cannot distinguish hypotheses, state which are excluded and which evidence is missing.
