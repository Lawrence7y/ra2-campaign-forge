# R300K Card B Summary

Task: R300K CARD B static protocol of the dispatcher call sites and the forwarding thunk
Actual turns: 16

Method: one self-contained Python 3 script, one command, one streaming pass over insn.tsv; no process launch, no capstone detail on the full text section.
Corpus hashes: insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
Corpus hashes: gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Deliverable hashes: result.txt sha256 9fca0f8ccfe0935c61e68606952cda56b269ad61007ccff5d96c48809dbba71e
Deliverable hashes: PE ImageBase 0x00400000

Verdict: VERDICT B H2
Reasons: near-call register push shapes [('dword ptr [esp + 4]', 'dword ptr [esp + 4]'), ('dword ptr [0xb78b9c]', 'esi'), ('dword ptr [0xb78b9c]', 'esi')]; post-call strings ['test eax, eax', 'test eax, eax', 'test eax, eax']; thunk forwards literal 1 plus a stack dword to 0x7c9442 with no observed returned-pointer store.
