R324T Card A verdict
Verdict: H2
Aggregate genuine count: 0
Aggregate wrong-direction count: 0
Aggregate incidental memory count: 9
PE byte mismatches: 0
Controls passed: 4 of 4
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Script sha256: b0aefd2b258677b54664b2bb51e0c582fff85fa2683160e0c95135235926f3da
Per-pair genuine counts: pair1=0, pair2=0, pair3=0, pair4=0, pair5=0, pair6=0, pair7=0, pair8=0, pair9=0
Finding: the alias rows are mov dword ptr [esp + 0x10], edx and mov edi, edx for pairs 1 to 7, and mov esi, dword ptr [eax + ebp*4] for pairs 8 and 9. None defines indirect_base from store_base as a bare register move before the indirect site.
