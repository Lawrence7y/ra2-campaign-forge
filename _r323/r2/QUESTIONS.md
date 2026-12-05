# R323-R2 Questions

Q1: does the vptr-like store 0x7d13fc belong to the same static object family as the field-0x50 chains at 0x7d4881, 0x7d4a6e and 0x7d58f6. The distinguishing observation is whether 0x7d13fc has direct call sites and a decoded bridge into the field-0x50 owner bodies, or only an indirect helper path.

Q2: can the indirect calls in allocation helpers 0x7c9442 and 0x7c946e be pinned to concrete slots at 0x7e1278 and the retry callback 0x7d06e8. The distinguishing observation is exact indirect-call bytes and PE raw32 at the slot, plus direct call encoding to the callback.
