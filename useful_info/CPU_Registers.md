## General purpose CPU registers

| 64-bit | 32-bit | 16-bit | 8-bit (low) | 8-bit (high) | Notes                                                                                                                                               |
| -----: | :----: | :----: | :---------: | :----------: | :-------------------------------------------------------------------------------------------------------------------------------------------------- |
|    RAX |   EAX  |   AX   |      AL     |      AH      | Return value register. `mov eax, imm32` zero-extends to RAX. AH is the high byte of AX (old x86). AH/BH/CH/DH cannot be accessed with a REX prefix. |
|    RBX |   EBX  |   BX   |      BL     |      BH      | Callee-saved. BH = high byte of BX.                                                                                                                 |
|    RCX |   ECX  |   CX   |      CL     |      CH      | 1st integer arg (RCX). CH = high byte of CX. Volatile.                                                                                              |
|    RDX |   EDX  |   DX   |      DL     |      DH      | 2nd integer arg (RDX). DH = high byte of DX. Volatile.                                                                                              |
|    RSI |   ESI  |   SI   |     SIL     |    (none)    | Source index. SIL (new low byte) exists in x64. Callee-saved in Windows x64.                                                                        |
|    RDI |   EDI  |   DI   |     DIL     |    (none)    | Destination/index. DIL exists in x64. Callee-saved.                                                                                                 |
|    RBP |   EBP  |   BP   |     BPL     |    (none)    | Frame/base pointer (if used). BPL exists in x64. Callee-saved.                                                                                      |
|    RSP |   ESP  |   SP   |     SPL     |    (none)    | Stack pointer. SPL exists in x64. **Do not** modify RSP carelessly.                                                                                 |
|     R8 |   R8D  |   R8W  |     R8B     |    (none)    | Additional regs R8-R15 only on x64. R8B is low byte. Callee-saved (R8 is volatile? actually R8 is volatile/caller-saved).                           |
|     R9 |   R9D  |   R9W  |     R9B     |    (none)    | 4th integer arg (R9).                                                                                                                               |
|    R10 |  R10D  |  R10W  |     R10B    |    (none)    | Volatile.                                                                                                                                           |
|    R11 |  R11D  |  R11W  |     R11B    |    (none)    | Volatile.                                                                                                                                           |
|    R12 |  R12D  |  R12W  |     R12B    |    (none)    | Callee-saved. Good for shellcode scratch.                                                                                                           |
|    R13 |  R13D  |  R13W  |     R13B    |    (none)    | Callee-saved.                                                                                                                                       |
|    R14 |  R14D  |  R14W  |     R14B    |    (none)    | Callee-saved.                                                                                                                                       |
|    R15 |  R15D  |  R15W  |     R15B    |    (none)    | Callee-saved.                                                                                                                                       |