| Mnemonic | Meaning (Signed/Unsigned)           | Jump Condition                              | Example                              |
|-----------|------------------------------------|---------------------------------------------|--------------------------------------|
| JE / JZ   | Equal / Zero                       | ZF = 1 (equal)                              | cmp eax, ebx → je label              |
| JNE / JNZ | Not Equal / Not Zero               | ZF = 0 (not equal)                          | cmp eax, ebx → jne label             |
| JA        | Above (Unsigned)                   | CF = 0 and ZF = 0                           | cmp eax, ebx → ja label              |
| JAE / JNB | Above or Equal (Unsigned)          | CF = 0                                      | cmp eax, ebx → jae label             |
| JB / JNAE | Below (Unsigned)                   | CF = 1                                      | cmp eax, ebx → jb label              |
| JBE / JNA | Below or Equal (Unsigned)          | CF = 1 or ZF = 1                            | cmp eax, ebx → jbe label             |
| JG        | Greater (Signed)                   | ZF = 0 and SF = OF                          | cmp eax, ebx → jg label              |
| JGE       | Greater or Equal (Signed)          | SF = OF                                     | cmp eax, ebx → jge label             |
| JL        | Less (Signed)                      | SF ≠ OF                                     | cmp eax, ebx → jl label              |
| JLE       | Less or Equal (Signed)             | ZF = 1 or SF ≠ OF                           | cmp eax, ebx → jle label             |
| JC        | Carry                              | CF = 1                                      | test eax, eax → jc label             |
| JNC       | No Carry                           | CF = 0                                      | test eax, eax → jnc label            |
| JO        | Overflow                           | OF = 1                                      | add eax, ebx → jo label              |
| JNO       | No Overflow                        | OF = 0                                      | add eax, ebx → jno label             |
| JS        | Sign                               | SF = 1 (negative)                           | test eax, eax → js label             |
| JNS       | No Sign                            | SF = 0 (positive)                           | test eax, eax → jns label            |

---

| Flag | Name        | Meaning When Set (1)                     | Typically Affected By             |
|-------|--------------|------------------------------------------|----------------------------------|
| ZF    | Zero Flag    | Result is zero (equal)                   | `cmp`, `test`, arithmetic ops    |
| CF    | Carry Flag   | Unsigned overflow (borrow/carry occurred)| `cmp`, `add`, `sub`, shifts      |
| SF    | Sign Flag    | Result is negative (MSB = 1)             | Arithmetic/logical ops           |
| OF    | Overflow Flag| Signed overflow (sign bit mismatch)      | `add`, `sub`, `imul`, `cmp`      |
