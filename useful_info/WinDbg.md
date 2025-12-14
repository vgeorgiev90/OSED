# Useful WinDbg commands

Reference: [WinDbg Cheatsheet](http://windbg.info/doc/1-common-cmds.html)

## Read memory 

**Read 5 dwords from the stack**
```
dps esp L15
```

**Display bytes, with optional length, it works with registers, memory addresses or symbol names**
```
db esp L10
```

**We can also display words, dwords or qwords**
```
dw esp
dd esp
dq esp
```

**We can also display ASCII chars as well**
```
dW KERNELBASE+0x40
dc KERNELBASE
```

**We can dereference a memory address and read its content**
```
poi(esp)
```

**Dump structures from memory (using symbol files), optional memory address from where to dump can also be used, additionaly the -r flag displayes any nested structs**
```
dt ntdll!_TEB
dt -r ntdll!_TEB @$teb
```

**Get the size of a structure**
```
?? sizeof(ntdll!_TEB)
```

**Example find the IAT of a module**
```bash
!dh Signatus            ## Parse the headers of the module to find the offset to: Import Address Table Directory
dps Signatus + 0x3000   ## After that we can calculate the offset of the API we want
....
60ae300c  776aa380 KERNEL32!TerminateProcess
....
0:000> ? 60ae300c - Signatus
Evaluate expression: 12300 = 0000300c
```

---

## Write memory

**The main command to write to memory address or register**
```bash
ed esp 0x41414141   ## Write DWORD
ew esp 0x4141       ## Write WORD
eb esp 0x41         ## Write BYTE
```

**Write ASCII data**
```bash
ea esp "HELLO"
```

**Check char at index**
```c
?? *((unsigned char*)0x0054d9c8 + 8)  ## ASCII
?? *((wchar_t*)0x07d06848 + 29)       ## Unicode
```

---

## Inspecting and editing CPU registers

**The same command can be used for display or edit**
```
r ecx=0x41414141
```

---

## General commands

**App flow management**
```bash
g       ## Resume execution
p       ## Step over 
t       ## Step into
pt      ## Step to next return
ph      ## Step trough until branch instruction
```

**To reload all module symbols**
```
.reload /f
```

**Search memory**

Search for dword, starting from 0 to the upper memory limit in usermode, the flags that we can use

-d -> search for DWORD

-b -> search for bytes

-a -> search for ASCII
```bash
s -d @rsp L1000 41414141                                                 ## register length
s -d 00000030`3d0fc000 L?(00000030`3d100000-00000030`3d0fc000) 41414141  ## Start (start-end)
s -d 00000030`3d0fc000 L0x4000 41414141                                  ## Start Length
```

**Unassemble memory section or symbol**
```bash
u kernel32!GetCurrentThread
u 0x00007ff8a1e55e80 L6
ub 005bff6a L10     ## Unassembly backwards

## We can use !address extension to get more information about a memory address
!address 005bff6a
```


**Modules management**
```bash
lmD             # List loaded modules
lm m kernel32   # List a specific module
x kernel32!*GetProcAddress* # Examine symbol
```

**Symbol resolution**
```bash
ln 77bf37e0     # displays the symbols at or near the given address
ln poi(00fd60e0) # Resolves IAT entry to symbol name
```

**Basic math**
```bash
## Substract addresses
0:007> ? 58afff38 - 58affdc8
Evaluate expression: 368 = 00000000`00000170

## Hex address plus decimal offset
? 0x07d06848 + 0n2*0n29

## Simple convert
0:007> ? 58affdc8                                       ## Hex to Dec
Evaluate expression: 1487928776 = 00000000`58affdc8
0:007> ? 0n1487928776
Evaluate expression: 1487928776 = 00000000`58affdc8     ## Dec to Hex

## Formats command displays all for a value
0:007> .formats 41414141
Evaluate expression:
  Hex:     00000000`41414141
  Decimal: 1094795585
  Decimal (unsigned) : 1094795585
  Octal:   0000000000010120240501
  Binary:  00000000 00000000 00000000 00000000 01000001 01000001 01000001 01000001
  Chars:   ....AAAA
  Time:    Thu Sep  9 22:53:05 2004
  Float:   low 12.0784 high 0
  Double:  5.40901e-315
```

---
## Breakpoints management

**Setting a software breakpoint**
```bash
bp kernel32!WriteFile
bl                          # List breakpoints
be ID                       # Enable BP
bd ID                       # Disable BP
bc ID                       # Clear BP
bu ole32!WriteStringSTeam   # BP on an unresolved function
```

**Breakpoint with an action**
```bash
## Example print the number of bytes written to a file
bp kernel32!WriteFile ".printf \"Num bytes written to file: %p\", poi(esp + 0x0c); .echo; g"
```

**Conditional breakpoint**
```bash
## breakpoint will trigger if exactly 4 bytes are written
bp kernel32!WriteFile ".if (poi(esp + 0x0c) != 4) {gc} .else {.printf \"4 bytes written to file\";.echo;}"
```

**Setting hardware breakpoints**
```bash
## ba ACCESS_TYPE (r,w,e), size in bytes for the specified mem access, mem address where we want to set it
ba e 1 kernel32!WriteFile
## Breakpoint on write access on the first 2 bytes of a memory address
ba w 2 00007ffb
```

**Example conditional breakpoints**
```bash
## String comparison
bp kernel32!CreateFileW ".printf \"%mu\\n\", poi(esp+4); as /mu $fn poi(esp+4); .block{.if ($spat(@\"${fn}\", \"tes23t\") == 0) {.echo Yep it works} .else {.echo Nope}}"
```

---

## Scripting

**Check loaded scripts**
```bash
dx Debugger.State.Scripts

## Execute function from the script
dx Debugger.State.Scripts.test.Contents.LogMessage()
```

---

## Different Examples

**Find the protections with which a DLL is compiled**
```bash
## IMAGE_DOS_HEADERS->PE_HEADERS->OPT_HEADERS-DllCharacteristics
## Find the base address of the module
lm m Basic_BFO

## Dump the Image dos headers from the found base
dt ntdll!_IMAGE_DOS_HEADER 007e0000

## From here to reach IMAGE_NT_HEADER we need to add the e_lfanew offset to the base
? 007e0000 + 0x03c
dt ntdll!_IMAGE_NT_HEADERS 007e003c

## Get to the Optional_headers
? 007e003c + 0x018
dt ntdll!_IMAGE_OPTIONAL_HEADER 007e0054
```

**Get SEH chain info**
```bash
## Get the SEH chain list start from TEB
!teb
0:010> !teb
TEB at 00379000
    ExceptionList:        01ebff70
    StackBase:            01ec0000
    StackLimit:           01ebc000
....

## Get chain entries
0:010> dt _EXCEPTION_REGISTRATION_RECORD 01ebff70
ntdll!_EXCEPTION_REGISTRATION_RECORD
   +0x000 Next             : 0x01ebffcc _EXCEPTION_REGISTRATION_RECORD
   +0x004 Handler          : 0x779c7390     _EXCEPTION_DISPOSITION  ntdll!_except_handler4+0
0:010> dt _EXCEPTION_REGISTRATION_RECORD 0x01ebffcc
ntdll!_EXCEPTION_REGISTRATION_RECORD
   +0x000 Next             : 0x01ebffe4 _EXCEPTION_REGISTRATION_RECORD
   +0x004 Handler          : 0x779c7390     _EXCEPTION_DISPOSITION  ntdll!_except_handler4+0
0:010> dt _EXCEPTION_REGISTRATION_RECORD 0x01ebffe4
ntdll!_EXCEPTION_REGISTRATION_RECORD
   +0x000 Next             : 0xffffffff _EXCEPTION_REGISTRATION_RECORD
   +0x004 Handler          : 0x779d3c60     _EXCEPTION_DISPOSITION  ntdll!FinalExceptionHandlerPad16+0
```


---

**Compile without protections**
```bash
cl /Zi /Od /MD /GS- Basic_BFO.cpp /link /NXCOMPAT:NO /DYNAMICBASE:NO
```
