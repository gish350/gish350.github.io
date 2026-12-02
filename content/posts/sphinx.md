+++
title = 'Analyzing Sphinx Zbot'
date = 2026-10-11T11:33:23+10:00
draft = false
+++
While Sphinx Zbot is definitely showing its age, dissecting an old-school sample from 2015 like this is one of the best sandboxes for anyone getting into malware analysis. You get a clean, unobstructed look at raw WinAPI fundamentals, inter-process communication, classic cryptography, and low-level hooking. 

![main](/sphinx.webp)
# NSIS Installer
```
07ff5290bca33bcd25f479f468f9a0c0371b3aac25dc5bb846b55ba60ca658ed/
├── $PLUGINSDIR
│   └── System.dll
├── IdolConservancyCapstan
├── [NSIS].nsi
├── sirrah.dll
└── support_female.png
```

# Infection chain

```
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │                NSIS Installer                 │
                                                                        │               (Original Sample)               │
                                                                        └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ calls export
                                                                          ∨
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │            sirrah.dll -> chimney()            │
                                                                        └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ unpacks
                                                                          ∨
┌────────────────────────────────────────────────┐                      ┌───────────────────────────────────────────────┐
│       \C:\Windows\SysWOw64\explorer.exe        │                      │                                               │
│                    (Polipo)                    │  process hollowing   │                NSIS Installer                 │
│ -command line: socksParentProxy=localhost:9050 │ <─────────────────── │                (child process)                │
└────────────────────────────────────────────────┘                      └───────────────────────────────────────────────┘
                                                                          │
                                                                          │ process hollowing
                                                                          ∨
                                                                        ┌───────────────────────────────────────────────┐
                                                                        │ C:\Windows\SysWOw64\explorer.exe\explorer.exe │
                                                                        │                     (Tor)                     │
                                                                        └───────────────────────────────────────────────┘

```
  
*Figure 1. Zeus Sphinx Infection Chain*

# Execution flow

## sirrah.dll!Chimney

The export **Chimney** is the heart of the loader.

```c
void __cdecl Chimney(undefined4 param_1, int foreign_key,
                     undefined4 param_3, char *param_4, int param_5)
```

**param_4** is a key material, ***foreign_key*** is a secondary key, and **param_5** is a PID (passed later to **OpenProcess**-like logic). The function is **not a normal DLL entry point** — it's meant to be invoked by the NSIS stub after unpacking.


### 1. Junk / opaque predicates (anti-analysis)

Between the string construction and the API resolution, there are large blocks of **dead code** built around globals:

![](/1.webp)
*Figure 1. Junk code*
These globals are never initialized meaningfully.

### 2. Manual IAT parsing

To obscure cross-references (XREFs) during static analysis, the loader doesn't call imported APIs directly. Instead, it manually parses its own PE headers in memory to extract function pointers from the Import Address Table (IAT):

```c
piVar16 = (int *)(*(int *)(*(int *)(iRam0040003c + 0x400080) + 0x400000) + 0x400000);
eax     = (undefined4 *)(*(int *)(*(int *)(iRam0040003c + 0x400080) + 0x400010) + 0x400000);
```

**iRam0040003c** reads the **e_lfanew** field from the DOS header (**ImageBase + 0x3c**), adding **0x400080** (**ImageBase + 0x80**) locates the **IMAGE_DIRECTORY_ENTRY_IMPORT** RVA, and **+ 0x400010** resolves the **FirstThunk** (IAT) pointer inside the first **IMAGE_IMPORT_DESCRIPTOR**. The loop iterates over **piVar16** (**OriginalFirstThunk**) and **eax** (**FirstThunk**) until **iVar5** hits specific IAT indices (**0x24** and **0x2e**), saving the resolved API addresses into local variables (**local_198** - GetProcAddress, **local_524** - GetModuleHandle) to be invoked indirectly later.


### 3. String decryption

Before any real work, the loader decrypts its string table:

```c
do {
    *(byte *)((int)&local_580 + iVar10) =
         *(byte *)((int)&local_580 + iVar10) ^ *(byte *)(iVar14 % 10 + foreign_key);
    ...
    iVar14 = (iVar14 + 1) % 10;   // (simplified)
    iVar5 = iVar10 + 1;
} while (iVar10 + 1 < 0xcd);
```

![](/2.webp)
*Figure 2. Encrypted function names*

![](/3.webp)
*Figure 3. Decrypted ones*
### 4. Process hollowing

After decryption, the code resolves the needed imports (**CreateProcessA**, **NtUnmapViewOfSection**, **VirtualAllocEx**, **ReadProcessMemory**, **WriteProcessMemory**, **SetThreadContext**, **ResumeThread**) and performs a  **process hollowing**:

1. **CreateProcessA** on a **legitimate signed binary** — in the sample, **C:\Windows\SysWOW64\explorer.exe**.
    
2. **NtUnmapViewOfSection** on the target image base.
    
3. **VirtualAllocEx** at the original image base (**0x400000**), **PAGE_EXECUTE_READWRITE**.
    
4. **WriteProcessMemory** — writes the payload headers, then each section:
    
5. Calculates the payload's entry point (**AddressOfEntryPoint** at PE offset **+0x28** plus the allocated **ImageBase** in **ESI**) and writes it to the ****Eax** register** inside the target thread's **CONTEXT** structure (**[EDI + 0xb0]**, represented as **eax[0x2c]** in the decompiler).
    
6. Applies the modified context via **SetThreadContext**.

7. **Sleep ** before resuming 
    
8. Finally launching the hollowed process via **ResumeThread**.
    

![](/4.webp)
*Figure 4. Last stage before resume hollowed process*