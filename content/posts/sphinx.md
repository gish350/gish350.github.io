+++
title = 'Analyzing Sphinx Zbot'
date = 2026-10-11T11:33:23+10:00
draft = false
+++
While Sphinx Zbot is definitely showing its age, dissecting an old-school sample from 2015 like this is one of the best sandboxes for anyone getting into malware analysis. You get a clean, unobstructed look at raw WinAPI fundamentals, inter-process communication, classic cryptography, and low-level hooking. 
<!--more-->
![main](/sphinx.webp)
## NSIS Installer
```
07ff5290bca33bcd25f479f468f9a0c0371b3aac25dc5bb846b55ba60ca658ed/
├── $PLUGINSDIR
│   └── System.dll
├── IdolConservancyCapstan
├── [NSIS].nsi
├── sirrah.dll
└── support_female.png
```

## Infection chain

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


## Execution flow


### sirrah.dll!Chimney

The export **Chimney** is the heart of the loader.

```c
void __cdecl Chimney(undefined4 param_1, int foreign_key,
                     undefined4 param_3, char *param_4, int param_5)
```

**param_4** is a key material, ***foreign_key*** is a secondary key, and **param_5** is a PID (passed later to **OpenProcess**-like logic). The function is **not a normal DLL entry point** — it's meant to be invoked by the NSIS stub after unpacking.


#### 1. Junk / opaque predicates (anti-analysis)

Between the string construction and the API resolution, there are large blocks of **dead code** built around globals:

![](/1.webp)
*Figure 1. Junk code*

These globals are never initialized meaningfully.

#### 2. Manual IAT parsing

To obscure cross-references (XREFs) during static analysis, the loader doesn't call imported APIs directly. Instead, it manually parses its own PE headers in memory to extract function pointers from the Import Address Table (IAT):

```c
piVar16 = (int *)(*(int *)(*(int *)(iRam0040003c + 0x400080) + 0x400000) + 0x400000);
eax     = (undefined4 *)(*(int *)(*(int *)(iRam0040003c + 0x400080) + 0x400010) + 0x400000);
```

**iRam0040003c** reads the **e_lfanew** field from the DOS header (**ImageBase + 0x3c**), adding **0x400080** (**ImageBase + 0x80**) locates the **IMAGE_DIRECTORY_ENTRY_IMPORT** RVA, and **+ 0x400010** resolves the **FirstThunk** (IAT) pointer inside the first **IMAGE_IMPORT_DESCRIPTOR**. The loop iterates over **piVar16** (**OriginalFirstThunk**) and **eax** (**FirstThunk**) until **iVar5** hits specific IAT indices (**0x24** and **0x2e**), saving the resolved API addresses into local variables (**local_198** - GetProcAddress, **local_524** - GetModuleHandle) to be invoked indirectly later.


#### 3. String decryption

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

#### 4. Process hollowing

After decryption, the code resolves the needed imports (**CreateProcessA**, **NtUnmapViewOfSection**, **VirtualAllocEx**, **ReadProcessMemory**, **WriteProcessMemory**, **SetThreadContext**, **ResumeThread**) and performs a  **process hollowing**:

1. **CreateProcessA** on a **legitimate signed binary** — in the sample, **C:\Windows\SysWOW64\explorer.exe**.
    
2. **NtUnmapViewOfSection** on the target image base.
    
3. **VirtualAllocEx** at the original image base (**0x400000**), **PAGE_EXECUTE_READWRITE**.
    
4. **WriteProcessMemory** — writes the payload headers, then each section:
    
5. Calculates the payload's entry point (**AddressOfEntryPoint** at PE offset **+0x28** plus the allocated **ImageBase** in **ESI**) and writes it to the ****Eax** register** inside the target thread's **CONTEXT** structure (**[EDI + 0xb0]**, represented as **eax[0x2c]** in the decompiler).
    
6. Applies the modified context via **SetThreadContext**.

7. **Sleep** before resuming 
    
8. Finally launching the hollowed process via **ResumeThread**.
    

![](/4.webp)
*Figure 4. Last stage before resume hollowed process*




### NSIS installer child process


Once  **sirrah.dll!Chimney** completes the initial setup, it spawns the NSIS Installer as a child process. The child process acts as a second-stage loader, and the very first thing it does is hide its API calls.

 The malware performs a  **PEB (Process Environment Block) walking** technique.

#### PEB Walking & ROR Hashing

To evade static analysis and break cross-references, the loader traverses the **InMemoryOrderModuleList** inside the PEB. It reads the **BaseDllName** (or full path) of each loaded module and calculates a hash using a bitwise **Rotate Right (ROR)** operation.

```c
struct _LIST_ENTRY *peb_walk_and_ror()
{
  struct _LIST_ENTRY *Flink; // edx
  ...
  Flink = NtCurrentPeb()->Ldr->InMemoryOrderModuleList.Flink;
  do
  {
    v1 = Flink[5].Flink; // Points to the UNICODE_STRING buffer (module name)
    v2 = 24;             // Length of the string to hash
    v3 = 0;
    do
    {
      Flink_low = LOBYTE(v1->Flink);
      v1 = (struct _LIST_ENTRY *)((char *)v1 + 1);
      
      // Simple uppercase conversion
      if ( (char)Flink_low >= 97 )
        LOBYTE(Flink_low) = Flink_low - 32; 
        
      // Hashing: ROR(accumulator, 13) + current_char
      v3 = Flink_low + __ROR4__(v3, 13); 
      --v2;
    }
    while ( v2 );
    
    result = Flink[2].Flink; // Module Base Address
    Flink = Flink->Flink;
  }
  while ( v3 != 1783282779 ); // Compare with the target hash
  
  return result;
}
```

**How it works:**
1. It starts at **NtCurrentPeb()->Ldr->InMemoryOrderModuleList**.
2. It iterates through the loaded modules. **Flink[5].Flink** points to the **Buffer** of the **UNICODE_STRING** containing the module name.
3. It processes exactly 24 characters (likely a full path, e.g., **C:\Windows\System32\kernel32.dll**).
4. It converts characters to uppercase, then updates the hash: **hash = ROR(hash, 13) + character**
5. If the resulting hash matches **0x6A4ABC5B** (**1783282779** in decimal), it returns the module's base address (**Flink[2].Flink**).


#### The Main Init Routine

After the PEB walking, the loader calls **sub_413BDB**. This is the  initialization function for the Zbot payload. It takes a flag (**a1**) that controls whether the malware resolves imports manually (stealth mode) or uses standard WinAPIs.

```c
char __stdcall sub_413BDB(char a1)
```

##### 1. Manual Import Resolution (Stealth Mode)

If **a1 & 1** is set, the malware avoids using **GetModuleHandleW**/**GetProcAddress** directly. Instead, it uses the previously found module base (**MEMORY[0x580A18]**) and calls **search_funcs_in_export** to find **GetProcAddress** and **LoadLibraryA**. Then it walks the Import Address Table (IAT) of the current module and resolves every import manually:

```c
v14 = search_funcs_in_export(aGetprocaddress);
v15 = search_funcs_in_export(aLoadlibrarya);
// ... walk IAT, call v15 (LoadLibraryA) and v14 (GetProcAddress) for each entry
```

No plaintext API names in the IAT.

##### 2. Resolving Native APIs

After imports are resolved, it loads **ntdll.dll** (via a xor-decrypted string) and resolves a set of native APIs:

```c
MEMORY[0x580A1C] = GetModuleHandleW(ModuleName); // ntdll.dll
MEMORY[0x580A20] = GetProcAddress(..., aNtcreatethread);
MEMORY[0x580A24] = GetProcAddress(..., aNtcreateuserpr);
MEMORY[0x580A28] = GetProcAddress(..., aNtqueryinforma);
MEMORY[0x580A2C] = GetProcAddress(..., aRtluserthreads);
MEMORY[0x580A30] = GetProcAddress(..., aLdrloaddll);
MEMORY[0x580A34] = GetProcAddress(..., aLdrgetdllhandl);
MEMORY[0x580A38] = GetProcAddress(..., aNtunmapviewofs);
```

**Why these APIs?** They are used for:
- **Process injection** (**NtCreateThread**, **NtUnmapViewOfSection**)
- **Process creation** (**NtCreateUserProcess**)
- **Process information** (**NtQueryInformationProcess**)
- **Manual DLL loading** (**LdrLoadDll**, **LdrGetDllHandle**)

##### 3. Environment Setup

The function then sets up the runtime environment:

- Creates a private heap (**HeapCreate**) or falls back to the process heap.
- Initializes a critical section for thread synchronization.
- Calls **WSAStartup** — the malware is preparing for network communication.
- Collects system info.
- Creates an event for inter-thread signaling.


###### Custom initialization routine
```c
void __stdcall GetSomeSystemInfo(LPSYSTEM_INFO lpSystemInfo)
{
  char v1; // al
  int v2; // ebx

  v2 = v1 & 1;
  if ( (v1 & 1) == 0 && isWOW64() )
    MEMORY[0x580A00] |= 1u;
  MEMORY[0x580A5C] = InitUnrestrictedSecurityAttributes((void *)0x580A48, (_DWORD *)0x580A3C);
  if ( MEMORY[0x580A5C] )
  {
    if ( !v2 )
      get_volume_GUID((LPCLSID)0x580C7C);
    MEMORY[0x580C6C] = GetOSVersion();
    if ( MEMORY[0x580C6C] >= 2u )
    {
      MEMORY[0x580C70] = GetIntegrityLevel();
      if ( !MEMORY[0x580C70] && MEMORY[0x580C6C] < 4u )
        MEMORY[0x580C70] = 2;
    }
  }
}
```
it’s a routine that fingerprints the host environment and populates global state variables:

- **WOW64 Check:** Inspects an incoming flag in **al** (**v1 & 1**) and calls **isWOW64()**, setting a bitmask at **0x580A00** if running as a 32-bit process on 64-bit Windows.
- **Permissive Security:** Calls **InitUnrestrictedSecurityAttributes** to set up open access permissions (likely a **NULL** DACL) for newly created objects.
- **Host Fingerprinting:** If security initialization succeeds, it fetches the disk volume GUID (**get_volume_GUID**), resolves the OS version (**GetOSVersion**), and checks the process integrity level (**GetIntegrityLevel**)—defaulting to Medium Integrity (**2**) on older OS builds if the check returns **0**.

In short, it’s a  setup wrapper used to gather system context and prepare unrestricted permissions before executing core logic.

##### 4. Token & SID Fingerprinting

Interesting part: it extracts the current process token and computes a CRC32 hash of the user's SID:

```c
v10 = GetTokenInfoWrapper((HANDLE)0xFFFFFFFF, (LPVOID)0x580A10);
MEMORY[0x580A04] = v10;
MEMORY[0x580A08] = GetLengthSid(*v10);
*(_DWORD *)&MEMORY[0x580A0C] = crc_32(*MEMORY[0x580A04], MEMORY[0x580A08]);
```

This SID hash is later used to generate a unique bot ID (GUID). This is how Zbot identifies infected machines.

##### 5. Some Checks

Before proceeding, it resolves the target PE section and checks its execution path:

- **Third PE section lookup** function — locates the 3rd PE section in memory (e.g., **.data** or **.rsrc**), verifies read access, and saves its RVA for later use.
    
```c
	int v0; // eax
	int v1; // eax
	char *v2; // esi
	
	// Get IMAGE_NT_HEADERS (ImageBase + e_lfanew)
	v0 = MEMORY[0x580A14] + *(_DWORD *)(MEMORY[0x580A14] + 60);
	
	// Ensure PE has at least 3 sections (NumberOfSections > 2)
	if ( *(_WORD *)(v0 + 6) <= 2u )
	  return 0;
	
	// Locate 3rd IMAGE_SECTION_HEADER: OptionalHeader (v0 + 24) +    SizeOfOptionalHeader + 2 * 40 bytes
	v1 = *(unsigned __int16 *)(v0 + 20) + v0 + 104;
	
	// Calculate 3rd section VA (ImageBase + VirtualAddress)
	v2 = (char *)(MEMORY[0x580A14] + *(_DWORD *)(v1 + 12));
	
	// Verify section memory is readable using Misc.VirtualSize
	if ( IsBadReadPtr(v2, *(_DWORD *)(v1 + 8)) )
	  v2 = 0;
	if ( !v2 )
	  return 0;
	
	// Store 3rd section RVA (VA - ImageBase) in global variable
	MEMORY[0x580EC4] = &v2[-MEMORY[0x580A14]];
	return 1;
```
        
- **Execution path flags function**  — checks if the current binary path matches one of 7 predefined Windows system directories (via **CSIDL** and XOR-decrypted filenames) and updates the global state bitmask accordingly.
```c
  char __stdcall detect_execution_folder(char a1)
{
  int v1; // ebx
  unsigned int v2; // edi
  _BYTE v4[656]; // [esp+Ch] [ebp-498h] BYREF
  WCHAR pszPath[260]; // [esp+29Ch] [ebp-208h] BYREF

  // Check if path verification flag (bit 0) is set
  if ( (a1 & 1) != 0 )
  {
    if ( MEMORY[0x580C70] > 1u )
    {
      v1 = 0;
      v2 = 0;
      while ( 1 )
      {
        // Decrypt target filename/subpath using XOR key from table
        decipher_xor(word_402960[v2 / 2], (int)v4);

        // Resolve system folder by CSIDL, append decrypted name, and compare with current path (MEMORY[0x580A60])
        if ( !SHGetFolderPathW(0, dword_402968[v2 / 4], 0, 0, pszPath)
          && (unsigned __int8)PathNameCombineWrapper(pszPath, pszPath)
          && !lstrcmpiW(pszPath, MEMORY[0x580A60]) )
        {
          break;
        }

        // Advance to next 12-byte entry (7 entries total: 0x54 / 12)
        v2 += 12;
        ++v1;
        if ( v2 >= 0x54 )
          return 1;
      }
      // Match found: apply corresponding bitmask flag to global state
      MEMORY[0x580A00] |= dword_402964[3 * v1];
    }
  }
  // Fallback: if bit 0 of global state is already set, apply default flags (0x1E0)
  else if ( (MEMORY[0x580A00] & 1) != 0 )
  {
    MEMORY[0x580A00] |= 0x1E0u;
  }
  return 1;
}
```

If either check fails, the function returns **0** and the malware stops.

##### 6. C2 Configuration & Bot GUID
Once the environment checks pass, the malware calls  some routine. Inside this routine, a bitwise XOR operation is used to decode the obfuscated configuration strings. By setting a breakpoint right after this call and inspecting the memory dump at **0x0019FE54**, we can see the Tor C2 URL emerge in plaintext from the seemingly random bytes: **kdsk3afdiolpgejs.onion/sphinx/config.bin**



![](/Untitled.webp)
*Figure 5. Decrypted string*

Afterwards, ****generate_obfuscated_guid**** is called to compute a unique bot identifier (GUID) based on the system's SID hash and host parameters. Specifically, the routine begins by copying a 16-byte static base template (**a2**) into a local **GUID** structure and applies a two-stage XOR obfuscation: the first 8 bytes (**Data1**, **Data2**, and **Data3**) are XORed with a 32-bit value passed via the **EAX** register (representing the SID hash), while the remaining 8 bytes (**Data4**) are iteratively XORed against a 4-byte host parameter passed on the stack (**a3**). Next, if an optional RC4 state pointer (**a4**) is provided, the function copies a 258-byte RC4 context (**0x102** bytes) and encrypts the entire 16-byte **GUID** buffer in place. Finally, depending on the **a5** flag, it prepends a Windows object namespace prefix (**Local\** or **Global\**) before calling **StringFromGUID2** to serialize the resulting bytes into a standard **{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}** wide-character string.

```c
decrypt_c2_strings(&WSAData);
generate_obfuscated_guid(
    (LPOLESTR)0x580E72,
    (const void *)0x580C7C,
    MEMORY[0x580A0C],  // SID hash
    &WSAData.szDescription[64],
    0);
```

##### 7. Thread Launch

Finally, it spawns thread for anonymous data transferring:

```c
LPVOID __stdcall sub_4198F5(SIZE_T dwStackSize, LPTHREAD_START_ROUTINE lpStartAddress, LPVOID lpParameter)
{
  HANDLE Thread; // eax

  Thread = CreateThread(0, dwStackSize, lpStartAddress, lpParameter, 0, (LPDWORD)&lpParameter);
  if ( !Thread )
    return 0;
  CloseHandle(Thread);
  return lpParameter;
}
```

### Spawning the Anonymity Stack

Right after initialization routine finishes setting up the environment, it spawns a background thread. Its sole purpose is to deploy and monitor the **Tor + Polipo** proxy pair using **Process Hollowing**, turning the infected host into a self-contained **.onion** client.
#### 1. Checking for an Active Proxy Instance

Before unpacking anything, the thread scans running processes to see if the HTTP-to-SOCKS bridge (**Polipo**) is already active:

```c
HANDLE FindTorProcessId()
{
  HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  // ... iterate processes via Process32FirstW / Process32NextW
  // Read target PEB command line via sub_419A94(pe.th32ProcessID)
  if ( StrStrW(cmdLine, L"socksParentProxy") )
      return (HANDLE)pe.th32ProcessID;
  // ...
}
```

- It takes a system-wide process snapshot, reads each process's command line from its PEB, and searches for the substring ****socksParentProxy****.
- If a matching PID is found (**eax != -1**), the thread skips deployment and jumps straight to cleanup (**loc_4121BB**).

#### 2. Resolving the Host Container (**explorer.exe**)

To blend into normal system activity, the malware hosts both Tor and Polipo inside legitimate 32-bit **explorer.exe** processes:

```c
void BuildAndStoreExplorerPath()
{
  WCHAR Buffer[260];
  if ( GetWindowsDirectoryW(Buffer, 0x104u) )
  {
    const WCHAR *target = isWOW64() ? L"SysWOW64\\explorer.exe" : L"explorer.exe";
    PathNameCombineWrapper(target, Buffer, Buffer);
    // Copy final path to dynamically allocated memory
  }
}
```

- **Architecture matching:** Because the Zbot payload is a 32-bit binary, **isWOW64()** ensures it selects ****C:\Windows\SysWOW64\explorer.exe**** on 64-bit systems so the hollowed container matches the payload's bitness.
#### 3. Double Process Hollowing (Tor & Polipo)

With the container path ready in **ebx**, the thread invokes  **RunPE_ProcessHollowing**** routine twice in a row:

![](/6.webp)
*Figure 6. Decrypted string*

Inside **RunPE_ProcessHollowing**, the loader follows the standard RunPE sequence:

1. Validates the ****MZ**** (**0x5A4D**) and ****PE**** (**0x4550**) headers of the unpacked payload buffer.
2. Launches **explorer.exe** with **CreateProcessW** using **CREATE_SUSPENDED | CREATE_NO_WINDOW** (**0x8000004**).
3. Reads the target thread's **CONTEXT** (**CONTEXT_FULL** / **0x10007**), fetches the original **ImageBase** from ****PEB + 0x8**** (**Ebx + 8**), and unmaps it via dynamically resolved ****NtUnmapViewOfSection**** (**MEMORY[0x580A38]**).
4. Allocates **PAGE_EXECUTE_READWRITE** (**0x40**) memory at the payload's preferred **ImageBase**, copies PE headers and sections, updates **Eax** (**AddressOfEntryPoint**) and **PEB.ImageBaseAddress**, and calls ****ResumeThread****.

#### Watching Loop (WaitForSingleObject)

Once both hollowed processes are running, the thread enters a blocking synchronization loop:

```asm
loc_412187:
    push    0FFFFFFFFh              ; INFINITE
    push    ebp                     ; hTorProcess
    call    esi                     ; WaitForSingleObject
    cmp     eax, edi                ; edi = 0x102 (WAIT_TIMEOUT)
    jz      short loc_41219C
    push    0FFFFFFFFh              ; INFINITE
    push    dword ptr [esp+18h]     ; hPolipoProcess
    call    esi                     ; WaitForSingleObject
    cmp     eax, edi
    jnz     short loc_4121A9
loc_41219C:
    push    3E8h                    ; 1000 ms
    call    ds:Sleep
    jmp     short loc_412187

```

- When inspecting this thread in a debugger, execution appears stuck with a ****running**** state—this is expected behavior, as the thread sleeps inside **WaitForSingleObject** waiting for both **Tor** and **Polipo** to exit before closing their handles (**sub_41B881**) and freeing the path buffer.

### Main Thread Execution & IPC Dispatcher

While the background thread keeps Tor and Polipo alive, the primary thread returns from **init_routine(0)** back to **start()**:

![](/7.webp)
*Figure 7. Dispatch routine*


1. Command-Line Argument Parsing (**start**)

The main routine suppresses Windows error dialogs (**SetErrorMode(0x8007)**) and parses CLI flags via **CommandLineToArgvW**:

| Flag       | Effect                                                          |
| ---------- | --------------------------------------------------------------- |
| ****-f**** | Sets force flag (**v7 = 1**)                                    |
| ****-i**** | Enters installation routine (**sub_41466A**)                    |
| ****-n**** | Clears default execution flag (**v8 = 0**)                      |
| ****-v**** | Runs secondary execution path (**sub_4165F0** / **sub_40B8DA**) |

When launched without arguments by the NSIS parent process, execution falls through to the core dispatcher ****sub_414858(0, 1)**** (**ipc_rputine**), and finally locks the host process alive indefinitely via ****Sleep(0xFFFFFFFF)****.

2. Command Dispatch & **GetFileAttributesExW** Hook Check (**sub_414858**)

![](/8.webp)
*Figure 8. Inter-process communication*

Routine reads an IPC command code from the shared channel and branches into two primary handlers:

- **Command **486** (**0x1E6**) — Persistence & Session Reset:**
    - Enforces single-instance execution using a generated GUID mutex (**generate_guid(848302384, ...)** + **CloseHandleIfAlreadyExists**, which closes the handle and returns **0** if **GetLastError() == 183** / **ERROR_ALREADY_EXISTS**).
- **Command **12** (**0x0C**) - Else If — Hook Detection & Payload Execution:**
    - Checks for a synchronization mutex (**422999041**). If present, it polls the first byte of ****GetFileAttributesExW**** in its own memory (**ReadProcessMemory((HANDLE)-1, ...)**) every 500 ms until it equals ****0xE9**** (**-23** signed) — the x86 opcode for a relative ****JMP****, confirming an inline API hook has been installed.
    - **Hooked path:** Calls **GetFileAttributesExW** with magic level ****2029085536**** (**0x78F25AE0**) and the bot's GUID string (**0x580E72**) to communicate directly with the hooked handler.
    - **Unhooked path:** Decrypts an in-memory shellcode stage with **PAGE_EXECUTE_READWRITE** permissions (**decrypt_and_give_it_erw**), executes it (**go_toDecryptedCode**) to prepare launch arguments, spawns the next child process, and waits on ****WaitForMultipleObjects**** for either process exit or the synchronization event.
