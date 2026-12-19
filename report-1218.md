# UAC Bypass Technical Analysis Report:
- `RAiLaunchAdminProcess`+`DEBUG_PROCESS` Blocking Point Locating

> **Target Binary**:`C:\Windows\System32\appinfo.dll`\
> **File Version**:`10.0.26200.10248`\
> **Report Generation Date**:`2026-12-18`\
> **Debugging Tool**:`WinDbg 10.0.29617.1000 AMD64`\
> **Symbol Source**:`srv*C:\Symbols*https://msdl.microsoft.com/download/symbols`

---

## 1. Test Summary

| Item               | Content                                                                                                                                                           |
|:-------------------|:------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Test Objective** | Confirm the root cause of the `RAiLaunchAdminProcess`+`DEBUG_PROCESS` debug-object-sharing UAC bypass failure                                                     |
| **OS Version**     | Windows 11 26H2(`10.0.26300.10251`)                                                                                                                               |
| **Update Status**  | KB5143579 Installed                                                                                                                                               |
| **UAC Mode**       | `TypeOfAdminApprovalMode = 1`(Traditional UAC, not Administrator Protection)                                                                                      |
| **Test Code**      | the `loccall` function in `svchost.dll`                                                                                                                           |
| **Conclusion**     | `DEBUG_PROCESS`,`DEBUG_ONLY_THIS_PROCESS` bits are cleared<br/>via `and dword ptr [rbp-34h], 0FFFFFFFCh`, <br/>controlled by the Feature_ShadowAdmin feature flag |

---

## 2. Location of the Clearing Instruction

| name              | value                                               |
|:------------------|:----------------------------------------------------|
| **appinfo.dll**   | `10.0.26200.10248`                                  |                                                                
| **Hash(raw)**     | `bb27531b40a7840ef78b12fb455a23ef`                  |       
| **Function**      | `appinfo!RAiLaunchAdminProcess`                     |
| **Offset**        | `0x00000e6a`                                        |
| **MachineCode**   | `83 65 CC FC`                                       |
| **Assembly**      | `and dword ptr [rbp-34h], 0FFFFFFFCh`               |
| **Flags cleared** | `DEBUG_PROCESS`(0x1)+`DEBUG_ONLY_THIS_PROCESS`(0x2) |

---

## 3. Call Chain Topology Diagram

```text
loccall
  │  CreateFlags = DEBUG_PROCESS | CREATE_UNICODE_ENVIRONMENT (0x401)
  │  StartFlags  = 1 (elevation request)
  ▼
RPC call (NdrAsyncServerCall unpacking)
  ▼
appinfo!RAiLaunchAdminProcess
  │
  ├─ [rbp+0x628h] ← CreateFlags (0x401)
  │  └─ [rbp-34h] = 0x401
  │     │
  │     ├─ AiCheckLUA → LUA handle is valid (elevation path)
  │     ├─ Feature_ShadowAdmin::IsEnabled → true
  │     │
  │     └─  and dword ptr [rbp-34h], 0FFFFFFFCh
  |         [rbp-34h] = 0x400 (DEBUG_PROCESS is cleared)
  ▼
appinfo!AiLaunchProcess
  │  param`7 [rbp+9A0h] = 0x400
  │  R9D = 0x1216221  (Internal state flag, not CreateFlags)
  │  test r13b, 4     → R9D bit2 = 0 → je +0x329 (non-elevation path)
  │  [rbp-60h] = [rbp+9A0h] = 0x400
  ▼
CreateProcessAsUserW
  │  dwCreationFlags[rsp+0x38] = 0x400 | 0x80004(EXTENDED_STARTUPINFO_PRESENT|CREATE_SUSPENDED) = 0x80404
  │  → DEBUG_PROCESS is missing → no debug object is created
  │  → WaitForDebugEvent never receives CREATE_PROCESS_DEBUG_EVENT
  │  → Chain fails

# Child-SP           RetAddr               Call Site
00 000000d5`28afd0f8 00007ff8`272bb240     KERNELBASE!CreateProcessAsUserW
01 000000d5`28afd100 00007ff8`111a6ed9     KERNEL32!CreateProcessAsUserWStub+0x60
02 000000d5`28afd170 00007ff8`111b9d6b     appinfo!AiLaunchProcess+0x10a9
03 000000d5`28afdbe0 00007ff8`27632983     appinfo!RAiLaunchAdminProcess+0x109b
04 000000d5`28afe330 00007ff8`275630e5     RPCRT4!Invoke+0x73
05 000000d5`28afe3e0 00007ff8`275e1ea7     RPCRT4!NdrAsyncServerCall+0x2c5
```

## 4. Disassembly Code

```asm
;RAiLaunchAdminProcess(00007ff8`111b8cd0)
00007ff8`111b9b03  e8ecc4fcff       call    appinfo!AiCheckLUA          ; Check whether LUA elevation is required
00007ff8`111b9b08  894580           mov     dword ptr [rbp-80h], eax    ; Save NTSTATUS
00007ff8`111b9b0b  85c0             test    eax, eax
00007ff8`111b9b0d  0f856c020000     jne     RAiLaunchAdminProcess+0x10AF; Failure → error exit
00007ff8`111b9b13  8b5d84           mov     ebx, dword ptr [rbp-7Ch]    ; CreateFlags's copy
00007ff8`111b9b16  4c396de8         cmp     qword ptr [rbp-18h], r13    ; Check whether the LUA handle is valid
00007ff8`111b9b1a  0f841a010000     je      RAiLaunchAdminProcess+0xF6A ; == 0(non-elevation) → skip clearing
00007ff8`111b9b20  83cb01           or      ebx, 1                      ; internal flag |= DEBUG_PROCESS
00007ff8`111b9b23  895d84           mov     dword ptr [rbp-7Ch], ebx    ; write back to internal flag copy
00007ff8`111b9b26  488d0dd3760200   lea     rcx, [appinfo!Feature_ShadowAdmin::impl]
00007ff8`111b9b2d  e8b251feff       call    appinfo!FeatureImpl<Feature_ShadowAdmin>::__private_IsEnabled
00007ff8`111b9b32  84c0             test    al, al
00007ff8`111b9b34  0f84da000000     je      RAiLaunchAdminProcess+0xF44  ; ShadowAdmin disabled → skip clearing
00007ff8`111b9b3a  8365ccfc         and     dword ptr [rbp-34h], 0FFFFFFFCh ; CRUCIAL -> DEBUG_PROCESS is cleared
```

## 5. Appendix

```text
; Load symbol file(WinDbg)
.sympath srv*C:\Symbols*https://msdl.microsoft.com/download/symbols
.reload /f appinfo.dll

; Get AppInfo service host's pid(PowerShell)
Get-CimInstance Win32_Service -Filter "Name='Appinfo'" | Select Name, ProcessId, State

; Add Patch or Restore(WinDbg)
x appinfo!RAiLaunchAdminProcess --> address
eb address+0xe6a 90 90 90 90 ; nop patch
eb address+0xe6a 83 65 cc fc ; patch reverse

; Check Feature_ShadowAdmin 
bp appinfo!RAiLaunchAdminProcess+0xe62 ;  test al, al
r al       ; Non-zero = ShadowAdmin enabled
```