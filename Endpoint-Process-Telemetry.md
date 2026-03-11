# **Foundation:**

When a program is run in Windows, a process object is created.

| Attribute      | Meaning |
| ------------- | ------------- |
|  ProcessName | executable name|
| PID | process ID|
| Parent ID | Parent Process |
| CommandLine | arguments |
|  User| Identity |
| Integrity Level | privilege|
| Image | Path of the binary or executable |
| Hash, Signature | hash and its trust(yes or no)|

# **What the logs and normal look like?**

## **1. Event ID 4688 - Process Creation**

EventID: 4688
New Process Name: C:\Windows\System32\cmd.exe
Creator Process Name: C:\Windows\System32\explorer.exe
Command Line: cmd.exe /c whoami
SubjectUserName: john.doe
SubjectDomainName: CORP
LogonID: 0x4a123
ProcessId: 0x3e4
ParentProcessId: 0x1c20
TokenElevationType: TokenElevationTypeDefault

### **Normal patterns**

explorer.exe → cmd.exe
explorer.exe → powershell.exe
services.exe → svchost.exe
winlogon.exe → userinit.exe

##  **EventID 4624 — Successful Logon**

EventID: 4624
LogonType: 2
SubjectUserName: john.doe
SubjectDomainName: CORP
TargetUserName: john.doe
TargetDomainName: CORP
WorkstationName: DESKTOP-01
IpAddress: 10.0.4.21
AuthenticationPackageName: Negotiate
LogonProcessName: User32
LogonID: 0x4a123

| Logon Type | Meaning |
|----- | ----- |
| 2| interactive (Keyboard) |
| 3 | network (file share |
| 5 | service login |
| 10 | Remote Workstation|
| 11 | Cache |

## **EventID 4625 — Failed Logon**


## **EventID 4672 — Special Privileges Assigned**

##  **EventID 4634 — Logoff**



