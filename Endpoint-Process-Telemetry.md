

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

The activity can be segregated into the following:
* Process
* Network
* File
* Registry
* Authentication

# **What the logs and normal look like? - Events**

## **1. Event ID 4688 - Process Creation**

> EventID: 4688  
> New Process Name: C:\Windows\System32\cmd.exe  
> Creator Process Name: C:\Windows\System32\explorer.exe  
> Command Line: cmd.exe /c whoami  
> SubjectUserName: john.doe  
> SubjectDomainName: CORP  
> LogonID: 0x4a123  
> ProcessId: 0x3e4  
> ParentProcessId: 0x1c20  
> TokenElevationType: TokenElevationTypeDefault  

### **Normal patterns**

* explorer.exe → cmd.exe   
* explorer.exe → powershell.exe  
* services.exe → svchost.exe  
* winlogon.exe → userinit.exe  

##  **EventID 4624 — Successful Logon**

> EventID: 4624   
> LogonType: 2  
> SubjectUserName: john.doe  
> SubjectDomainName: CORP  
> TargetUserName: john.doe  
> TargetDomainName: CORP  
> WorkstationName: DESKTOP-01  
> IpAddress: 10.0.4.21  
> AuthenticationPackageName: Negotiate  
> LogonProcessName: User32  
> LogonID: 0x4a123  

| Logon Type | Meaning |
|----- | ----- |
| 2| interactive (Keyboard) |
| 3 | network (file share |
| 5 | service login |
| 10 | Remote Workstation|
| 11 | Cache |

## **EventID 4625 — Failed Logon**

> EventID: 4625  
> AccountName: john.doe  
> AccountDomain: CORP  
> LogonType: 3  
> WorkstationName: DESKTOP-01  
> IpAddress: 10.0.4.55  
> Status: 0xC000006D  
> SubStatus: 0xC000006A  
> FailureReason: Unknown user name or bad password  

## **EventID 4672 — Special Privileges Assigned**

Admin login or auth triggers this event. This is something which should be monitored all the time and correlated with other events during triage. 

> EventID: 4672   
> SubjectUserName: administrator   
> SubjectDomainName: CORP   
> LogonID: 0x3e7   
> Privileges:   
> SeDebugPrivilege   
> SeBackupPrivilege   
> SeRestorePrivilege   
> SeTakeOwnershipPrivilege   



##  **EventID 4634 — Logoff**

> EventID: 4634   
> SubjectUserName: john.doe   
> SubjectDomainName: CORP     
> LogonType: 2   
> LogonID: 0x4a123   

## **EventID 4648 — Explicit Credential Logon**

4648 = someone or some process intentionally entered credentials to authenticate as another account. Used by: psexec, scheduled tasks, runas.

> EventID: 4648   
> SubjectUserName: john.doe   
> TargetUserName: admin   
> TargetDomainName: CORP   
> ProcessName: C:\Windows\System32\runas.exe   
> IpAddress: 10.0.4.21   
> LogonGuid: {F23A91B2-11F0-4B0D}   

## **EventID 4768 — Kerberos TGT Request**

> EventID: 4768   
> AccountName: john.doe   
> ServiceName: krbtgt   
> TicketEncryptionType: 0x12   
> IpAddress: 10.0.4.21  
> TicketOptions: 0x40810010   
> PreAuthType: 2   

## **EventID 4769 — Kerberos Service Ticket**

> EventID: 4769   
> AccountName: john.doe   
> ServiceName: MSSQLSvc/SQL01.corp.local   
> TicketEncryptionType: 0x12   
> IpAddress: 10.0.4.21   
> TicketOptions: 0x40810010   

# **What the logs and normal look like? - Sysmon**

Sysmon logs give a better and richer context of the security events.

## **Sysmon Event 1 — Process Creation**

> EventID: 1   
> UtcTime: 2026-03-10 14:21:34   
> ProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000001}   
> ProcessId: 3421   
> Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe   
> CommandLine: powershell.exe -ExecutionPolicy Bypass -File backup.ps1   
> CurrentDirectory: C:\Users\john.doe\     
> User: CORP\john.doe   
> ParentProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000000}   
> ParentProcessId: 2891   
> ParentImage: C:\Windows\explorer.exe   
> ParentCommandLine: explorer.exe   


## **Sysmon Event 3 — Network Connection**

> EventID: 3   
> UtcTime: 2026-03-10 14:23:01   
> ProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000002}   
> ProcessId: 3421   
> Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe   
> User: CORP\john.doe   
> Protocol: tcp   
> SourceIp: 10.0.4.21   
> SourcePort: 51123   
> DestinationIp: 142.250.72.206   
> DestinationPort: 443   
> DestinationHostname: google.com   

##  **Sysmon Event 8 — CreateRemoteThread**

> EventID: 8   
> UtcTime: 2026-03-10 14:25:01   
> SourceProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000005}     
> SourceImage: C:\Windows\System32\powershell.exe    
> TargetProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000004}   
> TargetImage: C:\Windows\System32\lsass.exe   
> StartAddress: 0x00007FFB23A01000   

Extremely important for process injection detection.

 
## **Sysmon Event 10 — Process Access**  
> EventID: 10    
> UtcTime: 2026-03-10 14:26:12   
> SourceProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000006}   
> SourceImage: C:\Windows\System32\taskmgr.exe    
> TargetProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000004}   
> TargetImage: C:\Windows\System32\lsass.exe   
> GrantedAccess: 0x1410   
> CallTrace: C:\Windows\System32\ntdll.dll+9c034   

**This is where credential dumping shows up.**

## **Sysmon Event 13 — Registry Modification**
> EventID: 13    
> UtcTime: 2026-03-10 14:31:21   
> ProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000008}   
> Image: C:\Windows\System32\reg.exe   
> TargetObject: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater   
> Details: REG_SZ C:\Users\john.doe\updater.exe    
> User: CORP\john.doe   

**Often used in persistence detections.**

## **Sysmon Event 22 — DNS Query**
> EventID: 22   
> UtcTime: 2026-03-10 14:32:10   
> ProcessGuid: {3f6b1a2d-0000-0000-7c8e-000000000009}   
> Image: C:\Windows\System32\powershell.exe   
> QueryName: api.github.com   
> QueryStatus: 0    
> QueryResults: 140.82.121.5   
> User: CORP\john.doe   

