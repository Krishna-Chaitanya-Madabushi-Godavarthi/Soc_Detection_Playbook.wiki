# *WMI Event Persistence*

WMI -> Windows Management Instrumentation. It allows admins to:

* Query System Information.
* Execute remote commands.
* Automate tasks and monitor events.

*Attacker abuse this automation capability*

## *Attack Mechanics*

 The WMI persistence works using 3 Objects:

1. Event Filter : Defines when something happens - like a specific event. ex: log in, reboot etc.
2. Event Consumer : Defines action to take based on the event. ex: execute powershell command, scripts etc.
3. Binding : Filer -> consumer.

Event occurs
     ->
WMI Event Filter
     ->
WMI Binding
     ->
Event Consumer
     ->
Execute malware

## *Scenario:*

1. `When user logs in -> execute PowerShell payload  `
2. `When system reboots -> Execute script or install malware.`

$filter = Set-WmiInstance -Namespace root\subscription -Class __EventFilter  
$consumer = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsume  
$binding = Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding  

After this the persistence lives inside -> root/subscription.

## *Vulnerability Abused*

* No scheduled tasks.
* No services .
* No Registry changes.
* Survives log offs and reboots.

## *Logs*

* Sysmon : 19 - Filter, 20 - Consumer, Binding - 21.

EventID:19  
EventType: WmiEventFilter  
Name: LogonTrigger  
Query: SELECT * FROM Win32_LogonSession  

EventID:20  
Name: ExecutePayload  
CommandLineTemplate:  
powershell.exe -enc SQBFAFgA  

EventID:21  
Filter: LogonTrigger  
Consumer: ExecutePayload  

## *Normal Execution Flows*

 WMI Automation exists but is rare as its only used by monitoring platforms or enterprise systems like Microsoft System Center. It's only created by admins, normal users creating it is abnormal.

## *Suspicious*

1. Event consumer has encoded powershell commands or consumer is rundll32, powershell, cmd / other than normal which is enterprise or monitoring tools.
2. Normal users triggering it.
3. Path - Appdata, Public, ProgramData, Temp.


## *Detection*

1. EventID=19 OR EventID=20 OR EventID=21  
| stats count by host User  
| where User!="SYSTEM"   

EventID=19 OR EventID=20 OR EventID=21  
| stats values(EventID) as events  
| where User!="SYSTEM"  and  mvcount(events) = 3

 
 A new WMI created by someone who is not system, admin etc, add list of legitimate users and then flag others.

2. source="wmi_persistence_synthetic_logs.txt" host="wmiad" sourcetype="WMI_Logs"

| stats values(eval(if(EventID=19,Query,null()))) as Query
        values(eval(if(EventID=20,Cmd,null()))) as Cmd
        values(eval(if(EventID=21,WMIfilter,null()))) as Filter
        values(eval(if(EventID=21,Consumer,null()))) as Consumer
        values(User) as User
        by Uhost

| eval suspicious_command=mvfilter(match(Cmd,"(powershell.*(-enc|-nop|-w hidden)|cmd.exe|mshta|rundll32|AppData|Temp|Public)"))

| eval suspicious_user=if(User!="SYSTEM" AND User!="NT AUTHORITY\\SYSTEM",1,0)

| where mvcount(Query)>0 AND mvcount(Filter)>0 AND mvcount(Consumer)>0
| where mvcount(suspicious_command)>0 OR suspicious_user=1

Track across multiple events instead of just one as it takes all 3 events to finish persistence.


## *Prevention*

1. Do not allow any subscriptions get created by a normal user and should be allowed only by admins or SYSTEM.
2. Monitor new WMI creation and block it if it comes from Suspicious paths, sources( like cmd, powershell).

## *Mitigation*

1. Remove The subscription.
2. Isolate and Contain.
3. Since it is at Persistence - Look for initial access, Privilege escalation and lateral Movement.
4. eradicate any malware and ensure the persistence is removed. 
5. Revoke access, change credentials and also revoke sessions for the compromised users.
6. After RCA, change detection rules or create new ones.


# *DLL Hijacking or Binary Planting*

    It is most often used by APTs and advanced threat actors. The victim process often a trusted process execute a malicious DLL and runs it, most often with `SYSTEM Privileges`.

## *Mechanics*

Windows loads DLLS using a search order:

1. Directory of the executable
2. System32 / SysWOW64
3. Windows folder
4. Current working directory
5. PATH environment variable directories

Since Windows searches for the DLL in the search order, the attackers place the DLLS in a location where the search order will find it first. Attackers place a DLL in a location where a trusted executable will load it, thereby executing it with system privileges.

### *Scenario 1*

* Legitimate application: C:\Program Files\BackupApp\backup.exe
* The application loads: LoadLibrary("log.dll")
* Attacker places: C:\Program Files\BackupApp\log.dll
*Now when backup.exe runs: backup.exe → loads malicious log.dll

The executable itself is not modified.

### *Scenario 2*

*  Original: C:\Program Files\VideoPlayer\player.exe
*  Attacker copies it to: C:\Users\Public\player.exe
*  Then drops malicious DLL: C:\Users\Public\version.dll
* Now when the attacker runs: C:\Users\Public\player.exe
*  Windows loads: C:\Users\Public\version.dll

instead of the real one.

This is called DLL side-loading.

Example:

`C:\Users\Public\msedge.dll  ← attacker planted  
C:\Program Files\Microsoft\Edge\Application\msedge.exe  ← legitimate exe`

So msedge.exe will load the DLL when it runs automatically.

## *Normal vs Suspicious Behavior*

### *Normal*

1. DLLs in C:\Windows\System32 or program directories.
1. Signed binaries.
1. Loaded by trusted processes (explorer.exe, svchost.exe).

### **Suspicious**

1. DLL loaded from Temp, Public, AppData, or user-writable folders.
1. Unsigned DLL.
1. Loaded by high-privilege processes (SYSTEM services, LSASS-adjacent, etc.).

## **Logs**

**Sysmon 7 : Module Load**

EventID: 7  
Image: C:\Windows\System32\notepad.exe  
LoadedModule: C:\Users\Public\evil.dll  
Hashes: MD5=xxx; SHA256=xxx  

Parent process maybe Normal but Loaded Module is unexpected. DLL based attacks rely mostly on Sysmon event 7.

## *Detection*

1. Look for unsigned DLLs, Suspicious Paths, especially sensitive Modules like services.exe, explorer.exe, winlogon.exe.

source="dll_hijack_synthetic_logs.txt" host="DLL" sourcetype="DLL_logs"

| where match(LoadedImage,"(AppData|Public|Temp|ProgramData)")

| stats dc(LoadedImage) as DLL_count
        values(LoadedImage) as Loaded_Modules
        values(ExecImage) as Images
        values(User) as User
        by Host

| eval high_risk_process=if(match(mvjoin(Images," "),"services.exe|svchost.exe|winlogon.exe|lsass.exe"),1,0)

| where high_risk_process=1



