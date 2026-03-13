# **Living Off the Land (LOLBins)**

Attacks involve using legitimate built-in tools rather than external malware.

| LOLbin | Use |
| --------| -------|
| powershell | download payloads, tamper with OS, hide commands |
| cmd.exe| execute commands |
| certutil.exe | download files |
| wmic.exe| remote execution |
| rundll32.exe | run external DLLs |

The main reason these are prevalent is that they're

* Trusted and signed by Microsoft.
* Can pass as legitimate normal processes.

# **Techniques:**

## **Powershell execution**

PowerShell is a powerful shell (These make it vulnerable):
* Has control over OS.
* doesn't require a file, as the execution is memory-based.
* Trusted and operates on higher privileges.

Attack flows:

* Download malware.
* Execute commands.
* Encode them using base64 to obfuscate commands and execute in stealth.
* Disable security features like logging and cred dumping.

> Normal flows:

> * explorer.exe, services.exe, cmd.exe -> powershell.exe 

Abnormal Flows:

* wmic.exe -> powershell.exe - lateral movement.
* office documents, pdfs, macros -> powershell.exe - malware.
* Very long commands, encoded with base64, hidden windows.
* Connecting to a new or sus domain to download malware or payloads.

**Example 1 :  powershell.exe -nop -w hidden -enc SQBmACgATgBlAHcALQBPAGIAagBl**
 -nop - no profile, -w hidden - hidden window, -enc - encoded instructions

**Example 2:**

**Event 4688:**

NewProcessName: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
ParentProcessName: C:\Program Files\Microsoft Office\root\Office16\winword.exe
CommandLine: powershell -nop -w hidden -enc SQBFAFgA
User: CORP\john.doe

**Sysmon 1:**

Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell -nop -w hidden -enc SQBFAFgA
ParentImage: C:\Program Files\Microsoft Office\root\Office16\winword.exe
IntegrityLevel: Medium
User: CORP\john.doe
Hashes: SHA256=...
   

## **Detection:**

  The detection for this will be behavioral as in we  `monitor for abnormal behavior of PowerShell`.


### **Abnormal Process lineage and encoded**

index = ED | where NewProcessName = "powershell.exe" and ParentProcessName in ( "winword.exe", "outlook.exe", "wmic.exe")

index = ED | where NewProcessName = "powershell.exe" and ParentProcessName in ( "winword.exe", "outlook.exe","wmic.exe") and match(CommandLine,"*-enc*")

### **Payload Download**

index = ED | where NewProcessName = "powershell.exe" and ( like(CommandLine,"*DownloadString*") or like(CommandLine,"*Web-request*") )

## **Prevention**

* Monitor and log PowerShell code, with transcription (Command History).
* Provide powershell access to only admins and block others.
* Allow only allowed scripts to run - whitelisting.

## **Mitigation**

*First contain by isolating host.
* Kill Process tree.
* Check for lateral movement and persistence attempts.
* Eradicate and verify whether any trace is left.
* Verify if other systems are uncompromised.


## **Impact**

PowerShell -> Payload download -> Credential dump -> Lateral movement -> Domain compromise -> Ransomware  

 
## **Credential Dumping — LSASS Memory Theft**

LSASS = Local Security Authority Subsystem Service. Credentials are a very critical elements which are sought out for in attacks. These credentials live in the LSASS memory.

`It is the most critical process in Windows:

* Authentication : Validates logins
* Credential Storage : Stores Creds
* Kerberos Ticket Management: Domain Auth.
* Token creation for assigning user privileges and security policy enforcement.`

|  Type |  Attacks |
| ----- | ----- |
| Kerberos | pass the ticket - to access services |
| NTLM Hashes | Pass the hash - decode offline- easier to crack due to use of RC4 cipher |
| Plain text | direct Login |
| Cached domain credentials | lateral movement |
| DPAPI keys | decrypt secrets|

### **Modules**

Goldmine for attackers.

| Module | Purpose |
| -------| ------- |
| MSV1_0 | NTLM |
| Kerberos | Domain Auth |
| Wdigest | Plain text cred caching |

### **Backend Processes**

`Login attempt -> WinLogon -> LSASS -> Auth pacakge -> Cred Stored in LSASS memory. `

### **Vulnerability being abused**

**Technically:**

Any process with sufficient privileges can read another process's memory with Windows API:
* OpenProcess()
* ReadProcessMemory()

` If attacker has Administrator or SYSTEM privileges, they can open LSASS: OpenProcess(lsass), ReadProcessMemory(lsass), Then extract credentials.`

### **Attack Flow**

` Initial Access -> initial Priv escalation -> LSASS Dumping -> Lateral Movement -> Domain Compromise. `

Mimikatz is the most famous tool used while ProcDump is a Microsoft debugging tool used to dump credentials.

### **Normal Flow**

* LSASS.exe calls itself.
* winlogon.exe, services.exe -> LSASS.exe - common 
* Taskmgr.exe -> LSASS.exe - sometimes

Most normal applications don't touch LSASS.

### **Abnormal Flow** 

* wmic.exe, powershell.exe, mimikatz, rundll32.exe, procdump.exe -> LSASS.exe - not normal.

### **Examples:**

1. procdump -ma lsass.exe lsass.dmp 

ProcDump
   ->
OpenProcess(lsass)
   ->
ReadProcessMemory
   ->
Write dump file. Attacker now downloads lsass.dmp file.


`EventID: 4688     
NewProcessName: C:\Tools\procdump.exe     
ParentProcessName: C:\Windows\System32\cmd.exe      
CommandLine: procdump -ma lsass.exe lsass.dmp    
User: CORP\john.doe    `

`EventID: 1    
Image: C:\Tools\procdump.exe    
CommandLine: procdump -ma lsass.exe lsass.dmp    
ParentImage: cmd.exe    
User: CORP\john.doe    `

**Most Critical**
`EventID: 10    
SourceImage: C:\Tools\procdump.exe    
TargetImage: C:\Windows\System32\lsass.exe    
GrantedAccess: 0x1fffff    `

GrantedAccess Suspicious Values: 0x1fffff, 0x1010, 0x143a
 

### **Detection:**

1.  Target process = LSASS.exe and source not in known i.e winlogon, lsass, taskmgr. 
2. Target process = LSASS.exe and source in procdump, mimikatz, rundll32.exe. 
3. Command line has lssass, with unknown source or has minidump through rundll32.exe.
4. Powershell dump through mimikatz: commandline ="sekurlsa". 
5. Check for readprocess(lsass).

`source="Powershell_logs.txt" host="windows" sourcetype="kv_noLm" EventID=10 | where SourceImage IN ("rundll32.exe", "procdump.exe","powershell.exe","wmic.exe") and TargetImage = "lsass.exe" and GrantedAccess in ("0x1fffff","0x143a")`

### **Prevention** 

1. Block any untrusted process accessing through EDR.
2. Use virtual secure mode with LSASS.

### **Mitigation**

1. Contain -> isolate.
2. Identify and reset credentials which were compromised.
3. Revoke any current login sessions and kerberos tickets.
4. check lateral movement and persistence mechanisms.

## **Persistence Mechanism - Registry Run Keys**

The attacker ensures they can come back later, `even if the machine reboots or the session ends`.

Windows automatically runs programs stored in certain registry keys:

* HKCU\Software\Microsoft\Windows\CurrentVersion\Run
* HKLM\Software\Microsoft\Windows\CurrentVersion\Run
* HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
* HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce

User logs in  
             ↓  
Windows checks Run keys  
             ↓  
Executes update.exe  

`Example: HKCU\Software\Microsoft\Windows\CurrentVersion\Run Updater = C:\Users\john\AppData\Roaming\update.exe`.

### *Attack Flows:*

Mostly done by Powershell: reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v updater /t REG_SZ /d "C:\Users\john\AppData\Roaming\update.exe.

### *Logs to Monitor:*

EventID: 4688  
Image: reg.exe  
CommandLine: reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v updater /d C:\Users\john\AppData\Roaming\update.exe  
ParentProcess: powershell.exe  
User: john  

EventID: 13  
EventType: SetValue  
TargetObject: HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater  
Details: C:\Users\john\AppData\Roaming\update.exe  
Image: powershell.exe  

### *Abnormal Flows:*

|  Indicator | Purpose |
| -----| ---- |
|   AppData execution |  common malware location |
|   Powershell + unknown Executables |  Persistance | 

`HKCU\Software\Microsoft\Windows\CurrentVersion\Run
    svchost = C:\Users\john\AppData\Roaming\svchost.exe`

### *Detection:*

1. Sysmon 13: `source="sysmon_13.txt" host="Windows" sourcetype="kv_noLm" EventID=13 TargetObject="*CurrentVersion\\Run*"| where Image IN ("cmd.exe","powershell.exe") and match(Details,"AppData") | stats count values(Details) as App_Path  by Machine` .

2. Similarly 4688 -> filter with Image, parent process and Command Line, User. 

### *Prevention*

1. Enable App whitelisting - only certain apps can be installed.
2. Always monitor registry key changes.
3. Limit access to registry key in workstations.

### *Mitigation*

1. Isolate and contain.
2. Identify source of compromise, eradicate executable and remove registry entry.
3. Perform malware analysis of the executable and look for lateral movement/privilege escalation.
4. If phishing, look for other compromised accounts, reset credentials and revoke credentials.

### *Impact*

`System cleaned
   ->
User logs in
   ->
Malware re-executes
   ->
Attacker regains access`
 
## *Scheduled Task Abuse*

Scheduled task is inherently trusted by windows, and it is stealthy, reliable. 

### *Vulnerability being abused*

 * It is built in and trusted by windows. It can hide behind legitimate processes.
 * Runs with High Privileges, they can be run as `Admin, SYSTEM, Svc Accounts`.

### *Attack Flows*

 Attacks include creating tasks either using `sctask.exe` or through `PowerShell, WMI, COM Objects` . 

 * schtasks /create /sc minute /mo 5 /tn updater /tr "powershell.exe -enc <payload>", the task runs every 5 mins forever until we delete it, even after reboot.

### *Normal Flow*

* Parent process : msiexec.exe
* Command path: Program files through installations or created by installer.
* no encoded and temp dir execution.

### *Abnormal Path*

* cmd.exe -> sctasks.exe - Manual Execution.
* powershell.exe -> sctasks.exe - Malware.
* Runs from Appdata, Temp, ProgramData - Malware.
* Runs with SYSTEM - Privilege Escalation.

### *Logs to Monitor*

EventID:4698  
TaskName: \Updater  
Author: CORP\jdoe  
TaskContent:  
<Exec>  
Command: powershell.exe  
Arguments: -enc SQBFAFgA  
</Exec>  

* Sysmon 1, Event ID 4688 : Process creation
* Sysmon 11: File creation or process access
* Sysmon 13: Registry changes

### *Detection*

1. Sysmon 1 ,4688: 
* Check target=sctask and source = powershell or cmd - suspicious processes
* Check suspicious process and if powershell command has `-enc`.
* Persistence means installing or running a process over and over, so like registry where AppData is suspicious, check for suspicious file paths like Appdata, ProgramData, public,Temp etc.
* Time : \sc minute /mo minutes -> high frequency.

2. Most scheduled tasks hide behind legitimate looking or named like Updater, WindowsHealth etc , so focus more on behaviour based.

One bonus example:

` source="scheduled_tasks_synthetic_logs.txt" host="winsc" sourcetype="scheduled_tasks_updated" CommandLine = "*/tr powershell -enc*" 
| stats  dc(CommandLine) as command_count values(CommandLine) as commands by User Uhost
| eventstats avg(command_count) as average_count stdev(command_count) as sdev_command 
| eval anamoly=if(command_count> average_count+sdev_command*2,1,0)
| where anamoly=1 `

### *Prevention*

Initial Access
      ->
Credential Dump
      ->
Privilege escalation
      ->
sctasks persistence
      ->
payload executed every reboot


* Monitor Task Creation.
* limit scheduled tasks to svc accounts or admins.
* Do not give SYSTEM privileges unnecessarily.
 

