# *Token Manipulation / Token Impersonation -SeImpersonatePrivilege Abuse (PrintSpoofer-style attacks)*

Windows services often run with extended/elevated privileges, like `SeImpersonatePrivilege/SeAssignPrimaryTokenPrivilege`. These allow a process to impersonate another security token.

Low privilege process
      ->
Tricks SYSTEM service into authenticating
     ->
Captures SYSTEM token
      ->
Spawns SYSTEM shell

## *Attack Mechanism*

1. Attacker gains foothold as service account - (IIS, MSSQL, etc)
2. Service account has SeImpersonatePrivilege
3. Attacker launches PrintSpoofer.exe
4. PrintSpoofer tricks Windows Print Spooler to authenticate to a named pipe
5. The attacker captures the SYSTEM token
6. Token is duplicated
7. cmd.exe launched as NT AUTHORITY\SYSTEM

## *Vulnerbility*

It is mostly a privilege misuse than a vulnerability. The service account impersonate users to perform tasks and process, but rarely spawn interactive shells. 

So, Any service creating an interactive shell is suspicious and should be monitored.

## *Suspicious behaviour or Attack Flow*

Low privilege process/service accounts spawns a command shell and gets NT Authorithy/SYSTEM access.

Most attacks doesnt involve the use of filename - printspoofer.exe - they use a legitimate name like update.exe, svhost.exe in suspicious paths like Temp, Public, Appdata etc and execute it through cmd.exe which create a pipe to authenticate as SYTEM spawning cmd.exe Shells.

SQL.exe, w3wp.exe -> cmd.exe -> SYSTEM/ NT.

## *Logs to check*

Sysmon Event 1   Process Creation
Sysmon Event 10  Process Access (token manipulation)
Sysmon Event 11  File creation (tools dropped)
Sysmon Event 17/18 Named pipe creation

4624  Logon
4672  Special privileges assigned
4688  Process creation

## *Attack Chain*

### *Initial Foothold*

2026-03-10T10:12:01 host=WEB01 EventCode=1  
User=IIS APPPOOL\DefaultAppPool  
ParentImage=C:\Windows\System32\inetsrv\w3wp.exe  
Image=C:\Windows\System32\cmd.exe  
CommandLine="cmd.exe /c whoami"  
ProcessGuid={C1}  

2026-03-10T10:12:02 host=WEB01 EventCode=1  
User=IIS APPPOOL\DefaultAppPool   
ParentImage=C:\Windows\System32\cmd.exe  
Image=C:\Windows\System32\whoami.exe  
CommandLine="whoami"  
ProcessGuid={C2}  

` First red flag:

web server spawning cmd `

### *Tool Dropped*

2026-03-10T10:12:12 host=WEB01 EventCode=11  
User=IIS APPPOOL\DefaultAppPool  
TargetFilename=C:\Windows\Temp\updater.exe  
Image=C:\Windows\System32\cmd.exe  

Detection lesson:

Attack tools are almost always renamed. Files are dropped in Sus paths.

### *Tool Execution*

2026-03-10T10:12:15 host=WEB01 EventCode=1  
User=IIS APPPOOL\DefaultAppPool  
ParentImage=C:\Windows\System32\cmd.exe  
Image=C:\Windows\Temp\updater.exe  
CommandLine="updater.exe -i -c cmd"  
ProcessGuid={C3}


A parent process(svc account use) using cmd to run a executable in sus path.


### *Named Pipe and Privilege Escalation*

2026-03-10T10:12:16 host=WEB01 EventCode=17  
User=IIS APPPOOL\DefaultAppPool  
ProcessGuid={C3}  
PipeName=\\.\pipe\spoolss  
ProcessImage=C:\Windows\Temp\updater.exe  

2026-03-10T10:12:17 host=WEB01 EventCode=1  
User=NT AUTHORITY\SYSTEM  
ParentImage=C:\Windows\Temp\updater.exe  
Image=C:\Windows\System32\cmd.exe  
CommandLine="cmd.exe"  
ProcessGuid={C4}  

 The script triggers a pipe creation to impersonate spoolss and used to create a cmd.exe with user NT/SYSTEM. The user shifts from IIS -> SYSTEM.


## *Activity*

2026-03-10T10:12:18 host=WEB01 EventCode=1  
User=NT AUTHORITY\SYSTEM  
ParentImage=C:\Windows\System32\cmd.exe  
Image=C:\Windows\System32\whoami.exe  
CommandLine="whoami"  
ProcessGuid={C5}  

2026-03-10T10:12:19 host=WEB01 EventCode=1  
User=NT AUTHORITY\SYSTEM  
ParentImage=C:\Windows\System32\cmd.exe  
Image=C:\Windows\System32\net.exe  
CommandLine="net localgroup administrators"  
ProcessGuid={C6}  


Classic attacker behavior:

* whoami
* net
* system reconnaissance


w3wp.exe  (IIS service)
      ->
cmd.exe
      ->
PrintSpoofer (updater.exe)
      ->
cmd.exe  (SYSTEM)
      ->
whoami


`Instead of asking:

"Is PrintSpoofer running?"

Ask:

"Did a service account suddenly create a SYSTEM process?"`


## *Detection*

1. Low privilege User -> High privilege user.
2. Services using cmd.exe.
3. Files being dropped in sus paths by cmd, powershell or wmic.
4. Check by parent Guid and host for lineage across hoops.
5. Temporal -> multiple spawning over short time frame.
6. process execution
+
named pipe
+
privilege change

index=sysmon (EventCode=1 OR EventCode=17) 
| eval pipe=if(EventCode=17,PipeName,null()) 
| eval proc=if(EventCode=1,Image,null()) 
| stats values(pipe) as pipes 
values(proc) as processes 
values(User) as users 
by host ProcessGuid 
| where mvcount(pipes)>0 AND mvfind(users,"SYSTEM")>=0 

7. A single SPL search that correlates multiple behaviors in one pipeline. 

index=sysmon (EventCode=1 OR EventCode=11 OR EventCode=17)  
| eval stage=  
    case(  
        EventCode=1 AND match(ParentImage,"w3wp.exe") AND match(Image,"cmd.exe"),"web_shell_spawn",  
        EventCode=11 AND match(TargetFilename,"Temp|AppData"),"temp_file_drop",  
        EventCode=1 AND match(Image,"Temp|AppData"),"temp_execution",  
        EventCode=17,"named_pipe",  
        EventCode=1 AND User="NT AUTHORITY\\SYSTEM" AND ParentUser!="NT AUTHORITY\\SYSTEM","privilege_escalation"  
    )  
| stats values(stage) as stages  
values(Image) as processes  
values(TargetFilename) as files  
values(PipeName) as pipes  
by host ProcessGuid  
| where mvcount(stages) >= 3  

8. Senior detection engineers also deploy separate smaller detections, each covering one stage. Each alert has low-medium severity, but when they happen on the same host within minutes, they escalate.


# *Process Token Theft*

Unlike `printspoofer` which tricks another service to give elevated privileges (Tokens) to a user, this attack focuses purely on stealing a token from another process. 

Instead of:

`Trick SYSTEM -> get Token`

We now have:

`Open privileged process  (Often with SYSTEM or Admin)-> steal token -> spawn new process -> Runs as Admin or System`
