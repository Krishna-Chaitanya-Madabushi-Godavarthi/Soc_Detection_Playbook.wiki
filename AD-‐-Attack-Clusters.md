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

# **Technique 1:**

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

**Example 2: **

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

 


