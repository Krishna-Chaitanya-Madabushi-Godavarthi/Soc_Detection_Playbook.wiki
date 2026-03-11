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

Example:  powershell.exe -nop -w hidden -enc SQBmACgATgBlAHcALQBPAGIAagBl


