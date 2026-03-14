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
