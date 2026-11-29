# TryHackMe - The Finance Trail

Challenge Link: https://tryhackme.com/room/thefinancetrail

## 1 Case Briefing

Your case briefing is waiting in the TSS Operations Hub. Head to the Active Case tab for everything you need before you begin. The other tabs are there if you want to explore the company, the team, or previous cases.

![1.1 Case Briefing](screenshots/screenshot-1.png)

*1.1 Case Briefing*

## 2. Mission Parameters

01) Establish how the suspicious acquisition-review activity began.
02) Identify the affected account, workstation and internal address without relying on a single indicator.
03) Determine whether the lure led to download and execution activity.
04) Assess whether persistence, command-and-control or staging activity is present.
05) Define the response scope supported by the available evidence.

## 3. The Investigation

A VPN connection and the AttackBox are not required for this room.

- Investigation Tool: Splunk Search and Reporting
- Lab Access: Generated web connection in the machine panel
- Time Range: All time
Use the questions below to guide your investigation and define the response scope supported by the evidence.

The case starts with the legal-review themed email that Vantara's Security Operations Centre (SOC) escalated. That email led a finance employee to download a ZIP, run the program inside it, and end up with an unfamiliar sync client calling out from the workstation. The questions below follow that chain from delivery to staging.

## 4. Splunk

Index is not clear, so going through all the available indexes.

```
index="*"
```

![4.1 Available Indexes](screenshots/screenshot-2.png)

*4.1 Available Indexes*

## 5. Questions

## 5.1.The finance employee's workstation ran a program from inside a downloaded ZIP. Find the delivered email whose sender domain also hosted that ZIP. What is its Message-ID, without angle brackets?

Since the case starts with the legal-review themed email that Vantara's SOC escalated. Going through the mailstore  index. But first in order to find the user who run the program from the workstation, analyzing the sysmon event with EventCode=1 i.e process.

Finding user via sysmon event:

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| dedup User
| table User
```

![5.1.1 User Enumeration](screenshots/screenshot-3.png)

*5.1.1 User Enumeration*

Here, user VAN-FIN-WS-014\maya.chen stands out. So, using that user in mailstore index.

```
index="*" source=mailstore mail_to="maya.chen@vantara.local" NOT message_id="*@vantara.local"
| dedup mail_subject
| table  mail_subject sender_address message_id recipient_address
```

![5.1.2 Filtering message_id related to user maya.chen](screenshots/screenshot-4.png)

*5.1.2 Filtering message_id related to user maya.chen*

Immediately, the sender_address amelia.hart@lawson-rowe-review.com deviates from the baseline cause the domain is bit out of pattern. The message_id is the answer to the first question.

## 5.2. After the lure email arrived, which parent executable launched the browser process that opened the external review site? Give the .exe filename.

Here, from the sysmon event with EventCod=1, filter out the parent executable which launched the browser process that opened the external review site.

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 User="VAN-FIN-WS-014\\maya.chen" CommandLine="*lawson-rowe-review.com*"
| table ParentUser ParentImage CommandLine ProcessId
```

![5.2.1 Filtering Parent Executable](screenshots/screenshot-5.png)

*5.2.1 Filtering Parent Executable*

## 5.3. On the affected workstation, what SHA-256 did Sysmon's file-stream hash event record when Chrome saved the ZIP that contained the executed loader?

For this, analyzing the sysmon EventCode=15, FileCreateStreamHash which records alternate data stream creation and file hashes.

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15
| table TargetFilename Hash
```

![5.3.1 File stream hash](screenshots/screenshot-6.png)

*5.3.1 File stream hash*

## 5.4 What SHA-256 do the extracted loader and installed sync client share in their process-creation events?

This question is asking to identify the SHA-256 hash that appears in the process-creation events of two files:
a) Extracted Loader - A file extracted onto a workstation that is responsible for loading or launching malicious software.
b) Installed Sync Client -  A synchronization application installed on the workstation

In this case, the extracted loader is Temp1_Disclosure_Schedule_Update.zip\ledgerdrop.exe extracted from zip file and installed the sync client share VantaraSync.exe.

i.e

Correlating with the FileStreamHash

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=15 
| table ProcessId Hash TargetFilename
```

![5.4.2 SHA-256 Hash](screenshots/screenshot-7.png)

*5.4.2 SHA-256 Hash*

## 5.5 Which scheduled task belongs to the loader's process lineage, not routine document syncing? Omit the leading backslash.

Filtering the schedule task.

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 schtasks.exe 
| dedup CommandLine
| table ParentImage ParentCommandLine CommandLine ParentUser
```

## 5.6 The sync client did not call out the moment it started. How many seconds passed between its Sysmon process-creation UtcTime and its first command-and-control (C2) callback in the Nginx web log, rounded to the nearest second?

![5.6.1 Schedule task belongs to the loader's process lineage](screenshots/screenshot-8.png)

*5.6.1 Schedule task belongs to the loader's process lineage*

For this, from the sysmon process event, filter out the execution time of the scheduled task by

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 schtasks.exe 
| sort  _time | table _time CommandLine ParentImage
```

![5.6.2 Sysmon process event time](screenshots/screenshot-9.png)

*5.6.2 Sysmon process event time*

After that, from source nginx, filter out the time when the first callback hit the Nginx web log as:

```
index="*" source="nginx-access" method=GET user_agent="VantaraSync/4.1"
| where _time >= strptime("2026-10-09 02:00:00", "%Y-%m-%d %H:%M:%S")
    AND _time <= strptime("2026-10-09 03:00:00", "%Y-%m-%d %H:%M:%S")
| sort _time
| table _time user_agent uri client_ip destination_ip
```

![5.6.3 First callback hit the nginx server.](screenshots/screenshot-10.png)

*5.6.3 First callback hit the nginx server.*

```
The first hit in the nginx server is 2026-10-09 02:34:13 so that means this trigger by the process that executed through schedule task at 2026-10-09 02:33:25.643

The time from: 2026-10-09 02:34:13 - 2026-10-09 02:33:25.643 = **.** second is the answer.
```

## 5.7. For the loader-installed sync client's first successful callback from the affected workstation, which local TCP source port appears in both Suricata HTTP and the Windows Filtering Platform (WFP) allowed-connection event?

The time when the first successful callback hits from the workstation has already been known i.e 2026-10-09 02:34:13 along with the IP address of the affected workstation i.e 10.81.70.254 and destination ip is 203.0.113.45, which can be seen in from image 6.2. So, filtering the events using these parameters in the source type suricata.

```
index= * sourcetype="finance:network:suricata:json" src_ip=10.81.70.254 dest_ip=203.0.113.45 earliest="10/09/2026:02:33:00" latest="10/09/2026:02:45:00"
| table _time event_type src_ip src_port dest_ip dest_port
```

![5.7.1 TCP source port](screenshots/screenshot-11.png)

*5.7.1 TCP source port*

Hence the TCP source port that appears can be filtered out like this.

## 5.8. The main C2 server returned HTTP 503, and after that the sync client used a backup domain. In Suricata, the Domain Name System (DNS) answer of type A for the backup domain was recorded before that 503. How many milliseconds before the 503 was it recorded, to three decimal places?

For this, first filter out the HTTP status with 503 from suricata events like:

```
index= * "503" sourcetype="finance:network:suricata:json"
| table timestamp src_ip dest_ip http.status
```

![5.8.1 HTTP 503 response](screenshots/screenshot-12.png)

*5.8.1 HTTP 503 response*

Here, 10.81.70.254 is making HTTP request, the destination 203.0.113.45 receive the request but it received 503 server error, and this happened in 2026-10-09T02:53:21.531963+0000.
After that the sync client used a backup domain. In suricata, the DNS of type A for the backup domain was recorded before that 503. So, finding that:

```
index=* sourcetype="finance:network:suricata:json" "api-lawsoncdn.net"
| sort 0 timestamp
| table timestamp src_ip dest_ip event_type
        dns.queries{}.rrname dns.queries{}.rrtype
        http.status
```

![5.8.2 DNS of type A for the backup domain](screenshots/screenshot-13.png)

*5.8.2 DNS of type A for the backup domain*

So, 2026-10-09T02:53:21.531963+0000 -2026-10-09T02:53:21.523656+0000, will be our answer. 
Because the answer i.e resonse is recorded at 2026-10-09T02:53:21.523656+0000

## 5.9. Find the PowerShell process that created the archive later written to the share. In that workstation's captured Sysmon process-creation history, which executable last used its process ID before PowerShell started? Give the .exe filename.

This question is asking that the powershell process created the archive file first, later that file has written to the share. This process has a process id, and the same process id has been used by executable before the powershell stared.

So, first filter the powershell process that archive the file.

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" "powershell.exe" EventCode=1
| sort 0 _time
| table _time ProcessId ParentProcessId CommandLine ParentCommandLine
```

![5.9.1 Powershell that archive the file](screenshots/screenshot-14.png)

*5.9.1 Powershell that archive the file*

Then, filtering with the ProcessId of that powershell, the name of executable can be achieved.

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" ProcessId=692 EventCode=1
| sort 0 _time
| table _time ProcessId ParentProcessId CommandLine ParentCommandLine
```

![5.9.2 Name of the executable with the process id same as powershell which archive the file](screenshots/screenshot-15.png)

*5.9.2 Name of the executable with the process id same as powershell which archive the file*

## 5.10 The attacker staged an archive on the workstation and then moved it to the file server. How many whole seconds passed between the archive’s Sysmon file-creation UtcTime and its successful SMB2 WRITE in Suricata?

For this filtering the time of the file creation event of the archive file from sysmon file create event as:

```
index="*" source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 "*.zip"
| table _time ProcessId TargetFilename
```

![5.10.1 Time of the file creation event](screenshots/screenshot-16.png)

*5.10.1 Time of the file creation event*

After that, from the suricata event, filter the successful smb2 write event as:

```
index="*" sourcetype="finance:network:suricata:json" event_type="smb" src_ip="10.81.70.254" "*.zip"
| sort 0 timestmap
| table timestamp src_ip dest_port event_type smb.share smb.status smb.command smb.filename
```

![5.10.2 Successful file write share event timestamp](screenshots/screenshot-17.png)

*5.10.2 Successful file write share event timestamp*

So, the difference of time 2026-10-09 02:53:29.690 and 2026-10-09T02:53:40.986626+0000 = ** sec will be our answer

## 6. Conclusion

In conclusion, the employee first downloaded the malicious file from the email, and then execute the file, the execution activity flow has been figured out. The IOCs like malicious executable, IP addresses, domain name has been found out with the help of the splunk.
