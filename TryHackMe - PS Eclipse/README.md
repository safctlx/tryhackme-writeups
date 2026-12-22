# TryHackMe -PS Eclipse

## 1. Scenario

![Fig1: Scenario](screenshots/screenshot-1.png)

*Fig1: Scenario*

## 2. A suspicious binary was downloaded to the endpoint. What was the name of the binary?

```
index=* source="WinEventLog:Microsoft-Windows-Sysmon/Operational" User="DESKTOP-TBV8NEF\\keegan" EventCode=11
| dedup TargetFilename
| table UtcTime ProcessId Image TargetFilename
```

![Fig 2.1: A suspicious binary downloaded to endpoint.](screenshots/screenshot-2.png)

*Fig 2.1: A suspicious binary downloaded to endpoint.*

## 3. What is the address the binary was downloaded from? Add http:// to your answer & defang the URL.

The name of the binary is known, now the next step is to find the address from which the binary has been downloaded. 

First, start with the process creation events, and check for any suspicious process.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| table UtcTime ProcessId Image CommandLine ParentImage ParentCommandLine
```

When  the above SPL was inserted, the output displayed some of the suspicious process related with powershell, a trained eye can quickly see that.

![Fig 3.1: Suspicious Powershell Process](screenshots/screenshot-3.png)

*Fig 3.1: Suspicious Powershell Process*

Modify SPL and see what that really is:

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| eval CommandLineLength = len(CommandLine)
| where CommandLineLength > 500
| table UtcTime ProcessId Image CommandLine ParentImage ParentCommandLine
| sort UtcTime
```

![Fig 3.2: Base64 encoded Powershell Script](screenshots/screenshot-4.png)

*Fig 3.2: Base64 encoded Powershell Script*

Seems like powershell script which was encoded in Base64 create three process in three different time interval, it is kind a suspicious. Decode the encoded text and find out what is the text.

![Fig 3.3: Decode Base64 text](screenshots/screenshot-5.png)

*Fig 3.3: Decode Base64 text*

```
echo "UwBlAH................" | base64 --decode
```

The URL is there with wget. That is what we are interested in. We can also verify the same thing from sysmon  EventId 3 and EventId 22 which is DNS.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3 
| where ProcessId In (10224, 4892, 9412)
| table UtcTime ProcessId Image 
| sort UtcTime
```

![Fig 3.4: Correlating With Network Connection](screenshots/screenshot-6.png)

*Fig 3.4: Correlating With Network Connection*

Correlating with DNS, the addressed can be fetched easily with the ProcessId

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22 
| where ProcessId In (10224, 4892, 9412)
| table UtcTime User QueryName Image Message
| sort UtcTime
```

![Fig 3.4: Correlating with DNS events.](screenshots/screenshot-7.png)

*Fig 3.4: Correlating with DNS events.*

After correlating the process events, network and DNS events, the address from where the binary was downloaded easily fetched.

## 4. What Windows executable was used to download the suspicious binary? Enter full path.

With the help of the same SPL, windows executable that was used to download the suspicious binary can be found.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22 
| where ProcessId In (10224, 4892, 9412)
| table UtcTime User QueryName Image Message
| sort UtcTime
```

![Fig 4.1: Name of the windows executable](screenshots/screenshot-8.png)

*Fig 4.1: Name of the windows executable*

## 5. What command was executed to configure the suspicious binary to run with elevated privileges?

For this, the timestamp when the suspicious binary got downloaded in the system is there. Looking at the events that happened after that could lead to the command that got executed to configure the suspicious binary to run with the elevated provileges.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1  earliest="05/16/2022:13:29:00" latest="05/16/2022:18:00:00"
| table UtcTime ProcessId Image CommandLine ParentImage ParentCommandLine
| sort UtcTime
```

![Fig 5.1: Command executed to configure the suspicious binary to run with elevated privileges](screenshots/screenshot-9.png)

*Fig 5.1: Command executed to configure the suspicious binary to run with elevated privileges*

## 6. What permissions will the suspicious binary run as? What was the command to run the binary with elevated privileges? (Format: User + ; + CommandLine)

The same SPL will generate the answer for this question.

![Fig 6.1: User and Commandline](screenshots/screenshot-10.png)

*Fig 6.1: User and Commandline*

## 7. The suspicious binary connected to a remote server. What address did it connect to? Add http:// to your answer & defang the URL.

The suspicious binary got connected to a remote server, so that means there is a network connection, searching with the Event Id 22 will show the DNS query.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22 "OUTSTANDING_GUTTER"
| table Image User QueryName
```

![Fig 7.1: Network connection made by suspicious binary](screenshots/screenshot-11.png)

*Fig 7.1: Network connection made by suspicious binary*

## 8. A PowerShell script was downloaded to the same location as the suspicious binary. What was the name of the file?

The event id 11 can help us to find the file that got downloaded. The time stamp interval is also added.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 "*.ps1" earliest="05/16/2022:13:29:00" latest="05/16/2022:18:00:00"
| table _time User Image TargetFilename
| sort _time
```

![Fig 8.1: Downloaded Powershell Script](screenshots/screenshot-12.png)

*Fig 8.1: Downloaded Powershell Script*

## 9. The malicious script was flagged as malicious. What do you think was the actual name of the malicious script?

The name of the script has been found, so ingesting the name of the script in the search box can give the file hashes, and OSIN analysis can be done for that hash.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" script.ps1
| table EventCode TargetFilename Hashes
```

![Fig 9.1: Hash of the script.](screenshots/screenshot-13.png)

*Fig 9.1: Hash of the script.*

Searching in the Virustotal

![Fig 9.2: Virustotal Output](screenshots/screenshot-14.png)

*Fig 9.2: Virustotal Output*

## 10. A ransomware note was saved to disk, which can serve as an IOC. What is the full path to which the ransom note was saved?

So the ransomware note has been saved on the disk, which can also be seen in the File Create Event. So, modifying our SPL.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 "*.txt" OR ".pdf" earliest="05/16/2022:13:29:00"
| table _time User Image TargetFilename
| sort _time
```

![Fig 10.1: Ransomware note image](screenshots/screenshot-15.png)

*Fig 10.1: Ransomware note image*

## 11. The script saved an image file to disk to replace the user's desktop wallpaper, which can also serve as an IOC. What is the full path of the image?

The image file has been saved by the script. Modifying our SPL with the image file extension.

```
index=* sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=11 "*.jpg" OR ".png" earliest="05/16/2022:13:29:00"
| table _time User Image TargetFilename
| sort _time
```

![Fig 11.1: Image saved by script](screenshots/screenshot-16.png)

*Fig 11.1: Image saved by script*

## 12. Conclusion

In conclusion, what happened here was first the suspicious binary got downloaded, it was run by the scheduled task with system privilege and the binary downloaded the ransomware note and potentially the image that became the wallpaper of Keegan's device. With the help of splunk everything can be found out quickly and easily.
