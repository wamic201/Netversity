# Netversity

**A Windows desktop workspace for network management, device discovery, security scans, firewall control, a local security audit, diagnostics, and LAN file sharing.**

Netversity 7.5 brings seven networking and endpoint-security workflows into one Python/Tkinter window. A dark theme, a persistent sidebar, and a live connection summary let you manage connections, discover devices, inspect services, review Windows Firewall rules, audit this PC's security configuration, monitor performance, and share files without switching tools.

The application is also a hands-on demonstration of networking and security concepts. It uses Windows tooling (the native WLAN API, `netsh`, PowerShell and its NetSecurity module, the IP Helper API, ARP, and ping) together with the external Nmap scanner.

## Table of Contents

- [What's New in Version 7.5](#whats-new-in-version-75)
- [Features](#features)
  - [1. Networks](#1-networks)
  - [2. Devices](#2-devices)
  - [3. Security Scans](#3-security-scans)
  - [4. Firewall](#4-firewall)
  - [5. Security Audit](#5-security-audit)
  - [6. Diagnostics](#6-diagnostics)
  - [7. File Sharing](#7-file-sharing)
- [Security Risk Rating Methodology](#security-risk-rating-methodology)
- [Technologies and Libraries Used](#technologies-and-libraries-used)
- [Architecture and Methodology Notes](#architecture-and-methodology-notes)
- [Repository Structure](#repository-structure)
- [Runtime Data and Exports](#runtime-data-and-exports)
- [Requirements](#requirements)
- [Installation: Running a Prebuilt Executable](#installation-running-a-prebuilt-executable)
- [Installation: Running from Source](#installation-running-from-source)
- [Building a Windows Executable](#building-a-windows-executable)
- [Known Limitations and Troubleshooting](#known-limitations-and-troubleshooting)
- [Disclaimer](#disclaimer)

## What's New in Version 7.5

Version 7.5 builds on the redesigned 6.0 interface with two new pages and a rebuilt discovery engine.

- **Firewall page (new):** view Windows Firewall profiles and rules, switch profiles and rules on or off, delete locally created rules, and add new Allow/Block rules. Every change is re-read from Windows and verified before the interface reports success.
- **Security Audit page (new):** read-only checks of Defender, firewall profiles, UAC, accounts, SMBv1, Remote Desktop, missing security updates, update settings, security services, and startup-program signatures, with an evidence-based score and JSON export.
- **Rebuilt device discovery:** active ARP resolution, ICMP, and TCP probing on a fixed 32-worker pool. Each device shows its evidence, presence, and last-seen time, and stale ARP-cache entries are labelled *Unconfirmed* rather than treated as live hosts.
- **Seven sidebar pages:** Networks, Devices, Security scans, Firewall, Security Audit, Diagnostics, and File sharing.
- **Restart as administrator:** the Firewall and Security Audit pages can relaunch Netversity elevated through a standard Windows UAC prompt.
- **Safer shutdown:** closing the window while a firewall change is still being applied asks for confirmation first.

## Features

### 1. Networks

Manage wireless connections and wired adapters from a sortable list with a selected-network details panel.

- **Wi-Fi discovery:** uses Windows' native WLAN API (`wlanapi.dll`), with a `netsh wlan` fallback.
- **Wired adapters:** lists wired interfaces, including virtual adapters exposed by the underlying Windows commands.
- **Contextual actions:** connect or disconnect Wi-Fi, enable or disable wired adapters, and copy connection details.
- **Saved and new profiles:** connect using an existing Windows Wi-Fi profile, or create a supported open or WPA2-Personal profile when joining a new network. Connections are confirmed by re-reading the Wi-Fi state.
- **Connect strongest saved:** picks the strongest saved network among the currently displayed results. Refresh first to update the candidates.
- **Adapter settings:** inspect the adapter and MAC address, switch to DHCP, or apply a manual IPv4 address, subnet mask, gateway, and DNS configuration. All fields are validated, and changes require Administrator access.
- **Auto-refresh:** optional refresh every 15 seconds, with overlapping refresh jobs prevented.
- **Stable selection:** a refresh preserves the selected network when it is still available.

### 2. Devices

Discover responding IPv4 hosts and review them in an embedded device list or network map.

- **Automatic subnet suggestion:** derives the local subnet from the default-route interface's IPv4 address and mask; the target CIDR can be edited.
- **Bounded discovery:** accepts subnets containing at most **4,096 addresses**.
- **Multi-method probing:** a fixed pool of 32 workers checks each address using, in order:
  1. **ARP resolution** through the Windows IP Helper API (local subnet only),
  2. **ICMP echo** (ping),
  3. **TCP connection attempts** to ports 443, 80, 445, and 22, where an open *or refused* connection both prove a host is present,
  4. a **retry** with a longer echo window for hosts that did not answer.
- **Honest evidence:** every row records how the device was detected. An address seen only in the ARP cache is shown as **Unconfirmed ARP**, not as a live host.
- **Device information:** MAC address, reverse-DNS name (resolved in the background after the sweep so hosts appear quickly), a small internal MAC-vendor table, and a TTL-based OS-family estimate.
- **Live progress:** the status line shows how many addresses have been checked and which probe methods are active.
- **Repeated discovery:** waits 30 seconds between completed sweeps, or refresh on demand.
- **List and map views:** the map places the gateway at the center with responding hosts around it. Graph rendering is limited to 100 nodes; larger discoveries remain in the list.
- **Per-subnet baseline:** save the currently *responding* devices as an IP-to-MAC reference for that subnet. Saving again replaces the baseline after confirmation.
- **Change history:** newly observed addresses and changed IP-to-MAC mappings are appended to `security_alerts.log`, viewable from the application.
- **Follow-up actions:** copy device details, or send a selected address to the Ping or Security scans page. These actions fill in the target without starting a test.

| Review state | Meaning |
|---|---|
| Unreviewed | No saved baseline is available for comparison. |
| Known | The responding address and MAC match the saved baseline. |
| Newly observed | The responding address is absent from the baseline. |
| Address changed | The observed MAC differs from the baseline for that IP. |
| Unconfirmed | Only a cached ARP entry exists; no live response was obtained. |
| Missing | A baselined or previously seen address did not respond in the current sweep. |

| Presence | Meaning |
|---|---|
| Responding | A live reply was obtained (this PC, ARP reply, ICMP, or TCP). |
| Unconfirmed ARP | Present only in the ARP cache. |
| Not responding | Previously seen, but absent from the completed sweep. |
| Pending | Previously seen; the current sweep has not finished. |

These states describe observations, not conclusions. DHCP reassignment, MAC randomization, sleeping devices, and hosts that block ICMP and the probed TCP ports can all explain changes or gaps. "Missing" is not proof a device is offline, and an address change does not by itself establish spoofing or intrusion. ARP resolution only works for targets inside the selected adapter's own subnet; for other ranges Netversity falls back to ICMP and TCP. The map illustrates discovered hosts around a gateway; it does not discover physical switch links.

### 3. Security Scans

A graphical front end for [Nmap](https://nmap.org/), with structured results and live output.

#### Scan Presets

| Preset | Arguments |
|---|---|
| Fast Scan | `-T4 --max-retries 1 --min-rate 1000 -F` |
| Service Version Detection | `-sV` |
| OS Detection | `-O` |
| Aggressive | `-A` |
| Full TCP | `-p-` |
| Custom | Supply your own flags. |

- **Flexible targets:** enter an IP address, hostname, CIDR subnet, or multiple whitespace-separated targets.
- **Extra flags:** extend a single scan with additional Nmap options. Netversity manages XML output itself, so `-oX`, `-oA`, and `--resume` are reserved.
- **Built-in reference:** the Flags reference covers scan techniques, timing, service/OS detection, and Nmap Scripting Engine categories such as `vuln`, `safe`, `intrusive`, `discovery`, `auth`, and `brute`.
- **Live raw output:** follow the scan while it runs and stop it from the interface.
- **Structured results:** inspect host, port/protocol, exact Nmap state, service, and review priority. Selecting a result shows version information and script evidence.
- **Run details:** per-method host status and host/port counts, separate from the service table.
- **Export TXT** saves the retained raw output; **Export CSV** saves structured results (Host, Port, State, Service, Review priority, Version, Evidence).

#### Compare Methods

Choose **Compare methods** and select one or more techniques:

| Method | Arguments | Purpose |
|---|---|---|
| SYN | `-sS -T4` | TCP SYN scanning |
| UDP | `-sU -T4` | UDP service discovery |
| ARP discovery | `-sn -PR` | Local-network host discovery |

Selected methods run sequentially against the same targets. Comparison mode requires Administrator access and uses these fixed arguments; the single-scan preset and extra flags do not apply. ARP discovery is a host-discovery method and does not produce a port inventory.

### 4. Firewall

Review and manage **Windows Defender Firewall** from inside Netversity.

- **Profile switches:** Domain, Private, and Public profile cards show each profile's effective on/off state and let you turn a profile on or off after a confirmation prompt.
- **Rule list:** name, direction, action (Allow/Block), application, remote IP, ports (`L:` local, `R:` remote) and protocol, and an enabled switch. Rules are paginated (30 per page) and filterable by free-text search (names, applications, IP addresses, ports), direction, and action.
- **Rule details:** select a rule name to see every reported property, including its policy source.
- **Enable or disable a rule:** per-rule switches apply independently and are queued so several can be toggled without waiting.
- **Delete a rule:** removes a locally stored rule after confirmation.
- **Add a rule:** create an Allow or Block rule for Inbound, Outbound, or both directions. Optionally restrict it by application (`.exe`), remote IP addresses or CIDR subnets, protocol (TCP/UDP), local and remote ports or ranges, and profiles. Input is validated before anything is sent to Windows, and rules require at least one limiting condition (a rule that would block or allow everything is refused). Rules created by Netversity are named `Netversity-<id>-<direction>` and grouped under **Netversity**.
- **Verified changes:** after each change, Netversity re-reads the rule or profile from Windows and confirms the saved scope (action, direction, profiles, addresses, program, protocol, ports) matches what was requested. If verification fails for a newly created rule, the partially created rule is removed automatically.
- **Change protection:** a rule's fingerprint is checked before a toggle or delete, so a rule modified elsewhere since it was displayed is not changed blindly. Items whose result could not be verified are locked until you Refresh.
- **Policy awareness:** rules controlled by Group Policy, MDM, or another non-local source are shown as **Read-only** and cannot be changed here. The status line notes when a profile disallows local rules.
- **Read-only fallback:** if the primary NetSecurity query fails, Netversity falls back to a read-only view through the Windows Firewall COM interface and says so.
- **Administrator access:** viewing may work without elevation; every change requires it. **Restart as administrator** relaunches Netversity through a UAC prompt.

> Allow rules do not override conflicting Block rules, and an *enabled* rule is a setting, not proof that traffic is permitted: profiles, policy, and other rules also apply. Turning a rule off does not reverse its action.

### 5. Security Audit

A read-only inspection of this PC's security configuration. Nothing is changed by an audit; each finding links to the relevant Windows settings page instead.

| Area | Check | Scored weight |
|---|---|---|
| Protection | Defender real-time protection | 3 |
| Protection | Defender definition age (warns after 7 days) | 1 |
| Firewall | Domain, Private, and Public profiles (3 checks) | 3 each |
| Windows settings | User Account Control | 3 |
| Accounts | Built-in Guest account | 1 |
| Accounts | Administrator group membership (informational) | not scored |
| Network | SMBv1 client/server components | 3 |
| Network | Remote Desktop and Network Level Authentication | 1 |
| Updates | Missing security updates | 3 |
| Updates | Automatic update settings and pauses | 1 |
| Services | Security-service configuration (informational) | not scored |
| Startup | Startup-program signatures | 1 |

How it behaves:

- **Evidence-based:** each finding is *Good*, *Warning*, *Critical*, *Info*, *Not applicable*, or *Unknown*, with the collected evidence one click away under **Details**.
- **Defender awareness:** if Defender is in passive or EDR-block mode because another antivirus is primary, Defender checks are marked *Not applicable* rather than failed.
- **Update detection:** the missing-updates check queries the configured Windows Update or WSUS source and **may contact it over the network**. No update is downloaded or installed.
- **Startup review:** inspects accessible `Win32_StartupCommand` entries and their Authenticode signatures without running anything. Launcher programs (for example PowerShell or `cmd`) are flagged as incompletely verified, because their payloads are not checked. A signature does not prove software is safe, and this is not a full persistence audit.
- **Score:** a weighted percentage of passed scored checks. The score is **withheld** (shown as "unscored") unless every scored check returned a complete, verifiable result, so an unavailable check can never inflate it.
- **Controls:** Run audit, Cancel (partial results are kept), per-check **Recheck**, **Review / settings** shortcuts to the matching Windows page, and **Export JSON** (a timestamped report including per-check evidence).
- **Firewall integration:** after you change firewall settings, the audit's firewall findings are re-checked automatically when you return to the page.
- **Administrator access:** most checks work without elevation, but some details (for example Windows feature states) are more complete when run as administrator; failures are reported as *Unknown*, never silently treated as passes.

A score is a snapshot of observed settings, not a guarantee of security or a substitute for a professional assessment.

### 6. Diagnostics

Diagnostics groups **Live monitor**, **Ping**, and **Logging** on one page.

#### Live Monitor

- **Gateway latency:** round-trip time to the active interface's default gateway.
- **Jitter:** standard deviation of the last 10 successful latency samples (needs at least two readings).
- **Packet loss:** calculated over the last 20 ping outcomes.
- **Download/upload throughput:** derived from adapter byte-counter changes via PowerShell's `Get-NetAdapterStatistics`.
- **Configurable interval:** 1–60 seconds (default 1). Command execution time can extend the effective interval.
- **Live charts:** up to 60 samples with auto-scaled axes. Unavailable measurements appear as gaps.
- **Connection changes:** interface and gateway are re-checked periodically, and history resets when the monitored connection changes.

Ping and byte-counter collection run in parallel. The monitor measures local gateway reachability and adapter traffic; it is not an Internet speed test.

#### Ping

- Continuous ping against an IP address or hostname, with Start, Stop, and Clear controls.
- Running sent/received counts, packet-loss percentage, and minimum/average/maximum round-trip time.
- A nominal one-second cycle; actual timing depends on replies and command duration.

#### Logging

- Start and stop a CSV logging session from the interface. Each session creates `network_log_YYYYMMDD_HHMMSS.csv`.
- Columns: `Timestamp`, `Interface`, `SSID`, `Signal (%)`, `Latency (ms)`.
- Samples roughly every two seconds; Windows queries add to the interval.
- Wi-Fi signal is a **percentage**, not RSSI in dBm. Wireless fields are empty on a wired connection.

### 7. File Sharing

Serve a selected local folder over HTTP for simple LAN downloads.

- **Explicit folder selection** and a **configurable port** (default `8000`, range 1–65535).
- **Server states:** Starting, Running, Stopping, Stopped, or Failed, with configuration controls locked while running.
- **Threaded server:** multiple clients can connect concurrently. The listener uses exclusive address binding on Windows to avoid silently sharing a port.
- **Copy address:** copies the URL built from the active IPv4 address and chosen port.
- **Request log:** incoming requests are shown in the application (bounded to recent lines, not saved to disk).
- **Background stop:** shuts down the server without blocking the interface.

The server listens on all local interfaces and provides plain HTTP with no authentication, no TLS, and no upload interface. Every accessible file in the chosen folder is potentially available to anyone who can reach the port. Use a dedicated sharing folder on a trusted network. Windows Firewall still controls remote reachability.

## Security Risk Rating Methodology

The **Review** column on the Security scans page gives a port-based exposure priority. It helps identify services worth investigating; it is not a vulnerability confirmation, CVE detector, or overall host-security score.

### Named Port Profiles

Ports whose exact Nmap state is `open` are classified from a built-in table:

| Port | Priority | Common service | Review rationale |
|---|---|---|---|
| 21 | HIGH | FTP | Credentials and file transfers may be unencrypted. |
| 23 | HIGH | Telnet | Unencrypted remote administration. |
| 137 | HIGH | NetBIOS Name Service | Legacy discovery and information exposure. |
| 138 | HIGH | NetBIOS Datagram Service | Legacy Windows discovery traffic. |
| 139 | HIGH | NetBIOS Session Service | SMB over NetBIOS is a sensitive service exposure. |
| 445 | HIGH | SMB | Restrict access; verify configuration and patching. |
| 3389 | HIGH | RDP | Review remote-access exposure, authentication, and patching. |
| 80 | MEDIUM | HTTP | Check whether sensitive data travels unencrypted. |
| 1433 | MEDIUM | MSSQL | Restrict database access to intended clients. |
| 3306 | MEDIUM | MySQL | Restrict database access to intended clients. |
| 1521 | MEDIUM | Oracle DB | Restrict database access to intended clients. |
| 5900 | MEDIUM | VNC | Review remote-desktop authentication and encryption. |
| 53 | LOW | DNS | Confirm the service is intended; check recursion policy. |
| 443 | LOW | HTTPS | Review the actual service and TLS configuration. |
| 123 | LOW | NTP | Verify intended access and configuration. |

The service names describe conventional port assignments. The priority comes from the port number, not from proof of the detected service's configuration or vulnerability. LOW does not mean safe, and HIGH does not mean compromised. An open port without a listed classification receives **INFO**.

### Result Processing

1. Nmap writes an application-managed temporary XML report while its console output streams into the interface.
2. Netversity parses host, port/protocol, state, service/version, and port-script evidence from the XML.
3. Only the exact state `open` receives a port-based priority. Other states, including `open|filtered`, receive **Unconfirmed**.
4. The interface shows structured rows, selected-result evidence, and separate run details. TXT and CSV exports preserve raw output and structured findings respectively.

Comparison scans use the same path. The application does not append an overall HIGH/MEDIUM/LOW host verdict to the raw report.

## Technologies and Libraries Used

| Component | Technology |
|---|---|
| Language | Python 3.10+ |
| Desktop interface | Tkinter / ttk |
| Security scanning | [Nmap](https://nmap.org/), installed separately |
| Graphs | [NetworkX](https://networkx.org/) and [Matplotlib](https://matplotlib.org/), via `FigureCanvasTkAgg` |
| Wi-Fi access | Native `wlanapi.dll` through `ctypes`, with `netsh` fallback |
| Device discovery | ARP resolution through `iphlpapi.dll` (`ResolveIpNetEntry2`), ICMP ping, TCP sockets |
| Firewall management | PowerShell `NetSecurity` cmdlets, with a read-only `HNetCfg.FwPolicy2` COM fallback |
| Security audit | PowerShell/CIM/registry queries, Windows Update Agent COM API, Authenticode signature checks |
| Windows networking | `netsh`, `ipconfig`, `arp`, `ping`, and PowerShell networking cmdlets |
| HTTP serving | Standard-library `http.server` / `socketserver` |
| Background work | `threading`, `ThreadPoolExecutor`, `queue.Queue` |
| Structured data | JSON baselines and audit exports, CSV exports/logs, Nmap XML parsing |
| Executable packaging | [PyInstaller](https://pyinstaller.org/) |

Install both NetworkX and Matplotlib to enable graphs. Without them, the device list and numerical monitoring remain available. Pillow and `netifaces` remain optional legacy imports that the interface does not require; Matplotlib may install Pillow as a dependency.

## Architecture and Methodology Notes

- **Background engines:** discovery, scanning, monitoring, ping, logging, serving, firewall operations, and audits run independently, so several tools can work at once.
- **UI coordination:** background threads never touch widgets directly. Results travel through queues and are applied on the Tkinter main thread.
- **Bounded concurrency:** discovery uses a fixed 32-worker pool (plus four name-lookup workers) and a subnet-size limit rather than a thread per address. Firewall switch changes run at most two PowerShell processes at a time.
- **No injected code:** firewall requests are sent to PowerShell as JSON on standard input, and the script is passed through a short bootstrap and an environment variable, so user-entered values are never evaluated as code. Rule input (names, addresses, ports, applications, profiles) is validated first.
- **Verify, don't assume:** firewall and audit operations re-read state from Windows and report *unknown* rather than guessing when evidence is incomplete.
- **Independent charts:** discovery and monitoring use separate Matplotlib figures.
- **Nmap process handling:** the scan engine starts Nmap directly with an argument list, manages temporary XML output, and terminates the active process on cancellation.
- **Input handling:** adapter settings validate IPv4 fields; generated Wi-Fi profile XML escapes SSIDs and passwords; scan output options managed by the app cannot be overridden through the reserved flags.
- **Shutdown:** closing the window signals every engine to stop, cancels scans and audits, stops the HTTP listener, and warns first if a firewall change is still in progress. In-flight Windows commands may take a short time to finish.

## Repository Structure

```text
Netversity/
├── Source/
│   └── Netversity.py         # Version 7.5 application
├── assets/                   # Optional packaging / legacy assets
│   ├── icon.ico              # Windows executable icon
│   ├── wifi_icon.png         # Legacy; not loaded by the current UI
│   └── ethernet_icon.png     # Legacy; not loaded by the current UI
├── build_scripts/
│   └── netversity.spec       # PyInstaller spec (must target Source/Netversity.py)
├── requirements.txt          # Python dependencies
├── README.md
└── .gitignore
```

The packaged `Netversity.exe` is best distributed through the repository's **Releases** page rather than committed to the source tree.

## Runtime Data and Exports

Application-managed data is stored in:

```text
%LOCALAPPDATA%\Netversity\
```

If `LOCALAPPDATA` is unavailable, a `Netversity` folder under the user's home directory is used.

| File | Contents |
|---|---|
| `baseline_<subnet>.json` | Per-subnet IP-to-MAC baseline, for example `baseline_192.168.1.0_24.json`. |
| `security_alerts.log` | Plain timestamped text for observed device changes. |
| `network_log_YYYYMMDD_HHMMSS.csv` | One network-quality logging session. |

TXT and CSV scan exports and Security Audit JSON exports are saved wherever you choose. Nmap XML reports and newly generated Wi-Fi profile XML use temporary files. The HTTP request log is shown in the interface and not saved. Firewall changes are made directly to Windows Firewall and are not stored by Netversity.

Older `topology_baseline.json` and `wifi_log.csv` files beside a script or executable are not migrated. Create a new baseline for each subnet and start a new logging session after upgrading.

## Requirements

- **Windows 10 or 11:** the application depends on Windows APIs and utilities.
- **Python 3.10+ with Tkinter:** needed to run from source; not needed for the packaged executable.
- **NetworkX and Matplotlib:** needed for the device map and monitoring charts.
- **Nmap:** needed for Security scans; other tools work without it. Detection checks `PATH`, common install folders, and the registry.
- **Npcap and appropriate privileges:** needed for packet-based Nmap methods on Windows. See the [Nmap Windows installation guide](https://nmap.org/book/inst-windows.html).
- **Administrator access:** required for adapter configuration, enabling/disabling wired adapters, comparison scans, and **all firewall changes**. Viewing the Firewall page and running most audit checks can work without it, with reduced detail.
- **PowerShell 5.1** (included with Windows) with the NetSecurity module, used by the Firewall and Security Audit pages.

The Python script does not elevate itself automatically. Run it from an Administrator terminal, use **Run as administrator** on the executable, or use the in-app **Restart as administrator** button on the Firewall and Security Audit pages. A build configured to request elevation shows a UAC prompt on launch.

## Installation: Running a Prebuilt Executable

1. Download `Netversity.exe` from the repository's **Releases** page.
2. Install [Nmap for Windows](https://nmap.org/download.html) if you plan to use Security scans.
3. Launch `Netversity.exe`.
4. For privileged operations, use **Run as administrator**, or accept the UAC prompt if your build requests elevation.

Python is not required for the executable. An older executable does not gain new features when the source changes; rebuild from version 7.5.

## Installation: Running from Source

Install Python 3.10+ with Tcl/Tk support, then clone the repository. From the repository root:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install matplotlib networkx
.\.venv\Scripts\python.exe .\Source\Netversity.py
```

Or install from the requirements file:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Tkinter ships with the standard Windows Python installer; it is not installed with `pip`. For Administrator access, run the same launch command from an elevated terminal.

## Building a Windows Executable

Build on Windows, in the environment containing the application's dependencies. From the repository root:

```powershell
.\.venv\Scripts\python.exe -m pip install pyinstaller
.\.venv\Scripts\python.exe -m PyInstaller --clean --onefile --windowed --name Netversity --icon .\assets\icon.ico --uac-admin --hidden-import matplotlib.backends.backend_tkagg .\Source\Netversity.py
```

The output is `dist\Netversity.exe`; temporary files go in `build\`.

- `--uac-admin` makes the executable request Administrator access on every launch. Omit it if you prefer to elevate only when needed (the in-app **Restart as administrator** button then covers the Firewall and Security Audit pages).
- `--icon` needs an existing `.ico` file; remove it if you have none.
- No `--add-data` options are needed. The current interface does not load `wifi_icon.png` or `ethernet_icon.png`.
- Nmap and Npcap are separate installs and are not bundled.

### Using the Spec File

If you build from `build_scripts/netversity.spec`, make sure it:

1. points `Analysis` at `..\Source\Netversity.py`,
2. uses `datas=[]` (no legacy icon images),
3. keeps the `matplotlib.backends.backend_tkagg` hidden import and `console=False`,
4. references an icon file that exists, and
5. sets `uac_admin=True` only if every launch should request elevation.

Then build from the spec directory:

```powershell
Set-Location .\build_scripts
..\.venv\Scripts\python.exe -m PyInstaller --clean .\netversity.spec
```

This produces `build_scripts\dist\Netversity.exe`. After every rebuild, test each page of the packaged application before distributing it.

## Known Limitations and Troubleshooting

- **Windows only:** Linux and macOS are unsupported. Windows utility output varies with system configuration and language.
- **Nmap unavailable:** install it separately, then restart Netversity. Confirm it is on `PATH` or in a standard install folder.
- **Permission failures:** relaunch with Administrator access. Source mode never elevates itself.
- **Graphs unavailable:** install both `matplotlib` and `networkx` in the Python environment used to run or package the app.
- **Wi-Fi authentication:** new-profile creation supports open and WPA2-Personal networks. Create enterprise and WPA3 profiles in Windows first, then connect using the saved profile.
- **Incomplete discovery:** sleeping hosts and firewalls can hide devices. ARP resolution is available only inside the selected adapter's subnet. Discovery is IPv4-only and limited to 4,096 addresses.
- **Heuristic device details:** TTL-based OS guesses and the small vendor-prefix table are illustrative, not authoritative. The map is limited to 100 nodes.
- **Baseline interpretation:** address changes and missing devices can be benign.
- **Scan interpretation:** port priorities do not confirm vulnerabilities. Fast scans can miss services, and UDP scans can be slow or ambiguous. Stopping a scan can leave incomplete XML, so structured results may be unavailable even when raw output exists.
- **Firewall page:** policy-managed rules are read-only; a change that Windows accepts but cannot be verified locks that item until you Refresh. If the primary query fails, the page shows a read-only compatibility view. Firewall queries on machines with very large rule sets can take a while.
- **Security Audit:** results are point-in-time observations. Some checks return *Unknown* when Windows will not provide evidence (often without Administrator rights), and the score is withheld in that case. The update check contacts the configured update source and can take a few minutes.
- **Display limits:** visible Nmap output, ping output, and the HTTP log are bounded, while TXT export keeps the full raw scan text.
- **Sampling cadence:** command durations affect update intervals. An unavailable gateway measurement is not proof of an Internet outage.
- **HTTP reachability:** verify the folder, an unused port, the active IP address, firewall rules, and client network access. The server has no authentication or encryption.
- **Storage:** baselines and logs need a writable application-data folder, and accumulated session logs may need manual cleanup.

## Disclaimer

Netversity includes active discovery, scanning, and firewall-modification tools intended for systems and networks **you own or have explicit authorization to test and administer**. Use scan flags and NSE scripts appropriate to that authorization, especially intrusive or authentication-related scripts. Firewall changes affect real network protection; review each rule before applying it, and avoid disabling a profile you do not understand.

Findings require interpretation and verification. Device-change alerts, port-based priorities, and audit scores are observations and heuristics, not proof of an attack or a complete security assessment. Use responsibly and follow the rules that apply to the systems you administer.
