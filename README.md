# PCAP Threat Hunt: Finding Scans and a Reverse Shell with Wireshark

I investigated an 8,310-packet capture from a Windows host, separated normal traffic from attacker activity, and identified **three malicious activities**: a TCP SYN port scan, a UDP port scan, and a **reverse shell disguised as HTTPS on port 443**. For each one I documented the evidence and recommended a preventive control.

> **Result:** Traced all three attacks to one attacker (10.11.88.132) and showed that the victim (10.11.88.133) handed the attacker an interactive Windows command shell over port 443, in plain text, hidden in a port normally trusted for HTTPS.

## Skills demonstrated

- Packet analysis in Wireshark: display filters, Statistics → Conversations, Protocol Hierarchy, Follow TCP Stream
- Baselining: filtering out legitimate traffic (the RDP admin session, Azure platform traffic) to isolate threats
- Recognizing attack patterns: SYN (half-open) scans, Nmap UDP scans, reverse shells
- Incident documentation: attacker, protocol, ports, packet counts, evidence
- Recommending preventive controls: firewalls, IDS/IPS, forward proxy with TLS inspection, EDR/application allowlisting

## Approach

1. **Remove known-good traffic.** The filter `!(tcp.port==3389)` hid the RDP session used to operate the lab (10.13.253.15 ↔ 10.11.88.133). Traffic to Microsoft Azure platform addresses (168.63.129.16, 169.254.169.254, 168.61.215.74, 104.208.203.90, 40.87.x.x) was treated as normal cloud host activity.
2. **Find who's talking.** Statistics → Conversations (IPv4) showed one pair dominating the remaining traffic: **10.11.88.132 ↔ 10.11.88.133 (4,233 packets)**.
3. **Break that conversation down** by TCP, UDP and protocol to identify each activity.

![IPv4 conversations with RDP filtered out](images/01-ipv4-conversations.png)

## Findings

| # | Activity | Attacker → Target | Protocol | Ports | Packets | Preventive control |
|---|---|---|---|---|---|---|
| 1 | TCP SYN port scan | 10.11.88.132 → 10.11.88.133 | TCP | Many: 22, 23, 135, 139, 443, 445, 8080, 8888… | 2,009 SYNs | Default-deny inbound firewall; IDS/IPS scan detection |
| 2 | UDP port scan | 10.11.88.132 → 10.11.88.133 | UDP | ~2,000: 69, 123, 135, 161, 623, 32770–32778… | 2,090 | Drop unsolicited inbound UDP; disable unused UDP services; IDS/IPS |
| 3 | **Reverse shell over 443** | 10.11.88.133:52969 → 10.11.88.132:443 | TCP | 443 | 123 (stream 2035) | Forward proxy with TLS inspection; block direct outbound 443; EDR/allowlisting |

### Activity 1: TCP SYN port scan

`ip.src==10.11.88.132 && tcp.flags.syn==1 && tcp.flags.ack==0` shows single SYN packets to many different ports within about one second, followed by retransmissions to ports that didn't answer. This is the classic half-open scan: the attacker never completes the handshake, which makes it quick and quieter.

- **Packets:** 2,009 SYNs, including retransmissions
- **Ports probed:** 22 (SSH), 23 (Telnet), 135 (RPC), 139 (NetBIOS), 443 (HTTPS), 445 (SMB), 8080, 8888 and more
- **Prevention:** a firewall with a default-deny inbound policy that only exposes required ports, plus an IDS/IPS (Snort or Suricata) with port-scan detection to alert on and block the scanning host.

![SYN-only packets from the attacker](images/02-syn-scan-filter.png)

### Activity 2: UDP port scan

Statistics → Conversations (UDP) lists **2,001 UDP conversations**, almost all from 10.11.88.132 (source ports 63062/63064) to a different port on 10.11.88.133, with only 1–2 packets each. Many probes carry protocol-specific payloads (SNMP, TFTP, Portmap/RPC, SIP, NTP, IPMI). That's the fingerprint of **Nmap's UDP scan (`nmap -sU`)**, which sends service-specific probes, and it's why Protocol Hierarchy lists so many unusual protocols.

- **Packets:** 2,090 (`ip.addr==10.11.88.132 && udp`)
- **Ports probed:** about 2,000, including 69 (TFTP), 123 (NTP), 135 (RPC), 161 (SNMP), 623 (IPMI) and 32770–32778
- **Prevention:** host and network firewalls that drop unsolicited inbound UDP, disabling unused UDP services (SNMP, TFTP, Portmap), and IDS/IPS scan detection.

![UDP conversations](images/03-udp-conversations.png)

![UDP scan packets](images/04-udp-scan-filter.png)

![Protocol Hierarchy showing Nmap's service probes](images/05-protocol-hierarchy.png)

### Activity 3: Reverse shell disguised as HTTPS

Sorting TCP conversations by packet count, the largest was **from the victim** (10.11.88.133, port 52969) **out to the attacker** on **port 443** (stream 2035, 123 packets).

![Largest TCP conversation: victim to attacker on 443](images/06-tcp-conversations-port-443.png)

Port 443 should carry encrypted HTTPS, but **Follow → TCP Stream shows plain text**:

- a Windows command prompt banner: `Microsoft Windows [Version 10.0.26100.3775]`
- the prompt `C:\Program Files (x86)\Nmap>`
- the attacker running `dir`, which lists `ncat.exe` and `nmap.exe`

The victim connected **out** to the attacker, and the attacker got an **interactive command shell**. This is an **ncat reverse shell** hidden on port 443, because outbound 443 is almost always allowed through firewalls.

![Plain-text Windows shell inside the port 443 stream](images/07-reverse-shell-tcp-stream.png)

- **Prevention:** a forward web proxy. Force all outbound HTTP/HTTPS through an authenticated proxy with TLS inspection and block direct outbound 443 from workstations; the proxy would reject a plain-text, non-HTTP session. EDR or application allowlisting that blocks `ncat.exe` adds a second layer.

## Key takeaways

- **Trusted ports aren't proof of trusted traffic.** The shell used 443 to blend in; checking what's actually *inside* the stream exposed it.
- **Direction matters.** A workstation starting a long-lived connection *out* to an internal host on 443 is a red flag.
- **Baseline first.** Filtering out RDP and cloud-platform traffic turned 8,310 packets into one clear suspicious conversation.

## Beyond Wireshark

- **Other analysis tools:** `tcpdump` and `tshark` for command-line capture and filtering; **Zeek** for structured connection, DNS, HTTP and file logs; **Snort/Suricata** for signature-based detection; NetFlow/IPFIX into a **SIEM such as Splunk** for long-term trends.
- **NetworkMiner** automatically extracts files, images, credentials and certificates from a PCAP and builds host profiles (OS, hostname, open ports). Wireshark doesn't do that without manual stream reassembly.
- **Wireshark's limits at scale:** it loads captures into memory (multi-GB files get slow or crash), runs on one machine, is mostly manual, can't correlate across sensors or days, may drop packets on fast links, and can't read TLS 1.3 payloads without session keys.
- **Hard-to-spot exfiltration:** HTTPS uploads to trusted cloud services (Google Drive, Dropbox, OneDrive), DNS tunneling, steganography, and "low and slow" transfers that stay under alert thresholds.

## Related work

- [Passive IDS Sensor: Suricata + Zeek](https://github.com/Chukad21/Network-Sensor-Deployment): automating detection of the same kind of scan seen here.
- [OpenVAS Vulnerability Assessment](https://github.com/Chukad21/OpenVAS-Vulnerability-Assessment): scanning a Windows host and analyzing the scan traffic.
- [Bank Cyber Defense Plan](https://github.com/Chukad21/Bank-Cyber-Defense-Plan): a CISO board report and defensive operations plan.

## Author

**Chukwuma Aduaka** (Chukad21) · CompTIA Network+ certified.
