# 🚧 UNDER CONSTRUCTION 🚧

> **Vibe-coded example.** PcapTriage was vibe coded with Claude (Anthropic's AI assistant) in a few hours of prompting. The code was written by Claude and has not been reviewed line by line. Treat it as an example and a starting point, not as a validated troubleshooting tool, and check its findings against the capture in Wireshark before acting on them.
>
> The app itself contains no AI: every analysis is done by fixed rules running locally in the browser or in Node.

PcapTriage is in active development. Features, rules and report formats can still change between versions.

**Free and open source: no ads, no subscriptions, no accounts, no tracking.** (c) 2026 TeigenRF - Kjetil Teigen Hansen, made with Claude.

# PcapTriage

PcapTriage is an offline troubleshooting app for packet captures. It opens `.pcap`, `.pcapng` and gzip-compressed captures, analyses them with deterministic rules and produces a report that names each problem, the evidence (frame numbers and timestamps), the root cause, who owns the fix, the steps to fix it, commands to verify the fix and a Wireshark display filter for inspecting it.

It covers two kinds of captures:

- **Wired or decrypted IP traffic**: TCP, DNS, DHCP, HTTP, TLS, ARP, IPv6, ICMP, SIP/RTP and VPN protocols, routing protocols (BGP, OSPF, EIGRP, IS-IS, BFD, LDP, RIP), gateway redundancy and spanning tree, authentication (802.1X, RADIUS, PPP, L2TP) and application and database logins and errors.
- **802.11 monitor-mode captures** (radiotap, up to Wi-Fi 7, and Wi-Fi 8 / IEEE P802.11bn draft): roaming with outage phases, association and key handshake failures, rates and retries per MCS, Block Ack loss, airtime, security events, client capabilities and scanning behaviour, and what the capture itself could and could not see. WPA2-Personal traffic can be decrypted locally with the passphrase, so the IP checks run on Wi-Fi captures too.

Everything runs on the device that opens the capture. Captures are never uploaded, no account is needed, and **no AI** is involved: every finding comes from explicit rules applied to the frames, so the same capture always gives the same result and every conclusion can be checked in Wireshark.

## Ways to run it

| Form | Use |
|---|---|
| **Installable app (PWA)** | `dist/app/` hosted on any static web server (GitHub Pages works). Installs on Windows, macOS, Linux, Android and ChromeOS from the browser, works offline after the first visit, opens captures from the file manager ("Open with" PcapTriage) and accepts captures shared from other apps on Android. |
| **Single HTML file** | `dist/PcapTriage.html`. Double-click to open; no installation, no web server, no internet. Suitable for locked-down machines. |
| **Command line** | `node dist/pcaptriage-cli.js capture.pcapng` (Node.js 16+, `PcapTriage.html` in the same folder). Prints the findings and writes a self-contained HTML report. `--fail-on high` returns a non-zero exit code for scripted checks. |

All three use the same engine.

## The app

Screenshots from the synthetic samples in `assets/samples`:

| Overview | Rates and retries per MCS |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Rates and retries per MCS](docs/screenshots/retries-per-mcs.png) |
| **Retries over time** | **Roam detail** |
| ![Retries over time](docs/screenshots/retries-over-time.png) | ![Roam detail](docs/screenshots/roam-detail.png) |
| **Ask** | **Issues** |
| ![Ask](docs/screenshots/ask.png) | ![Issues](docs/screenshots/issues.png) |
| **Start page** | **Client capabilities** |
| ![Start page](docs/screenshots/start.png) | ![Client capabilities](docs/screenshots/capabilities.png) |


- **Ask**: a question box in the top bar. It understands questions such as "client with most retries", "uplink retries", "slowest roams", "failed roams", "busiest AP", "AP with most retries", "apple clients", "top talkers", "busiest channel", "dns problems", "authentication failures" or "high findings", and also a MAC or IP address (or part of one), a vendor or an AP name. Answers come from fixed keyword rules over the analysis results, on the device; there is no language model and nothing is sent anywhere. Press `/` to focus it.
- **Overview**: verdict and health score, top problem and the next problems, owners of the fixes, health per area, a timeline of traffic and problems, capture details.
- **Issues**: every finding with severity, filter by severity, area or text, expandable root cause, evidence, fix, verify commands and Wireshark filter, each with a copy button.
- **Roams**: per client, a timeline of all roams and a detail card for the selected roam: from and to AP, verdict, outage split into scan, authentication, reassociation, key handshake (including 802.1X) and resume phases, late-by time, retries around the roam, trigger (client, 802.11v BTM, deauthentication), roam type (FT, PMK cache / OKC, full 802.1X, PSK, SAE), AP levels and retry rate from 2 s before to 2 s after, link quality one second before and after, and the key frames with frame numbers.
- **Client behaviour**: for each Wi-Fi client, how it roams in this capture: the AP level at which it roams and how much stronger the new AP is, whether it scans actively or uses neighbor lists, 802.11k and 802.11v use and how it answers BSS transition requests, roam methods (FT, PMK cache, full 802.1X), typical outage, time between roams, power save, and whether every channel it used was captured.
- **Rates and retries per MCS**: for each Wi-Fi client and each AP, downlink and uplink data frames per PHY, spatial-stream count and MCS. Every MCS slot of a stream group is shown, including unused ones, so gaps in the rate ladder are visible. Each bar is split into frames that got through and failed or retried frames, with the percentage above it. Two counting modes are offered when the capture contains the attempt chains: failed attempts (each attempt counted at its own rate, see below) and the retry flag (as `wlan.fc.retry` in Wireshark); a table lists frames, retried frames and retry rate per MCS for both directions. HT rates use the HT index (MCS 0-7 for one stream, 8-15 for two, and so on); VHT and HE rates are shown per stream count. Shown in the Roams view, the client and AP pages and the report.
- **Retries over time**: for each client, retry or failed-attempt percentage, median MCS and client level per interval across the capture, with roams marked and the serving AP shown as a colour band, plus a table of retries, MCS and levels per AP the client used. Hovering (or tapping) an interval shows its frames, retries in both directions, MCS, level, AP and the roams in it. In decrypted captures a lane shows the TCP retransmissions of the client on the same time axis. This separates a bad spot or AP (retries at one AP only) from a bad client (retries everywhere).
- **Capabilities**: for each client, everything its (re)association request (or probe request) advertises: generation, spatial streams and widest channel, what it can use with its AP, HT, VHT, HE, EHT and UHR details, beamforming and STBC, 802.11k, v and r, MBO and OCE, security (AKM, ciphers, PMF), power save (SM power save, U-APSD, TWT), transmit power, supported channels and operating classes, extended capabilities, WPS device details and vendor elements. It can be downloaded per client as JSON or text, and for all clients as a CSV table.
- **Scanning**: for each client, the probe requests per channel over time (with scan bursts), how often it scans and which SSIDs it asks for. Only channels a capture adapter listened on can show probes.
- **Capture setup**: on the Overview, the capturing application, host and interfaces, whether each adapter was fixed or scanning (dwell time, switches per second, share of time per channel), the share of beacons heard and the share of data frames the capture missed.
- **Client report**: a report for one client (summary, behaviour, findings, MCS, retries over time, capabilities, scanning and roams) as an HTML document or PDF.
- **Retries per client and MCS**: a heatmap with one row per client (sorted by failed or retried frames) and one column per stream count and MCS. In each cell the bar height shows how many frames the client sent or received at that rate, relative to its busiest rate, the colour shows the loss at that rate (blue under 10%, amber 10-25%, red 25% or more), the large number is the loss percentage and the small number the frame count; cells with fewer than 10 frames are outlined only. It counts failed attempts or the retry flag (switchable, like the MCS view) for downlink, uplink or both, and shows at a glance which clients lose frames and at which rates. A short version is on the Overview, the full one on the Wi-Fi summary, together with the same heatmap per AP.
- **Airtime and Block Ack**: estimated data airtime per client (preamble plus frame length over the rate) and per channel, and the share of A-MPDU subframes missing in the Block Ack bitmaps sent by each client and AP.
- **Comments in the capture**: packet comments stored in a pcapng file (as in training and lab captures) are listed on the Overview with frame numbers.
- **Vendor names**: MAC addresses are mapped to vendors with the full IEEE registry (MA-L, MA-M and MA-S, about 54,500 entries) built into the app; randomised (locally administered) addresses are labelled as such.
- **Wi-Fi**: a list on the left with separate tabs for clients and access points, each searchable and sortable (clients by retries, frames, level or name; APs by frames, channel utilisation, retries, level or channel), with a dot for the worst finding that names each one, and a detail page on the right. The summary page has pie charts of data frames per AP and per client and the client and AP tables. A client page shows its stats, data frames per AP (pie), how it roams, rates and retries per MCS, retries over time, capabilities, scanning, its findings and its roams. An AP page shows its configuration, data frames per client (pie), utilisation and retries over time, rates and retries per MCS for everything it sent and received, its findings and the roams into and out of it. The same list holds the airtime view (with frames and utilisation over time per channel) and the channel coverage view (see below).
- **Utilisation over time**: for each AP, per interval, the channel utilisation and station count it reports in the QBSS Load element, the airtime of the frames the capture decoded on its channel, the clients with data, the failed-attempt or retry rate of its traffic and its beacon level, with roams into and out of it marked; hovering shows the values of an interval. The airtime view has the same utilisation chart per channel. When an AP reports a busy channel while the capture, hearing that AP well, decodes little traffic, the busy time is mostly non-Wi-Fi energy or transmissions too weak to decode, and the busy-channel finding says so.
- **Network**: the same list-and-detail layout for IP hosts (names learned from DNS, SNI, HTTP Host and DHCP). The summary page has pie charts of traffic per host and packets per protocol and the host table; a host page shows traffic per peer and per protocol (pies), its findings, its TCP flows and RTP streams. TCP flows, RTP streams (jitter, loss, estimated MOS) and protocol counts each have their own page.
- **Report generator**: builds a report document from the analysis with a title, author, organisation and free-text notes, a choice of sections (executive summary, health, Wi-Fi roaming per client with behaviour profiles and roam detail cards, capture coverage, findings, Wi-Fi and network tables, method and limitations), a minimum finding severity and full or one-line finding detail. The preview updates live; output as PDF (print dialog), a standalone HTML document or Markdown.
- **Export**: JSON for scripts, CSV tables (findings, clients, APs, roams, retries per MCS, hosts, TCP flows), and an interactive HTML file that opens straight to the results in the app.
- **Recent**: the results of the last analyses are kept in the browser (IndexedDB) for quick reopening. Captures themselves are never stored.
- **Client names**: clients can be given a local name, stored only in the browser.
- Light and dark themes. Layout adapts from 320 px phones (portrait and landscape) and tablets, with bottom navigation, to desktop and ultrawide screens with a side rail. On phones the client, AP and host lists open as their own page and a detail page has a back link; from 960 px the list stays on the left beside the detail.
- Charts use a fixed, colour-blind-checked categorical palette in both themes; pie slices beyond the seventh are folded into "Other", and every chart has a legend with counts and percentages.

## Supported input

- pcap (microsecond and nanosecond, both byte orders) and pcapng (multiple interfaces, `if_tsresol`, `if_tsoffset`, interface drop statistics), optionally gzip-compressed.
- Link types: Ethernet with 802.1Q / QinQ, Linux cooked capture v1 and v2, raw IPv4/IPv6, BSD loopback, 802.11 with radiotap or without. Multi-adapter Wi-Fi captures (one interface per channel, merged in one pcapng) are supported; a frame heard by two adapters is counted once.

## What it checks

### Network

| Area | Checks |
|---|---|
| TCP connections | Refused connections, unanswered SYNs with retry pattern, slow setup after SYN loss, connections torn down by a forged RST (TTL mismatch), peers that stop acknowledging (RTO backoff) |
| Packet loss | Retransmission rate per sender, fast and spurious retransmissions, duplicate ACKs, and on which side of the capture point the loss happened |
| Windows and throughput | Zero Window episodes with stall time, receive-window-limited transfers, slow transfers explained neither by loss nor by the window |
| Latency | Handshake round-trip time per server, client-side and server-side delays |
| MTU | MTU black holes, ICMP fragmentation-needed and Packet Too Big |
| DNS | Resolvers that never or partly answer (with client fallback delay), slow answers by zone, SERVFAIL, REFUSED, repeated NXDOMAIN |
| HTTP | 5xx and 4xx grouped by status and path, slow time-to-first-byte, requests without response |
| TLS | Handshake failures by alert, missing ServerHello, client aborts, slow handshakes, deprecated versions, expired, not-yet-valid, mismatched and self-signed certificates |
| DHCP | Rogue DHCP servers and the clients that took their leases, missing offers, NAK, DECLINE |
| LAN | IP address conflicts, ARP spoofing / man-in-the-middle, ARP sweeps, hosts with foreign addresses and no gateway, broadcast storms |
| IPv6 | Rogue router advertisements |
| ICMP | Ping loss and latency spikes, unreachables by type, routing loops, traceroute paths |
| VoIP | SIP servers that do not answer, failed calls by response code (codec mismatch with the offered codecs), one-way and missing audio (private SDP addresses), RTP loss, jitter, reordering, burst gaps and estimated MOS |
| VPN | IKEv1/IKEv2 error notifications with the proposed algorithms, unanswered IKE, WireGuard and OpenVPN handshakes without response |
| Security | Port scans, host sweeps |
| Routing protocols | BGP NOTIFICATION codes (wrong peer AS, bad BGP identifier, hold timer expired, cease reasons), sessions that never establish (with TCP MD5 signature mismatch), duplicate router IDs, route flapping; OSPFv2 and OSPFv3 hello parameter mismatches (intervals, area, mask, stub flags, authentication), routers that never reach 2-way, MTU mismatch in database description packets, network type mismatch; EIGRP AS, K-value, authentication and static-neighbour mismatches and adjacencies that never exchange routes; IS-IS area and network type mismatches; BFD sessions that never come up or go down; LDP pseudowire status and fatal errors; RIP routes withdrawn with metric 16 |
| Gateway redundancy and spanning tree | HSRP and VRRP active gateway changes (with coup and resign messages), spanning tree root bridge changes per VLAN, topology change floods |
| Authentication | Wired 802.1X EAP failures per supplicant and EAP method, RADIUS Access-Reject per user and unanswered servers, PPP CHAP and PAP failures and authentication protocol mismatches, L2TP StopCCN and CDN result codes, login failures for SMTP, FTP, POP3, IMAP, MySQL, PostgreSQL, MongoDB, Redis, SMB, iSCSI, NFS/RPC and HTTP |
| Applications and databases | Error replies and access denials from the services above, destructive SQL statements seen in clear text |
| Capture quality | Mirror-port duplicates (excluded from loss figures), checksum offload artefacts, frames dropped by the capture, truncated frames |

### Wi-Fi (monitor mode)

| Area | Checks |
|---|---|
| Roaming | Failed roams (EAPOL M1 without M2, rejected keys, deauthentication during the handshake) with the reconnect time, slow roams (with full 802.1X on every roam called out), late roams (stronger AP available for more than 1 s), ping-pong between two APs, sticky clients (long time at low MCS with high retries) |
| Association and security | Association rejections by status code, authentication rejections (including SAE), 802.1X failures, wrong passphrase pattern (M1/M2 repeat, no M3), deauthentication and disassociation floods with spoof detection by signal level |
| Airtime and RF | Busy channels from the QBSS load element, compared with the airtime of the frames the capture decoded (a large gap points at non-Wi-Fi interference or weak transmitters), retry rate per channel, management overhead |
| Heavy retries | Clients with 20% or more retried data frames in a direction (MEDIUM, HIGH from 40%), classified by where the retries happen: also at the most robust rates (MCS 0-3 and legacy: interference, hidden stations or a receiver problem), mainly at high MCS (rate adaptation or marginal SNR), or at low MCS with a weak link. The evidence lists the most retried rates and the transmitter level at the adapter. |
| Control frames | RTS frames that get no CTS per transmitter (hidden stations, collisions, weak links), CTS-to-self protection on 2.4 GHz |
| Management overhead | Share of airtime used by beacons and other management frames per channel, and how much of it is sent at 802.11b rates |
| High MCS by direction | High MCS failing in the downlink while the uplink works (the client cannot demodulate: missing or loose antenna, MIMO antennas too far apart or shadowed so the chains see very different SNR, cable loss or a poor SWR on the client antenna feed), or failing both ways while low MCS works (very poor client antenna feed or a link at its limit); the AP side is flagged when many clients on one AP show the same pattern |
| Scanning while connected | Clients that send probe-request bursts while associated (each scan takes the client off its channel and pauses its data), with the burst rate, the channels seen and likely causes (signal near the roaming threshold, background-scan settings, missing 802.11k neighbor reports) |
| Capture quality | Scanning (channel hopping) adapters with dwell time and listening share per channel, APs with under 85% of their beacons heard, clients with 10% or more data frames missing from the capture |
| Decrypted traffic | Wrong passphrase (handshake MIC does not match), how much was decrypted, and per client whether TCP retransmissions happen during roams, during 802.11 retry bursts or while Wi-Fi was clean |
| MIMO and antenna chains | Per client and per AP, per direction: share of frames and retry rate per spatial-stream count and MCS. Flags a client that is capable of two or more streams (on an AP with two or more) but sends or receives most frames on one stream at a high MCS, which points at a weak or broken antenna chain rather than low signal; multi-stream frames that fail far more often than single-stream frames; and uplink retries much higher than downlink, or the reverse, which points at the receiver on one side. A client in static SM power save is not flagged for single-stream use. |
| Capabilities | Client support for 802.11k, 802.11v and 802.11r, and SSIDs that advertise them |

### Channel coverage and roams out of sight

A monitor-mode capture only contains the channels its adapters were tuned to. A client that roams to an AP on a channel without an adapter disappears from the capture and comes back later, which would otherwise look like a very long or failed roam. PcapTriage tracks coverage explicitly:

- **Monitored channels** are taken from the radiotap channel of each capture interface. An interface that shows frames on several channels is treated as a hopping adapter; channels covered only by a hopping adapter count as partly captured.
- **Channels a client used** come from its associations, its data frames, and the "current AP" field of its reassociation requests (which names the AP it is leaving, even when that AP was never heard). Channels of APs are learned from beacons and probe responses, 802.11k neighbor reports and 802.11v BTM candidate lists.
- **Roams out of sight** are detected when a reassociation names a current AP that is not the last AP seen, or when the client's data moves to another AP without a visible reassociation. They are listed as *Not captured*, with the evidence and the reason (channel not monitored, AP never heard, or frames missed).
- **Partly captured roams**: when a roam starts on an uncaptured channel, the outage start cannot be measured, so it is not reported as slow. Long gaps for clients with incomplete coverage are marked *Uncertain* instead of *Very slow*.
- **Handshake frames missed** by the capture do not produce false failures: data with the new AP after the association proves the keys were installed. Failures on channels that were only partly captured are marked unconfirmed unless a deauthentication reason confirms them.
- **Capture plan**: the report lists the channels needed to see every roam of the roaming clients (their channels, the channels of the APs of their SSIDs, and channels learned from the network) and which of them are missing.

With one fixed adapter on every channel the clients use, every roam is measured end to end; the Coverage view and the client behaviour profile confirm this per client.

### Reading the MCS view

Rates come from the radiotap HT, VHT, HE, EHT and UHR fields of each data frame; legacy rates are grouped separately.

The retry flag marks a frame that is sent again, at the rate of the new attempt. Rate control usually steps the rate down after a failure, so with the retry flag the lowest MCS values often look almost always retried although those attempts got through: they are the fallback of frames that failed at a higher MCS. PcapTriage therefore follows each attempt chain (same direction, TID and sequence number) and counts an attempt as failed when the same frame is sent again, at the rate of the attempt that failed. This failed-attempt rate is the real loss per MCS and is used by the rules whenever most retried frames have their earlier attempt in the capture; otherwise the retry flag is used.

- A healthy multi-stream link carries most frames at its full stream count, with retries rising only at the highest MCS values.
- Mostly single-stream frames at a high MCS mean the signal is good but the second chain is not contributing: check antennas, pigtails, connectors and, on external-antenna APs, which ports are populated.
- Multi-stream frames with many retries while single-stream frames succeed point the same way, often at a chain with a much lower level than the other.
- Retries much higher in one direction point at the receiver on that side. High MCS failing in the downlink while the uplink works means the client cannot demodulate the AP's high rates: a missing or loose antenna, MIMO antennas too far apart or shadowed so the chains see very different SNR, cable or connector loss, or a poor SWR on the client antenna feed. The uplink still works because the AP has more antennas and better receive sensitivity. When many clients of one AP show the pattern, the AP side is the suspect.

Signal levels in monitor captures are measured at the capture adapter. Late-roam detection compares the levels of the serving and target AP at the adapter, which represents the client when the capture rig moves with it; the report states this next to each such finding.

## What the capture could see

A monitor-mode capture only contains what the adapters heard. Frames the adapter missed are a property of the capture, not of the network, and treating them as faults is a common source of wrong conclusions. PcapTriage measures this and takes it into account:

- **Scanning adapters**: an adapter that hops between channels is detected per interface, with its dwell time per channel, switches per second and the share of time it listened on each channel. Roam outages on channels covered only by a scanning adapter are marked uncertain when the adapter was away for most of the gap, and a failed key handshake on such a channel is reported as unconfirmed unless the AP's deauthentication with a key-handshake reason was captured.
- **Missed frames**: beacons arrive at a fixed interval, so the share of beacons heard per AP shows how well the adapter heard it; sequence numbers of QoS data frames show how many data frames of each client never reached the capture.
- **Absence-based findings**: an RTS without a CTS is reported at a lower severity, with a note, when the station that should answer is weak, partly missed or on a scanned channel at the adapter.

## Decrypting WPA2-Personal traffic

When the passphrase of a WPA2-Personal network is entered (start page, "Decrypt Wi-Fi traffic", or `--psk passphrase[:SSID]` on the command line, repeatable), PcapTriage decrypts the capture on the device:

- The pairwise key is derived from the passphrase, the SSID and the 4-way handshake (PSK with PRF-SHA1, PSK-SHA256 with the SHA-256 KDF) and is used only after it reproduces the integrity code (MIC) of the handshake, so a wrong passphrase is reported instead of producing garbage. The group key is unwrapped from message 3, so broadcast and multicast frames are decrypted too. CCMP-128 frames are decrypted and checked against their MIC.
- Decrypted frames go through the same IP analysis as a wired capture. An 802.11 retry of a frame that was already delivered is passed on once, so TCP retransmissions in the report are real end-to-end retransmissions and not radio retries.
- For each client, TCP retransmissions are compared with what the radio link did at that moment: during roams, while 802.11 retries were high, or while Wi-Fi was clean (loss beyond the AP).
- Each client's 4-way handshake must be in the capture. WPA3 (SAE), OWE, FT-PSK and 802.1X networks cannot be decrypted from a passphrase, TKIP is not supported, and decryption is skipped when a capture is anonymized before the analysis. The passphrase is kept in memory for the session only.

The synthetic sample `assets/samples/wifi-wpa2-sample.pcapng.gz` uses the published passphrase `pcaptriage-demo`.

## Sanitizing a capture for a demo

The start page offers two ways to anonymize:

- **Open anonymized** (or the "Always anonymize what I open" switch): the capture is sanitized in memory first and the analysis runs on the sanitized copy, so every view, report and export shows pseudonyms. Suitable for screen sharing and demos. A report that is already open can be re-opened anonymized from the export menu.
- **Sanitize a capture** (also `node pcaptriage-cli.js capture.pcapng --sanitize out.pcapng`): saves a sanitized pcapng to share with a vendor, attach to an issue or use in a demo.

The sanitized pcapng is written as follows:

- MAC addresses are replaced consistently (optionally keeping the vendor part); broadcast and multicast addresses stay as they are.
- IPv4 addresses are mapped per /24 with the last octet kept, private ranges into 10.0.0.0/8 and public ones into 198.18.0.0/15, so subnets, gateways and broadcasts keep their meaning; IPv6 addresses get a ULA prefix (link-local addresses keep fe80::/64).
- SSIDs, AP names, WPS device names, DHCP host and domain names, DNS names, TLS server names and the same names inside HTTP headers and certificates are replaced by pseudonyms of the same length; dotted IPv4 addresses in SIP/SDP, syslog and other UDP text are mapped too, as are multi-link (MLD) addresses; WPS serial numbers and UUIDs are overwritten.
- IP, TCP and UDP checksums and the 802.11 FCS are recomputed (checksums that were wrong in the original stay wrong), and capture metadata (hardware, OS, application, interface names, packet comments) is removed unless kept on purpose.
- Optionally TCP and UDP payloads are removed, keeping headers, DNS and DHCP.

The mapping uses a random secret key per run (`--seed` makes it repeatable), so a sanitized file cannot be mapped back without the optional mapping file. The two synthetic samples give the same findings before and after sanitizing (`node tests/sanitize.js`). Timing, frame sizes and traffic patterns are not changed, and binary payloads are not inspected for other identifiers: review a sanitized capture before publishing it.

## How the report is built

- Each finding has a severity (HIGH, MEDIUM, LOW, INFO), an area, a fault domain and an owner (for example "Network team", "Wi-Fi team", "Server / application team").
- Findings are sorted by severity, then by how much of the network they affect: segment-wide problems such as DHCP, DNS and Wi-Fi security come before single-service problems.
- The health score starts at 100 and loses 15 points per HIGH finding (at most 60), 4 per MEDIUM (at most 30) and 1 per LOW (at most 10). The verdict is Critical with three or more HIGH findings or a score below 50, Degraded with any HIGH finding or a score below 80, Minor issues with MEDIUM findings only, and Healthy otherwise.
- Roam verdicts: Clean (outage up to 150 ms), Slow (above 150 ms), Very slow (above 1 s), Late, Ping-pong (back to an AP left less than 10 s earlier) and Failed (key handshake or authentication failed before a reconnect).
- Frame numbers in the evidence match Wireshark.

## Hosting the app

The `dist/app` folder is a static site. Any web server that serves it over HTTPS (or `localhost`) makes the app installable:

- **GitHub Pages**: the included workflow `.github/workflows/pages.yml` publishes `dist/app` on every push to `main`. In the repository settings, set Pages to "GitHub Actions".
- **Any web server**: copy the folder; no server-side code is involved.
- **Local test**: `cd dist/app && python3 -m http.server 8000`, then open `http://localhost:8000`.

The browser's install button (or "Add to Home screen" on mobile) installs it. After the first visit the app works without a network connection. The sample captures are downloaded on first use and then cached.

An installed app starts from its offline copy and checks the site for a newer version in the background, when it starts, when it comes back to the foreground and every 30 minutes. When a new version is found, a prompt offers to reload into it; until then the installed version keeps working, also offline. The single HTML file and the command line do not update themselves.

## Limitations

- A single capture point cannot always tell whether loss or delay lies in the LAN, the WAN or the far end; the report states which side of the capture point the evidence points to.
- Encrypted payloads are not decrypted, except WPA2-Personal 802.11 traffic when the passphrase is given. TLS 1.3 certificates and HTTP/2 and HTTP/3 contents are analysed from headers only.
- TCP streams are reassembled for the first 256 kB per direction, which covers handshakes and headers.
- Very large or mixed captures list at most 150 findings per area and full detail for the 2,000 busiest hosts, so the result stays usable in a browser.
- Wi-Fi 8 support follows IEEE P802.11bn Draft 2.1 as encoded by the available synthetic captures (UHR elements 151 and 152, radiotap UHR field 38); field layouts can change while the standard is a draft.
- Captures are read as a stream, so file size is not limited by memory, but Wi-Fi captures keep per-frame details for the MCS, timeline and roam views (roughly 0.4 kB per 802.11 data frame). A 1.2 GB wired capture (2.9 million frames) used under 400 MB of memory in tests, a 490 MB Wi-Fi capture about 520 MB.
- The airtime figure is an estimate without contention, acknowledgement and Block Ack time.
- The MOS value is an estimate from loss and jitter; one-way delay cannot be measured from one capture point.
- Monitor-mode analysis depends on what the adapters heard. Roams on channels that were not captured are detected and labelled, but their timing cannot be measured; signal levels are those at the adapter.

## Validation

- Three synthetic captures with answer keys (`tests/`): an office network with 29 planted fault scenarios and two benign artefacts; a four-channel Wi-Fi roaming capture with 23 scenarios, including a client with a faulty antenna chain, a client whose high downlink rates fail while the uplink works, a client with realistic retry chains and rate fallback, a Wi-Fi 7 multi-link client, Block Ack loss, aggressive rate control and a slow client that takes a large share of the airtime; and a WPA2-Personal capture with one client whose TCP retransmissions follow 802.11 retry bursts and one whose segments are lost upstream of the AP. `node tests/run.js` checks that every expected finding is reported.
- The Wi-Fi generator can leave a channel out (`--drop-ch 44`) or simulate a single scanning adapter (`--hop`); with either, roams through the missing channel are reported as not captured or partly captured, and no false slow roams or handshake failures appear. CI generates the scanning variant and checks the scanning-adapter findings.
- Decryption is checked against Wireshark: on `wpa-Induction.pcap` from the Wireshark test suite, PcapTriage decrypts the same frames as tshark (counting 802.11 retries once), and on the synthetic WPA2 sample both tools see the same 9,093 TCP segments once MAC retries are removed. The crypto primitives are tested against the Node.js crypto library and the published test vectors.
- Client capability decoding is checked against the tshark dissector on the Wi-Fi 8, Wireshark and Vanhoef captures.
- A public collection of protocol captures ([kaelemc/NickRussoContent](https://github.com/kaelemc/NickRussoContent)), 1,103 captures across 41 protocol collections, runs without failures, and 67 of the fault scenarios it contains (BGP, OSPF, EIGRP, IS-IS, BFD, LDP, HSRP, STP, 802.1X, RADIUS, PPP, L2TP, mail and database logins) are checked by `node tests/public-captures.js tests/public/protocol-captures.json <folder>`, where `<folder>` holds a local copy of those captures. The captures are not part of this repository.
- The synthetic Wi-Fi 8 captures by RKR Networks (104 files covering NPCA, multi-AP coordination, P-EDCA, DBE, seamless roaming, DPS, ELR, OFDMA and MU-MIMO) run without failures; UHR rates are checked against the per-frame comments in those captures.
- The 867 MB "Holy Grail" capture by Sharon Brizinov (2.8 million frames over 186 link-layer types) runs without failures in about 17 s; the CellStream WLAN companion capture and the example captures by Mathy Vanhoef run without failures.
- About 2,600 captures from the Wireshark test suite run without parser failures, including the WPA, WPA2, WPA3 (SAE, H2E, Suite B), FT and MLO samples.
- The public sample captures of *Practical Packet Analysis* are diagnosed as expected, including the slow download, client, server and wire latency, refused connection, dead peer, zero window, unreachable DNS server, SYN scan, ARP poisoning and WPA wrong-passphrase scenarios.

## Development

```
python3 build/build.py      # builds dist/PcapTriage.html, dist/app/ and dist/pcaptriage-cli.js
node tests/run.js           # regression test on the synthetic samples
node tests/sanitize.js      # sanitizer: same findings before and after, no leaks
python3 tools/make_wifi_sample.py --hop /tmp/hop.pcapng && node tests/run.js /tmp/hop.pcapng   # scanning adapter
node tests/public-captures.js tests/public/protocol-captures.json <folder>   # optional: public protocol captures
```

The GitHub Actions workflow `.github/workflows/ci.yml` builds the project, checks that `dist/` matches the sources and runs the tests on every push and pull request. `tools/make_oui.js` regenerates the vendor table `assets/oui.txt.gz` from the npm package `oui-data` (IEEE registry data, BSD-2-Clause).

The engine is plain JavaScript without dependencies (`src/00_core.js` to `src/45_sanitize.js`, including the WPA2 crypto in `src/38_crypto.js` and the capability decoder in `src/36_caps.js`); the UI is `src/app.html`; the service worker is `src/sw.js`. `tools/` contains the Python generators (Scapy for the network sample, `cryptography` for the WPA2 sample) that create the synthetic samples and their answer keys. Planned work is listed in [ROADMAP.md](ROADMAP.md).

## Privacy

Captures contain other people's traffic and device identifiers. PcapTriage processes them locally and keeps only analysis results in the local browser storage, which can be cleared from the Recent list. Real captures must not be committed to this repository; use the synthetic generators to reproduce a problem.

## Contributing

Bug reports, ideas and rules are welcome in the [issues](https://github.com/KjetilTeigen/PcapTriage/issues); see `CONTRIBUTING.md` for how to add a rule with a synthetic test case. Real captures are never needed: describe the problem or reproduce it with the generators.

## Contributions

PcapTriage is free and open source: no ads, no subscriptions, no accounts and no tracking. (c) 2026 TeigenRF - Kjetil Teigen Hansen, made with Claude.

It was tested against these free sample captures and open-source projects. Thank you to everyone who shares them:

- [kaelemc/NickRussoContent](https://github.com/kaelemc/NickRussoContent): protocol captures by Nick Russo.
- [Wireshark sample captures](https://wiki.wireshark.org/SampleCaptures) and the Wireshark test suite.
- [chrissanders/packets](https://github.com/chrissanders/packets): captures from *Practical Packet Analysis* by Chris Sanders.
- [vanhoefm/wifi-example-captures](https://github.com/vanhoefm/wifi-example-captures): WPA3, SAE, FT and EAP examples by Mathy Vanhoef.
- [SharonBrizinov/Holy-Grail-PCAP](https://github.com/SharonBrizinov/Holy-Grail-PCAP): one capture that exercises nearly every Wireshark dissector.
- [kbandla/pcaps](https://github.com/kbandla/pcaps): a collection of protocol captures.
- Synthetic Wi-Fi 8 captures by RKR Networks, https://rkr-networks.com ([downloads](https://rkr-networks.com/downloads/wifi8)).
- [CellStream WLAN companion capture](https://www.cellstream.com/download/cellstream-wlan-companion-packet-capture/) for the CellStream WLAN Suite.
- [oui-data](https://www.npmjs.com/package/oui-data) by silverwind: the IEEE OUI registry as JSON (BSD-2-Clause), used for vendor names.

None of these captures are stored in this repository. To contribute a test case, describe the fault in an issue, extend the synthetic generators in `tools/`, or share a capture sanitized with the built-in sanitizer.

## License

GNU Affero General Public License v3.0. See `LICENSE`.
