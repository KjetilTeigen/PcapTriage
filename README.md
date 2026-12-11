# 🚧 UNDER CONSTRUCTION 🚧

> **Vibe-coded example.** PcapTriage was vibe coded with Claude (Anthropic's AI assistant) in about 30 minutes of prompting. The code was written by Claude and has not been reviewed line by line. Treat it as an example and a starting point, not as a validated troubleshooting tool, and check its findings against the capture in Wireshark before acting on them.
>
> The app itself contains no AI: every analysis is done by fixed rules running locally in the browser or in Node.

PcapTriage is in active development. Features, rules and report formats can still change between versions.

# PcapTriage

PcapTriage is an offline troubleshooting app for packet captures. It opens `.pcap`, `.pcapng` and gzip-compressed captures, analyses them with deterministic rules and produces a report that names each problem, the evidence (frame numbers and timestamps), the root cause, who owns the fix, the steps to fix it, commands to verify the fix and a Wireshark display filter for inspecting it.

It covers two kinds of captures:

- **Wired or decrypted IP traffic**: TCP, DNS, DHCP, HTTP, TLS, ARP, IPv6, ICMP, SIP/RTP and VPN protocols.
- **802.11 monitor-mode captures** (radiotap): roaming with outage phases, association and key handshake failures, security events and airtime.

Everything runs on the device that opens the capture. Captures are never uploaded, no account is needed, and **no AI** is involved: every finding comes from explicit rules applied to the frames, so the same capture always gives the same result and every conclusion can be checked in Wireshark.

## Ways to run it

| Form | Use |
|---|---|
| **Installable app (PWA)** | `dist/app/` hosted on any static web server (GitHub Pages works). Installs on Windows, macOS, Linux, Android and ChromeOS from the browser, works offline after the first visit, opens captures from the file manager ("Open with" PcapTriage) and accepts captures shared from other apps on Android. |
| **Single HTML file** | `dist/PcapTriage.html`. Double-click to open; no installation, no web server, no internet. Suitable for locked-down machines. |
| **Command line** | `node dist/pcaptriage-cli.js capture.pcapng` (Node.js 16+, `PcapTriage.html` in the same folder). Prints the findings and writes a self-contained HTML report. `--fail-on high` returns a non-zero exit code for scripted checks. |

All three use the same engine.

## The app

- **Overview**: verdict and health score, top problem and the next problems, owners of the fixes, health per area, a timeline of traffic and problems, capture details.
- **Issues**: every finding with severity, filter by severity, area or text, expandable root cause, evidence, fix, verify commands and Wireshark filter, each with a copy button.
- **Roams**: per client, a timeline of all roams and a detail card for the selected roam: from and to AP, verdict, outage split into scan, authentication, reassociation, key handshake (including 802.1X) and resume phases, late-by time, retries around the roam, trigger (client, 802.11v BTM, deauthentication), roam type (FT, PMK cache / OKC, full 802.1X, PSK, SAE), AP levels and retry rate from 2 s before to 2 s after, link quality one second before and after, and the key frames with frame numbers.
- **Client behaviour**: for each Wi-Fi client, how it roams in this capture: the AP level at which it roams and how much stronger the new AP is, whether it scans actively or uses neighbor lists, 802.11k and 802.11v use and how it answers BSS transition requests, roam methods (FT, PMK cache, full 802.1X), typical outage, time between roams, power save, and whether every channel it used was captured.
- **Rates and retries per MCS**: for each Wi-Fi client and each AP, downlink and uplink data frames per PHY, spatial-stream count and MCS. Every MCS slot of a stream group is shown, including unused ones, so gaps in the rate ladder are visible. Each bar is split into frames delivered at the first attempt and retried frames, with the retry rate above it; a table lists frames, retried frames and retry rate per MCS for both directions. HT rates use the HT index (MCS 0-7 for one stream, 8-15 for two, and so on); VHT and HE rates are shown per stream count. Shown in the Roams view, the client and AP pages and the report.
- **Retries per client and MCS**: a heatmap with one row per client (sorted by retried frames) and one column per stream count and MCS, each cell showing the retry rate at that rate, for downlink, uplink or both. It shows at a glance which clients retry heavily and whether the retries sit at low or high MCS. A short version is on the Overview, the full one on the Wi-Fi summary.
- **Wi-Fi**: a list of all clients and APs on the left (searchable, with a dot for the worst finding that names each one) and a detail page on the right. The summary page has pie charts of data frames per AP and per client and the client and AP tables. A client page shows its stats, data frames per AP (pie), how it roams, rates and retries per MCS, its findings and its roams. An AP page shows its configuration, data frames per client (pie), rates and retries per MCS for everything it sent and received, its findings and the roams into and out of it. The same list holds the airtime view (with frames per channel) and the channel coverage view (see below).
- **Network**: the same list-and-detail layout for IP hosts (names learned from DNS, SNI, HTTP Host and DHCP). The summary page has pie charts of traffic per host and packets per protocol and the host table; a host page shows traffic per peer and per protocol (pies), its findings, its TCP flows and RTP streams. TCP flows, RTP streams (jitter, loss, estimated MOS) and protocol counts each have their own page.
- **Report generator**: builds a report document from the analysis with a title, author, organisation and free-text notes, a choice of sections (executive summary, health, Wi-Fi roaming per client with behaviour profiles and roam detail cards, capture coverage, findings, Wi-Fi and network tables, method and limitations), a minimum finding severity and full or one-line finding detail. The preview updates live; output as PDF (print dialog), a standalone HTML document or Markdown.
- **Export**: JSON for scripts, and an interactive HTML file that opens straight to the results in the app.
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
| Capture quality | Mirror-port duplicates (excluded from loss figures), checksum offload artefacts, frames dropped by the capture, truncated frames |

### Wi-Fi (monitor mode)

| Area | Checks |
|---|---|
| Roaming | Failed roams (EAPOL M1 without M2, rejected keys, deauthentication during the handshake) with the reconnect time, slow roams (with full 802.1X on every roam called out), late roams (stronger AP available for more than 1 s), ping-pong between two APs, sticky clients (long time at low MCS with high retries) |
| Association and security | Association rejections by status code, authentication rejections (including SAE), 802.1X failures, wrong passphrase pattern (M1/M2 repeat, no M3), deauthentication and disassociation floods with spoof detection by signal level |
| Airtime and RF | Busy channels from the QBSS load element, retry rate per channel, management overhead |
| Heavy retries | Clients with 20% or more retried data frames in a direction (MEDIUM, HIGH from 40%), classified by where the retries happen: also at the most robust rates (MCS 0-3 and legacy: interference, hidden stations or a receiver problem), mainly at high MCS (rate adaptation or marginal SNR), or at low MCS with a weak link. The evidence lists the most retried rates and the transmitter level at the adapter. |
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

Rates come from the radiotap HT, VHT and HE fields of each data frame; legacy rates are grouped separately. A frame is counted as a retry when its retry flag is set, so the retry rate per bucket is the share of transmissions that were repeated at that rate.

- A healthy multi-stream link carries most frames at its full stream count, with retries rising only at the highest MCS values.
- Mostly single-stream frames at a high MCS mean the signal is good but the second chain is not contributing: check antennas, pigtails, connectors and, on external-antenna APs, which ports are populated.
- Multi-stream frames with many retries while single-stream frames succeed point the same way, often at a chain with a much lower level than the other.
- Retries much higher in one direction point at the receiver on that side: uplink problems at the AP's receive chain or a client with a low transmit power, downlink problems at the client.

Signal levels in monitor captures are measured at the capture adapter. Late-roam detection compares the levels of the serving and target AP at the adapter, which represents the client when the capture rig moves with it; the report states this next to each such finding.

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

The browser's install button (or "Add to Home screen" on mobile) installs it. After the first visit the app works without a network connection. The two sample captures are downloaded on first use and then cached.

## Limitations

- A single capture point cannot always tell whether loss or delay lies in the LAN, the WAN or the far end; the report states which side of the capture point the evidence points to.
- Encrypted payloads are not decrypted. TLS 1.3 certificates, HTTP/2 and HTTP/3 contents, and encrypted 802.11 data frames are analysed from headers only.
- TCP streams are reassembled for the first 256 kB per direction, which covers handshakes and headers.
- The MOS value is an estimate from loss and jitter; one-way delay cannot be measured from one capture point.
- Monitor-mode analysis depends on what the adapters heard. Roams on channels that were not captured are detected and labelled, but their timing cannot be measured; signal levels are those at the adapter.

## Validation

- Two synthetic captures with answer keys (`tests/`): an office network with 29 planted fault scenarios and two benign artefacts, and a four-channel Wi-Fi roaming capture with 17 scenarios, including a client with a faulty antenna chain. `node tests/run.js` checks that every expected finding is reported.
- The Wi-Fi generator can leave a channel out (`--drop-ch 44`) or simulate a single hopping adapter (`--hop`); with either, roams through the missing channel are reported as not captured or partly captured, and no false slow roams or handshake failures appear.
- About 2,600 captures from the Wireshark test suite run without parser failures, including the WPA, WPA2, WPA3 (SAE, H2E, Suite B), FT and MLO samples.
- The public sample captures of *Practical Packet Analysis* are diagnosed as expected, including the slow download, client, server and wire latency, refused connection, dead peer, zero window, unreachable DNS server, SYN scan, ARP poisoning and WPA wrong-passphrase scenarios.

## Development

```
python3 build/build.py      # builds dist/PcapTriage.html, dist/app/ and dist/pcaptriage-cli.js
node tests/run.js           # regression test on the synthetic samples
```

The engine is plain JavaScript without dependencies (`src/00_core.js` to `src/40_main.js`); the UI is `src/app.html`; the service worker is `src/sw.js`. `tools/` contains the Python generators (Scapy for the network sample) that create the synthetic samples and their answer keys.

## Privacy

Captures contain other people's traffic and device identifiers. PcapTriage processes them locally and keeps only analysis results in the local browser storage, which can be cleared from the Recent list. Real captures must not be committed to this repository; use the synthetic generators to reproduce a problem.

## License

GNU Affero General Public License v3.0. See `LICENSE`.
