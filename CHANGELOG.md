# Changelog

All notable changes to PcapTriage. Versions follow semantic versioning.

## 2.5.0

### Added
- Utilisation and retries over time on each AP page: QBSS channel utilisation and station count, airtime of the frames the capture decoded on the AP's channel, clients with data, failed-attempt or retry rate, beacon level, roams in and out, with hover details.
- Utilisation over time per channel in the airtime view.
- The busy-channel finding compares the QBSS utilisation with the decoded airtime and points at non-Wi-Fi interference or weak transmitters when most of the busy time is not decodable traffic.

### Changed
- The Wi-Fi list has separate tabs for clients and access points, each with its own search and sort order.

## 2.4.1

### Changed
- Retries per client and MCS heatmap: bar height now shows the number of frames at each rate, colour shows the loss (blue, amber, red), and each cell prints both the loss percentage and the frame count. Cells with fewer than 10 frames are outlined instead of faintly filled, so a busy rate with low loss no longer looks like an almost empty one.
- The heatmap counts failed attempts by default when the capture holds the attempt chains, with the same failed attempts / retry flag switch as the MCS view.

## 2.4.0

### Added
- **Local WPA2-Personal decryption**: passphrase on the start page or `--psk` in the CLI; PSK and PSK-SHA256 key derivation checked against the handshake MIC, group key from message 3, CCMP-128 with MIC check, A-MSDU. Decrypted traffic runs through the full IP analysis. Wrong passphrases are reported. Pure JavaScript crypto, tested against Node.js crypto and published vectors.
- **802.11 retries counted once**: retries of a frame already delivered (and frames heard by two adapters) are not passed to the IP analysis, so TCP retransmissions are end-to-end.
- **TCP against Wi-Fi**: per client, TCP retransmissions split into during roams, during 802.11 retry bursts and while Wi-Fi was clean, with a finding and a lane on the retries-over-time chart.
- **Failed attempts per MCS**: attempt chains are followed by sequence number and each failed attempt is counted at its own rate; the MCS card can switch between failed attempts and the retry flag, and the rules use failed attempts when the chains are in the capture (fallback retries at low MCS no longer look like interference).
- **Client capabilities**: full decode of the (re)association or probe request, shown per client and downloadable as JSON or text, plus a CSV for all clients.
- **Scanning behaviour**: probe requests per channel over time, scan bursts, SSIDs asked for, and a finding for clients that scan often while connected.
- **What the capture could see**: scanning adapters (dwell, switches per second, listening share per channel), beacon reception per AP, data frames missed per client, a Capture setup card, interface hardware and OS from pcapng. Roam outages and failed handshakes on scanned channels are marked uncertain or unconfirmed; RTS without CTS is downgraded when the answering station is weak or missed at the adapter.
- **Report per client** as an HTML document or PDF.
- **Open anonymized**: sanitize in memory before the analysis (start page button, an "always" switch, or re-open from the export menu); the report shows an "anonymized" badge.
- Hover and tap tooltips with a crosshair on the retries-over-time chart.
- Synthetic WPA2 sample with the published passphrase `pcaptriage-demo`, and a rate-fallback client in the Wi-Fi sample.
- ROADMAP.md.

### Changed
- New start page: open or open anonymized side by side, decryption and anonymization options next to the open buttons, redesigned sanitize card with switches.
- Charts are drawn at the width they get on screen, so text keeps its size on wide displays.
- The installed app checks for a new version when it starts, when it returns to the foreground and every 30 minutes, and offers to reload.
- The sanitizer also replaces WPS device names, serial numbers and UUIDs and multi-link (MLD) addresses.

## 2.3.1

### Fixed
- High MCS failing in the downlink only is now attributed to the client receive chain (missing or loose antenna, MIMO antenna placement, per-chain SNR imbalance, cable loss, SWR) instead of the AP transmit side; the AP is named as a suspect only when many clients on the same AP show the pattern.

## 2.3.0

### Added
- **Sanitizer** for demos and sharing (start page and `--sanitize` in the CLI): consistent pseudonyms for MAC and IP addresses, SSIDs, host, DNS and TLS names (also in HTTP headers, certificates, SIP/SDP and syslog text), recomputed checksums and FCS, metadata removed, optional payload removal and mapping file.
- **Wi-Fi 8 (IEEE P802.11bn draft)**: UHR rates from radiotap (single and multi-user, matched by AID), UHR Capabilities and Operation elements, Wi-Fi 8 shown as "bn".
- **Control frame and overhead analysis**: RTS without CTS per transmitter, CTS-to-self protection, management airtime and 802.11b rates per channel.
- **High MCS by direction**: findings for high MCS failing in the downlink only (antenna gain, MIMO antenna placement, cable loss, SWR) or both ways.
- Retry percentage printed above every MCS bar, with the tallest bar's frame count.
- Packet comments from pcapng files listed on the Overview.
- Power-save clients (mostly null frames) and Block Ack-only clients kept in the client list.
- Contributions section in the README listing the free captures and projects used for testing.

### Fixed
- A truncated IPv6 router advertisement stopped the analysis; malformed frames are now skipped and counted.
- Duplicate-frame caches evicted entries in quadratic time on captures whose timestamps do not advance (867 MB test capture: from over 4 minutes to 16 s).
- Very large mixed captures keep results small: at most 150 findings per area, full detail for the 2,000 busiest hosts, downsampled time series.

## 2.2.0

### Added
- **Ask box**: questions such as "client with most retries", "slowest roams", "busiest AP", "apple clients", "dns problems" or a MAC, IP, vendor or AP name, answered by fixed rules on the device (no AI, no network).
- **MAC vendor names** from the full IEEE registry (MA-L, MA-M, MA-S; about 54,500 entries) for clients, APs and hosts.
- **Routing, redundancy and authentication rules**: BGP (NOTIFICATION codes, wrong AS, duplicate router ID, TCP MD5 mismatch, route flapping), OSPFv2/v3 (hello parameter, area, MTU and network type mismatches, no 2-way), EIGRP (AS, K-value, authentication, static-neighbour mismatches, no adjacency), IS-IS (area and network type mismatches), BFD (never up, went down), LDP (pseudowire status, fatal errors), RIP (withdrawn routes), HSRP/VRRP failovers, spanning tree root changes and topology changes, wired 802.1X failures, RADIUS rejects and unanswered requests, PPP CHAP/PAP failures and authentication protocol mismatches, L2TP teardown codes.
- **Application and database errors**: login failures and error replies for SMTP, FTP, POP3, IMAP, MySQL, PostgreSQL, MongoDB, Redis, SMB2, iSCSI, NFS/RPC, rsh and HTTP 401/403.
- **Retries over time** per client (retry %, median MCS and level with roams marked), **retries per AP** for each client, and an **AP x MCS retry heatmap**.
- **Heavy-retry findings** classified by where the retries sit in the MCS ladder (also at the lowest MCS, mainly at high MCS, weak link).
- **Block Ack scoreboard**: frames missing inside A-MPDU Block Ack bitmaps per client and direction.
- **Airtime estimate** per client and per channel, with a finding for slow clients that take a large share of the channel.
- **Wi-Fi 7**: EHT rates from radiotap U-SIG/EHT fields (MCS 0-13, up to 320 MHz) and multi-link (MLD) addresses.
- **CSV export** of findings, clients, APs, roams, retries per MCS, hosts and TCP flows.
- **Streaming analysis**: files are read in chunks (gzip decompressed on the fly) in the browser and in the CLI, so multi-gigabyte captures work with bounded memory.
- Regression runner for public captures (`tests/public-captures.js`) with expectations for a public protocol capture collection.
- Synthetic sample scenarios: Wi-Fi 7 client, Block Ack loss, aggressive rate control, slow client hogging airtime.
- Credits, contribute links and a "new version available" prompt.

### Fixed
- Offline cache now updates on every deploy (the cache name carries a hash of the build).
- MCS bars start at the baseline; downlink and uplink charts line up.
- Fewer false positives: FHRP virtual MACs no longer reported as IP conflicts, broadcast addresses are not DNS servers, DTMF events excluded from RTP jitter.

## 2.1.0
- Rates and retries per MCS (downlink and uplink) with MIMO and antenna-chain findings, client/AP/host pages, pie charts, retry heatmap, full-width layout.

## 2.0.0
- Community app: offline PWA and single HTML file, network triage and Wi-Fi roaming analysis, report generator, channel coverage and out-of-sight roams.
