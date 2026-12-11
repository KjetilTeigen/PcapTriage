# Changelog

All notable changes to PcapTriage. Versions follow semantic versioning.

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
- Corpus regression runner (`tests/corpus.js`) with expectations for the captures of the late Nick Russo.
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
