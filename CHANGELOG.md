# Changelog

All notable changes to PcapTriage. Versions follow semantic versioning.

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
