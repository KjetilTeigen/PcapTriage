# Roadmap

Planned additions, roughly in order. Everything stays rule-based, offline and free.

## Next

- **Decryption while anonymizing**: decrypt first, then write the sanitized capture with the decrypted payloads, so a demo can show IP-level analysis of a Wi-Fi capture without real names or addresses.
- **More decryption**: FT-PSK (802.11r key hierarchy), GCMP-128/256 and CCMP-256 with a given PTK or PMK, Wi-Fi 7 MLO handshakes (MLD addresses), and WPA2-Enterprise when the PMK is supplied (for example from the RADIUS server or hostapd logs).
- **Merge captures from several adapters**: open several files at once and merge them by time, so one adapter per channel can be recorded separately.
- **Per-chain signal**: use the per-antenna radiotap fields to show the level of each receive chain and flag a chain that is much weaker than the others.
- **MAC retry limit drops**: detect frames whose whole attempt chain failed (no later frame with the same sequence number, followed by a TCP retransmission) and count them per client and AP.
- **Roaming thresholds**: estimate each client's roam trigger level and hysteresis from the levels at which it roams and scans.
- **Comparison of two captures**: before and after a change, side by side, with the findings that appeared, disappeared or changed.
- **Channel planning view**: co-channel neighbours per AP from beacons, with utilisation and retry rate per channel.
- **Report templates**: a client report and a site report with the organisation's own header and the sections it needs.

## Later

- Bluetooth LE and 802.15.4 coexistence hints from captures that contain them.
- A small rule editor for local, site-specific rules (thresholds, names of critical clients).
- Localised user interface.
