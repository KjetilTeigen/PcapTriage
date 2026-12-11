# Contributing to PcapTriage

Contributions of new checks, better root-cause explanations and parser fixes are welcome.

## Ground rules

- **No real captures in the repository.** Captures contain other people's traffic, MAC addresses, SSIDs and hostnames. To show a problem, describe it in the issue or extend the synthetic generators in `tools/` so the pattern can be reproduced without real data. Screenshots must be sanitised.
- **Rules, not guesses.** Every finding must be backed by evidence that can be checked in Wireshark (frame numbers, counts, timings) and must explain why the evidence points to the stated cause.
- **No external services.** The app must keep working offline from a single file. No network requests, analytics or remote fonts.
- Text in the UI and the reports uses plain hyphens, colons or commas, not em dashes. No emoji in source code.

## Adding a check

1. Collect the data in the relevant analyzer in `src/` (`10_tcp.js`, `20_app.js`, `25_net.js`, `30_voip_vpn.js`, `35_wifi.js`).
2. Add the finding with `ctx.add({...})` in the analyzer's `finish` step: severity, area, domain, owner, title, summary, evidence, cause, fix, verify commands, Wireshark filter and event times.
3. Add the scenario to the matching generator in `tools/`, regenerate the sample, update the answer key in `tests/` and add the expected title fragment to `tests/expected.json`.
4. Run `python3 build/build.py && node tests/run.js`.
5. Check for false positives: run the engine over a set of healthy captures and make sure the new rule stays quiet.

## Pull requests

Describe the problem the check detects, the evidence it relies on, and the false-positive cases that were considered.
