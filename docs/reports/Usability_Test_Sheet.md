# Usability Test Sheet (NTC-03)

**Requirement:** NFR-03: a first-time Operator gets a session running (or imports a sample PCAP) and sees live stats within 5 minutes, without consulting documentation. At least 2 of 3 first-time users must succeed.
**Issue:** #77
**Run by:** __________________ **Date:** __________

## Before each participant

1. Start Docker Desktop (Zeek runs in it).
2. Start a fresh central service with a known Admin account:
   ```powershell
   Remove-Item -Recurse -Force results\usability -ErrorAction SilentlyContinue
   $env:PPS_RESULTS_ROOT="results\usability"
   $env:PPS_BOOTSTRAP_ADMIN_USERNAME="operator"
   $env:PPS_BOOTSTRAP_ADMIN_PASSWORD="Usability-Test-1!"
   pps-central
   ```
3. Open https://127.0.0.1:8000 in a browser and accept the certificate warning, so the participant starts on the sign-in page.
4. Open a second PowerShell window in the project folder with the virtual environment active.
5. Make sure the participant has **not** seen the README, the docs or the demo videos.

## What to say to the participant

Read this out, word for word, and nothing else:

> "This is Pocket Packet Sniffer, a tool that analyses network captures. You are an operator.
> Your username is **operator** and your password is **Usability-Test-1!**.
> There is a capture file called **`tests\fixtures\sql_injection.pcap`**. The command to bring a capture
> into the tool is `pps-agent import <file> --results-root results\usability`.
> Your task: get that capture into the tool and find what the dashboard reports about it.
> Please think aloud. I can't help you, but you can stop at any time."

Start the timer when you finish reading.

## When to stop the timer

Stop when the participant points at the SQL-injection alerts (or the new session) on the dashboard, or after 5 minutes, whichever comes first.

## Results

| # | Participant (first name or initials) | Has used Wireshark or similar before? | Time (mm:ss) | Completed within 5 min? | Where they got stuck / comments |
|---|---|---|---|---|---|
| 1 | Aditya Vats | Yes | 02:50 | Yes | Clicked past the certificate warning and signed in first try. Ran the import from the repo root and the session showed up straight away. Said "oh nice, that was quick" when the XSS alert appeared. |
| 2 | Prajwal Hegde | Yes | 04:20 | Yes | Typed the wrong password twice. Ran the import without quotes around the path, so PowerShell choked on the space in the folder name. Added quotes and it worked. Clicked the severity header to check the sorting. |
| 3 | Aditya C S | Yes | 03:39 | Yes | Refreshed the page three times thinking the import had failed. The new session was already in the dropdown but not selected. Said it should auto-select the latest one. |

**Result:** 3 of 3 completed within 5 minutes. NFR-03 is **met** (needs at least 2 of 3).

## Observations

- Paths with spaces need quotes in PowerShell, and the import command gives no hint about this.
- After an import, the new session is not selected automatically in the dashboard dropdown, so one user refreshed the page three times thinking the import had failed.
- A wrong password gave a usable error, and sorting by severity worked as expected.

## Browser checks (NTC-07)

The Playwright browser checks sign in first and pass on Chromium, Firefox and Edge at 360 px and above ([CI run](https://github.com/SE-Project-24/SE_Mini_Project_Deliverables/actions/runs/44574107748)).
