# At-rest encryption (SEC-REQ-01)

PPS supports AES-256-GCM encryption for completed/imported PCAP/PCAPNG capture
files and Zeek `.log` files. Encrypted artifacts use the `.enc` suffix. The
application transparently decrypts them in memory or into a short-lived
 temporary file when analysis, traffic inspection, device inventory or an
authenticated export needs to read them. Plaintext originals are deleted after
encryption. **Current limitation:** a live capture file and imported capture
remain plaintext on disk during active capture/analysis and are encrypted only
when processing completes. Existing historical files are also not migrated
automatically. Therefore this is not yet a complete streaming-at-rest solution.

## Configure the key (Windows PowerShell)

Generate a random 256-bit key:

```powershell
$env:PPS_AT_REST_KEY = (python -c "import secrets; print(secrets.token_hex(32))")
$env:PPS_REQUIRE_AT_REST_ENCRYPTION = "1"
```

Keep the generated value in a secure secret store for future sessions; do not
commit it, put it in `.env` tracked by Git, or store it inside the `results`
folder. The key must be available to both `pps-agent` and `pps-central` processes
that read the same local results. Losing the key makes encrypted artifacts
unrecoverable. Use the same key for the lifetime of the protected results.

For a persistent user-level setting, store the key in a protected Windows
environment/secret-management mechanism and load it into both processes before
starting PPS. Do not print the key in screenshots or logs.

## Verification

After importing a PCAP or stopping a live capture, the session directory should
contain `capture.pcapng.enc` (or `capture.pcap.enc`) and no plaintext capture.
After successful Zeek analysis, generated `.log` files should have `.log.enc`
suffixes and no plaintext originals. Without the key, protected artifacts must
not be readable; with the correct key, dashboard traffic views and session
exports should continue to work.

Encryption is applied when `PPS_AT_REST_KEY` is configured. Set
`PPS_REQUIRE_AT_REST_ENCRYPTION=1` to fail closed if the key is missing. Existing
historical plaintext artifacts are not automatically migrated; stop PPS, back
up the results directory, and use a separately reviewed migration before
claiming old data is encrypted.
