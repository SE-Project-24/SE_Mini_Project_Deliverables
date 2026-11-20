# PPS security implementation update

**Date:** 20 November 2026  
**Scope:** SEC-REQ-01 and SEC-REQ-05 in the working copy.

## SEC-REQ-01 — AES-256-GCM at-rest encryption

- Added `src/pps_agent/at_rest.py` using AES-256-GCM authenticated encryption.
- Imported and completed captures and Zeek `.log` artifacts are written as `.enc` files when the key is configured; plaintext originals are removed after encryption.
- The traffic reader, device inventory, analysis path and ZIP export can transparently read encrypted artifacts.
- Configure `PPS_AT_REST_KEY` as 64 hexadecimal characters (32 random bytes). Keep it outside the repository and results directory. Set `PPS_REQUIRE_AT_REST_ENCRYPTION=1` so the central service refuses to start without a key.
- Historical files already stored in plaintext are not automatically encrypted. Back them up and migrate them separately before claiming all existing data is protected.

## SEC-REQ-05 — Security audit trail

The existing export audit is retained. A new SQLite `security_audit` table records:

- `capture_started` and `capture_stopped` with actor, session, interface and available session details;
- `session_exported` with actor, session and archive size;
- `configuration_change` events for user creation, agent registration and agent revocation.

The Admin-only endpoint `GET /api/v1/audit/events` returns these events, optionally filtered by session. The previous `/api/v1/exports/audit` endpoint remains compatible.

## Tests added

- `tests/unit/test_at_rest.py`: AES-GCM round-trip, plaintext removal, missing-key rejection and session artifact encryption.
- `tests/unit/test_session_export.py`: security audit event storage/filtering and Admin-only endpoint access.

## Verification status

The implementation and tests have been added to the working copy. The full project suite has not been executed in the target Windows environment yet. Run `python -m pip install -e ".[dev]"` and `python -m pytest` before treating these requirements as passed.
