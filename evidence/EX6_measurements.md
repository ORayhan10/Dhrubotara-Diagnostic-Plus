# EX6 measurements -- revocation checking under branch-link conditions

Generated 2026-12-03T14:33:12.017+00:00, 5 runs per cell. A timings = TCP+TLS handshake + OCSP query (Python client). B timings = whole openssl s_client process (includes ~process start-up; compare B_stapled with B_no_status_baseline).

| Condition | Method | median ms (min-max) | Outcome |
|---|---|---|---|
| normal | A: client OCSP, no cache | 58.8 (53.9-66.7) | connected (ocsp) |
| normal | A: client OCSP, cached signed response | 58.1 (29.5-62.5) | connected (ocsp) |
| normal | B: openssl s_client, no status request | 1065.5 (1052.0-1078.6) | verified=True (no revocation info) |
| normal | B: OCSP stapling (status_request) | 1061.9 (1051.8-1077.1) | verified=True, stapled OCSP good=True |
| degraded (+150 ms/hop) | A: client OCSP, no cache | 810.2 (810.0-815.4) | connected (ocsp) |
| degraded (+150 ms/hop) | A: client OCSP, cached signed response | 807.4 (652.8-960.6) | connected (ocsp) |
| degraded (+150 ms/hop) | B: openssl s_client, no status request | 1957.9 (1823.1-1970.4) | verified=True (no revocation info) |
| degraded (+150 ms/hop) | B: OCSP stapling (status_request) | 1974.0 (1950.2-1989.3) | verified=True, stapled OCSP good=True |
| responder unreachable | A: client OCSP, no cache | 2063.8 (2048.7-2069.3) | FAIL-CLOSED -> queued to outbox |
| responder unreachable | A: client OCSP, cached signed response | 2065.7 (2056.0-2070.6) | connected (ocsp-stale-cache) |
| responder unreachable | B: openssl s_client, no status request | 1063.3 (1049.0-1072.7) | verified=True (no revocation info) |
| responder unreachable | B: OCSP stapling (status_request) | 1081.8 (1050.2-1086.5) | verified=True, stapled OCSP good=True |
