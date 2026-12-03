# Certificate details (sanitized -- no private keys)

| Subject CN | Issuer CN | Serial | Not before | Not after | Key | Key usage | EKU | Profile | Status | SHA-256 fingerprint |
|---|---|---|---|---|---|---|---|---|---|---|
| Dhrubotara Lab Root CA R1 | Dhrubotara Lab Root CA R1 | `24e1a188ab9298a8...` | 2026-12-03 | 2036-11-30 | ec-p384 | key_cert_sign, crl_sign | - | root | valid | `2a9ac6f85ec133acb72ff0e56dfdfba5...` |
| Dhrubotara Lab Issuing CA 1 | Dhrubotara Lab Root CA R1 | `4cce21962ae6e594...` | 2026-12-03 | 2031-12-02 | ec-p384 | digital_signature, key_cert_sign, crl_sign | - | issuing CA | valid | `8a781975dc0c1fc2beb1f95b82bc5602...` |
| ocsp.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `43ce7aca9ebf1ac1...` | 2026-12-03 | 2027-01-02 | ec-p256 | digital_signature | OCSPSigning | ocsp-responder | valid | `4a69dc25b06cdcacf3feb9429579fc91...` |
| tsa.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `6275819650e92de7...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature | timeStamping | tsa | valid | `23aad00299e707e43a21731578829552...` |
| portal.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `1c97e1544727e2f3...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `e987e6482a615d319b7860aa98ce0f14...` |
| upload.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `3a268cfe84ebecf9...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `4cf479f86d433f28d8943e8cd17c1d5a...` |
| branch-01.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `52033545a1952084...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `d4493e11fa994a6856198c4ae76869a9...` |
| branch-02.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `3274ead00a94770b...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `af47a7563c3e190f589ec9210a2b1956...` |
| branch-03.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `55a36ec81660ae01...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `763ef0e434c7822986c0159e2741775d...` |
| pathologist.a@dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `7085bde036a4da2d...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature, content_commitment | Unknown OID | doc-signing | valid | `7d938343444f630b253bfe77f2282664...` |
| pathologist.b@dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `53ce46e406486f87...` | 2026-12-03 | 2027-12-03 | rsa-3072 | digital_signature, content_commitment | Unknown OID | doc-signing | valid | `494f9172538a97f6f0ea6e932f08538e...` |
| branch-08.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `3bb6baefb1a453a4...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | revoked | `3976924ba39408051c3460dbd81443b0...` |
| branch-07.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `3ac775ce2b9fb938...` | 2026-12-03 | 2027-03-03 | ec-p256 | digital_signature | serverAuth | tls-server | valid | `605f5fe56b4b2338cc2d4e81e2b61ebe...` |
| branch-09.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `1c733a0d44ba4b78...` | 2026-10-04 | 2026-11-03 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `f2b73372b0f1ebbe0c9c94e654cff18a...` |
| branch-04.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `47ed83c016e37563...` | 2026-12-03 | 2026-12-13 | ec-p256 | digital_signature | clientAuth | branch-client | valid | `0642cfd792522887877cb0ea4bce7a91...` |
| branch-05.dhrubotara.test | Dhrubotara Lab Issuing CA 1 | `30d70eaf030388f2...` | 2026-12-03 | 2027-06-01 | ec-p256 | digital_signature | clientAuth | branch-client | revoked | `8fefbe7c8c93f04c219ffc98c0b9ba31...` |

## Private-key protection (no key material)

| Key file | Format | Size (bytes) |
|---|---|---|
| fixtures/branch-07-wrong-profile/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/branch-08-revoked/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/branch-09-expired/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/rogue/rogue-client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| fixtures/rogue/rogue-portal.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-01/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-02/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-03/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-04/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/branch-05/client.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/head-office/portal.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/head-office/upload.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| hosts/pathologists/dr-a/signing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| hosts/pathologists/dr-b/signing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| issuing-ca/issuing.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 477 |
| issuing-ca/ocsp-responder.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 412 |
| issuing-ca/tsa.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 2666 |
| root-ca/root.key.pem | BEGIN ENCRYPTED PRIVATE KEY | 477 |
