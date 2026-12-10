# web-01: JWT `alg:none` & Claim Elevation

- **Author:** `pekom-core`
- **Domain:** `web`

## Challenge
A legacy `/api/admin` endpoint trusts the client-supplied `header.alg` field inside a JSON Web Token before checking its HMAC signature, accepting `"alg": "none"` with an empty trailing signature segment.

## Methodology
1. Decode the header (`eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9`) and payload (`...`) using Base64URL.
2. Construct a new Base64URL header `{"alg":"none","typ":"JWT"}` and payload with `"role":"summit_admin"`.
3. Keep the trailing dot and leave the third signature segment empty: `<hdr>.<payload>.`.
4. Submit to `/api/admin` and verify the recovered `PEKOM{REDACTED}` flag offline via `python arsenal/pekom_ctf.py verify web-01 "PEKOM{REDACTED}"`.

## Key Takeaway
Never read an unverified token's `alg` header to decide *how* or *whether* to verify integrity; pin a strict server-side algorithm allowlist (`HS256` / `RS256`) and reject `"none"`.
