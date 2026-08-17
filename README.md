# Password Auditor API

A small, reusable HTTP endpoint for checking whether a password and/or email has shown up in known data breaches

Checks run against:

- **[HIBP Pwned Passwords](https://haveibeenpwned.com/API/v3#PwnedPasswords)**, k-anonymity, only a 5-character SHA-1 prefix is sent
- **[XposedOrNot](https://xposedornot.com/api_doc)**, k-anonymity, only a 10-character Keccak-512 prefix is sent
- **XposedOrNot account history** (optional, by email), recency-weighted so recent, weakly-hashed breaches count more than old, strongly-hashed ones

## API

### `POST /v1/check-password`

Requires an `X-API-Key` header if `API_KEYS` is set on the server; open otherwise. Body is JSON with `password`, `email`, or both:

```json
{ "password": "correcthorsebatterystaple9", "email": "user@example.com" }
```

Response:

```json
{
  "hibp": {
    "provider": "HIBP Pwned Passwords",
    "available": true,
    "found": false,
    "count": 0
  },
  "xposedornot": {
    "provider": "XposedOrNot",
    "available": true,
    "found": false,
    "count": 0
  },
  "account_history": {
    "provider": "XposedOrNot account history",
    "available": true,
    "found": true,
    "breach_count": 3,
    "recency_weighted_score": 4.2,
    "breaches": [
      {
        "breach": "ExampleSite",
        "year": 2025,
        "password_risk": "plaintext",
        "weight": 0.8,
        "contribution": 2.4
      }
    ]
  },
  "account_risk_band": "Medium",
  "any_found": false,
  "total_exposures": 0,
  "verdict": "password not found directly, but this account has medium recent breach exposure: rotate as a precaution",
  "access": true
}
```

`hibp` and `xposedornot` are `null` if no password was supplied. `account_history`
and `account_risk_band` are `null` if no email was supplied. `access` is a
boolean the caller can gate on directly: `false` when the password itself is
breached, or the linked account has high recent exposure; `true` otherwise.

Passing neither `password` nor `email` returns `400`.

### `GET /health`

Returns `{"status": "ok"}`, no API key required. Useful for uptime checks.

## Local development

```
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```

The app listens on port 5000 by default (or `$PORT` if set).

```
curl -X POST http://localhost:5000/v1/check-password \
  -H "X-API-Key: project-a-key" \
  -H "Content-Type: application/json" \
  -d '{"password": "correcthorsebatterystaple9"}'
```
