"""
Core breach-checking logic for the Personal Password Auditor API.

Both providers use k-anonymity: only a short hash prefix is sent over the
network, so the plaintext password never leaves this process boundary
except to be hashed. Nothing here writes the password to disk or logs it.
"""

import datetime
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request

from Crypto.Hash import keccak

HIBP_URL = "https://api.pwnedpasswords.com/range/{prefix}"
XON_URL = "https://passwords.xposedornot.com/api/v1/pass/anon/{prefix}"
XON_ANALYTICS_URL = "https://api.xposedornot.com/v1/breach-analytics?email={email}"
USER_AGENT = "PersonalPasswordAuditor/2.0 (+heroku)"

RECENCY_DECAY = 0.80
SEVERITY_WEIGHTS = {
    "plaintext": 3.0,
    "easytocrack": 2.0,
    "hardtocrack": 1.0,
    "unknown": 1.0,
}


def sha1_prefix_suffix(password):
    digest = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return digest[:5], digest[5:]


def keccak512_prefix(password):
    h = keccak.new(digest_bits=512)
    h.update(password.encode("utf-8"))
    return h.hexdigest()[:10]


def http_get(url, retries=3, timeout=8):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    last_err = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, ""
            if e.code == 429:
                last_err = e
                time.sleep(2 ** attempt)
                continue
            last_err = e
            break
        except Exception as e:
            last_err = e
            time.sleep(1)
    raise RuntimeError(str(last_err))


def check_hibp(password):
    prefix, suffix = sha1_prefix_suffix(password)
    try:
        _, body = http_get(HIBP_URL.format(prefix=prefix))
    except RuntimeError as e:
        return {"provider": "HIBP Pwned Passwords", "available": False, "error": str(e)}

    found, count = False, 0
    for line in body.splitlines():
        if ":" not in line:
            continue
        line_suffix, line_count = line.split(":")
        if line_suffix.strip().upper() == suffix:
            found, count = True, int(line_count.strip())
            break
    return {"provider": "HIBP Pwned Passwords", "available": True, "found": found, "count": count}


def check_xposedornot(password):
    prefix = keccak512_prefix(password)
    try:
        status, body = http_get(XON_URL.format(prefix=prefix))
    except RuntimeError as e:
        return {"provider": "XposedOrNot", "available": False, "error": str(e)}

    if status == 404:
        return {"provider": "XposedOrNot", "available": True, "found": False, "count": 0}
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"provider": "XposedOrNot", "available": False, "error": "could not parse response"}

    result = data.get("SearchPassAnon")
    if not result:
        return {"provider": "XposedOrNot", "available": True, "found": False, "count": 0}
    return {
        "provider": "XposedOrNot",
        "available": True,
        "found": True,
        "count": int(result.get("count", 0)),
        "characteristics": result.get("char", ""),
        "in_wordlist": result.get("wordlist") == 1,
    }


def check_xon_email_breaches(email, decay=RECENCY_DECAY):
    encoded = urllib.parse.quote(email)
    try:
        _, body = http_get(XON_ANALYTICS_URL.format(email=encoded))
    except RuntimeError as e:
        return {"provider": "XposedOrNot account history", "available": False, "error": str(e)}

    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return {"provider": "XposedOrNot account history", "available": False, "error": "could not parse response"}

    exposed = data.get("ExposedBreaches")
    if not exposed or not exposed.get("breaches_details"):
        return {
            "provider": "XposedOrNot account history",
            "available": True,
            "found": False,
            "breach_count": 0,
            "recency_weighted_score": 0.0,
            "breaches": [],
        }

    current_year = datetime.date.today().year
    breaches = []
    total_score = 0.0
    for entry in exposed["breaches_details"]:
        name = entry.get("breach", "unknown")
        year_str = "".join(ch for ch in str(entry.get("xposed_date", "")) if ch.isdigit())[:4]
        try:
            year = int(year_str) if year_str else current_year
        except ValueError:
            year = current_year
        age = max(0, current_year - year)
        weight = decay ** age
        risk = entry.get("password_risk", "unknown")
        severity = SEVERITY_WEIGHTS.get(risk, 1.0)
        contribution = severity * weight
        total_score += contribution
        breaches.append({
            "breach": name,
            "year": year,
            "password_risk": risk,
            "weight": round(weight, 3),
            "contribution": round(contribution, 3),
        })

    breaches.sort(key=lambda b: b["contribution"], reverse=True)
    return {
        "provider": "XposedOrNot account history",
        "available": True,
        "found": True,
        "breach_count": len(breaches),
        "recency_weighted_score": round(total_score, 3),
        "breaches": breaches,
    }


def account_risk_band(score):
    if score >= 6:
        return "High"
    if score >= 3:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def check_credentials(password=None, email=None):
    """Runs the breach checks for whichever of password/email were supplied
    (at least one is required) and returns an aggregated result, including a
    binary access flag the caller can gate on directly. No password strength
    scoring here by design; that lives in the calling app."""
    hibp = check_hibp(password) if password else None
    xon = check_xposedornot(password) if password else None
    account = check_xon_email_breaches(email) if email else None

    providers_checked = [p for p in (hibp, xon) if p and p.get("available")]
    total_exposures = sum(p.get("count", 0) for p in providers_checked if p.get("found"))
    any_found = any(p.get("found") for p in providers_checked)

    account_score = account.get("recency_weighted_score", 0.0) if account and account.get("available") else 0.0
    account_band = account_risk_band(account_score) if account else None

    if password:
        if any_found and total_exposures > 100000:
            verdict = "CRITICAL: retire this password immediately"
        elif any_found and account_band == "High":
            verdict = "CRITICAL: password breached and this account has recent high-severity breaches"
        elif any_found:
            verdict = "COMPROMISED: change this password"
        elif account_band in ("High", "Medium"):
            verdict = f"password not found directly, but this account has {account_band.lower()} recent breach exposure: rotate as a precaution"
        else:
            verdict = "CLEAN: no known breach exposure"
    else:
        # Email-only request: no password was supplied to weigh in.
        if account_band == "High":
            verdict = "CRITICAL: this account has recent high-severity breach exposure"
        elif account_band == "Medium":
            verdict = "this account has medium recent breach exposure: consider rotating credentials"
        elif account_band == "Low":
            verdict = "this account has some older breach history, current risk is low"
        else:
            verdict = "CLEAN: this email was not found in any indexed breach"

    access = not ((password and any_found) or account_band == "High")

    return {
        "hibp": hibp,
        "xposedornot": xon,
        "account_history": account,
        "account_risk_band": account_band,
        "any_found": any_found,
        "total_exposures": total_exposures,
        "verdict": verdict,
        "access": access,
    }
