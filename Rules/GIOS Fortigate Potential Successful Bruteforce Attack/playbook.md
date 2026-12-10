# Playbook: FAC-03 - Success After Failure

## Metadata
* **Alert Rule:** `GIOS Fortigate Potential Successful Bruteforce Attack`
* **SIEM / Source:** Energy Logserver / FortiAuthenticator (`FortiAuthenticator` group)
* **Trigger Condition:** 5 `FAC-03 - Login Failure` alerts followed by 1 `FAC-03 - Login Success` alert within **60 minutes** for the same `match_body.user`
* **Severity:** Medium – High (escalate to **High/Critical** if the target is a privileged or admin account)
* **MITRE ATT&CK:**
  * `T1110` – Brute Force (Credential Stuffing / Password Guessing)
  * `T1078` – Valid Accounts

---

## 1. Objective
Determine whether a sequence of failed logins followed by a successful authentication on **FortiAuthenticator** represents a legitimate user recovering from a typo/expired password or an unauthorized actor successfully compromising an account.

---

## 2. Initial Triage & Context Gathering
1. **Extract Core Entities** from the correlated alert (`alert` index):
   * **Username:** `match_body.user`
   * **Source IP(s):** Check whether all 5 failures and the 1 success originated from the same IP or multiple IPs.
   * **Timestamps:** Note the time gap between failures (rapid automated bursts vs. human-paced retries) and between the last failure and the success.
   * **Target Service / Auth Method:** VPN, SSO/SAML, RADIUS, or Admin Portal; note whether MFA/FortiToken was prompted and satisfied.
2. **Account Classification:**
   * Check Active Directory / IAM to see if the user is a standard employee, service account, or privileged/admin user.
   * Verify if the user recently changed their password or returned from leave.

---

## 3. Investigation & Enrichment
1. **IP & Geolocation Analysis:**
   * Enrich the source IP(s) using threat intelligence (VirusTotal, AbuseIPDB, Shodan).
   * Check if the IP belongs to a corporate office, known residential ISP for the user, or a suspicious ASN (VPS, Tor exit node, anonymizing VPN, foreign country).
   * Check for **impossible travel** against the user's previous successful logins over the past 7–14 days.
2. **FortiAuthenticator Log Review:**
   * Inspect raw failure reasons (e.g., `Invalid password`, `Invalid token/OTP`, `Account locked`, `Expired password`).
   * Verify if the same source IP attempted logins against **other usernames** (password spraying).
3. **Post-Login Activity Check:**
   * Review subsequent activity for `match_body.user` after the successful login (VPN traffic, internal lateral movement, new MFA device enrollment, or EDR/Cybereason alerts on the user's endpoint).

---

## 4. Determination (False Positive vs. True Positive)

| Indicator | Likely False Positive (Benign) | Likely True Positive (Compromise) |
| :--- | :--- | :--- |
| **Source IP** | Known corporate IP or user's usual home/mobile ISP | Unknown foreign IP, VPS/hosting provider, Tor, or malicious IP |
| **Timing** | Human-paced retries (seconds/minutes apart) | High-speed automated bursts or distributed IPs |
| **Failure Reason** | Recent password reset, cached credentials, or mistyped OTP | Repeated invalid passwords followed by sudden success without user contact |
| **User Confirmation** | User confirms they mistyped their password/token | User denies attempting to log in |

*If uncertain, contact the user via an **out-of-band** channel (phone/corporate chat) to verify the login attempt.*

---

## 5. Containment & Remediation (If True Positive)
1. **Terminate Active Sessions:** Immediately revoke active VPN, SSO, and FortiAuthenticator sessions for the user.
2. **Disable / Lock Account:** Temporarily disable the account in Active Directory and FortiAuthenticator to halt further access.
3. **Block Malicious Infrastructure:** Add confirmed attacker IP(s) to the firewall/FortiGate blocklist.
4. **Reset Credentials & MFA:**
   * Force a password reset for the compromised user.
   * Audit and revoke any unauthorized FortiTokens or newly registered MFA devices.
5. **Scope & Escalate:**
   * Search SIEM logs for any other accounts targeted by the same source IP.
   * Escalate to Tier 2/3 Incident Response if internal resources were accessed after the login.

---

## 6. Closure & Tuning Notes
* **Document** the verdict (True Positive, Benign True Positive, or False Positive), evidence collected, and actions taken in the incident ticket.
* **Rule Tuning Considerations:**
  * If this rule generates excessive duplicate alerts for the same ongoing brute-force event, consider increasing `realert: minutes: 0` (e.g., to `15` or `30` minutes).
  * Consider setting `Risk Key` to `match_body.user` in Energy Logserver so risk scores properly aggregate per user entity.