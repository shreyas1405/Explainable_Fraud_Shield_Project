# Fraud Shield v2: architecture, threat model and scam taxonomy

Fraud Shield scores UPI payments, calls, messages and Android apps for scam risk and says why in plain language. This document covers what v2 adds, what can attack it, and which Indian scams it is meant to catch.

## 1. Architecture

```mermaid
flowchart LR
    subgraph lab["APK lab: Docker, no network, read-only"]
        apk[("/samples/*.apk<br/>read-only")] --> insp["inspect_android_apks.py<br/>apktool, JADX, apksigner"]
    end
    insp -- "defanged JSON only" --> rep[("03-android-apk-<br/>scam-indicators.json")]

    subgraph api["FastAPI 127.0.0.1:8010"]
        guard["CORS, rate limit, API key,<br/>request ID, security headers"] --> engine
        subgraph engine["Multi-modal engine (pure Python rules)"]
            upi["UPI"]
            voice["Voice"]
            sms["SMS / chat / email"]
            apkad["APK static indicators"]
        end
        engine --> fusion["Risk fusion"] --> xai["XAI layer:<br/>top features and reasons"]
        xai --> redact["PII redaction"] --> db[("SQLite alerts")]
    end

    rep --> apkad
    web["Web dashboard<br/>served by the API"] --> guard
    st["Streamlit 127.0.0.1:8501"] --> guard

    subgraph offline["Offline training and benchmark"]
        gen["Seeded generators<br/>70/15/15 splits"] --> train["Logistic regression,<br/>random forest"] --> card["models/*.json +<br/>model_card.json (SHA-256)"]
    end
    engine -. "same test split" .-> train
    card -. "second opinion,<br/>display only" .-> xai
```

Design decisions:

- **The APK never reaches Windows tooling.** Only the container opens it. The API accepts the lab's JSON and rejects any entry that still holds a live URL.
- **The rule engine stays in charge of live scoring.** It needs no ML packages. The logistic-regression models add a `second_opinion` to each reply for payments, calls, messages and combined cases. It cannot change the score, action or fraud flag, and it is empty if a model file is missing or altered.
- **Models ship as JSON weights, not pickle.** Loading one cannot run code.
- **One port for the API and the web page.** The page is same-origin, so CORS only has to admit Streamlit.

## 2. Trust boundaries

| Boundary | Untrusted side | What crosses it |
|---|---|---|
| Browser or client to API | Anything that can reach the port | JSON events, API key |
| APK to container | The APK, fully hostile | Bytes, through a read-only mount |
| Container to host | The container, assumed compromised | One JSON file in `/out` |
| Disk to model loader | `models/` | JSON weights with a SHA-256 in the model card |

## 3. STRIDE threat model

| | Threat | Control | What remains |
|---|---|---|---|
| **S** | Calling the API without permission | `X-API-Key`, compared in constant time. When `FRAUD_SHIELD_API_KEY` is set, every route except `/` and `/health` needs it. Set but empty rejects everything. | Unset means open dev mode, with a warning at startup. One shared key, no users or roles. |
| **S** | Another website calling the API through a victim's browser | CORS admits only `ALLOWED_ORIGINS`; no credentials, no wildcard default | None known for JSON posts |
| **T** | Swapped or edited model file | SHA-256 checked before parsing; JSON only, no pickle. The container also checks the mounted files against hashes built into its image and won't start if one differs. | Outside the container the hash sits beside the model, so it catches corruption and careless edits, not an attacker who can write both files. |
| **T** | Script injection through a message or payee name shown on the dashboard | The page escapes every value before adding it to HTML | Chart.js comes from a CDN |
| **T** | APK entries that write outside their folder (path traversal) | Archive names checked before decoding; root file system read-only; scratch space only in tmpfs | A flaw in apktool itself, contained by the sandbox |
| **R** | "That request was never made" | Request ID on every response and log line; alerts persist in SQLite | Alerts are not signed; someone with disk access can edit them |
| **I** | Phone numbers, UPI IDs, account or Aadhaar numbers and OTPs in logs or stored alerts | Redacted before logging or storing. The caller still gets the full reply. | Names are not masked. The database is not encrypted. |
| **I** | Error text revealing internals | Generic 500 with a request ID; the redacted trace goes to the log only | None known |
| **I** | Live C2 links or bot tokens leaking through the lab report | URLs and IPs defanged, tokens and query strings removed, checked again by the adapter | New token formats |
| **D** | Request floods | Sliding window per IP, counted before the key check so guessing is slowed too | Per process unless Redis is configured. Not a defence against a distributed flood. |
| **D** | Huge bodies or text | 1 MB body cap, length limits on text fields | |
| **D** | Zip bombs | Limits on entry count, unpacked size and compression ratio; tmpfs, memory, CPU and PID caps behind them | A refused APK is reported as unread, never as clean |
| **E** | Code running from an APK | Nothing is executed. No network, no capabilities, no new privileges, UID 1000 | A container escape |

### Evasion

Someone writing scam messages can read the keyword list, since this project is public.

| Trick | Example | Rules today |
|---|---|---|
| Spacing and look-alike characters | `K Y C`, `0TP` | Missed |
| Hindi in Latin script | `khata band ho jayega` | Mostly missed |
| No link, no urgency | "Hi Papa, new number, need 8000" | Missed |
| A warm-up payment so the payee is no longer "new" | Rs 1 first, then Rs 40,000 | Weakened |
| Indian SIM instead of a foreign number | `+91` mule SIM | Weakened |
| Encrypted strings or code fetched later | Packed APK | The loader is seen, its payload is not |

The v2 dataset includes the first five on purpose, so the benchmark shows what they cost.

## 4. Indian scam taxonomy

| Scam | How it goes | Signals used | Engine |
|---|---|---|---|
| **Digital arrest** | "CBI" or "customs" video call, victim told to stay on the line and move money to a "safe" account | Authority and arrest wording, very long call, then a large transfer to a new payee | Voice, UPI, fusion |
| **KYC expiry SMS** | "Account blocked today, update KYC" with a link | KYC wording with urgency, look-alike domain, sender ID | SMS |
| **Fake collect request** | "Accept to receive your refund"; approving it pays the scammer | `collect_request`, new payee, refund wording | UPI, SMS |
| **QR scan-to-pay reversal** | A buyer sends a QR "to receive money"; scanning it and entering the PIN pays them | New payee posing as a merchant, call or chat just before | UPI, fusion |
| **Screen share or accessibility remote control** | Fake support asks for a helper app, then watches or drives the phone | `accessibility_overlay_combo`: accessibility service plus drawing over other apps | APK, voice |
| **SMS-forwarding trojan with UPI redirect** | An APK sent as a "wedding invite" or "RTO challan" forwards OTPs and opens a prefilled payment | `sms_exfil_combo`, `hardcoded_webhook`, `upi_intent_redirect` | APK, UPI |

Two facts the explanations rely on: a UPI PIN is only ever entered to **pay**, never to receive; and no Indian agency arrests anyone over a video call.

## 5. Limits worth stating

- All training and test data is synthetic. Benchmark numbers compare engines with each other; they do not predict results on real traffic.
- APK indicators show what an app can do, not what it does.
- Rule weights were set by hand. At the shipped cutoff the rules miss most subtle scams; see [BENCHMARK.md](BENCHMARK.md).
- Correlation used to compare a request only with earlier ones, so a scam call and payment sent together got no boost. v2 compares signals within a request too. On the combined test set this raised recall from 0.25 to 0.32 at the 0.5 cutoff.
