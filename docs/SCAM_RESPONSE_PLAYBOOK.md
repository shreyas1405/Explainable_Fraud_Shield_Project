# Scam response playbook

What a payments or support team does when Fraud Shield flags something, and what to tell the customer. Fraud Shield is a prototype tested on synthetic data, so treat its output as a reason to look closer. A person decides.

Rules and contact points were checked on 25 December 2026. Have your compliance team confirm them before anyone relies on this.

## What each action means

Every reply carries a score from 0 to 1, an action and the reasons. The cutoffs are the same everywhere; the action names differ by signal.

| Score | Payment or combined case | Call | Message | Android app |
|---|---|---|---|---|
| 0.8 and up | `BLOCK` | `BLOCK_CALLER` | `BLOCK_AND_REPORT` | `BLOCK_INSTALL` |
| 0.6 to 0.8 | `HOLD_FOR_VERIFICATION` | `WARN_USER` | `WARN_USER` | `WARN_USER` |
| 0.4 to 0.6 | `ALERT_USER` | `FLAG_FOR_REVIEW` | `QUARANTINE` | `REVIEW` |
| Below 0.4 | `ALLOW` | `ALLOW` | `ALLOW` | `ALLOW`, or `REVIEW` if the app could not be read fully |

`ALLOW` is weak evidence of safety. In testing, the rules caught none of the payments that victims made from their own phone. If a customer says they are being pressured, act on that whatever the score says.

`second_opinion` is a trained model's view. When it disagrees with the rules, put the case in the review queue. Never block or release a payment because of it.

## The first ten minutes after money has left

1. The customer reports it to the bank through the 24x7 fraud channel. Losses after that report are the bank's under the RBI rules, so write down the time.
2. The customer calls 1930 or files at [cybercrime.gov.in](https://cybercrime.gov.in). Do both at once if two people are available. The earlier the report, the better the chance the money is still in the first receiving account.
3. The bank blocks the channel that was used (UPI, card or net banking) and gives the customer the complaint number with date and time.
4. The customer hangs up on the scammer and stops replying. If a remote-access app is installed, switch off mobile data and Wi-Fi before anything else.
5. Keep the evidence: transaction IDs, phone numbers, the message, screenshots and the app's name. Do not delete the chat.

## By scam type

### Digital arrest

A caller claiming to be from the CBI, police, customs or a court says the victim is under investigation, keeps them on a video call and demands a transfer to a "safe account".

- What the tool sees: threat wording in the transcript, an unknown caller, and a large payment to a new payee soon after.
- Do: hold the payment and call the customer on the registered number. Ask whether someone is on another call with them right now.
- Tell the customer: "No Indian agency arrests anyone over a video call or asks for money to clear a case. Please hang up. We will stay on the line."
- Expect the customer to defend the caller. They may have been told not to speak to the bank.

### KYC, account block or bill disconnection

A message says the account, SIM or electricity will be cut off today and gives a link or number.

- What the tool sees: urgency wording, an unknown or shortened link, and sometimes a link to an app file.
- Do: quarantine the message. If the customer opened the link, reset their PIN and passwords from a different device.
- Tell the customer: "Open the bank's app yourself or call the number on your card. Don't use the link."
- Watch for false alarms. In testing, the messages most often flagged by mistake were electricity bills, power-cut notices, investment confirmations and the bank's own scam warnings.

### Refund and collect requests

The scammer sends a UPI collect request or QR code and says it is needed to receive a refund.

- What the tool sees: a collect request from a new payee, often with a call just before it.
- Do: hold it and explain what approving would do.
- Tell the customer: "You never enter your UPI PIN to receive money. Entering it sends money out."

### OTP and SIM swap

The caller asks for a one-time code, or the customer's phone suddenly loses signal and payments start from another device.

- What the tool sees: a request for a code, a recent SIM change, or a payment from a new phone.
- Do: freeze outgoing payments first and ask questions second. Have the customer contact their operator from another phone.
- Tell the customer: "Nobody from the bank needs your OTP."

### Fake app (APK)

A link installs an app posing as a bank, a courier or a government service. It reads SMS codes or controls the screen.

- What the tool sees: SMS and accessibility permissions, a hard-coded server, or a package name that imitates a known app.
- Do: tell the customer to go offline, then uninstall the app, or reset the phone if it will not uninstall. Change credentials from a different device.
- For analysts: open the file only in the [APK lab](ARCHITECTURE_V2_UPGRADE.md). Never open it on a work PC, and never visit the addresses found inside it. A static scan misses code that is encrypted or downloaded later.

## Where to report

| What happened | Where |
|---|---|
| Money was lost | The bank, then 1930 or [cybercrime.gov.in](https://cybercrime.gov.in) |
| Suspicious call, SMS or WhatsApp, no loss | [Chakshu on Sanchar Saathi](https://sancharsaathi.gov.in/sfc/), within 30 days. It feeds pattern analysis; individual reports are not each acted on. |

## What the customer may be owed

From 1 January 2027, new [RBI directions](https://www.rbi.org.in/Scripts/BS_CircularIndexDisplay.aspx?Id=13543) apply to transactions with commercial banks. Other bank types have their own versions. Earlier transactions fall under the older rules.

| Situation | Position under the new directions |
|---|---|
| The bank was at fault | Zero liability, even if the customer never reported it |
| Neither was at fault (third-party breach) | Zero liability if reported to the bank within five calendar days. After that, the bank's policy decides. |
| The customer was negligent, for example shared an OTP or installed a malicious app | The customer bears the loss up to the moment of reporting. Losses after that are the bank's. |
| Customer negligence, gross loss up to Rs 50,000 | Compensation of 85% of the net loss or Rs 25,000, whichever is less. Once in a lifetime, only if reported to the bank and to 1930 or the portal within five calendar days. Covers fraud in the first year of the directions. |

The bank has to prove that the customer was liable. It must answer a domestic complaint within 45 calendar days and a cross-border one within 60.

These rules also affect how warnings are written. Ignoring a "specific, directed and clear" bank warning counts as customer negligence, so a vague pop-up helps nobody. Name the reason, as the tool's explanations do: "This payee is new and the amount is three times your usual."

## After the case

- Record what the customer said happened, whether the flag was right, and whether the second opinion agreed. That record is what a real evaluation of the model would need.
- A wrong flag costs a genuine customer time and trust. Release the payment quickly, say sorry, and note which rule fired.
- If one rule causes repeated wrong flags, or one scam script gets through more than once, raise it with whoever owns the rules. The [model gate](../tests/test_model_gate.py) will show whether a change makes the overall result worse.

## If the system itself misbehaves

| Alert | First thing to check |
|---|---|
| `FraudShieldDown` | Container logs. A line such as `upi.json: FAILED` means a model file does not match its hash: restore it from git, do not bypass the check. |
| `FraudBlocksSpiking` | Which reason appears most in new alerts. One reason across many customers suggests a bad rule change; one payee suggests a scam wave. |
| `RateLimitBusy` | Whether refusals come from one client |
| `FraudShieldSlow` | Load on the host, then the size of the alert database |
