# Case study: Fraud Shield

Fraud Shield scores UPI payments, phone calls, messages and Android apps for scam risk, and gives its reasons in plain language. Version 2 fixed the security holes in my internship prototype, measured how well it detects scams, and packaged it to run in locked-down containers.

The measurement changed the story. The prototype's README claimed 85% detection. On a harder test set the same rules caught 17% of payment scams.

## Who did what

| | Built by |
|---|---|
| Version 1, August to September 2026 | Me, as a solo internship project (Sensorspine): the rule engines for payments, calls and messages, risk fusion, the API and both dashboards |
| Version 2, December 2026 | I wrote the briefs: scope, security rules, tests to pass, what must never happen. Claude Code (an AI coding assistant) wrote most of the code, tests and documents. I made the product decisions, including that the trained model may only advise. |

Git history shows the split. Version 1 is `main`; version 2 is the `upgrade/v2-scale` branch, where the commits name the AI co-author.

## The problem

Many Indian payment scams are approved by the victim. Someone posing as the police keeps them on a video call until they transfer their savings from their own phone, using their own PIN. Checks that look for a stolen device or a strange location see nothing wrong.

Two things follow from that. A useful system has to connect the call, the message and the payment. And it has to explain itself, because the person it must convince is the victim.

## What version 2 changed

**Security.** The prototype's API was open to any website and any caller. It now has an API key that fails closed, a rate limit, size limits and masked logs. I also found that a scam message containing HTML could run code in the dashboard, which is an awkward bug for a tool whose input comes from scammers.

**Correctness.** Payment history was never loaded, because of a wrong file-name check, so "unusual for this customer" could not work. Late-night checks were 5.5 hours off for browser users. A scam call and a payment sent together got no combined score.

**Android apps.** A separate lab inspects suspicious apps in a container with no network, no root and a read-only file system. Only defanged text comes out, and the API scores that text. The app file never opens on a normal PC.

**Operations.** Containers, metrics, alert rules, automated tests and scans, and a Google Cloud design in Terraform. The Terraform has been validated but never deployed.

## Results

13,000 synthetic events, split 70/15/15. No message template or call script appears in both training and test data. I added two kinds of hard case on purpose: subtle scams with none of the usual signs, and genuine events that look like scams.

| Test set | Rules: scams caught | Rules: false alarms | Logistic regression: caught | False alarms | F1, rules / logistic / random forest |
|---|---|---|---|---|---|
| Payments | 17% | 0.6% | 88% | 5% | 0.28 / 0.81 / 0.86 |
| Calls | 33% | 1.4% | 91% | 5% | 0.49 / 0.90 / 0.85 |
| Messages | 70% | 16% | 92% | 38% | 0.72 / 0.74 / 0.79 |
| Combined | 32% | 2% | 98% | 7% | 0.47 / 0.94 / 0.94 |

Rules are at the shipped cutoff of 0.5. The full tables, with confidence ranges and costs, are in [BENCHMARK.md](BENCHMARK.md).

I wrote the data generator, and the models learn some of its habits. These numbers show which engine is better on this data. They say nothing about accuracy on real customers, so the trained model does not decide anything. Its score appears next to the rules as a second opinion.

### Speed

A rule decision takes under 0.4 ms at p99. These are full requests to the API container, including the key check, masking, logging and storage, sent from outside Docker on an 8 GB laptop that was running seven other containers:

| Clients at once | Requests | p50 | p95 | p99 | Errors | Requests per second |
|---|---|---|---|---|---|---|
| 1 | 1,000 | 8.6 ms | 20.1 ms | 33.2 ms | 0 | 98 |
| 8 | 1,000 | 56.7 ms | 119.0 ms | 164.4 ms | 0 | 124 |

That meets the prototype's 500 ms limit with room to spare and misses the 5 ms I had hoped for. The API is a single process that answers requests one after another, so with 8 clients most of the time is spent waiting in line. Timings on this laptop also vary between runs: an earlier run had a p99 of 20 ms with one client and 256 ms with eight.

## What an explanation looks like

![A Rs 90,000 payment scored 51.1% with five reasons and a second opinion](images/explained-result.jpg)

The same idea as JSON, for a payment a victim makes from their own phone:

```json
{
  "risk_score": 0.3588,
  "action": "ALLOW",
  "second_opinion": {
    "score": 0.9721,
    "cutoff": 0.1942,
    "leans_scam": true,
    "agrees_with_rules": false,
    "reasons": ["category: transfer p2p", "new payee", "larger than almost all past payments"],
    "note": "Experimental model trained on synthetic data. It does not affect the action."
  }
}
```

The rules let this one through. The model flags it. A reviewer sees both.

## Security checks

| Check | Result |
|---|---|
| Live test of the running containers | 36 of 36 checks: access, CORS, masking, isolation, tampered model, rate limit, Redis failure, clean-up |
| bandit (source code) | Nothing at medium or high |
| gitleaks (full git history) | No secrets |
| pip-audit (dependencies) | One open: a Pillow crash with no released fix, in a function the dashboard does not use. An upgrade closed 43 others. |
| Trivy (images) | No high or critical hole with a fix available. 16 distinct ones in Debian's base packages have no fix yet. |
| Trivy (Dockerfile, Terraform) | No failures |

The live test earned its place. Both images built without errors, but the API container could not start because one file was missing. Now CI starts each container before it scans it.

The threat model is in [ARCHITECTURE_V2_UPGRADE.md](ARCHITECTURE_V2_UPGRADE.md), and [SCAM_RESPONSE_PLAYBOOK.md](SCAM_RESPONSE_PLAYBOOK.md) covers what a support team does with an alert.

## What is missing

- No real transaction, call, message or app has been tested. The app lab has only decoded one harmless app built for the purpose.
- The rules still miss most subtle scams. Lowering the cutoff to 0.4 raises payment detection to 38% and false alarms to 6%, and it still catches none of the payments victims make from their own phone.
- One shared API key, with no users or roles. Names are not masked. The alert database is not encrypted.
- The GitHub workflows passed on their first run, on 26 December 2026. They test and scan the code but do not deploy it anywhere.

Next I would record what reviewers decide when the two engines disagree. Without that, there is no honest way to give the model more say.

## 60-second pitch

> Most payment scams in India are approved by the victim, so checks for stolen phones miss them. During my internship I built Fraud Shield, which looks at the payment, the call and the message together and explains its score in plain language.
>
> Then I went back and tested it properly. The README said 85% detection. On harder data, with subtle scams mixed in, the rules caught 17% of payment scams. I replaced the claim with the real number, trained a small model that caught 88% on the same synthetic data, and decided it should only advise, because it has never seen real fraud.
>
> I also ran it as a security project: a threat model, an offline lab for suspicious Android apps, locked-down containers and automated scans. I used an AI coding assistant for most of the version 2 code. My part was the scope, the rules it had to follow and the decisions.

## Interview questions

**1. Your rules catch 17% of payment scams. Why show that?**
Because the 85% before it was not measured. Plain scams were caught 28% of the time and subtle ones never, since the rules look for new phones and odd places and those victims use their own phone at home. Knowing that tells you what to build next.

**2. Why not switch to the model?**
It learned from data I generated. It scores 0.81 against 0.28 there, but some of that is the generator's habits. On messages it also flags 38% of genuine ones. I would run it silently on real traffic first and compare it with what investigators decide.

**3. How did you keep the test fair?**
Templates, call scripts and scam domains are divided between training and test data, so the model cannot pass by remembering a sentence. Cutoffs were chosen on the validation part. The confidence ranges resample whole templates, because 40 messages from one template are not 40 independent results.

**4. What does precision look like in production?**
Much worse than in testing. Scams are about 15% of my payment test set. If they were 1% of live traffic, only about 14% of the model's payment alerts would be real scams. That 1% is my assumption, and it is why staff workload matters as much as recall.

**5. How would you attack this system?**
I would send small payments, use the victim's own phone and avoid the scripted phrases. Against the API, I would look for a deployment with no key set, which runs open and logs a warning. Someone with write access to both a model and its hash could swap them outside the container, so the container compares the files with hashes built into its image.

**6. Why JSON models instead of pickle?**
Loading a pickle file can run code. A logistic regression is a list of weights, so it fits in JSON, and a test confirmed it matches scikit-learn to nine decimal places. The random forest did slightly better on payments but would have needed a riskier format and typically took 14 to 24 ms per event, against well under 1 ms.

**7. What happens to personal data?**
Phone numbers, UPI IDs, account numbers and one-time codes are masked before anything is logged or stored. The masking sits inside the log formatter, so a new log line gets it automatically. Names are still not masked, and I would fix that before a pilot.

**8. How do you handle a malicious app file safely?**
It is mounted read-only into a container with no network, no root and no Linux capabilities. The lab checks its own isolation before opening anything and stops if a check fails. It also rejects archives built to exhaust memory. An app it cannot fully read is marked for review, never as safe.

**9. What should the customer see?**
One clear reason and one action. This matters more from January 2027: under the new RBI rules, ignoring a specific and clear bank warning can count as customer negligence. "This payee is new and the amount is three times your usual" is specific. "Transaction may be risky" is not.

**10. How much of this did you write yourself?**
I built version 1 alone. For version 2 I wrote the briefs and made the decisions, and an AI assistant wrote most of the code. I can explain why each control exists, what it does not cover and how it was tested.
