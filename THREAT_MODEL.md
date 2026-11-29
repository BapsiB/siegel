# Siegel – Threat Model

*Draft 0.2, November 2026. This document will change as the design is reviewed.*

## 1. What we protect

| Asset | Why it matters |
| --- | --- |
| Who reported | A reporter who is exposed risks retaliation, career harm and further abuse. |
| What a report says | Reports are sensitive and may concern sexual violence. |
| That a person has been named | Even the fact that someone was reported can harm the reporter (if the accused learns it) or the accused (if it leaks). |
| That a match happened | A match reveals that at least two people named the same person. |
| What a report said, and when | Timestamps must stay trustworthy, so nobody can claim a report was changed or invented later. |

## 2. Assumptions

- After the prototype, the two OPRF servers are run by two independent parties (for example two universities, or a university and our team) that do not collude. During the prototype, both are run by our team and only fictitious data is used.
- A reporter's own device is not compromised while they use Siegel.
- University e-mail verification gives one membership per real member of the university.
- Established cryptographic libraries (libsodium, Semaphore, OPRF implementations) are correct; Siegel writes no cryptography of its own.

## 3. Adversaries

| ID | Adversary | Goal |
| --- | --- | --- |
| A1 | The accused, or a friend acting for them | Find out whether someone reported them, and who |
| A2 | People who want to harm an innocent person | Create a fake "pattern" of reports |
| A3 | A curious or compromised server operator | Read reports, learn names, link reports to people |
| A4 | A network observer | Learn who uses Siegel and when |
| A5 | Legal pressure on an operator (court order, police) | Obtain reports or identities |
| A6 | Someone with access to a reporter's device | Read the reporter's report |

## 4. Threats and mitigations

| Threat | Mitigation | Remaining risk |
| --- | --- | --- |
| A1 files a report about themselves (or asks a friend) to see if a match appears | Visibility rules: a person learns about others only if those others chose *visible*. A *silent* reporter is never revealed. Nobody can report the same person twice. Matching at a random weekly time hides timing. | If the reporter chose *visible*, the friend learns that *someone* named the accused, but not who, when or what. Siegel says this plainly when a person chooses *visible*. |
| A1 plants a report before the victim reports | Same visibility rules: a *silent* reporter is not revealed; the planted report learns nothing. | The real reporter may receive a notice caused by the accused. The app warns not to share identifying details in the mailbox until trust is established. |
| A2 creates many accounts to fake several reports | One membership per verified university e-mail; Semaphore nullifiers make sure nobody can report the same person twice. | Several real people colluding can still create a match. Siegel therefore never treats a match as evidence. |
| A3 reads reports | Reports are encrypted on the device with libsodium.js; servers store only ciphertext. | None for content, as long as devices are not compromised. |
| A3 tests names to see who was reported | The name code is computed with an OPRF whose key is split between two servers; one server alone cannot compute codes. Rate limits per membership. | If both servers collude (or, during the prototype, our team), names could be tested. Operator independence is essential before real use. |
| A3 links reports to people | Semaphore membership proofs: the server sees no account or e-mail behind a report. | Metadata such as timing and IP addresses; reduced by random weekly matching. Network-level protection (e.g. Oblivious HTTP) is under consideration. |
| A4 observes traffic | TLS; notices are fetched by the app, not pushed. | An observer can see that someone uses Siegel. |
| A5 demands data | Operators hold no readable personal data: only ciphertext, codes and nullifiers. | Legal assessment pending (see section 6). |
| A6 reads a report on a seized or shared device | Keys are stored locally (IndexedDB) and protected; access on a new device needs the passphrase. | A device unlocked by its owner cannot be protected. |
| Timestamps are disputed | Only a hash is sent to an RFC 3161 timestamp authority, never the report itself; qualified eIDAS timestamps are possible where legal weight matters. | Non-qualified timestamps carry less legal weight. |

## 5. Known limits we state openly

- **The only victim of a one-time perpetrator who chooses to be visible** can be detected by a probing friend: the friend learns that someone reported, not who. No design, with or without a human intermediary, removes this fully.
- **Two reporters who both choose silent never find each other.** The app explains this trade-off without pushing anyone into visibility.
- **A match is not evidence.** Colluding people can create one; the evidence is each person's own timestamped report.
- **The prototype is not a production system.** Both servers are run by our team, so the two-server protection does not yet hold. No real reports may be entered.

## 6. Open questions

1. **Data protection.** Are codes and ciphertext personal data for the operators (CJEU, C-413/23 P)? If they are, how do GDPR Art. 9 and Art. 10 apply? Who is the controller, and what are the deletion periods? A data protection impact assessment is part of the first milestone.
2. **Identifiers.** How to describe the same person reliably (name, role, university) without making codes guessable.
3. **Operators.** Which two independent parties will run the servers in the pilot, for example two universities, or a university and our team.
4. **Wording and support.** How notices are phrased and which counselling services are offered after a match, designed with practitioners.

## 7. Out of scope

- Content moderation of what matched people write to each other.
- Protection against a compromised device of the reporter.
- Deciding whether an accusation is true.
