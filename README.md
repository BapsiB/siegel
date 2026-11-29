# Siegel

**Sealed reports of abuse of power that find each other.**

> **Status:** architecture and threat model. A first proof of concept is in progress and planned for mid-December 2026.
> Siegel is **not** ready for real reports. Please do not enter real names or real cases.

## What Siegel does

Many people who experience abuse of power or sexual harassment at a university never report it, often because they fear being the only one. Siegel lets students and staff write down what happened, sealed and timestamped, and find out whether someone else has named the same person.

- Everything users write is encrypted on their own device. No server, operator or administrator can read it.
- If two people name the same person, they can learn that they are not alone and contact each other anonymously, but only if both agree.
- Each person decides whether others may learn about their report.
- Siegel does not judge, publish or replace counselling. It only lets people who share an experience find each other and decide together what to do.

The first pilot is planned at arts universities in Berlin.

## How it works

1. **Hosting.** Universities can run Siegel on their own server as a ready Docker package, or link to our hosted version.
2. **Sign-up.** Users confirm their university e-mail with a code. Semaphore then gives them an anonymous membership proof: Siegel knows they belong to the university, but not who they are. A passphrase restores access on a new device.
3. **Writing a report.** The report is encrypted on the device with libsodium.js. Only its fingerprint (hash) is timestamped (RFC 3161), so people can later prove what the report said and when, without revealing it.
4. **Naming the person.** The accused person's name is normalised, then two servers turn it into a code together with an OPRF (RFC 9497), so no single operator can test names. Nobody can report the same person twice.
5. **Visibility.** Each report is *silent*, *visible* or *record only*. A person learns about others only if those others chose *visible*. A *record only* report never takes part in matching.
6. **Matching.** Codes are compared weekly at a random time, so the timing does not show who reported.
7. **After a match.** When two reports match and both people agree, they are connected through an anonymous end-to-end encrypted mailbox. Each mailbox key stays on the device (IndexedDB).

## Stack

- Interface: React and TypeScript
- Core: Rust, compiled to WebAssembly
- Server: Fastify, PostgreSQL
- Cryptography: libsodium.js, Semaphore, OPRF (RFC 9497), RFC 3161 timestamps
- Deployment: Docker

## What Siegel deliberately does not do

- It never shows anyone the content of another person's report.
- It never produces a "pattern" or certificate that could be used as evidence. Colluding people can always create a match; the evidence is each person's own timestamped statement.
- It writes no cryptography of its own. It builds only on established, reviewed libraries.
- It uses no blockchain: codes must not be public forever, and data must be deletable.

## Roadmap (planned funding period)

| Weeks | Milestone |
| --- | --- |
| 1–4 | Threat model, study of legal constraints in collaboration with universities, data protection impact assessment (DPIA), protocol specification |
| 5–10 | Two-server OPRF, anonymous credentials via university e-mail, and a check with Semaphore that nobody can report the same person twice |
| 11–17 | Web app with encrypted reports, timestamps, visibility rules and weekly matching |
| 18–21 | Encrypted mailbox, tests with fictitious cases, usability tests with students and counsellors |
| 22–26 | Independent security review and fixes, documentation, public demo |

During the prototype, both OPRF servers are run by our team and only fictitious data is used. Before real use, the two servers must be run by two independent parties, for example two universities, or a university and our team.

## Threat model

See [THREAT_MODEL.md](THREAT_MODEL.md). It lists what Siegel protects against, how, and what it cannot protect against.

## Prior work

- **Callisto** (US non-profit): matches reports at American universities; matched people are contacted by Callisto's lawyers. Code: callisto-core (AGPL-3.0), not actively developed since 2021.
- **WhoToo**: Kuykendall, Krawczyk and Rabin, *Cryptography for #MeToo*, Proceedings on Privacy Enhancing Technologies 2019.
- **SAE**: Arun, Kate, Garg, Druschel and Bhattacharjee, *Finding Safety in Numbers with Secure Allegation Escrows*, NDSS 2020. A research protocol for matching reports, not developed into usable software.
- **Information escrows**: Ayres and Unkovic, *Information Escrows*, Michigan Law Review 2012.

## Team

- Baptiste Bohelay – project lead, development (protocol, servers, web app, mailbox)
- Maja Olenderek – coordination, user research, contact with universities, outreach

## License

Code: AGPL-3.0. Documentation, specification and threat model: CC BY 4.0.

## Contact

Open an issue in this repository.
