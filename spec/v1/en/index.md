---
title: Arkret Protocol (English entry)
status: candidate
stability: v1
updated: 2026-12-19
normative: false
---

> Informative entry page. This is **not** a normative English translation.

[Device key directory](../zh/crypto-media/device-key-directory.md) explains how user-anchored
endpoint capability certificates bind signing keys to an account generation.
A login session alone cannot authorize an endpoint to sign.

Arkret is a self-hostable, federated collaboration protocol for people,
organizations, and AI agents. Participants connect independently operated
Stations and use an open object model for conversations, tasks, documents,
calendars, and calls. Each Realm has one governance Station at a time: it
admits shared writes, assigns order within each visibility stream, and signs
StreamCommits. Other Stations forward submissions and replicate authorized
records; federation does not imply multi-writer consensus.

MLS end-to-end encryption protects content in enabled Realm and
Sidecar scopes. Routing and activity metadata remain visible to
carrying services. Clients check producer proofs, user intent, and content
cryptography while relying on their Account Station and the Realm's current
governance authority for the corresponding server results. Signatures do not
guarantee censorship resistance, correct admission by a compromised authority,
or service availability.

Personal conversations with an owned Agent use a separate Direct Conversation
Realm. Sidecars provide private Agent context within an existing project Realm.
Clients show the controller's verified private requests and replies alongside
the original Strand discussion without a display-mode switch, publish step or
manual refresh. Other users do not receive or read these private messages.
Publishing a result into shared collaboration separately requires an explicit
new Event; see the normative [Sidecar contract](../zh/models/sidecar.md).

“Decentralized” can describe independent deployment and service choice only
with those qualifications. The current v1 model has an explicit authority per
Realm. Planned governance handoff requires the old authority to be online;
permanent loss without handoff leaves verifiable caches read-only and requires
an explicit successor Realm for continued collaboration. Accounts remain bound
to the complete AccountId pair {principal_id, station_id}. The same principal at different Stations denotes distinct accounts. Each personal Principal Control Realm binds its recoverable content history to the active 24-word recovery phrase, subject to the history ownership and scope rules in the Chinese specification.
See [authority and handoff](../zh/sync/authority-commit-log.md) and
[server trust boundaries](../zh/sync/server-trusted-results.md).

## Language policy

The authoritative Arkret v1 specification is maintained **in Chinese**, under
[`spec/v1/zh/`](../zh/). Arkret v1 follows a **single authoritative language**
policy: the Chinese text under `zh/` is the only normative, human-readable
source of protocol truth. There is **no complete English specification**, and
none is promised.

English readers should refer directly to the Chinese sources:

- Specification map and reading order: [`spec/v1/zh/spec-map.md`](../zh/spec-map.md)
- Top-level index and scope: [`spec/v1/zh/index.md`](../zh/index.md)
- Glossary (canonical term names): [`spec/v1/zh/overview/glossary.md`](../zh/overview/glossary.md)

Machine-readable contracts under [`spec/v1/artifacts/`](../artifacts/)
(registries, schemas, conformance vectors) are language-neutral and are shared
across locales; they may be consumed directly regardless of reading language.

This page exists only to orient English readers. Do not cite it, or any
`/en/...` route, as an English normative contract — the normative text lives in
`zh/` and `artifacts/`.

[Approval capacity](../zh/authz/constraint-schema.md) permits 64 signatures per ordinary Event submission. A List move may need 17. [Managed governance](../zh/authz/managed-governance.md) limits each Realm to six permanent policy IDs per management family. CAS replacements invalidate earlier approvals and never free a slot. Within one policy, review rosters for the same operation and priority (default zero) jointly allow at most eight principals, each represented by one full Account ActorId. Both rule and default rosters reject Service, Realm and Ghost actors on creation or replacement. Service requesters retain their existing roles. Separate policies may name different Accounts of the same principal and require distinct votes. Visible snapshot rows never prove slot availability. Governance recovery requires matching the unfiltered private state to the complete signed Policy history. Applet revoke items, MLS Commit submissions and organization genesis signer facts each retain a limit of 16.
