# Vigil Documentation (`CC0-1.0`)

This directory houses ExoKomodo-authored architecture guides, deployment runbooks, OS hardening checklists, and threat-model documentation for Vigil.

## Architecture & Development

- [Architecture overview](../ARCHITECTURE.md)
- [Architecture pages](./architecture/README.md): [protocol](./architecture/protocol.md), [trust and keys](./architecture/trust-and-keys.md), [server](./architecture/server.md), [platforms](./architecture/platforms.md)
- [Feature inventory](./architecture/features.md)
- [Developer onboarding](./dev-onboarding.md)
- [Upgrades and version support](./upgrades.md)
- [Release notes for 0.3.0](./releases/0.3.0.md), a draft

## Running a Server

- [Running a Vigil server](./self-hosting.md): install, HTTPS, first moderator, first rules, backup and restore, recovery, upgrades, common problems
- [The first thirty days](./first-trial.md): a checklist for a user and an ally who try Vigil on a real computer

## Moderator Guides

- [Keeping the signing key in a password manager](./signing-key-storage.md)

## Hardening & Deployment Guides

- [Linux Tier-2 Hardening & Non-`sudo` Deployment Guide](./linux-hardening.md)
- [macOS Tier-2 Hardening, MDM & Personal Self-Signing Guide](./macos-hardening.md)
- [Windows Tier-2 Hardening, WFP Service & GPO Deployment Guide](./windows-hardening.md)
- [iOS / iPadOS Tier-1 & Tier-2 Supervised MDM Hardening Guide](./ios-hardening.md)
- [Android Device Owner (Tier-2) Hardening & Provisioning Guide](./android-hardening.md)
- [Homepage Deployment (`vigil.exokomodo.com`)](./site-deployment.md)
- [Passcodes a Partner Holds](./held-passcodes.md)

## Defense-in-Depth & Privacy Guides

- [Self-Hosted DNS Gateway (`DoH`/`DoT`/`WireGuard`) & `GatewayWitness` Guide](./dns-gateway.md)
- [No Image Data: the guarantee and what checks it](./no-image-data.md)
- [Optional On-Device Local AI (`vigil-ai`) Privacy & Architecture Specification](./local-ai-privacy.md)
- [The Text Judge: how it works and how often it is wrong](./text-judge.md)

## Drafts

- [Consent, privacy policy and terms](./drafts/README.md): drafts that no lawyer has read. Do not use them yet

## Development

- [Demo Server with Seeded Data](./demo.md)

## Planning & Design References

These documents are in another repository, `exokomodo/workspace`, which you may not be able to open. They predate some current behaviour. The architecture pages above describe the code in this repository.

- [Proposal 0001: Vigil — Public-Domain, Self-Hostable Accountability & Content Blocker](https://github.com/exokomodo/workspace/blob/main/planning/proposals/0001-vigil.md)
- [Design 0001: Vigil — Cross-Platform Architecture, Threat Model & Protocol Specification](https://github.com/exokomodo/workspace/blob/main/planning/designs/0001-vigil.md)
- [ADR 0002: Approved Workspace Languages](https://github.com/exokomodo/workspace/blob/main/planning/decisions/0002-approved-workspace-languages.md)

## License

All documentation in `docs/` is dedicated to the public domain by **ExoKomodo (2026)** under **[CC0 1.0 Universal](../data/LICENSE)** (`CC0-1.0`).
