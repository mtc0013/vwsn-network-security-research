# Five-Tier Security Model for VWSN in Cloud Computing

**Dr. Mohammad Equebal Hussain**  
PhD Thesis: *Network Security for Virtual Wireless Sensor Networks in Cloud Computing*  
Suresh Gyan Vihar University (SGVU), Jaipur — 2018–2023

---

## Why Five Tiers?

The thesis abstract and Chapter 6 Summary reference both a **3-tier** and a **5-tier** security model.
The 3-tier model is fully detailed in Chapter 4. The 5-tier model represents an **extended architecture**
that was conceptualised during the research but whose two additional tiers are identified as future work.

This document explicitly articulates all five tiers — providing the complete picture for interview purposes.

---

## The Complete Five-Tier VWSN Security Model

```
┌───────────────────────────────────────────────────────────────────┐
│                   VWSN CLOUD SECURITY STACK                       │
├────────┬──────────────────────────────────────────────────────────┤
│ TIER 5 │  APPLICATION LAYER SECURITY                              │
│        │  (Extended — Future Work)                                │
│        │  • VWSN data API endpoint authentication (OAuth 2.0)     │
│        │  • Input validation & sanitisation (prevent injection)   │
│        │  • API rate limiting & abuse detection                   │
│        │  • Sensor data integrity verification (HMAC-SHA256)      │
├────────┼──────────────────────────────────────────────────────────┤
│ TIER 4 │  ORCHESTRATION & MANAGEMENT PLANE SECURITY               │
│        │  (Extended — Future Work)                                │
│        │  • Secure VWSN provisioning pipeline (signed templates)  │
│        │  • Cloud IAM: role-based VM deployment permissions       │
│        │  • SDN-CSS cluster management traffic encryption (TLS)   │
│        │  • Audit logging for all orchestration events            │
├────────┼──────────────────────────────────────────────────────────┤
│ TIER 3 │  NETWORK & DATA SECURITY          [FULLY IMPLEMENTED]    │
│        │  • Virtual Firewall (vFW) between VWSN clusters          │
│        │  • VLAN-based micro-segmentation using NACLs             │
│        │  • RSA-2048 / AES-256 hybrid encryption (data-in-transit)│
│        │  • DLP policies for cloud data exfiltration prevention   │
│        │  • Aho-Corasick IDS for payload signature matching       │
├────────┼──────────────────────────────────────────────────────────┤
│ TIER 2 │  VIRTUALIZATION & HYPERVISOR SECURITY [FULLY IMPLEMENTED]│
│        │  • XEN Dom0 / DomU strict isolation boundary enforcement │
│        │  • VM-to-VM traffic interception prevention              │
│        │  • Hypervisor integrity monitoring and patch management  │
│        │  • Docker namespace isolation + seccomp + AppArmor       │
│        │  • Resource quota enforcement (CPU cgroups, memory caps) │
├────────┼──────────────────────────────────────────────────────────┤
│ TIER 1 │  PHYSICAL & INFRASTRUCTURE SECURITY [FULLY IMPLEMENTED]  │
│        │  • Physical access control to cloud host hardware        │
│        │  • Hardware-based TPM (Trusted Platform Module)          │
│        │  • Secure boot + firmware integrity verification (UEFI)  │
│        │  • Physical network isolation and out-of-band management │
│        │  • Data centre physical security (CCTV, biometric)       │
└────────┴──────────────────────────────────────────────────────────┘
```

---

## Tier-by-Tier Description

### TIER 1 — Physical & Infrastructure Security ✅ (Implemented)

The foundation of the entire security stack. No software security control can compensate
for physical compromise of the host hardware.

**Key Controls:**
- Physical access control to cloud data centre (biometric, CCTV, mantrap)
- Hardware-rooted trust via Trusted Platform Module (TPM 2.0)
- Secure boot chain: UEFI → Bootloader → Hypervisor verified at each stage
- Physical network isolation: VWSN management traffic on isolated OOB network
- Hardware Security Module (HSM) for key storage

**Threat addressed:** Physical tampering, cold-boot attacks, supply-chain compromise

---

### TIER 2 — Virtualization & Hypervisor Security ✅ (Implemented)

The hypervisor (XEN/KVM/VMware) is the most critical software component in the VWSN stack.
A compromised hypervisor compromises all hosted VWSN nodes simultaneously.

**Key Controls:**
- XEN: Dom0 (privileged management domain) strictly isolated from DomU (VWSN VMs)
- VM-to-VM communication only through defined virtual network fabric (no direct memory sharing)
- Hypervisor minimal trusted computing base (TCB) — disable unused hypercalls
- Docker: kernel namespace isolation (PID, NET, MNT, UTS, IPC, USER namespaces)
- seccomp profiles to restrict syscall surface of each VWSN container
- AppArmor/SELinux mandatory access control profiles
- Resource limits: CPU shares, memory cgroups, I/O bandwidth per VWSN node

**Threat addressed:** VM escape, hypervisor exploits, inter-VM side-channel attacks, resource exhaustion (DoS)

---

### TIER 3 — Network & Data Security ✅ (Implemented)

Secures inter-VWSN communication and protects sensor data at rest and in transit.

**Key Controls:**
- Three-layer virtual network model:
  - Layer A — Routing Layer: VLAN segmentation between VWSN clusters
  - Layer B — Firewall (Middle Layer): vFW with stateful packet inspection
  - Layer C — Shared Network Layer: NACLs, MAC isolation on cloud fabric
- RSA-2048 for VWSN node identity and key exchange
- AES-256 for bulk sensor data encryption (hybrid model)
- DLP engine: regex + proximity scoring for cloud data exfiltration prevention
- Aho-Corasick (RACE) engine: multi-pattern IDS for MQTT/CoAP payload inspection

**Threat addressed:** Man-in-the-middle, packet sniffing, data exfiltration, command injection

---

### TIER 4 — Orchestration & Management Plane Security 🔲 (Future Work)

When VWSN nodes are provisioned, migrated, or de-provisioned, the orchestration plane
must be secured. An attacker controlling the orchestration plane can spin up malicious
VWSN VMs or redirect sensor data streams.

**Proposed Controls:**
- Signed VM templates: only cryptographically verified VWSN images can be deployed
- Cloud IAM with least-privilege roles: separate roles for VWSN provisioning, monitoring, data access
- SDN-CSS management traffic encrypted with mutual TLS (mTLS) between cluster nodes
- Immutable audit log for all orchestration events (VM creation, deletion, migration)
- Policy-as-code: VWSN deployment rules enforced by OPA (Open Policy Agent)

**Threat addressed:** Rogue VM deployment, privilege escalation via orchestration API, SDN controller poisoning

---

### TIER 5 — Application Layer Security 🔲 (Future Work)

The topmost tier secures the VWSN data APIs and application interfaces that expose
sensor data to consumers (dashboards, analytics pipelines, third-party systems).

**Proposed Controls:**
- OAuth 2.0 / OpenID Connect for VWSN data API authentication
- HMAC-SHA256 payload signing: each sensor reading signed by its VWSN node's private key
- Input validation & schema enforcement at API gateway (prevent JSON injection, XXE)
- API rate limiting: prevent scraping of sensor data streams
- TLS 1.3 mandatory for all API endpoints; HSTS enforced
- SIEM integration: API anomaly detection (unusual query patterns, bulk exports)

**Threat addressed:** API abuse, sensor data tampering, PII extraction, unauthorised bulk data access

---

## Interview Defence: "Where Is the 5-Tier Model in Your Thesis?"

> *"The thesis fully implements and validates the three foundational tiers (Tiers 1–3), which form the security model presented in Chapter 4. Tiers 4 and 5 were conceptualised during the research and are explicitly identified in the Future Scope chapter. The reference to a '5-tier model' in the Chapter 6 summary reflects this complete conceptual architecture. The two extended tiers — Orchestration Security and Application Layer Security — map directly to the emerging zero-trust architecture framework, and their implementation constitutes my primary research agenda for the next grant cycle."*

---

## STRIDE Validation of All Five Tiers

| Threat (STRIDE) | T1 Physical | T2 Hypervisor | T3 Network/Data | T4 Orchestration | T5 Application |
|:---|:---:|:---:|:---:|:---:|:---:|
| **S**poofing | TPM | Dom0 isolation | RSA auth | mTLS | OAuth 2.0 |
| **T**ampering | Secure boot | Read-only rootfs | AES-256 | Signed templates | HMAC signing |
| **R**epudiation | Physical CCTV | Hypervisor logs | DLP audit log | Immutable audit | SIEM log |
| **I**nformation Disclosure | HSM key storage | VM isolation | DLP + NACLs | IAM least-priv | TLS 1.3 |
| **D**enial of Service | Physical security | cgroups limits | vFW rate-limit | OPA policy | API rate-limit |
| **E**levation of Privilege | TPM attestation | Hypervisor TCB | VLAN segmentation | OPA enforcement | RBAC |

✅ = Implemented in thesis &nbsp;&nbsp; 🔲 = Proposed future work
