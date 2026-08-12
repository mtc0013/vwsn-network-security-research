# SDN-CSS vs OpenDaylight Clustering vs ONOS Distributed Core
## Comparison for VWSN High Availability Deployments

**Dr. Mohammad Equebal Hussain**  
PhD Thesis: *Network Security for VWSN in Cloud Computing*, SGVU 2018–2023

---

## One-Sentence Summary

> **SDN-CSS** is a lightweight, purpose-built cluster synchronization layer for VWSN-scale SDN deployments, optimised for low resource overhead and simplicity — occupying a different niche than the enterprise-grade, feature-rich clustering of **OpenDaylight (Akka)** and the cloud-native distributed design of **ONOS**.

---

## Comparison Table

| Dimension | SDN-CSS (This Thesis) | OpenDaylight Clustering | ONOS Distributed Core |
|:---|:---|:---|:---|
| **Architecture** | Lightweight CSS module on top of any SDN controller; heartbeat + lock distribution | Akka actor framework; Raft consensus for distributed state | Built-in distributed kernel (AtomixMap, Raft); peer-to-peer cluster |
| **Consensus Protocol** | Heartbeat + configurable TTL + master election | Raft (via Akka Cluster) | Raft (via Atomix) |
| **Min. Cluster Nodes** | 2 (active + standby) | 3 (for Raft quorum) | 3 (for Raft quorum) |
| **Failover Time** | < 2s (configurable TTL) | 1–5s (Raft election timeout) | 1–3s (tunable) |
| **Memory Overhead / Node** | Low (~50–100 MB) | High (1–4 GB JVM heap) | High (1–3 GB JVM heap) |
| **CPU Overhead** | Minimal (heartbeat + lock msgs) | Moderate–High (Akka actor messaging) | Moderate (Atomix replication) |
| **Deployment Complexity** | Low — simple config file, no external dependencies | High — OSGi container, Karaf, Maven build | Medium–High — ONOS cluster bootstrapping |
| **State Synchronization** | IP multicast for cluster messages; shared disk/config | Akka distributed data (CRDTs, gossip) | AtomixMap with strong consistency |
| **Consistency Model** | Eventually consistent (TTL-based) | Strong (Raft) or eventual (gossip) | Strong (Raft) per resource type |
| **Flow Table HA** | Controller-state replicated on failover | Full distributed flow table (DDFL) | Distributed flow objective store |
| **Target Scale** | Small–medium VWSN deployments (< 100 switches) | Enterprise (100s of switches) | Carrier/cloud (1000s of devices) |
| **VWSN Suitability** | ✅ Excellent — designed for resource-constrained sensor networks | ⚠️ Over-engineered — JVM overhead exceeds VWSN node budget | ⚠️ Over-engineered — designed for SP-grade deployments |
| **5G / NFV Integration** | Planned (future scope) | Native (OpenStack integration) | Native (P4, Segment Routing) |
| **Licensing** | Research prototype (open) | Apache 2.0 | Apache 2.0 |
| **Maturity** | Research prototype (proof of concept) | Production-grade (Fluorine+) | Production-grade (Kingfisher+) |
| **Learning Curve** | Low — simple Python/CLI interface | High — OSGi, Karaf, Yang models | High — Java, Atomix, distributed systems |

---

## Architectural Diagrams (Text)

### SDN-CSS Architecture (Thesis)
```
        Application Layer
              │
    ┌─────────▼─────────────────────────────┐
    │          SDN-CSS Module               │
    │  ┌──────────┐   ┌──────────────────┐  │
    │  │ Heartbeat│   │  Lock Distribution│  │
    │  │ Monitor  │   │  (Master Select) │  │
    │  └──────────┘   └──────────────────┘  │
    └─────────────────────────────────────-─┘
              │ IP Multicast
    ┌─────────┴──────────┐
    │                    │
  [Controller 1]   [Controller 2]   ...
  (Active/Master)  (Standby)
              │
        Forwarding Layer (VWSN nodes / OpenFlow switches)
```

### OpenDaylight Clustering (Akka)
```
    [ODL Controller 1]──Akka──[ODL Controller 2]──Akka──[ODL Controller 3]
          │                         │                         │
          └─────────── Raft Consensus (quorum = 2/3) ─────────┘
          │
          │  OSGi / Karaf Container (~2-4 GB JVM)
          │  Distributed Datastore (MD-SAL)
          │
    [Network Devices (OpenFlow)]
```

### ONOS Distributed Core
```
    [ONOS Node 1]────[ONOS Node 2]────[ONOS Node 3]
          │               │               │
          └──── Atomix (Raft) Cluster ────┘
          │               │
       [Devices]       [Devices]
    (P4, OpenFlow,    (P4, OpenFlow,
     NETCONF, gNMI)    NETCONF, gNMI)
```

---

## Key Differentiator: Why SDN-CSS for VWSN?

### The VWSN Deployment Context
A typical VWSN deployment consists of:
- 5–50 virtual sensor nodes (VMs or Docker containers)
- 2–5 SDN-enabled virtual switches
- 1–3 controller nodes on cloud instances

**Cloud budget constraint:** A small Azure/AWS instance (2 vCPU, 4 GB RAM) cannot
comfortably run OpenDaylight (which requires 4–8 GB JVM heap alone).

### The Niche SDN-CSS Fills

```
Deployment Scale and Resource Budget:

Low budget / Small scale ──────────────────────── High budget / Enterprise scale
         │                                                         │
    [SDN-CSS]              [Floodlight HA]        [OpenDaylight]  [ONOS]
    (This thesis)          (lightweight)          (enterprise)    (carrier)
         │                                                         │
    VWSN / IoT ──────────────────────────────────── SP / Cloud Native
```

---

## Examiner Defence: "Why Not Just Use OpenDaylight?"

> *"OpenDaylight and ONOS are excellent production-grade solutions for enterprise and carrier networks. However, they impose significant resource requirements — OpenDaylight's Karaf container alone requires 4–8 GB of JVM heap, which exceeds the total RAM budget of many IoT edge cloud instances running VWSN workloads. SDN-CSS was designed from the ground up for the VWSN resource envelope: lightweight heartbeat-based failover, minimal memory footprint, IP multicast for efficient cluster messaging, and a simple configuration interface that does not require deep distributed systems expertise to operate. It occupies the same design space as lightweight IoT-specific orchestrators — pragmatic rather than feature-complete. An explicit comparison table against ODL and ONOS, as presented in this document, would have strengthened the thesis's positioning of SDN-CSS — that is an acknowledged gap in the manuscript."*

---

## When Would You Choose Each?

| Use Case | Recommended Solution |
|:---|:---|
| VWSN on small cloud instance (≤ 4 GB RAM) | **SDN-CSS** |
| University lab or research prototype | **SDN-CSS** |
| Enterprise SDN with 50+ switches | **OpenDaylight** |
| Carrier/SP network with P4 programmable switches | **ONOS** |
| 5G RAN control plane | **ONOS** |
| OpenStack-integrated cloud networking | **OpenDaylight** |
| Edge IoT with Docker-based controllers | **SDN-CSS** (or Floodlight) |

---

## Future: SDN-CSS + NFV → 5G Network Slicing

The thesis (Chapter 5, Conclusion) explicitly states:  
> *"The suggested SDN-CSS architecture may be developed into a full-fledged cluster, along with NFV, which is helpful for the 5G network slicing concept."*

This positions SDN-CSS as a research prototype on the path toward a production-grade
IoT-optimised controller HA solution — not a replacement for ODL/ONOS in their target domains.
