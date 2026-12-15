<div align="center">

<img src="assets/banner.png" alt="Docker Security Vulnerabilities: architecture, attack surface and common vulnerabilities" width="100%">

# 🐳 Docker Security: Attack Surface, Real CVEs & Hardening

**A deep dive into container security, from the Docker daemon API down to the kernel, with a live end-to-end exploit of a critical supply chain vulnerability.**

<p>
  <img alt="Docker" src="https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white">
  <img alt="Security" src="https://img.shields.io/badge/Container_Security-D32F2F?style=for-the-badge&logo=hackthebox&logoColor=white">
  <img alt="GNS3" src="https://img.shields.io/badge/GNS3-00B2A9?style=for-the-badge&logo=gns3&logoColor=white">
  <img alt="Python" src="https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white">
  <img alt="Flask" src="https://img.shields.io/badge/Flask-000000?style=for-the-badge&logo=flask&logoColor=white">
</p>

</div>

---

## Overview

This project maps the Docker threat landscape and demonstrates it in practice. It walks through the container runtime architecture, breaks down the real attack surface (daemon API, supply chain, runtime escape, kernel exploitation), analyzes three real-world CVEs, and closes with concrete, defensible mitigations.

The centerpiece is a **fully reproducible live exploit of CVE-2025-62725**: a man-in-the-middle attack on Docker Compose's OCI resolver that injects an attacker's SSH key into a victim machine over plain HTTP, while leaving zero traces for static scanners like Trivy.

## Highlights

- **Architecture internals.** How `dockerd`, `containerd`, and `runc` cooperate, and how namespaces and cgroups form (and break) the isolation boundary.
- **The real attack surface.** Daemon API exposure, supply chain compromise, container escape, and kernel-level exploitation, mapped end to end.
- **Three analyzed CVEs**, from SSRF and privilege escalation to a plain-HTTP OCI resolver MITM.
- **A live GNS3 lab** that reproduces CVE-2025-62725 from ARP poisoning to a root-equivalent SSH session on the victim, with custom Python tooling.
- **Defense in depth.** mTLS, digest pinning, Sigstore Cosign signing, Rootless Mode, Falco (eBPF) runtime detection, and Trivy scanning.

## CVEs analyzed

| CVE | Description | CVSS |
|-----|-------------|:----:|
| **CVE-2025-9074** | SSRF + privilege escalation in the Docker Desktop internal API | 9.3 |
| **CVE-2019-5021** | Null root password in official Alpine images 3.3 to 3.9 | 9.8 |
| **CVE-2025-62725** | OCI resolver MITM: SSH key injection via a plain-HTTP registry | Critical |

## Live demo: CVE-2025-62725

A GNS3 lab reproduces the exploit end to end. The attacker (Darth) poisons the victim's (Alice) ARP cache, intercepts her unencrypted OCI registry traffic, and serves a crafted manifest that writes an attacker-controlled key into `~/.ssh/authorized_keys`. Both `trivy fs` and `trivy config` report nothing.

```
     Alice (victim)                      Darth (attacker)
       10.0.0.10  ───────────────────────  10.0.0.30
            │                                   │
            └──────────── Registry ─────────────┘
                          10.0.0.5  (plain HTTP)
```

Custom tooling built for the attack:

| Script | Role |
|--------|------|
| `demo/attack.py` | Orchestrator: spawns the ARP spoof loop and the malicious registry |
| `demo/arp_spoof.py` | Poisons the victim's ARP cache, redirecting HTTP traffic to the attacker |
| `demo/malicious_registry.py` | Flask server mimicking the OCI registry, serving the crafted manifest |

📹 **[Watch the demo video](demo/demo_video.mp4)** · 📖 **[Full reproduction guide](demo/README.md)**

## Running the slides

The slide deck is a standalone HTML presentation, no build step required.

```bash
# Open directly
open slides/index.html        # or just open it in any modern browser

# Optional: live reload while editing
pip install livereload
livereload slides/ -p 8080
```

Navigate with `→` / `←` or the number bar at the bottom. A rendered export lives in [`slides/export/`](slides/export/).

## Repository structure

```
docker-security-report/
├── slides/              # Standalone HTML slide deck
│   ├── index.html       # Entry point
│   ├── slides.css       # Shared design system
│   ├── slide-*.html     # Individual slides
│   ├── assets/          # Diagrams and logos
│   └── export/          # Rendered PDF
├── demo/                # CVE-2025-62725 GNS3 exploit
│   ├── README.md        # Step-by-step reproduction guide
│   ├── attack.py        # Attack orchestrator
│   ├── arp_spoof.py     # ARP cache poisoning
│   ├── malicious_registry.py   # Fake OCI registry
│   └── demo_video.mp4   # Recorded walkthrough
└── archive/             # Superseded drafts
```

## Tech & tooling

`Docker` · `containerd` · `runc` · `GNS3` · `Python` · `Flask` · `Scapy` · `Trivy` · `Falco (eBPF)` · `Sigstore Cosign`

---

<div align="center">
<sub>Container security research and offensive/defensive tooling.</sub>
</div>
