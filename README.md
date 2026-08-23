# Docker Security Vulnerabilities

Technical presentation and live attack demo for the **Network & Systems Security** course — A.A. 2025/26.

The project covers the Docker threat landscape from the daemon API to the kernel layer, analyzing real CVEs, supply chain attack vectors, and architectural mitigations. It includes a live GNS3 demo that reproduces **CVE-2025-62725**, an OCI resolver MITM vulnerability that injects an SSH key into a victim machine without triggering any static scanner.

---

## Contents

**Slide deck** (`slides/`) — standalone HTML presentation, no build step required. Topics covered:

- Docker architecture internals — `dockerd`, `containerd`, `runc`, namespaces, cgroups
- The Docker attack surface — daemon API exposure, supply chain, runtime escape, kernel exploitation
- Real CVEs — SSRF + privilege escalation, null root passwords, OCI resolver MITM
- Mitigations and BCPs — mTLS, digest pinning, Sigstore Cosign, Rootless Mode, Falco eBPF, Trivy

**Live demo** (`demo/`) — GNS3 lab that reproduces CVE-2025-62725 end-to-end, from ARP poisoning to SSH access on the victim, with a Trivy scan that finds nothing.

---

## CVEs

| CVE | Description | CVSS |
|-----|-------------|------|
| CVE-2025-9074 | SSRF + Privilege Escalation — Docker Desktop internal API | 9.3 |
| CVE-2019-5021 | Null root password — Official Alpine images 3.3–3.9 | 9.8 |
| CVE-2025-62725 | OCI Resolver MITM — SSH Key Injection via plain HTTP registry | Critical |

---

## Running the slides

Open `slides/index.html` in any modern browser. Navigate with `→` / `←` or the number bar at the bottom.

```bash
# Optional: live reload during editing
pip install livereload
livereload slides/ -p 8080
```

---

## Demo

See [`demo/README.md`](demo/README.md) for the full step-by-step reproduction guide.

**Lab topology:**
```
Alice (victim)  ──────  Darth (attacker)
10.0.0.10               10.0.0.30

      │                      │
      └────── Registry ───────┘
              10.0.0.5  HTTP
```

**Attack in brief:** Darth poisons Alice's ARP cache and intercepts her plain-HTTP OCI registry traffic. The fake registry serves a malicious manifest that writes Darth's SSH public key to Alice's `authorized_keys`. `trivy fs` and `trivy config` report zero findings.

---

## Repository structure

```
docker-security-report/
├── slides/              # HTML slide deck
│   ├── index.html       # entry point
│   ├── slides.css       # shared design system
│   ├── slide-*.html
│   ├── assets/
│   └── export/          # PDF export
├── demo/                # CVE-2025-62725 GNS3 demo
│   ├── README.md        # step-by-step guide
│   ├── attack.py
│   ├── arp_spoof.py
│   └── malicious_registry.py
└── archive/             # superseded drafts
```
