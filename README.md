# Docker Security Vulnerabilities

Technical presentation for the **Network & Systems Security** course — A.A. 2025/26.

Covers Docker architectural flaws, real-world CVEs, supply chain attacks, and modern cryptographic best-current-practices (BCPs) across the full stack from the daemon API to the kernel layer. Concludes with a live container escape demonstration in GNS3.

---

## Slide Deck

| # | File | Topic |
|---|------|-------|
| 01 | `index.html` | Title & Docker Architecture — `dockerd`, `containerd`, `runc`, namespaces, cgroups |
| 02 | `slide-2.html` | The Docker Attack Surface — 4-layer taxonomy (Kernel → Daemon → Runtime → Supply Chain) |
| 03 | `slide-attack.html` | Daemon Space & Network Architecture — CWE-668, CWE-269, Management/Data Plane collapse |
| 04 | `slide-4.html` | CVE-2025-9074 — SSRF + Privilege Escalation, CVSS 9.3, Docker Desktop |
| 05 | `slide-5.html` | Modern BCPs — Daemon & Network Defenses (socket anti-pattern, mTLS, ECI, loopback binding) |
| 06 | `slide-6.html` | Protecting Docker Daemon Access — mTLS setup, SSH tunneling via `docker context` |
| 07 | `slide-7.html` | Supply Chain & Image Insecurity — CWE-1104, CWE-494, mutable tags, DCT obsolescence |
| 08 | `slide-8.html` | CVE-2019-5021 — Null root password, CVSS 9.8, Alpine 3.3–3.9, UnionFS cascade |
| 09 | `slide-9.html` | Modern BCPs — Image Integrity, SHA256 digest pinning, Sigstore Cosign, Notary v2, Kyverno |
| 10 | `slide-12.html` | Secret Management — CWE-798, CWE-312, ENV leakage vectors, UnionFS whiteout bypass, BuildKit secrets |
| 11 | `slide-insecure-ex.html` | Hardening & Build Optimization — `--cap-drop=ALL`, `--read-only`, multi-stage `FROM scratch` |
| 12 | `slide-mitig-shift.html` | Advanced Architectural Controls — Docker Rootless Mode, user namespace remapping, ECI |
| 13 | `slide-mitig-runtime.html` | Automated Governance — Trivy SBOM/CVE/lint CI gate, Falco eBPF behavioral rules |
| 14 | `slide-demo.html` | GNS3 Demo — Container escape via `--privileged`: `fdisk -l → mount /dev/sda1 → chroot /mnt` |

---

## Running the Presentation

Open `slides/index.html` in any modern browser — no build step, no server required.

**Navigation:**
- `→` / `Space` — next slide
- `←` — previous slide
- Bottom number bar — jump to any slide
- Swipe left/right on touch devices

### Development server with hot reload

```bash
# Install once
pip install livereload

# Run from repo root — auto-reloads the browser on any file change
livereload slides/ -p 8080
# → open http://localhost:8080
```

`livereload` watches the `slides/` directory and injects a WebSocket listener into the page. Any save to an HTML or CSS file triggers an instant browser refresh with no manual reload needed.

**Static server only (no hot reload):**

```bash
python3 -m http.server 8080 --directory slides/
# → open http://localhost:8080
```

---

## Repository Structure

```
docker-security-report/
├── README.md
├── scaletta.md              # full presentation outline with speaker notes
├── slides/                  # standalone HTML slide deck (open index.html)
│   ├── index.html           # slide 01 — entry point
│   ├── slides.css           # shared design system (CSS variables, layout, nav)
│   ├── slide-*.html         # slides 02–14
│   └── assets/              # images referenced by slides
├── demo/                    # CVE-2025-62725 live demo (GNS3)
│   ├── README.md            # step-by-step reproduction guide
│   ├── attack.py            # orchestratore — ARP poisoning + fake registry
│   ├── arp_spoof.py         # ARP cache poisoning (scapy)
│   └── malicious_registry.py # fake OCI registry HTTP server
└── archive/                 # superseded drafts and unrelated files
    ├── docker-security-slides.html   # original monolithic single-file version
    ├── extra-slides/                 # old slide iterations
    └── qualys/                       # unrelated brand-book project
```

---

## Technical Coverage

### CWE Taxonomy
| CWE | Name | Slide |
|-----|------|-------|
| CWE-668 | Exposure of Resource to Wrong Sphere | 03 |
| CWE-269 | Improper Privilege Management | 03 |
| CWE-1104 | Use of Unmaintained Third-Party Components | 07, 08 |
| CWE-494 | Download of Code Without Integrity Check | 07 |
| CWE-798 | Use of Hard-coded Credentials | 10 |
| CWE-312 | Cleartext Storage of Sensitive Information | 10 |
| CWE-250 | Execution with Unnecessary Privileges | 12 |

### CVEs
| CVE | Description | CVSS | Slide |
|-----|-------------|------|-------|
| CVE-2025-9074 | SSRF + Privilege Escalation — Docker Desktop internal API unauthenticated | 9.3 | 04 |
| CVE-2019-5021 | Null root password — Official Alpine images 3.3–3.9 | 9.8 | 08 |
| CVE-2025-62725 | OCI Resolver MITM — SSH Key Injection via plain HTTP registry interception | Critical | demo/ |

### BCPs Covered
- **Daemon**: mTLS (port 2376), SSH tunneling, `docker context`, ECI, loopback binding + reverse proxy
- **Supply chain**: SHA256 digest pinning, Sigstore Cosign keyless signing, Notary v2/Notation, Kyverno/OPA Gatekeeper
- **Secrets**: BuildKit `--mount=type=secret`, Docker Swarm Secrets (AES-256-GCM, tmpfs)
- **Hardening**: `--cap-drop=ALL`, `--read-only`, `FROM scratch` multi-stage builds, `no-new-privileges`
- **Architecture**: Docker Rootless Mode (uid remapping), Enhanced Container Isolation
- **Governance**: Aqua Security Trivy (SBOM, CVE, Dockerfile lint), Sysdig Falco (eBPF, behavioral rules)

---

## GNS3 Demo Architecture

### Demo 1 — Container Escape via `--privileged`

```
Kali Linux (attacker) ──→ Docker Host (target) ──→ Container (--privileged)
```

**Attack chain** — no CVE required, pure misconfiguration:
1. Reverse shell → land inside privileged container
2. `fdisk -l` → host block devices visible via `/dev/`
3. `mount /dev/sda1 /mnt` → host filesystem mounted (CAP_SYS_ADMIN)
4. `chroot /mnt` → interactive root shell on host OS

**Mitigation**: `--cap-drop=ALL` terminates the chain at step 3 (`EPERM`). Rootless Mode makes step 4 impossible (uid=100155 on host). Falco fires `CRITICAL` on the mount syscall.

---

### Demo 2 — CVE-2025-62725: OCI Resolver MITM SSH Key Injection

```
Alice (vittima) ──── Darth (MITM) ──── Registry OCI (10.0.0.5)
10.0.0.10            10.0.0.30
```

**Vulnerability**: Docker Compose with `__TEST__INSECURE__REGISTRY__=1` uses plain HTTP for OCI registry communication. An attacker on the same network intercepts the unencrypted response and returns a malicious OCI config payload.

**Attack chain**:
1. Darth poisons Alice's ARP cache — becomes MITM between Alice and the registry
2. Darth's fake OCI registry serves a crafted manifest in response to `docker compose config`
3. The payload writes Darth's SSH public key to `~/.ssh/authorized_keys` on Alice
4. Darth SSHes into Alice with no password — full shell access

**Detection gap**: `trivy fs`, `trivy config`, and `trivy fs <binary>` all report zero findings. The vulnerability is behavioral (runtime env var), not detectable by static analysis.

→ See [`demo/`](demo/README.md) for full step-by-step reproduction guide.
