# Docker Security Vulnerabilities: Presentation Outline

## Slide 1: Title & Docker Architecture Overview
*   **Topic:** Docker Security Vulnerabilities: Architectural Flaws, Runtime Exploits, and Cryptographic BCPs.
*   **Core Architecture:** Breakdown of the Docker Daemon (`dockerd`), `containerd`, and the OCI runtime (`runc`). 
*   **Isolation Primitives:** Linux Namespaces (logical isolation of PID, NET, MNT) and Cgroups (resource accounting).
*   **Architectural Reality & Baseline Rule:** Unlike Type-1 hypervisors, containers execute directly on a shared host OS kernel. Because isolation relies entirely on software primitives, **operating the host on the current kernel version always** is a strict, non-negotiable structural requirement to prevent local kernel-level exploits from bypassing these logical barriers.

## Slide 2: The Docker Attack Surface
*   **Layer 1 - Kernel:** Unpatched local privilege escalations (LPEs) affecting the shared kernel.
*   **Layer 2 - Daemon/Network:** Unauthenticated REST APIs (TCP 2375), exposed Docker sockets (`/var/run/docker.sock`), and `iptables` NAT bypasses.
*   **Layer 3 - Runtime:** Misconfigured Linux capabilities and OCI runtime exploits (container escapes).
*   **Layer 4 - Supply Chain:** UnionFS layer inheritance flaws, mutable tags, and unsigned images.

## Slide 3: Topic 1 - Daemon Space & Network Architecture (CWE & Context)
*   **CWE Taxonomy:** **CWE-668** (Exposure of Resource to Wrong Sphere) and **CWE-269** (Improper Privilege Management).
*   **Technological Context:** The core vulnerability in Docker networking occurs when the strict isolation between the **Management Plane** (the Daemon API) and the **Data Plane** (untrusted container networks) collapses.
*   **Criticism 1 · The Socket Anti-Pattern:** Mounting `/var/run/docker.sock` is a legacy BCP for CI/CD pipelines. This practice is fundamentally flawed — it bridges the two planes, granting any downloaded image identical root authority over the host Engine.
*   **Criticism 2 · Firewall Bypass (`iptables`):** Docker's routing engine dynamically injects rules into the `PREROUTING` NAT chain. This silently overrides host firewalls (e.g., UFW) operating at the `INPUT` chain, exposing container ports without administrator awareness.
*   **Criticism 3 · Desktop Design Trade-offs:** Docker Desktop's hidden VM architecture deliberately blurs network boundaries to enable macOS/Windows development — prioritizing developer convenience over strict plane separation.

## Slide 4: Topic 1 - Real-World Case (CVE-2025-9074)
*   **Classification:** SSRF + Privilege Escalation · CVSS **9.3** · Docker Desktop (all platforms)
*   **Root Cause (CWE-668 in action):** The internal Engine API sat fully unauthenticated on the default container subnet (`192.168.65.7:2375`) — a direct consequence of Desktop's VM-bridge architecture.
*   **Attack Chain:**
    1.  **Initial Access** — Attacker exploits any standard application vulnerability to gain a shell inside an unprivileged container.
    2.  **Plane Crossing (SSRF)** — From the data plane, attacker fires a bare HTTP POST at the management API: `POST http://192.168.65.7:2375/containers/create`.
    3.  **Malicious Deployment** — The Daemon, receiving an unauthenticated request it fully trusts, spawns a new container with the physical host root filesystem mounted (`-v /:/host`).
    4.  **Host Compromise** — Attacker pivots into the new container, holding unrestricted read/write access to the underlying host OS.
*   **Takeaway:** A single plane-boundary failure converts a low-privilege web exploit into a full host takeover.

## Slide 5: Topic 1 - Modern BCPs (Daemon & Network Defenses)
*   **Strategic Objective:** Enforce strict, cryptographically verifiable separation between the Management Plane and the Data Plane.
*   **Eliminating the Socket Anti-Pattern:** Remove `/var/run/docker.sock` from CI/CD pipelines entirely. Replace with daemonless build engines (Podman, Buildah) or Rootless Docker-in-Docker — both execute builds inside an unprivileged user namespace without exposing the host Daemon.
*   **API Authentication (mitigating CWE-668):** Port `2375` must never be exposed. Mandate **mutual TLS (mTLS)** for all remote Engine APIs — client and server each authenticate against a private CA, cryptographically enforcing plane boundaries.
*   **Blocking Internal SSRF (Docker Desktop):** Enable **Enhanced Container Isolation (ECI)**. ECI cryptographically prevents containers from routing traffic to VM-internal management subnets, directly eliminating the CVE-2025-9074 attack surface.
*   **Resolving the `iptables` Bypass:** Bind all container ports exclusively to loopback (`127.0.0.1:PORT:PORT`). Route all external traffic, TLS termination, and firewalling through a dedicated **Reverse Proxy** (Nginx / Traefik), restoring full administrator control over the network boundary.

## Slide 6: Topic 2 - Supply Chain & Image Insecurity (CWE & Context)
*   **CWE Taxonomy:** **CWE-1104** (Use of Unmaintained Third-Party Components) and **CWE-494** (Download of Code Without Integrity Check).
*   **Technological Context:** Containers rely heavily on base images downloaded from public registries. The immutable layer graph of UnionFS (Overlay2) dictates that a child image inherits the complete security posture (and vulnerabilities) of its ancestors.
*   **Criticism 1 · The Mutable Tag Trap:** Relying on tags like `:latest` or `:stable` is broken. Registry publishers can silently overwrite tags with completely different layer hashes, destroying build determinism and injecting zero-days without notice.
*   **Criticism 2 · Architectural Obsoletion of Docker Content Trust (DCT):** Direct criticism of legacy Notary v1/DCT. Retiring DCT is an industry baseline due to severe structural limitations: it breaks modern OCI registry specifications, requires immense external database infrastructure, and fails because it cannot handle multi-signature approval chains required by modern enterprise workflows.

## Slide 7: Topic 2 - Real-World Supply Chain Attack (CVE-2019-5021)
*   **Classification:** Missing/Null Authentication · CVSS **9.8** · Official Alpine Linux Base Images
*   **Root Cause (CWE-1104 in action):** Official Alpine Docker images (versions 3.3 to 3.9) shipped to millions of production pipelines with a blank/null password explicitly left active for the root user account.
*   **Attack Mechanics & Cascade:**
    1.  **Upstream Flaw** — The unauthenticated root configuration exists silently within the official, trusted base layer on public registries.
    2.  **Downstream Inheritance** — A developer builds an application using `FROM alpine:3.8`. Because of UnionFS layer mapping, the vulnerability is irreversibly hard-baked into their enterprise production image.
    3.  **Exploitation Loophole** — Even if the runtime drops container privileges to a non-root user, an attacker achieving local code execution can call `su` to instantly escalate to root *inside* the container without a password.
*   **Amplification Factor:** Malicious typosquatting on public registries leverages this exact architectural layer-inheritance model to poison thousands of downstream corporate projects simultaneously.

## Slide 8: Topic 2 - Modern BCPs (Image Integrity, OCI Artifacts & Cosign)
*   **Strategic Objective:** Enforce strict cryptographic provenance and absolute byte-for-byte build determinism across an un-tamperable supply chain.
*   **Tag Hardening via Immutable Digests:** Deprecate mutable semantic tags entirely. Mandate the use of unique SHA256 content hashes natively in the code (`FROM alpine@sha256:d5a1e...`). This completely prevents silent image overrides.
*   **Modern Image Signing & Keyless PKI (Sigstore Cosign):** The modern BCP replacing DCT. Sign signatures directly as Native OCI artifacts stored inside the registry. Utilizing **keyless signing** via short-lived certificates tied to cryptographic OIDC identities (e.g., matching a verified GitHub Actions pipeline), eliminating the massive security risk of managing and leaking long-lived private keys.
*   **Enterprise Multi-Signature Verification (Notary Project v2 / Notation):** Utilizing OCI-compliant Notary v2 to support multi-signature verification, allowing vendor validation, CI build confirmation, and static scanner approval to be cryptographically chained before the runtime layer is trusted.
*   **Policy Enforcement Gates:** Implementing admission controllers (like Kyverno or Gatekeeper) inside production clusters to evaluate signatures *before* execution, explicitly blocking any container that fails verification.

## Slide 9: Topic 3 - Secret Management (CWE & Context)
*   **CWE Taxonomy:** **CWE-798** (Use of Hard-coded Credentials) and **CWE-312** (Cleartext Storage of Sensitive Information).
*   **Bad Practice 1 · Environment Variables (`ENV`):** Passing secrets via `docker run -e PASSWORD=...` or hardcoding them via `ENV` in a Dockerfile. These credentials remain completely visible in cleartext inside `docker inspect`, leak into server log streams, are exposed globally via host memory files (`/proc/<pid>/environ`), and surface inside application crash logs.
*   **Bad Practice 2 · UnionFS Build Contamination:** Utilizing the standard `COPY secret.json /app/` directive inside a multi-layer build sequence. Even if a subsequent instruction like `RUN rm /app/secret.json` is executed, the file is only marked with a whiteout flag in the upper layer. The secret remains fully intact, persistent, and extractable by running a basic `docker history` or parsing the underlying `Overlay2` disk blocks.
*   **Modern Cryptographic Good Practice:** Enforcing BuildKit transient mounts (`RUN --mount=type=secret`) which inject the asset strictly into temporary volatile memory during compile time. For production clustering, secrets must be injected at runtime using encrypted orchestration storage (e.g., Docker Swarm Secrets using **AES-256-GCM** via memory-only `tmpfs` mounts).

## Slide 10: Topic 4 - Hardening & Build Optimization (Docker Security BCPs)
*   **Strategic Objective:** Minimize runtime privilege profiles and optimize image compilation architecture to isolate vulnerabilities.
*   **Runtime Principle of Least Capability:** By default, Docker containers run with an excessive set of Linux kernel capabilities. Hardening mandates executing containers with `--cap-drop=ALL` followed by explicitly white-listing only required primitives (e.g., `--cap-add=NET_BIND_SERVICE`).
*   **Filesystem Immobilization:** Running containers via the `--read-only` flag. This locks down the container instance's volatile layers, completely blocking an attacker from downloading post-exploitation tools, dropping rootkits, or editing web configurations.
*   **Security Architecture of Multi-Stage Builds:** A fundamental BCP for writing secure Dockerfiles. Splitting compilation into separated stages (`FROM golang AS builder` vs `FROM scratch`).
*   **Attack Surface Reduction:** The compilation environment contains highly dangerous tools (compilers, package managers, `curl`, git, bash). By copying *only* the compiled static binary into a final, completely empty (`scratch`) or minimal distroless base layer, the final execution runtime possesses an absolute minimal footprint, entirely robbing an attacker of post-compromise "living-off-the-land" binaries.

## Slide 11: Topic 4 - Advanced Architectural Controls (Docker Rootless & ECI)
*   **Docker Rootless Mode (Mitigating CWE-250):** The definitive architectural defense pattern. This decouples the entire Docker system from the host OS's administrative account.
*   **User Namespace Remapping:** Both the primary Docker management daemon (`dockerd`) and the container processes execute completely inside an unprivileged user namespace allocated to a non-root host user.
*   **Authority Decoupling:** Inside the container, the user process appears and operates with full root privileges (UID 0). However, via namespace mapping, this maps down to a standard unprivileged user ID (e.g., UID 100155) on the host system. Consequently, any native kernel-bypass or container breakout yields exactly zero root capabilities on the host hardware.
*   **Enhanced Container Isolation (ECI):** Advanced modern security profile settings that lock down container runtimes by dynamically intercepting low-level system calls, blocking manual remounting operations, and tightly controlling inter-process loopback routing.

## Slide 12: Topic 5 - Automated Governance (Trivy Static Scanning & Falco Runtime Protection)
*   **Strategic Objective:** Move from a static compliance model to continuous, real-time static and behavioral telemetry validation.
*   **Static Governance · Aqua Security Trivy:** A comprehensive shift-left vulnerability scanner built into CI/CD build gates.
*   **Capabilities:** Static inspection of target container layers to build a complete Software Bill of Materials (SBOM). It automatically correlates layer packages against live CVE feeds, checks Dockerfiles for configuration violations (e.g., detection of `--privileged` configurations or hardcoded secrets), and fails the pipeline prior to image registry publication.
*   **Runtime Behavioral Governance · Sysdig Falco:** The de facto cloud-native runtime security solution working inside kernel space.
*   **eBPF Telemetry Inspection:** Falco leverages low-overhead Extended Berkeley Packet Filters (eBPF) or kernel modules to intercept raw system calls directly at the kernel layer.
*   **Behavioral Rules & Alerts:** Falco runs a real-time rule evaluation engine. It fires immediate security threat alerts when it detects anomalous behavioral signatures inside a container context—such as an unexpected spawning of a shell from a web application (`sh` inside `nginx`), modification of system binary files, or attempts to read sensitive host files like `/etc/shadow`.

## Slide 13: Part 2 - Practical Execution (GNS3 Container Escape Demo Architecture)
*   **Demo Objective:** Practical validation of architectural isolation failures by executing a complete container escape from a privileged context to gain remote host access.
*   **GNS3 Lab Topology:** Fully isolated virtual network topology consisting of an Attacker Machine (Kali Linux Desktop Node) routed directly to an unhardened, vulnerable target Linux host node running Docker Engine.
*   **Target Misconfiguration (The Flaw):** A critical container workload has been explicitly deployed with full administrative privileges using the highly discouraged `--privileged` flag.
*   **The Exploit Primitives (No CVE required):** Operating in a privileged container means complete container isolation collapse. The container inherits all Linux kernel capabilities (including `CAP_SYS_ADMIN`), bypasses Seccomp/AppArmor policies, and gains direct visibility into the host's physical storage layout (`/dev/`).
*   **Remote Attack Chain Steps:**
    1.  **Initial Foothold** — Attacker exploits an unpatched web shell or arbitrary code execution bug on a public port to trigger a reverse TCP shell, landing inside the unprivileged network context of the target container.
    2.  **Device Enumeration** — Running `fdisk -l` or checking `/dev/` from inside the privileged container allows the attacker to directly view the host machine's primary raw storage block device partitions (e.g., `/dev/sda1`).
    3.  **Host Mount Bypass** — The attacker executes a direct mount operation: `mount /dev/sda1 /mnt`. Because isolation primitives are dropped, the host kernel allows the container process to mount the underlying host OS hard drive root directory directly inside `/mnt`.
    4.  **Host Execution Pivot** — The attacker writes a persistence payload (e.g., a cron job or an SSH public key into `/mnt/root/.ssh/authorized_keys`). Alternatively, they run `chroot /mnt` to break containment entirely. This immediately escalates execution to a full, interactive root shell running directly on the host infrastructure, accessible remotely.