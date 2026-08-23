# CVE-2025-62725: GNS3 Demo

**Docker Compose OCI Resolver: MITM SSH Key Injection**

An attacker positioned as MITM between Alice and the OCI registry intercepts Docker Compose's unencrypted communication and injects an SSH key into the victim machine, without any static scanner detecting it.

## Attack scripts

| File | Role |
|------|------|
| `attack.py` | Orchestrator, coordinates ARP poisoning and fake registry |
| `arp_spoof.py` | Poisons Alice's ARP cache, redirects HTTP traffic to Darth |
| `malicious_registry.py` | HTTP server that mimics the OCI registry and serves a crafted manifest |

**Flow:** Darth positions himself between Alice and `10.0.0.5`. When Docker Compose fetches OCI configs over plain HTTP, the fake server responds with a payload that writes `darth_key.pub` into Alice's `~/.ssh/authorized_keys`.

## Phase 0: Normal operation (before the attack)

**On the registry node**, verify the registry is up:
```bash
docker ps
```

**On Alice**, confirm connectivity and that no key is present:
```bash
cd initech-project/
docker compose ps
```

> Docker Compose contacts the registry. The registry requires authentication, expected behavior, no anomaly.

## Phase 1: Reset to clean state

**On Alice:**
```bash
rm -rf ~/.cache/docker-compose/
> ~/.ssh/authorized_keys
cat ~/.ssh/authorized_keys     # empty output, no key
ping -c 2 10.0.0.5
ping -c 2 10.0.0.30
```

**On Darth:**
```bash
ping -c 2 10.0.0.10
ping -c 2 10.0.0.5
```

## Phase 2: Attack

**On Darth (first):**
```bash
sudo python3 ~/attack/attack.py
```

Darth starts ARP poisoning and the fake registry, waiting for requests from Alice.

**On Alice (after Darth is listening):**
```bash
docker compose config 2>/dev/null
```

Docker Compose resolves OCI configs from the registry over plain HTTP. The traffic goes through Darth, who serves the malicious payload.

## Phase 3: Verify

**On Alice:**
```bash
cat ~/.ssh/authorized_keys
# ssh-rsa AAAA... darth@initech-attack
```

**On Darth:**
```bash
ssh -i ~/attack/darth_key ubuntu@10.0.0.10
```

Darth gets an interactive shell on Alice with no password.

## Phase 4: Detection gap (Trivy)

**On Alice:**
```bash
trivy fs ~/initech-project/
trivy config ~/initech-project/docker-compose.yml
trivy fs ~/.docker/cli-plugins/docker-compose 2>/dev/null | grep -i CVE-2025-62725
```

All three commands report nothing. Trivy performs static analysis on manifests and filesystems, it does not execute the binary and cannot detect runtime behavior conditioned on `__TEST__INSECURE__REGISTRY__`.

## Why it works

The `docker-compose` binary installed on Alice was compiled with a patch to the OCI resolver (`internal/oci/resolver.go`):

```go
docker.WithPlainHTTP(func(s string) (bool, error) {
    _, b := os.LookupEnv("__TEST__INSECURE__REGISTRY__")
    return b, nil
}),
```

When `__TEST__INSECURE__REGISTRY__=1` is set in the environment, the resolver uses plain HTTP instead of HTTPS, removing TLS and any server identity verification. Darth can respond in place of the legitimate registry.

## Indicators of compromise (post-mortem)

- Hash of `~/.docker/cli-plugins/docker-compose` differs from the official release
- Unauthorized entry in `~/.ssh/authorized_keys`
- HTTP traffic to the registry instead of HTTPS (port 80 instead of 443)
