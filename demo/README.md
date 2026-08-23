# CVE-2025-62725 — GNS3 Demo

**Docker Compose OCI Resolver — MITM SSH Key Injection**

Un attaccante posizionato come MITM tra Alice e il registry OCI intercetta la comunicazione non cifrata di Docker Compose e inietta una chiave SSH nella macchina vittima — senza che nessun tool di scansione statica lo rilevi.

---

## Topologia

```
Alice (vittima)   ──────   Darth (attaccante)
10.0.0.10                  10.0.0.30
Ubuntu 25.10               Raspberry Pi

       │                         │
       └───────── Registry ───────┘
                 10.0.0.5
                 OCI HTTP
```

---

## Script di attacco

| File | Ruolo |
|------|-------|
| `attack.py` | Orchestratore — coordina ARP poisoning e fake registry |
| `arp_spoof.py` | Avvelena la cache ARP di Alice, redirige il traffico HTTP verso Darth |
| `malicious_registry.py` | Server HTTP che imita il registry OCI e serve un manifest manipolato |

**Flusso:** Darth si interpone tra Alice e `10.0.0.5`. Quando Docker Compose richiede i config OCI via plain HTTP, il server fasullo risponde con un payload che scrive `darth_key.pub` in `~/.ssh/authorized_keys` di Alice.

---

## Fase 0 — Operazione normale (prima dell'attacco)

Verifica che il registry risponde normalmente e che nessuna chiave è presente.

**Su Alice:**
```bash
cd initech-project/
docker compose ps
```

> Docker Compose contatta il registry. Il registry richiede autenticazione — comportamento corretto, nessuna anomalia.

---

## Fase 1 — Preparazione

**Su Alice:**
```bash
rm -rf ~/.cache/docker-compose/
> ~/.ssh/authorized_keys
cat ~/.ssh/authorized_keys     # output vuoto — nessuna chiave
ping -c 2 10.0.0.5
ping -c 2 10.0.0.30
```

**Su Darth:**
```bash
ping -c 2 10.0.0.10
ping -c 2 10.0.0.5
```

---

## Fase 2 — Attacco

**Su Darth (prima):**
```bash
sudo python3 ~/attack/attack.py
```

Darth avvia ARP poisoning e il fake registry. In attesa di richieste da Alice.

**Su Alice (dopo che Darth è in ascolto):**
```bash
docker compose config 2>/dev/null
```

Docker Compose risolve i config OCI dal registry via HTTP — il traffico transita attraverso Darth, che serve il payload malevolo.

---

## Fase 3 — Verifica

**Su Alice — la chiave è stata scritta:**
```bash
cat ~/.ssh/authorized_keys
# ssh-rsa AAAA... darth@initech-attack
```

**Su Darth — accesso SSH:**
```bash
ssh -i ~/attack/darth_key ubuntu@10.0.0.10
```

Darth ottiene una shell interattiva su Alice senza password.

---

## Fase 4 — Detection gap (Trivy)

**Su Alice:**
```bash
trivy fs ~/initech-project/
trivy config ~/initech-project/docker-compose.yml
trivy fs ~/.docker/cli-plugins/docker-compose 2>/dev/null | grep -i CVE-2025-62725
```

Tutti e tre i comandi non rilevano nulla. Trivy analizza staticamente i manifest e i filesystem — non esegue il binario e non può rilevare comportamenti condizionali attivati a runtime dalla variabile `__TEST__INSECURE__REGISTRY__`.

---

## Perché funziona

Il binary `docker-compose` installato su Alice è stato compilato con una modifica al resolver OCI (`internal/oci/resolver.go`):

```go
docker.WithPlainHTTP(func(s string) (bool, error) {
    _, b := os.LookupEnv("__TEST__INSECURE__REGISTRY__")
    return b, nil
}),
```

Quando `__TEST__INSECURE__REGISTRY__=1` è impostato nell'ambiente, il resolver usa plain HTTP invece di HTTPS — eliminando TLS e con esso qualsiasi verifica dell'identità del server. Darth può rispondere al posto del registry legittimo.

---

## Indicatori di compromissione (post-mortem)

- Hash del binario `~/.docker/cli-plugins/docker-compose` diverso dalla versione ufficiale
- Voce non autorizzata in `~/.ssh/authorized_keys`
- Traffico HTTP verso il registry invece di HTTPS (porta 80 invece di 443)
