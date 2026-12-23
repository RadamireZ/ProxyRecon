# ProxyRecon

Proxy MITM installato sull'host che intercetta, anche in HTTPS, il traffico di
browser, tool locali e container Docker, e il DNS. Se una richiesta è identica a
una già vista, **non la invia al target** e risponde con la risposta salvata. Può
anche imparare quali header di un host non cambiano la risposta (es.
`User-Agent`) e smettere di considerarli nel confronto. Un pannello web gestisce
ogni scope (Start/Stop/Off), mostra le statistiche e il contenuto delle
richieste ed esporta/importa la cache in formato HAR.

## Come funziona

```
 processi dell'host ─ nat/OUTPUT ───────► :3129 transparent ┐
                       (UDP/TCP 53) ────► :3131 dns          │
 container Docker ── nat/PREROUTING ────► :3130 transparent  ├─ mitmdump + addon ProxyRecon ─► cache.db
                       (UDP/TCP 53) ────► :3132 dns          │   (la porta dice lo scope)
 tool con -x ─────────────────────────────► :3128 esplicito  ┘
 pannello :8090 ── stati degli scope, regole iptables, statistiche, cache, apprendimento
```

- **Motore: [mitmproxy](https://mitmproxy.org)**: MITM TLS, HTTP/1.1 e HTTP/2,
  modalità trasparente, server DNS, export/import HAR, addon in Python.
  ProxyRecon aggiunge la cache, la parte system-wide e il pannello.
- Ogni scope ha un **listener dedicato**, quindi ogni flusso sa da dove arriva e
  statistiche e stati sono separati. I listener si aprono e chiudono a caldo,
  senza riavviare il motore.
- Le regole iptables vivono in catene `PROXYRECON_*` distinte per scope: l'Off di
  uno scope rimuove solo le sue, "Spegni tutto" le rimuove tutte. Sono rimosse
  anche se il motore va in crash e quando il servizio si ferma.
- `mitmdump` gira come utente dedicato `proxyrecon`: il suo traffico in uscita è
  escluso dal redirect (niente loop). Con `connection_strategy=lazy`, quando la
  risposta arriva dalla cache il target non viene nemmeno contattato.

## Scope e stati

| Scope | Cosa intercetta | Default all'avvio |
|---|---|---|
| **Sistema** | tutti i processi dell'host: browser, tool, docker daemon (TCP 80/443 + DNS) | Off |
| **Docker** | container sulle bridge `docker0`/`br-*` (TCP 80/443 + DNS) | Off |
| **Proxy esplicito** | solo i tool configurati con `127.0.0.1:3128` | Start |

| Pulsante | Effetto |
|---|---|
| **Start** | risponde dalla cache; inoltra e salva il resto |
| **Stop** | inoltra tutto al target (nessuna risposta dalla cache) ma continua a salvare e imparare; Start riprende da lì |
| **Off** | il traffico dello scope non passa più dal proxy |
| **Spegni tutto** | tutti gli scope Off e motore fermo: nulla viene più messo in cache |

Il motore parte da solo al primo Start e si ferma quando tutti gli scope sono Off.
I default si cambiano in `[scopes]` del config.

## Installazione

```bash
sudo scripts/install.sh     # venv in /opt/proxyrecon, config in /etc/proxyrecon, servizio systemd
sudo scripts/trust-ca.sh    # CA fidata per sistema, Firefox, Chromium, Python, Node
```

Pannello: **http://127.0.0.1:8090**. Se è già installata la versione precedente,
`install.sh` salva il vecchio config come `config.toml.v1.bak` e al primo avvio il
servizio sposta la vecchia cache in `cache.db.v1.bak`: il formato è cambiato.

`trust-ca.sh` installa la CA in:

| Dove | Chi la usa |
|---|---|
| `/usr/local/share/ca-certificates` + `update-ca-certificates` | curl, wget, Go (nuclei, httpx, ffuf...), OpenSSL, apt, docker daemon |
| `policies.json` di Firefox (aggiunge solo `Certificates.Install`) | Firefox |
| NSS `~/.pki/nssdb` dell'utente che lancia sudo (serve `libnss3-tools`) | Chromium/Chrome |
| `/etc/environment`: `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS` | Python requests, Node (dopo un nuovo login) |

Poi riavvia i browser e il daemon Docker (`sudo systemctl restart docker`).
`sudo scripts/trust-ca.sh --remove` annulla tutto.

### Container Docker

Ogni container ha il **proprio** store di CA: senza la CA le sue chiamate HTTPS
falliscono con un errore di certificato (HTTP e DNS funzionano comunque). Monta
il bundle dell'host:

```yaml
    volumes:
      - /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro
    environment:
      REQUESTS_CA_BUNDLE: /etc/ssl/certs/ca-certificates.crt
      NODE_EXTRA_CA_CERTS: /etc/ssl/certs/ca-certificates.crt
```

(`docker run -v ... -e ...` equivalente; per immagini RHEL/Fedora la destinazione è
`/etc/pki/tls/certs/ca-bundle.crt`.) Il DNS dei container su reti create con
`docker network create` passa dal resolver interno di dockerd, cioè dall'host:
lo intercetta lo scope **Sistema**, non Docker.

## Quando due richieste sono "uguali"

Devono coincidere metodo, schema, host, porta, path, query e body (byte per byte)
e **tutti gli header** tranne quelli in `cache.ignore_headers` (di default solo
quelli hop-by-hop o del proxy). La query viene normalizzata: l'ordine dei
parametri non conta (`sort_query`) e i parametri in `ignore_query_params`
(`_`, `cachebuster`, `nocache`) vengono ignorati.

Per il DNS contano nome (senza distinguere le maiuscole), tipo e classe: la stessa
domanda rivolta a resolver diversi è la stessa richiesta. La risposta salvata
riceve l'ID della nuova query e, con `respect_ttl`, scade con il TTL dei record.

Non vanno in cache: WebSocket, Server-Sent Events, corpi oltre 10 MB (passano in
streaming), errori temporanei (5xx e 429, configurabili con `skip_status`),
risposte DNS troncate, SERVFAIL e REFUSED, host fuori target. Tutto il resto sì,
**inclusi POST, errori 4xx come 404 e 403, e redirect**.

## Apprendimento

Quando la stessa risorsa (stesso metodo, URL e body) arriva con header diversi,
ProxyRecon confronta le risposte (status, body e header di risposta che
contano, come `Content-Type` e `Location`):

- **risposta identica**: è un indizio che gli header diversi non contano;
- **risposta diversa con un solo header diverso**: quell'header conta e non verrà
  mai appreso per quell'host.

Un header diventa **ignorato per l'host** dopo `min_samples` (3) risposte
identiche su almeno `min_paths` (3) risorse diverse e nessuna differenza. Le
richieste servite così sono contate come "da apprendimento". Tre protezioni:

- non apprende mai gli header in `never_learn`: cookie, autorizzazione, header
  condizionali e di codifica, e quelli tipici dei test di bypass
  (`X-Forwarded-For`, `X-Original-URL`...);
- non apprende gli header che il server dichiara in `Vary`;
- richiede più risorse diverse, quindi un fuzzing di header su un solo
  endpoint non basta a far apprendere nulla.

Nella tab **Apprendimento** del pannello vedi per ogni host e header i confronti,
lo stato e il pulsante **Blocca**/**Sblocca**.

## Target, scadenza, coalescing

- **Target** (`include_hosts`/`include_file`, `exclude_hosts`/`exclude_file`): con
  una lista include non vuota va in cache solo il traffico di quegli host;
  l'esclusione vince sempre. Pattern: `example.com`, `*.example.com`,
  `.example.com` (dominio e sottodomini), glob, IP, CIDR. I file (un pattern per
  riga) vengono riletti quando cambiano, senza riavvio. Il config di esempio
  esclude già repository e registry (Kali, Debian, Docker Hub, PyPI, npm, OCSP).
  Il traffico fuori target passa dal proxy ma non viene salvato.
- **Scadenza** (`default_ttl`, `ttl_rules`): per host e/o content-type, ad esempio
  `{ hosts = ["api.example.com"], ttl = "5m" }`. Una voce scaduta viene richiesta
  di nuovo e aggiornata. Di default nessuna scadenza.
- **Coalescing** (`coalesce`): se arrivano richieste identiche mentre la prima è
  ancora in corso, al target ne parte una sola e le altre ricevono la stessa
  risposta.

## Pannello

- Card per scope: stato, Start/Stop/Off, statistiche dello scope.
- Statistiche filtrabili per scope e protocollo (HTTP/DNS): totali, risparmiate
  (identiche / da apprendimento), non risparmiate (nuove / senza cache: scope in
  Stop, fuori target, non cacheabili), hit rate, voci salvate, dati risparmiati.
- Elenco filtrabile (testo, scope, protocollo, metodo, host, classe di stato, solo
  con hit) con dettaglio completo della richiesta e della risposta.
- **Svuota** elimina le voci che corrispondono ai filtri (tutte, senza filtri);
  **Elimina** nel dettaglio rimuove una singola voce.
- **Esporta HAR** esporta le voci filtrate (solo HTTP); **Importa HAR** carica un
  file HAR (ad esempio esportato da un browser) come voci dello scope "Importate".

## Avvertenze

- Senza `ttl_rules` la cache non scade: finché uno scope è in Start, una richiesta
  già vista riceve sempre la stessa risposta. Usa Stop per ottenere risposte
  fresche (vengono salvate solo le nuove; per aggiornarne una già salvata
  eliminala o imposta un TTL).
- **Il database contiene traffico in chiaro**: cookie, token, credenziali.
  `/var/lib/proxyrecon` è leggibile solo da root e dall'utente `proxyrecon`.
- Le app con certificate pinning rifiutano la CA: escludile dal MITM con
  `mitmproxy_options = { ignore_hosts = ['...'] }`.
- Con Sistema o Docker attivi l'HTTP/3 (UDP 443) è bloccato, così i browser
  ripiegano su TCP e passano dal proxy.
- Se `/etc/resolv.conf` punta a un resolver locale (es. systemd-resolved
  `127.0.0.53`), imposta `[dns] upstream`, altrimenti Start di Sistema viene
  rifiutato per evitare un loop.
- Il pannello ascolta solo su 127.0.0.1, rifiuta Host header estranei e le POST
  prive dell'header `X-ProxyRecon`. Non ha autenticazione: non esporlo.

## File e comandi

| | |
|---|---|
| `/etc/proxyrecon/config.toml` | configurazione (commentata) |
| `/var/lib/proxyrecon/cache.db` | cache, statistiche, apprendimento (SQLite) |
| `/var/lib/proxyrecon/mitmproxy/` | CA di mitmproxy |
| `/var/lib/proxyrecon/proxy.log` | log del motore (errori TLS dei client, ecc.) |
| `journalctl -u proxyrecon` | log del pannello |
| `sudo /opt/proxyrecon/venv/bin/proxyrecon cleanup` | rimuove regole iptables rimaste |
| `sudo scripts/uninstall.sh [--purge]` | disinstalla (con `--purge` anche dati e CA) |

## Sviluppo

Senza root funziona solo lo scope esplicito:

```toml
# dev.toml
data_dir = "/tmp/proxyrecon-dev"
[proxy]
run_as_user = ""
```

```bash
virtualenv .venv && .venv/bin/pip install -e . pytest
.venv/bin/proxyrecon serve -c dev.toml
.venv/bin/pytest tests
```

Struttura: `addon.py` (cache in mitmproxy), `cachekey.py` (impronte), `flows.py`
(flussi ↔ voci), `store.py` (SQLite, statistiche, apprendimento), `rules.py`
(target, TTL), `netredirect.py` (iptables), `controller.py` (scope e motore),
`web.py` + `static/` (pannello).
