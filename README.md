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
| **Sistema** | tutti i processi dell'host: browser, tool, docker daemon, container con `--network host` (TCP 80/443 + DNS) | Off |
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

Ogni container ha il **proprio** store di CA. Senza la CA del proxy i tool funzionano, ma
il loro HTTPS passa **senza cache** (HTTP e DNS sono in cache comunque; vedi
[Chi non accetta la CA](#chi-non-accetta-la-ca)). Perché ricevano le risposte dalla
cache, monta l'elenco di CA dell'host, dopo `trust-ca.sh`:

```yaml
    volumes:
      - /etc/ssl/certs/ca-certificates.crt:/etc/ssl/certs/ca-certificates.crt:ro
    environment:
      SSL_CERT_FILE: /etc/ssl/certs/ca-certificates.crt        # Python: httpx
      REQUESTS_CA_BUNDLE: /etc/ssl/certs/ca-certificates.crt   # Python: requests
      NODE_EXTRA_CA_CERTS: /etc/ssl/certs/ca-certificates.crt  # Node
```

(`docker run -v ... -e ...` equivalente; per immagini RHEL/Fedora la destinazione è
`/etc/pki/tls/certs/ca-bundle.crt`.) Il volume basta a git e ai tool in Go o Rust; le
variabili servono a Python e Node, che spesso usano un elenco proprio. Provati così: amass,
assetfinder, findomain, shosubgo, subdominator, subfinder.

Un container avviato con `--network host` è un programma dell'host come gli altri: passa da
**Sistema**, non da Docker. La cache funziona allo stesso modo, ma dai la CA a tutti: se lo
stesso programma gira sia con la CA sia senza, quello senza perde la prima connessione verso
ogni host, che da lì in poi resta senza cache per entrambi. Su una rete bridge invece ogni
container è riconosciuto a parte.

**Solo alcuni container.** Collegali a una rete dedicata e indica solo quella allo scope Docker:
gli altri, su qualunque rete, non passano dal proxy.

```bash
docker network create -o com.docker.network.bridge.name=br-proxyrecon proxyrecon
```
```toml
docker_interfaces = ["br-proxyrecon"]   # in [proxy], poi sudo systemctl restart proxyrecon
```

I container scelti partono con `--network proxyrecon` e con il volume e le variabili qui sopra. Con
lo scope in Off, o il servizio fermo, funzionano lo stesso, senza proxy.

Il DNS dei container passa dallo scope Docker, anche sulle reti create con
`docker network create`. Se però l'host usa un resolver locale (`nameserver 127.0.0.1`),
su quelle reti è dockerd a interrogarlo: lo vede solo **Sistema**.

## Chi non accetta la CA

Un programma che non si fida della CA del proxy riceverebbe solo errori di certificato.
Il suo HTTPS passa invece **intatto**, senza essere decifrato: vede il certificato vero e
funziona, ma senza cache.

- Un programma mai visto viene provato con **una sola connessione**, mentre le altre
  aspettano l'esito. Se rifiuta la CA quella connessione va persa: rilancia il tool.
  Succede solo la prima volta, poi ProxyRecon se ne ricorda, anche dopo un riavvio.
- Il programma si riconosce dalle opzioni TLS che offre (come JA3). Un container si riconosce
  da immagine, certificati montati e variabili, non dall'indirizzo, che cambia a ogni avvio.
- Se altrove accetta la CA (certificate pinning) passa solo l'host per cui la rifiuta.
- La prova si ripete da sola quando `trust-ca.sh` installa la CA, o se al container dai
  un'altra immagine, altri certificati o altre variabili. Se invece aggiungi la CA a un container
  già in esecuzione, usa **Riprova** nella tab **HTTPS senza cache** del pannello, che elenca
  i programmi non intercettati.

Chi non verifica i certificati (`curl -k`, ffuf) viene intercettato anche senza CA.
Per la stessa impronta, però, `curl -k` e `curl` sono lo stesso programma: se il secondo ha
rifiutato la CA, passano entrambi.

## Quando due richieste sono "uguali"

Devono coincidere metodo, schema, host, porta, path, query e body (byte per byte)
e **tutti gli header** tranne quelli in `cache.ignore_headers` (di default solo
quelli hop-by-hop o del proxy). La query viene normalizzata: l'ordine dei
parametri non conta (`sort_query`) e i parametri in `ignore_query_params`
(`_`, `cachebuster`, `nocache`) vengono ignorati.

Conta anche **l'indirizzo contattato**: se è diverso da quelli del nome in `Host`
(`curl --resolve`, `-H "Host: ..."` verso un altro IP, ricerca dell'origin dietro
un CDN) è un altro server, e nel pannello compare come `nome@indirizzo`. Negli
scope Sistema e Docker gli indirizzi di un nome si ricavano dal DNS che passa dal
proxy: con `[dns] enabled = false`, `/etc/hosts` o un browser in DNS-over-HTTPS non
sono noti, e ogni IP fa voce a sé.

Per il DNS contano nome (senza distinguere le maiuscole), tipo e classe: la stessa
domanda rivolta a resolver diversi è la stessa richiesta. La risposta salvata
riceve l'ID della nuova query e, con `respect_ttl`, scade con il TTL dei record.

Non vanno in cache: WebSocket, Server-Sent Events, corpi oltre 10 MB (passano in
streaming), errori temporanei (5xx e 429, configurabili con `skip_status`), pagine di
blocco (captcha, challenge, limiti superati, configurabili con `skip_text`),
risposte DNS troncate, SERVFAIL e REFUSED, connessioni autenticate con NTLM o
Negotiate, traffico di `git` (un repository non si aggiornerebbe mai), host fuori
target. Le risposte DNS-over-HTTPS scadono con il TTL dei record. Tutto il resto sì,
**inclusi POST, errori 4xx come 404 e 403, e redirect**.

## Apprendimento

Quando la stessa risorsa (stesso metodo, URL e body) arriva con header diversi,
ProxyRecon confronta le risposte. Se l'header non conta, smette di considerarlo per
quell'host, e le richieste servite così sono contate come "da apprendimento".

**`User-Agent`**: i tool di recon lo cambiano a ogni esecuzione, spesso su fonti con un
solo endpoint e pagine che non sono mai identiche. Viene quindi appreso dopo `min_samples`
(3) risposte equivalenti, anche sulla stessa risorsa se arrivano ad almeno un minuto
l'una dall'altra. Equivalenti vuol dire stesso status, stesso tipo e almeno il 90%
delle parole visibili in comune: script, markup, numeri e ID non contano. È tollerata
una differenza ogni tre conferme, e un elenco JSON lungo uguale ma con altri elementi (un
campione casuale, come quello di api.subdomain.center oltre i 500 nomi) non dice nulla.

**Gli altri header** sono spesso proprio ciò che si sta provando: servono `min_samples`
risposte identiche (status, body, `Content-Type`, `Location`...) su almeno `min_paths`
(3) percorsi diversi, senza contare la query, e nessuna differenza. Se cambiano solo
ID, token o timestamp, il confronto non dice nulla e viene ignorato.

Le protezioni:

- non apprende mai gli header in `never_learn`: cookie, autorizzazione, header
  condizionali e di codifica, e quelli tipici dei test di bypass
  (`X-Forwarded-For`, `X-Original-URL`...);
- non apprende gli header che il server dichiara in `Vary`;
- un fuzzing (tante varianti sulla stessa risorsa in meno di un minuto) non fa
  apprendere nulla;
- uno `User-Agent` che è un payload (`${jndi:...}`, SQLi, XSS) o un crawler noto
  (Googlebot...) arriva sempre al server, e la sua risposta non viene data ad altri;
- un 401 o 403 non viene mai dedotto: con header diversi la richiesta arriva
  sempre al server, così un bypass non resta nascosto;
- dove le risposte salvate di una risorsa differiscono per lo status o per un altro
  header, la regola appresa non si applica.

Dopo che un host ha imparato lo `User-Agent`, provarne altri normali su una pagina già
vista dà la risposta salvata. Per farli arrivare al server usa **Blocca** nella tab
**Apprendimento** del pannello, dove vedi per ogni host e header i confronti e lo stato,
oppure lo Stop. Per non apprendere mai lo `User-Agent` aggiungilo a `never_learn`.

## Target, scadenza, coalescing

- **Target** (`include_hosts`/`include_file`, `exclude_hosts`/`exclude_file`): con
  una lista include non vuota va in cache solo il traffico di quegli host;
  l'esclusione vince sempre. Pattern: `example.com`, `*.example.com`,
  `.example.com` (dominio e sottodomini), glob, URL, IP, CIDR (in Sistema e Docker
  valgono anche per i nomi che puntano a quegli IP). I file (un pattern per riga)
  vengono riletti quando cambiano, senza riavvio, e devono essere leggibili
  dall'utente `proxyrecon`: finché non lo sono, il pannello avvisa e nulla va in
  cache. Se spariscono dopo, resta in uso l'ultima versione. Il config di esempio
  esclude già repository e registry (Kali, Debian, Docker Hub, PyPI, npm, OCSP).
  Il traffico fuori target passa dal proxy ma non viene salvato; se è HTTPS non viene
  nemmeno decifrato, e il client vede il certificato vero.
- **Scadenza** (`default_ttl`, `ttl_rules`): per host e/o content-type, ad esempio
  `{ hosts = ["api.example.com"], ttl = "5m" }`. Una voce scaduta viene richiesta
  di nuovo e aggiornata. Di default nessuna scadenza.
- **Coalescing** (`coalesce`): se arrivano richieste identiche mentre la prima è
  ancora in corso, al target ne parte una sola e le altre ricevono la stessa
  risposta. Vale anche per il DNS (domande A e AAAA): container avviati insieme
  chiedono gli stessi nomi nello stesso istante.

## Pannello

- Card per scope: stato, Start/Stop/Off, statistiche dello scope.
- Statistiche filtrabili per scope e protocollo (HTTP/DNS): totali, risparmiate
  (identiche / da apprendimento), non risparmiate (nuove / senza cache: scope in
  Stop, fuori target, non cacheabili), hit rate, voci salvate, dati risparmiati.
- Elenco filtrabile (testo, scope, protocollo, metodo, host, classe di stato, solo
  con hit) con dettaglio completo della richiesta e della risposta.
- **Apprendimento**: header confrontati e appresi per host. **HTTPS senza cache**: programmi
  che non accettano la CA.
- **Svuota** elimina le voci che corrispondono ai filtri (tutte, senza filtri);
  **Elimina** nel dettaglio rimuove una singola voce.
- **Esporta HAR** esporta le voci filtrate (solo HTTP); **Importa HAR** carica un
  file HAR (ad esempio esportato da un browser) come voci dello scope "Importate".
  Le richieste annullate e quelle senza body (HAR esportato senza contenuti) sono
  saltate.

## Avvertenze

- Senza `ttl_rules` la cache non scade: finché uno scope è in Start, una richiesta
  già vista riceve sempre la stessa risposta. Usa Stop per ottenere risposte
  fresche (vengono salvate solo le nuove; per aggiornarne una già salvata
  eliminala o imposta un TTL).
- **Il database contiene traffico in chiaro**: cookie, token, credenziali.
  `/var/lib/proxyrecon` è leggibile solo da root e dall'utente `proxyrecon`.
- Un tool che esamina il certificato del server (tlsx, sslscan, testssl) attraverso il proxy
  può vedere quello di ProxyRecon: usalo con lo scope in Off.
- I target con certificato non valido (self-signed, scaduto) rispondono **502** anche
  con `curl -k`, perché è il proxy a verificarli. Per accettarli:
  `mitmproxy_options = { ssl_insecure = true }`, che però toglie la verifica per
  tutti i siti.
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
