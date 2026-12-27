![Streams AIO · Recovery GUI](docs/images/streams-aio-banner.svg)

<div align="center">

**Recovery GUI** · [Stack sanitizzato](https://github.com/dav1dera/streams-aio-sanitized) · [Backup DR](https://github.com/dav1dera/streams-aio-dr) (privato)

[![Test GUI e Windows](https://github.com/dav1dera/streams-aio-recovery-gui/actions/workflows/verify-build.yml/badge.svg?branch=main)](https://github.com/dav1dera/streams-aio-recovery-gui/actions/workflows/verify-build.yml)

</div>

Ripristina Streams AIO da Windows su due VM Ubuntu, una per le applicazioni e una per Infisical. Se lo stack è già attivo, puoi aggiungere un servizio senza ripristinare i database.

### [Scarica la GUI per Windows · v0.5.0-dev.14 ↗](https://github.com/dav1dera/streams-aio-recovery-gui/releases/download/v0.5.0-dev.14/StreamsAIO-Recovery.exe)

Anteprima per i backup attuali · [Checksum SHA-256](https://github.com/dav1dera/streams-aio-recovery-gui/releases/download/v0.5.0-dev.14/SHA256SUMS) · [Note e sorgenti](https://github.com/dav1dera/streams-aio-recovery-gui/releases/tag/v0.5.0-dev.14)

<details>
<summary><strong>Prima di aprire il programma</strong> · requisiti e verifica del download</summary>

Su Windows serve Microsoft Edge WebView2 Runtime. Puoi usare l’eseguibile senza installare Python. Chiudi la versione precedente e scarica programma e checksum della stessa release in una cartella. Apri PowerShell in quella cartella e verifica l’impronta del programma.

```powershell
Get-FileHash .\StreamsAIO-Recovery.exe -Algorithm SHA256
Get-Content .\SHA256SUMS
```

Confronta l’impronta con la riga di `StreamsAIO-Recovery.exe`. Se differisce, fermati. L’eseguibile è privo di firma Authenticode.

L’[edizione stabile 0.4.19](https://github.com/dav1dera/streams-aio-recovery-gui/releases/tag/v0.4.19) è destinata ai backup precedenti. Per i punti con nove allegati o Nginx Proxy Manager 2.17.1 usa l’anteprima indicata sopra.

</details>

## Da dove parti?

| Situazione | Percorso |
| --- | --- |
| Hai due VM vuote e un backup completo | [Crea da zero](#crea-da-zero) |
| Il recupero si è interrotto | [Rileva e continua](#rileva-e-continua) |
| Hai uno stack operativo | [Aggiungi servizio](#aggiungi-servizio) |
| Vuoi provare un solo servizio su VM dedicate | [Collaudo locale](#collaudo-locale) |
| Preferisci modificare Compose e Agent a mano | [Guida in sei passaggi](#aggiungere-un-container-in-sei-passaggi) |
| Devi ancora creare il primo backup | [Configura le due VM, Infisical e GitHub](docs/SETUP-DA-ZERO.md) |

Il backup privato indica il commit esatto dello stack pubblico. La GUI usa i repository di `dav1dera` indicati sopra. Per un impianto personale adatta prima repository, percorsi e identità.

## Crea da zero

![Panoramica con le VM di destinazione, il punto di recupero e il pulsante Crea da zero](docs/screenshots/v050-dev14/03-crea-da-zero.png)

**1 · Prepara le destinazioni**

Prepara [due VM vuote](docs/PROXMOX.md) con IP distinti, Ubuntu Server 24.04 o 26.04 amd64, Internet, OpenSSH e utenti sudo con UID/GID 1000. Crea uno snapshot pulito prima della prova. La GUI installa Docker se manca.

**2 · Apri Accessi e backup**

1. Inserisci IP, utente e password SSH di entrambe le VM. Se usi una chiave SSH, selezionala nella scheda della VM. Porta, password sudo diversa e passphrase sono in **Opzioni avanzate**.
2. Inserisci un token GitHub con `Contents: Read` sui due repository. Premi **Carica backup** e scegli un punto completo. La GUI ricava il commit associato.
3. Scegli **File della chiave** o **Incolla chiave**. Basta una chiave age privata PRIMARY o RECOVERY compatibile, a partire da `AGE-SECRET-KEY-1…`. Ometti l’etichetta PRIMARY. La chiave pubblica `age1…` non decifra il backup.

<details>
<summary>Vedi i campi di accesso e le precauzioni sulle chiavi</summary>

![Accessi alle due VM, token GitHub, backup e chiave age](docs/screenshots/v050-dev14/01-accessi.png)

Dimensionamento indicativo per lo stack di riferimento, da adattare al carico.

| VM | CPU | RAM | Disco |
| --- | --- | --- | --- |
| Stack | 4 core | 8 GiB | 80 GiB |
| Infisical | 2 core | 4 GiB | 32 GiB |

Con autenticazione SSH tramite password lascia vuoto il campo della chiave SSH. Alla richiesta di conferma confronta l’impronta con quella della console della VM. Una macchina ricreata può avere una chiave diversa anche sullo stesso IP.

Alla riapertura devi reinserire le credenziali. La chiave age incollata passa via SFTP a un file remoto privato `0600` senza file temporaneo su Windows. Per la ripresa sulle VM restano copie private della chiave e dei dati di lavoro. Proteggi anche gli snapshot.

</details>

**3 · Scegli la modalità e prepara la rete**

| Modalità | Servizi avviati |
| --- | --- |
| **Prova affiancata alle VM operative** | Stack applicativo con DDNS, WUD/Watchtower e Deunhealth esclusi. Servono comunque domini raggiungibili sulla VM di prova. |
| **Recupero della produzione** | Anche i servizi automatici, per ultimi. Spegni le VM originali prima del passaggio per evitare due istanze concorrenti. |

> [!IMPORTANT]
> In **Domini e instradamento** inserisci l’IP che i domini devono raggiungere. La GUI verifica la destinazione. **AdGuard, DNS di sistema e router restano a tuo carico.** Spostare gli stessi domini e inoltri trasferisce traffico reale anche in prova.

- In AdGuard indirizza i domini AIO, Headscale e **anche il dominio HTTPS di Infisical** alla **VM stack**. Nginx Proxy Manager (NPM) inoltra le richieste a Infisical sull’altra VM. Controlla i record espliciti che prevalgono sui wildcard.
- Inoltra **TCP 80 e 443 alla sola VM stack**. Verifica DNS pubblico, firewall, certificati e altre porte richieste. Controlla la risoluzione da client, VM e container.

<details>
<summary>Vedi un esempio di instradamento</summary>

![Selezione della modalità e indirizzo previsto per i domini](docs/screenshots/v050-dev14/02-domini.png)

Con stack su `192.168.178.30` e Infisical su `192.168.178.33`, se i domini locali raggiungono direttamente NPM, indica `192.168.178.30`. La GUI usa la `.33` per l’accesso alla seconda VM. Se i domini usano un IP pubblico, indica quello previsto dal tuo instradamento.

</details>

**4 · Avvia da Panoramica**

Premi **Conserva per questa sessione**. In **Panoramica** controlla le VM e il backup, poi premi **Crea da zero** una volta. Lascia accesi PC e VM. La GUI recupera Infisical, collega l’Agent via tunnel SSH persistente, adatta gli indirizzi interni di NPM, Headscale e Homepage e verifica immagini, servizi e HTTPS.

**5 · Verifica il risultato**

- [ ] Apri Infisical, NPM, AIOStreams e AIOMetadata. Prova gli addon in Stremio dai dispositivi abituali.
- [ ] Controlla gli avvisi sulle destinazioni NPM esterne. Gli altri dispositivi restano fuori dal recupero.
- [ ] Riavvia entrambe le VM e verifica di nuovo Agent, tunnel, servizi e accesso dai client.
- [ ] In produzione, reinstalla [sincronizzazione pubblica](https://github.com/dav1dera/streams-aio-sanitized#attivare-la-sincronizzazione) e [coordinatore DR](https://github.com/dav1dera/streams-aio-dr#install-on-docker-stack). La GUI non li reinstalla automaticamente. [Controlla il prossimo backup](#sincronizzazione-e-backup).

Per tornare alle originali dopo una prova, spegni le VM recuperate e ripristina DNS e inoltri prima di riaccendere le originali.

## Rileva e continua

![Ripresa di un recupero con il backup del tentativo precedente](docs/screenshots/v050-dev14/04-riprendi.png)

1. Premi **Salva esiti**. Conserva le VM, i database e i punti di ripresa.
2. Risolvi la causa del blocco. Se hai chiuso la GUI, reinserisci gli accessi e seleziona **lo stesso backup del tentativo**, anche quando ne esiste uno più recente.
3. Apri **Panoramica → Rileva e continua**. La GUI verifica macchina, proprietario e punto di recupero prima di continuare.

<details>
<summary><strong>Il recupero si ferma ancora?</strong> · controlli in base al messaggio</summary>

| Messaggio | Cosa controllare |
| --- | --- |
| `EXISTING_STACK_REFUSED` | Su un tentativo esistente usa **Rileva e continua**. **Crea da zero** richiede VM vuote. |
| `FOREIGN_RECOVERY_STATE` o errore di identità | Confronta VM, utente, tag e commit con il tentativo originale. Evita cancellazioni o cambi di proprietà. |
| Errore SSH | Verifica IP, porta, utente, autenticazione e impronta sulla VM indicata. |
| Dominio, TLS o DNS Headscale | Verifica che il percorso DNS → router → NPM arrivi alla nuova VM. Se il telefono funziona e Windows no, confronta resolver, cache, DNS sicuro e VPN. |
| `TLS_NPM_VERSION_UNSUPPORTED` | Sono supportati NPM 2.16.0 e 2.17.1. Conserva il punto e cerca una versione GUI compatibile. |
| `APPLICATION_HEALTH_WAIT_FAILED` | In **Salva esiti** individua il servizio e il controllo fallito. Un container in esecuzione può essere ancora indisponibile. |

[Apri la diagnostica dettagliata](docs/USAGE.md)

</details>

## Aggiungi servizio

Servono SSH sulla **VM stack** e, per i segreti, l’accesso API a Infisical. Puoi procedere senza caricare un backup o inserire la chiave age. Verifica prima che Agent, sincronizzazione pubblica e coordinatore DR siano attivi.

![Piano del servizio con controlli sulla VM, collegamento Agent e verifica finale](docs/screenshots/v050-dev14/07-verifica.png)

1. **Destinazione** · Compila gli accessi della VM stack. Apri **Aggiungi servizio → Stack esistente** e verifica la cartella, ad esempio `/home/pi/streams-aio`. Se manca un controllo Docker, indica l’URL HTTP locale del servizio sulla VM.
2. **Servizio** · Incolla Compose e variabili oppure importa un pacchetto. Per file pubblici puoi usare `data/<servizio>/public/`. Premi **Analizza servizio**.
3. **Dati e segreti** · Verifica cosa conservare. Lascia pubbliche le impostazioni condivisibili. Assegna a Infisical password, token e URL con credenziali. Conferma la scelta e premi **Prepara il piano**.
4. **Verifica** · Premi **Verifica VM**. Risolvi i conflitti e, se richiesto, usa **Prepara strumenti VM** e verifica di nuovo. Premi **Aggiungi e verifica**. Controlla il servizio, il file dell’Agent, la pubblicazione su GitHub e **il tag del nuovo backup verificato**.

<details>
<summary><strong>Esempio completo</strong> · aggiungi un servizio di prova con un segreto</summary>

Nella fase **Destinazione**, se la porta è libera, inserisci `http://127.0.0.1:18089/health` in **Controllo HTTP locale**. La GUI apre l’URL dalla VM stack dopo l’avvio. Nel browser di Windows `127.0.0.1` indica invece il PC.

![Scelta dello stack, percorso e controllo HTTP sulla VM](docs/screenshots/v050-dev14/09-destinazione.png)

Nella fase **Servizio**, assegna il nome `prova-agent` e incolla questo Compose.

```yaml
services:
  prova-agent:
    image: traefik/whoami:v1.11.0
    restart: unless-stopped
    ports:
      - "127.0.0.1:18089:80"
```

In **Variabili del servizio** usa un valore di prova fittizio.

```dotenv
WHOAMI_PORT_NUMBER=80
TEST_API_TOKEN=solo-collaudo-infisical
```

![Editor Compose e variabili del servizio](docs/screenshots/v050-dev14/05-servizio.png)

Dopo **Analizza servizio**, assegna `WHOAMI_PORT_NUMBER` al file pubblico e `TEST_API_TOKEN` a Infisical. Per le credenziali reali usa il campo mascherato **Imposta valore**.

![Destinazione delle variabili e dati di accesso per Infisical](docs/screenshots/v050-dev14/06-segreti.png)

- Nel progetto Infisical copia il **Project ID** da **Settings** e indica l’ambiente, ad esempio `prod`.
- Crea una **Machine Identity** dedicata alla GUI. Configura **Token Auth → Add Token** e assegna l’identità al progetto con lettura e creazione di cartelle e segreti. Inserisci il token Infisical, distinto dal Client Secret di Universal Auth e dal token GitHub.
- L’identità separata dell’Agent deve poter leggere `/prova-agent`. Se la GUI riconosce il tunnel dell’Agent, lascia vuoto l’HTTPS alternativo. Altrimenti usa l’indirizzo HTTPS dell’istanza con certificato valido.

Conferma i dati, prepara il piano, verifica la VM e avvia l’aggiunta. L’Agent genera `.secrets/prova-agent.env`. Il servizio legge prima `data/prova-agent/.env` e poi il file privato. Se trova un segreto diverso da quello atteso, la GUI segnala il conflitto e conserva il valore esistente.

</details>

<details>
<summary><strong>Dati persistenti, aggiornamento dei file e ripresa</strong></summary>

- **Dati** · Controlla i volumi e le directory dichiarati nel piano. Per la politica `stopped_archive` il backup ferma temporaneamente i container che scrivono quei dati. Verifica che il produttore sia installato e che il nuovo archivio venga pubblicato. Aggiungere una variabile non include automaticamente il database. [Risorse e limiti supportati](docs/SERVICE-RESOURCES.md).
- **File pubblici** · Per un servizio già installato scegli **Aggiorna file di configurazione**, importa il pacchetto con gli stessi percorsi e permessi, verifica la VM e premi **Aggiorna e verifica**. Compose, variabili private e dati restano invariati.
- **Interruzione** · Reinserisci gli accessi, ricrea lo stesso piano e verifica la VM. Quando la GUI riconosce l’operazione già avviata, scegli **Riprendi verifiche**.
- **Limiti** · I segreti possono contenere `$`. La GUI rifiuta apostrofi, caratteri di controllo, valori su più righe e barre inverse finali. Evita di indebolire una credenziale per aggirare il controllo. Per un nuovo dominio configura separatamente NPM, certificati e DNS.

</details>

### Collaudo locale

Con **due VM di prova vuote**, compila **Accessi e backup** e scegli **Aggiungi servizio → Destinazione → Collaudo locale → Prepara le VM di collaudo**. Segui l’esempio sopra con l’Infisical di prova.

Partono Infisical, Agent e il servizio che aggiungi. GitHub e backup restano esclusi. Puoi lasciare le originali accese senza spostare domini o porte.

<details>
<summary>Vedi l’esito e come passare a una prova completa</summary>

![Esito del collaudo locale con GitHub e backup esclusi](docs/screenshots/v050-dev14/08-esito-locale.png)

**Collaudo locale completato** conferma servizio e Agent. GitHub e backup sono esclusi. Per riprendere la preparazione usa lo stesso pulsante e lo stesso backup. Per provare l’intero ripristino, torna agli snapshot puliti delle sole VM di laboratorio o usa altre VM vuote e segui [Crea da zero](#crea-da-zero).

</details>

## Sincronizzazione e backup

| Cosa cambia | Dove intervenire | Quando lo ritrovi su GitHub |
| --- | --- | --- |
| Compose, porte, IP e configurazioni pubbliche | File locali ammessi sulla VM stack | Al prossimo controllo con modifiche, circa ogni 15 minuti |
| Segreti o collegamenti dell’Agent | Infisical e template Agent | Nel successivo backup cifrato, di norma dalle 04:30 alle 04:40, ora italiana |
| Immagini dei container | Aggiornamenti WUD configurati sulla VM, alle 05:00 | Nella successiva sincronizzazione pubblica delle immagini effettive |

La direzione è **VM → GitHub**. Ogni backup conserva il proprio commit. Modificare un valore può richiedere la ricreazione del container. Non modificare direttamente i file generati dall’Agent. Un file escluso dal repository pubblico richiede comunque una regola di backup per essere recuperabile.

<details>
<summary><strong>Controlla i timer o anticipa una pubblicazione</strong></summary>

Sulla VM stack controlla l’ultima esecuzione e le successive pianificazioni.

```bash
systemctl list-timers streams-aio-public-sync.timer streams-aio-dr.timer --no-pager --full
systemctl show streams-aio-public-sync.service streams-aio-dr.service \
  -p Id -p Result -p ExecMainStatus -p ExecMainExitTimestamp
```

Cerca `Result=success` e `ExecMainStatus=0`. Un servizio terminato può risultare `inactive`. Controlla anche il commit pubblico, l’ultima [verifica di compatibilità](https://github.com/dav1dera/streams-aio-sanitized/actions/workflows/recovery-compatibility.yml) e la [release DR privata](https://github.com/dav1dera/streams-aio-dr/releases). Il controllo GitHub usa i file pubblici e dati simulati.

Per anticipare un backup, verifica prima che la copia locale degli strumenti DR sia allineata al ramo `main` privato. Anche una modifica del README può richiedere un aggiornamento della copia sulla VM. Nella configurazione di riferimento restano gli ultimi cinque punti verificati e anche una copia manuale conta ai fini della rotazione.

```bash
sudo systemctl start streams-aio-public-sync.service &&
sudo systemctl start streams-aio-dr.service
```

</details>

<details>
<summary><strong>Cosa conservare fuori dal PC e dalle VM</strong></summary>

- Custodisci le chiavi age private **PRIMARY** e **RECOVERY** in copie separate e protette. Per decifrare basta una chiave compatibile. Se le perdi entrambe, perdi l’accesso ai backup cifrati.
- Conserva programma, checksum, guida, accesso a GitHub e metodi di recupero MFA per GitHub, provider DNS e router. Puoi ricreare il token GitHub.
- Salva gli allegati di una release verificata e il riferimento al commit pubblico. La GUI richiede comunque Internet e GitHub.

Il formato completo schema 2 comprende **otto allegati**, oppure **nove** con l’archivio dei servizi.

| Dati | Allegati |
| --- | --- |
| Profili e configurazioni AIOStreams e AIOMetadata | `aio-state.tar.gz.age` |
| Proxy, utenti e accessi NPM | `npm-database.sqlite.age` |
| Agent e server Infisical | `infisical-agent-infisical-agent.tar.gz.age`, `infisical-config.tar.gz.age` |
| Ruoli, database e segreti Infisical | `infisical-postgres-globals.sql.age`, `infisical-postgres.dump.age` |
| Inventario e integrità | `manifest.json`, `SHA256SUMS` |
| Dati aggiuntivi dichiarati, se presenti | `services-state.tar.gz.age` |

Non servono export JSON AIO per il recupero completo. Cache, indici e dati dichiarati ricostruibili possono ripartire vuoti. Le catture hanno tempi distinti. La GUI non migra automaticamente PostgreSQL tra versioni principali. Per una copia completa delle VM affianca un backup dell’infrastruttura.

</details>

<a id="aggiungere-un-container-sei-passaggi"></a>

### Aggiungere un container in sei passaggi

<details>
<summary><strong>Procedura manuale</strong> · Compose e Agent senza la scheda della GUI</summary>

Esempio per lo stack originale in `/home/pi/streams-aio` con configurazione Agent YAML. Adatta utente, percorso e ID del progetto. Su una VM recuperata con configurazione JSON usa la GUI per aggiungere il servizio.

**1 · Prepara i file.** Crea `data/nuovo-servizio/.env` con le impostazioni pubbliche. Verifica nome, porte, directory, permessi ed eventuali dati da archiviare.

**2 · Collega Infisical.** In `prod` crea il segreto `API_TOKEN` nella cartella `/nuovo-servizio`. Autorizza la lettura all’Agent. Nel suo file `/etc/infisical/agent-config.yaml`, aggiungi questo elemento sotto `templates:`, conservando gli altri e sostituendo `ID_PROGETTO`.

```yaml
  - template-content: |-
      {{ range listSecrets "ID_PROGETTO" "prod" "/nuovo-servizio" "{\"expandSecretReferences\":false}" }}{{ if eq .Key "API_TOKEN" }}API_TOKEN='{{ .Value }}'
      {{ end }}{{ end }}
    destination-path: /home/pi/streams-aio/.secrets/nuovo-servizio.env
    config:
      polling-interval: 60s
```

**3 · Verifica l’Agent.** Esegui `sudo systemctl restart infisical-agent.service`, controlla con `systemctl is-active infisical-agent.service` e attendi il file. Verifica i permessi senza stampare il valore. Lo stack originale usa tipicamente `640 root:pi`, quello recuperato può usare `600` dell’utente.

```bash
cd /home/pi/streams-aio
test -s .secrets/nuovo-servizio.env && stat -c '%a %U:%G' .secrets/nuovo-servizio.env
```

**4 · Completa Compose.** Configura immagine, profilo, rete, porta, riavvio e controllo di salute. Nel servizio usa i file in quest’ordine.

```yaml
env_file:
  - ./data/nuovo-servizio/.env
  - ./.secrets/nuovo-servizio.env
```

Evita chiavi duplicate in `environment`. Questi file non alimentano l’interpolazione `${VAR}` di Compose. Per seguire il digest dello stesso tag con WUD usa le label `wud.tag.include: '^$${raw}$$'` e `wud.watch.digest: 'true'`, oppure `wud.watch: 'false'` per escludere il container.

**5 · Avvia il nuovo servizio** con le dipendenze già attive.

```bash
docker compose --profile all config --quiet &&
docker compose --profile all pull nuovo-servizio &&
docker compose --profile all up -d --no-deps nuovo-servizio &&
docker compose --profile all ps nuovo-servizio
```

**6 · Prova e salva.** Verifica la funzione reale. Esegui [sincronizzazione e backup](#sincronizzazione-e-backup), poi conferma il commit e la nuova release completa. Per i file privati standard la GUI rilegge il template Agent dal backup.

</details>

## Stato delle verifiche

Le immagini mostrano la GUI con dati dimostrativi. [I test automatici](https://github.com/dav1dera/streams-aio-recovery-gui/actions/workflows/verify-build.yml) coprono anche l’avvio su Windows e prove isolate con Docker, Infisical e Agent. **Per la dev.14 resta da collaudare un recupero completo su due VM pulite**, compresi riavvio, addon e nuovo backup sul sistema di destinazione.

[Guida iniziale](docs/PRIMA-DI-INIZIARE.md) · [Proxmox](docs/PROXMOX.md) · [Risorse dei servizi](docs/SERVICE-RESOURCES.md) · [Diagnostica](docs/USAGE.md) · [Versioni e prove precedenti](https://github.com/dav1dera/streams-aio-recovery-gui/releases)
