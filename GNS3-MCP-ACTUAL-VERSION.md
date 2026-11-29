# Analisi completa della versione corrente di GNS3 MCP

## Identità dell’analisi

| Campo | Valore osservato |
|---|---|
| Versione applicativa | 0.61.0 |
| Commit esaminato | db822e468277c5b374455be0530bf5cdbc274bd8 |
| Titolo/data commit | chore(plugin): lock gns3-mcp 0.61.0 (GM-107), 2026-11-16 |
| Data dell’analisi | 2026-11-26 |
| Ramo | master |
| File tracciati iniziali | 177 |
| Stato iniziale della working tree | Due file non tracciati già presenti: EXTENSION_PROPOSAL.md e GUI_EXTENSION_PROPOSAL.md |
| Versione del pacchetto Python | 0.61.0, in gns3_mcp/__init__.py e pyproject.toml |
| Versione del plugin Claude | 0.61.0 |
| Versione dichiarata dal proxy SSH | 0.5.12 |

Questa nota descrive il codice e gli artefatti del commit di baseline sopra identificato e registra separatamente gli aggiornamenti staticamente verificati nel working tree. Non descrive una release PyPI verificata né un server GNS3 in esecuzione. Le righe indicate nelle mappe iniziali si riferiscono al commit baseline; le sezioni di aggiornamento riportano le capacità aggiunte in seguito. Non sono stati avviati GNS3, Docker, il proxy SSH o i test, e non sono state fatte richieste a un controller o a guest live. Le osservazioni dipendenti dalla versione concreta del controller o dalle immagini dei nodi vanno verificate su un ambiente compatibile.

**Nota sugli aggiornamenti successivi:** questa analisi resta la baseline del commit sopra indicato. Il working tree è stato poi esteso con inventario compute read-only, inventari VM VirtualBox/VMware e interfacce di rete per compute e creazione confermata dei rispettivi template da VM verificate, inventario/pull/load/delete Docker per-compute con preview, conferma e riconciliazione, creazione confermata di template Docker dopo controllo immagine sul compute, inventario/compatibilità immagini, upload controllato, creazione confermata di immagini QEMU vuote nel catalogo controller e dischi QEMU locali in working directory di nodi fermi dopo preflight file, oltre a resize e delete con scansione dei riferimenti QEMU sull'inventario controller-wide. Per questi due interventi il client verifica `/v3/access/users/me` e richiede `is_superadmin=true`, perché il controller può filtrare l'elenco progetti degli altri utenti; il resize non può provare la capacità virtuale, non esposta dall'API pubblica, e il delete resta soggetto alla finestra di gara senza token condizionale e agli alias filesystem. L'ultima estensione del working tree consente di aprire/chiudere/cancellare per `project_id`, rifiuta i nomi progetto duplicati se non si fornisce l'ID e non seleziona arbitrariamente un progetto all'avvio quando ne sono aperti più di uno. Seguono template VPCS/hub/switch/Cloud custom con conferma hash, catalogo appliance, creazione confermata di template da appliance/checksum, creazione QEMU/Dynamips/IOU da immagini già indicizzate, mutazioni template e base configuration con anteprima/conferma; il ciclo snapshot è stato aggiunto con list/get e create/delete/restore controllati, con limiti e verifica statica descritti nella sezione C5. Attività, stato e limiti sono tracciati in [backlog.md](backlog.md). Questi incrementi non appartengono al commit analizzato e non sono stati verificati contro un controller GNS3 live.

Ulteriori verifiche statiche nel working tree: A1a documenta un processo MCP separato per controller e contesto operatore; FastMCP 2.13.0.2 espone `Context.session_id`, ma l'applicazione condivide comunque AppContext, project selection, manager e alcune sessioni esterne fra i client HTTP, quindi non dichiara isolamento per sessione. H1a fa passare anche l'entrypoint legacy HTTP/SSE dalla factory con controllo `MCP_API_KEY`; tale chiave autorizza l'accesso al processo e non separa i client. A1c è già coperta dal campo `server` di `gns3_connection`. H4a ha rimosso `--password` dagli entrypoint corrente e legacy, e H4b ha spostato i segreti dei test helper in environment/subprocess env. Questi cambiamenti non modificano l'analisi storica del commit 0.61.0; non sono stati eseguiti test o prove runtime.

Le sezioni di copertura riportano l’intero intervallo di righe dei file di codice esaminati. Le descrizioni spiegano responsabilità, chiamanti, dati e limiti; non sono una trascrizione del sorgente riga per riga. File di lock, immagini, documentazione storica e proposte sono inventariati separatamente perché non contengono codice applicativo eseguibile.

## Sintesi del prodotto reale

GNS3 MCP è composto da due servizi distinti:

1. Il server MCP Python parla con il controller GNS3 v3 tramite REST/JWT, usa le console Telnet dei nodi e pubblica strumenti, risorse e prompt MCP.
2. Un servizio FastAPI separato, distribuito come container SSH proxy, apre sessioni Netmiko verso i dispositivi, esegue comandi nel container, gestisce TFTP e richieste HTTP e crea widget grafici nel progetto GNS3.

Nel commit di baseline il prodotto gestisce progetti, nodi e loro proprietà, link, console, SSH, disegni, README, notifiche, risorse informative, file dei nodi Docker e diagrammi SVG/PNG; l'interfaccia comprende 15 strumenti, 25 URI-risorsa e 5 prompt. In quel commit gli snapshot non sono esposti. Nel working tree aggiornato al 2026-11-28 sono state contate staticamente 55 registrazioni MCP (54 funzioni con `@mcp.tool` e una registrazione esplicita/importata), 43 entry `TOOL_REGISTRY`, 27 URI-risorsa e 5 prompt. Le 43 entry non coprono tutti i tool effettivamente esposti: 11 tool applicativi decorati risultano privi di descriptor `search_tools`, gap registrato in backlog I1a. Le capacità includono inventari, template, immagini e dischi, piano dichiarativo, ciclo snapshot, manifest live e ispezione locale archivio. La descrizione dettagliata delle operazioni snapshot aggiunte e dei loro limiti segue nella sezione di aggiornamento C5; la manifest C2c e i suoi limiti sono descritti nella sezione C2c, mentre C3b descrive l'ispezione archivi.

L’etichetta “batch” non implica atomicità. Le operazioni di link e disegno prevalidano alcuni campi, poi effettuano chiamate REST sequenziali; un errore a metà può lasciare modifiche già applicate. Anche le azioni su console e SSH sono sequenziali. Il controllo che protegge le cancellazioni per pattern e la cancellazione di progetto, invece, è effettivamente implementato come anteprima seguita da conferma esplicita.

## Architettura e flusso di esecuzione

### Avvio, configurazione e trasporto

- Il comando installato è gns3-mcp, entry point gns3_mcp.cli:main. Se il primo argomento è configure, il controllo passa a gns3_mcp.configure.
- Le impostazioni arrivano da opzioni CLI, variabili d’ambiente, file .env esplicito o locale e file utente ~/.gns3-mcp/.env. I campi GNS3 sono GNS3_HOST, GNS3_PORT, GNS3_USER, GNS3_PASSWORD, GNS3_USE_HTTPS e GNS3_VERIFY_SSL; MCP_API_KEY protegge il trasporto di rete.
- Il trasporto predefinito è stdio. HTTP Streamable HTTP e SSE legacy sono esposti dal CLI. Per HTTP/SSE il processo rifiuta l’avvio se MCP_API_KEY è assente; il middleware confronta la chiave in tempo costante. /health è l’unico percorso escluso dall’autenticazione. Il trasporto stdio non usa questa chiave.
- app_lifespan costruisce GNS3Client, ConsoleManager, NotificationManager e AppContext; registra alcuni servizi nel container DI e mette l’app nel contesto globale usato dai tool. Avvia autenticazione/keep-alive e pulizia periodica delle console, poi interrompe task e chiude i client al termine.
- L’autenticazione REST non blocca l’avvio: un task la riprova con ritardi crescenti. Il progetto corrente è mantenuto nel contesto e non viene rimpiazzato a ogni keep-alive; le API di progetto/nodo che dipendono dal progetto selezionato validano che esista e sia aperto.

### Diagramma dei componenti

Utente/agente → protocollo MCP (FastMCP) → registrazioni in server/main.py → implementazioni in tools/, resources/, prompts/ → AppContext → GNS3Client/ConsoleManager/NotificationManager → controller GNS3 v3.

Per SSH e servizi di laboratorio: tool MCP → ssh_tools.py/tftp_tools.py/http_client_tools.py → HTTP verso SSH proxy:8022 → FastAPI su 127.0.0.1:8080 dietro Nginx, container host-network → Netmiko, shell, TFTP, accesso Docker/ubridge e controller GNS3.

Il plugin Claude avvia localmente il server via uv run --locked; uv.lock del plugin fissa server e dipendenze. Le installazioni uvx usano la CLI registrata nel pacchetto. Docker e lo script Windows server.cmd sono percorsi distinti.

### Stato e dipendenze

- AppContext conserva client REST, manager console, notifier, resource manager, DI e current_project_id. È stato aggiunto un contenitore DI singleton/transient con interfacce astratte, ma la migrazione è parziale: molte implementazioni ricevono o recuperano direttamente AppContext e il singleton globale.
- ResourceManager converte URI in percorsi con regex ancorate e inoltra alle funzioni resource. Il matching non esegue il percent-decoding generale dei segmenti; gestisce le query in modo essenziale.
- Il client REST httpx usa una timeout complessiva configurata e una transport wrapper che produce messaggi distinti sui timeout. L’autenticazione genera un token Bearer. Non è implementata una cache dei dati (ADR-001 ne descrive la rimozione).
- I modelli Pydantic sono usati per dati di progetto/nodi/link e alcuni input, ma batch_models.py dichiara esplicitamente che la validazione dei modelli batch è disabilitata: servono da schema/documentazione, non sono il validatore effettivo dei tool.

## Interfaccia MCP esposta nel commit di baseline

### Strumenti (15)

Le registrazioni principali sono in gns3_mcp/server/main.py; le implementazioni sono importate da gns3_mcp/server/tools/. Quasi tutti i risultati sono stringhe, spesso JSON serializzato, non oggetti strutturati MCP. Errori possono essere stringhe JSON, eccezioni FastMCP o risultati HTTP tradotti in JSON, quindi la forma non è uniforme.

| Strumento | Azioni e comportamento effettivo |
|---|---|
| gns3_connection | check espone stato/autenticazione, versione, progetto corrente e sessioni; può aggiungere update_available dopo il controllo PyPI. retry forza una nuova autenticazione e aggiorna lo stato del progetto. reconnect ricarica l’autenticazione e rimuove le sessioni console e le sottoscrizioni notifiche; non azzera le sessioni SSH mantenute dal processo proxy. |
| notification | subscribe sceglie gli eventi progetto/controller e avvia il task di lettura; read restituisce diff/all/last con limite e filtri; unsubscribe ferma la sottoscrizione; status mostra stato e backlog. Gli eventi sono mantenuti in memoria. |
| project | list, open per nome esatto, create (crea e apre), close del progetto corrente, delete per nome. Delete è dry-run senza confirm; con confirm elimina. La creazione può lasciare il progetto creato se l’apertura successiva fallisce. Il wrapper close azzera comunque current_project_id anche se la chiusura restituisce un errore. |
| node | list; create da template esistente; set di proprietà o stato (start/stop/suspend/reload/restart); delete. La selezione supporta nome esatto, wildcard * e classi di caratteri, o lista JSON di nomi. Delete su pattern mostra i match senza cancellarli finché confirm non è true; nome esatto e lista JSON cancellano subito. Start/stop/suspend multipli possono essere paralleli; le altre operazioni sono prevalentemente seriali. |
| console | Batch di read, send, send_and_wait e keystroke per console Telnet. La prima chiamata per nodo non visitato esegue soltanto le operazioni read; gli altri comandi nel batch vengono saltati. La lettura supporta buffer diff/all/pagine, regex grep e contesto; send_and_wait attende una regex, con modalità wait-only e gestione paginazione. Le connessioni cadute possono riaprirsi sullo stesso id/sessione e conservano il buffer. |
| link | list e batch connect/disconnect. La validazione controlla nodi, porte e link iniziali; adapter_* può essere nome porta risolto in indici. Le operazioni valide vengono comunque eseguite in sequenza e l’esecuzione si ferma al primo errore, senza rollback. |
| node_file | read/write file per nodi Docker e configure_network. La configurazione scrive il file di rete e riavvia il nodo per applicarla. Non è un accesso al filesystem per nodi QEMU. Le richieste richiedono il progetto corrente. |
| project_docs | get/update README del progetto. `get` restituisce il testo; `update` usa un piano redatto, conferma hashata e readback esatto, senza riportare contenuti perché possono contenere credenziali. |
| export_topology_diagram | Tool importato da export_tools.py e registrato direttamente. Genera SVG, PNG o entrambi sul filesystem del processo. Se manca anche uno solo dei parametri crop, calcola l’intera area dal contenuto; legge icone GNS3, posiziona link/nodi/disegni per z-order. Output path è usato senza confinamento a una directory autorizzata. |
| drawing | list/create/update/delete e batch per rectangle, ellipse, line, text. Le geometrie vengono convertite in SVG e inviate al controller. Batch valida prima alcuni campi, poi crea sequenzialmente; gli errori JSON restituiti dalla funzione singola non sempre sono interpretati come fallimenti. |
| ssh | Batch configure/command/disconnect/read attraverso uno o più proxy. Supporta nodo speciale @ per command locale sul proxy; configurazione usa Netmiko e credenziali fornite nella chiamata. Comandi lunghi possono diventare job asincroni. Il ramo read presenta incompatibilità certe descritte nella sezione difetti. |
| tftp | list/upload/download/delete/status verso l’endpoint TFTP del proxy; il contenuto binario è codificato base64 dal tool MCP. La gestione dei percorsi e l’accesso al proxy sono dettagli di sicurezza rilevanti. |
| http_client | get/status attraverso il proxy per richieste HTTP(S) verso apparati o URL raggiungibili dalla rete del proxy. L’URL è input del chiamante, quindi può fungere da HTTP client verso destinazioni arbitrarie raggiungibili. |
| query_resource | Inoltra una URI a ResourceManager. Il parametro format è accettato, ma il wrapper restituisce la stringa formattata dalla risorsa senza convertirla: la scelta table/json non garantisce una trasformazione uniforme. |
| search_tools | Cerca nei metadati dichiarati dei tool per categoria, capability o URI-risorsa. È discovery descrittiva e non esegue i tool. Le capability sono metadati e possono divergere dalla semantica effettiva (es. atomicità). |

Indice delle registrazioni nel server principale: risorse in main.py:134–504; prompt in 512–654; gns3_connection 666, notification 830, project 928, node 1029, console 1249, link 1370, node_file 1447, project_docs 1533, export_topology_diagram registrato a 1643–1650, drawing 1663, ssh 1813, tftp 1895, http_client 1971, query_resource 2056 e search_tools 2183. I decorator dei 14 tool dichiarati con @mcp.tool sono più la registrazione diretta dell’export importato.

### Risorse (25 URI)

Le risorse sono read-only dal punto di vista MCP, ma alcune fanno richieste al proxy e possono esporre dati operativi; non sono una barriera di autorizzazione separata. URI registrati:

| URI | Contenuto |
|---|---|
| projects:// | Elenco sintetico dei progetti |
| projects://{project_id} | Dettaglio di un progetto |
| nodes://{project_id}/ | Elenco nodi |
| nodes://{project_id}/{node_id} | Dettaglio nodo |
| links://{project_id}/ | Link e endpoint/porte |
| templates:// | Elenco template |
| drawings://{project_id}/ | Disegni del progetto |
| projects://{project_id}/readme | Note/README |
| projects://{project_id}/topology_report | Report unificato di nodi/link/stato |
| projects://{project_id}/sessions/console/ | Sessioni console nel progetto |
| projects://{project_id}/sessions/ssh/ | Sessioni SSH nel progetto |
| templates://{template_id} | Dettaglio template |
| nodes://{project_id}/{node_id}/template | Template usato dal nodo |
| sessions://console/ | Tutte le sessioni console |
| sessions://console/{node_name} | Dettaglio sessione console |
| sessions://ssh/ | Tutte le sessioni SSH |
| sessions://ssh/{node_name} | Dettaglio sessione SSH |
| sessions://ssh/{node_name}/history | Job/storico SSH |
| sessions://ssh/{node_name}/buffer | Buffer SSH |
| proxies:///status | Stato proxy controller |
| proxies:// | Registry proxy |
| proxies://sessions | Sessioni sui proxy |
| proxies://project/{project_id} | Proxy del progetto |
| proxies://{proxy_id} | Dettaglio proxy |
| diagrams://{project_id}/topology | Diagramma SVG per lettura diretta |

Nel commit di baseline le funzioni snapshot list/get in `project_resources.py` non hanno route registrate e i vecchi URI snapshot sono rimossi. Nel working tree aggiornato le route sono registrate e descritte nella sezione C5 a fine documento.

### Prompt MCP (5)

| Prompt | Scopo e natura |
|---|---|
| ssh_setup | Istruzioni per configurare SSH da console, con esempi specifici per produttore/OS; produce testo procedurale, non invia comandi. |
| topology_discovery | Sequenza per individuare progetto, nodi, link, report e diagramma. |
| troubleshooting | Workflow diagnostico per livelli OSI, console/SSH, notifiche e confronto con documentazione. |
| lab_setup | Calcola coordinate, link e schemi IP per star, mesh, linear, ring, OSPF e BGP e compone istruzioni. Non crea direttamente un laboratorio. |
| node_setup | Compone istruzioni per creare un nodo, avviarlo, attendere il prompt, configurare IP, aggiornare README e impostare SSH. I generatori specifici sono soprattutto Cisco IOS, Linux e MikroTik; il testo non prova che i comandi funzionino su ogni immagine. |

I prompt sono template e codice Python di generazione, non policy vincolanti. Alcuni esempi dei prompt/documenti sono più vecchi della superficie effettiva; controllare sempre schema e risposta reali.

## Analisi dei componenti del server MCP

### Bootstrap e client GNS3

gns3_mcp/server/main.py è il compositore MCP: importa le funzioni di dominio, registra risorse/prompt/tool, espone /health e costruisce l’ASGI protetto. Prima degli import aggiunge a sys.path la cartella server e l’eventuale lib del bundle MCPB; perciò i moduli interni sono importati con nomi top-level come app, models e tools.* invece di un namespace package uniforme. Questo accoppia gli import alla struttura e all’ordine sys.path. La registrazione dei 15 tool comprende 14 decorator @mcp.tool e una registrazione esplicita del tool export importato.

Nel commit di baseline `gns3_client.py` incapsula le chiamate REST per login, progetti, nodi, link, template, disegni, file del nodo Docker, simboli e README; include GET snapshots, ma non CRUD. Nel working tree aggiornato il client include anche create/delete/restore snapshot con UUID e shape validate, timeout bounded e policy mutation guard. `get_project_readme_state` distingue un file README mancante (404) da un file vuoto; update README si aspetta 204. Le richieste non rinnovano tutte automaticamente un token scaduto: autenticazione esplicita e background retry sono separati dai singoli metodi.

La mappa delle operazioni client descritta in questa sezione è quella del commit di baseline: POST access/users/authenticate; GET/POST /projects; POST /projects/{id}/open|close; DELETE /projects/{id}; GET /projects/{id}/snapshots; GET nodes/links/drawings per progetto; POST start/stop/suspend/reload per nodo; PUT/DELETE nodo; POST link e DELETE link; GET /templates e /templates/{id}; POST /projects/{id}/templates/{template_id}; POST/PUT/DELETE drawings; GET/POST node-files; GET version e symbols/{symbol}/raw; GET/POST README. Il working tree ha in più i metodi snapshot dettagliati in C5.

app.py gestisce AppContext, apertura/chiusura lifespan, selezione progetto, keep-alive/autenticazione con backoff e task di pulizia. context.py espone il singleton globale, accessori DI e validate_current_project: se non è selezionato un progetto può scegliere il primo aperto; se quello selezionato non esiste o non è aperto restituisce un errore e lo stato viene invalidato in base al caso. La logica è condivisa da più tool, ma non tutte le funzioni passano attraverso una stessa astrazione.

### Nodi e proprietà

node_tools.py è una delle implementazioni più ricche:

- Il matcher supporta nome esatto (sensibile a maiuscole), pattern wildcard e classi [..]; lista JSON esplicita seleziona i nomi disponibili e ignora quelli assenti in alcuni percorsi.
- list restituisce tabella o JSON; get dei dettagli e proprietà viene costruito dal dato GNS3.
- create risolve template per nome, memorizza gli ID esistenti, chiama la creazione e recupera un nodo tardivo dopo timeout. Il timeout è configurabile da GNS3_NODE_CREATE_TIMEOUT (predefinito 180 s); il recupero cerca un nuovo nodo associato al template entro una finestra aggiuntiva. Una richiesta scaduta può avere già creato il nodo: il messaggio invita a controllare, non a ripetere immediatamente.
- Nomi/coordinate possono essere riparati separatamente dopo la create. Proprietà hardware vengono trattate in modo specifico per QEMU, IOU, Docker e Dynamips; per IOU la mappatura ethernet_adapters/ports_mapping conserva voci esistenti quando possibile.
- set separa campi standard da proprietà annidate, invia PUT e confronta la risposta GNS3 per segnalare proprietà non applicate. Molte modifiche hardware richiedono nodo fermo; restart tenta stop e poi avvia comunque dopo polling limitato con avviso.
- start/stop/suspend multipli possono eseguirsi concorrenti con gather; gli errori per elemento sono raccolti nel risultato parziale. delete prova a ripulire sessioni SSH per il nodo; wildcard è dry-run senza conferma.

Il meccanismo è un insieme di chiamate REST e compensazioni, non una transazione. validate_current_project viene chiamato dalle azioni che ne hanno bisogno, ma non in ogni ramo wrapper in modo identico.

### Console Telnet

console_manager.py mantiene sessioni per nome nodo, rileva il node_id per non riusare una sessione verso un nodo ricreato con lo stesso nome, e usa telnetlib3 con task di lettura. Elimina ANSI e normalizza CR, mantiene buffer fino a 10 MiB con trim a circa 5 MiB, correggendo il cursore diff; scade le sessioni inattive dopo circa 30 minuti. La riconnessione mantiene session id, output già acquisito e stato di primo accesso. La protezione di concorrenza è soprattutto sul reopen; accessi concorrenti a buffer e socket non sono serializzati in modo globale.

console_tools.py implementa risoluzione/autoconnessione, invio, attesa regex, lettura e grep con contesto, keystroke mappati (ctrl, escape, navigazione, function keys), sequenze/ripetizione e paginazione. Il batch esegue in ordine, non è atomico. L’accesso iniziale è read-first per nodo; il ramo wait-only consente di osservare il boot senza spedire una stringa. Il parser del batch controlla campi e tipo d’operazione, ma non usa i modelli in batch_models come validazione runtime.

### Link e modello dati

link_validator.py costruisce mappa porte occupate dal topology snapshot iniziale, risolve nomi di adapter/porta e verifica nodi, indici e connessioni. Il batch valida tutte le operazioni rispetto allo stato iniziale, non simula prima le operazioni pianificate. Perciò una liberazione pianificata prima di una connessione non rende automaticamente libera quella porta durante la prevalidazione.

models.py definisce Pydantic per riepiloghi/dettagli progetto, nodi, console, link, operation result, template, configurazione rete, disegni, stato console ed errori. NetworkConfig.to_debian_interfaces produce configurazione Debian testuale; i dati IP non vengono convalidati come indirizzi IP in modo approfondito. validate_connection_operations converte operazioni create/delete in modelli Pydantic.

exceptions.py definisce classi custom di rete/API/auth/nodo/progetto/stato/console/SSH/validazione con dettagli e suggerimenti, ma molti percorsi applicativi continuano a serializzare errori ad hoc o usare error_utils.py. error_utils espone generatori JSON per tipi d’errore e include codici/suggerimenti; non tutte le funzioni usano la stessa risposta. Alcuni helper, tra cui snapshot, non corrispondono a tool oggi registrati.

### Progetti, risorse e discovery

project_tools.py implementa list/open/create/close/delete. Open è per nome esatto. Create controlla duplicati sul risultato del controller e poi apre il progetto creato. Delete seleziona il nome, mostra id/path/stato nel dry-run e richiede confirm per eliminare; un progetto aperto include numero nodi quando disponibile.

project_resources.py forma output testuali/JSON per progetti, nodi, link, template, disegni, README e topology_report. topology_report legge progetto/nodi/link in parallelo, calcola statistiche e descrive collegamenti; alcune porte sono rese con nomi generici basati sugli indici. Il modulo ha anche helper snapshot non registrati.

session_resources.py compone stato di console/SSH e proxy. Risolve URL per host/proxy, riscrive localhost in contesti multi-proxy e aggrega sessioni. I dati proxy sono richiesti in tempo reale, non vengono memorizzati nel ResourceManager.

resource_manager.py contiene regex delle route e inoltro handler. query_resource è un wrapper compatibilità per client MCP senza accesso diretto alle risorse; non trasforma effettivamente i formati.

### Disegni ed esportazione

drawing_tools.py genera SVG elementari e chiama API GNS3 per rectangle/ellipse/line/text; aggiorna soltanto i campi passati, cancella per id e gestisce batch. La funzione create_text_svg in export_tools.py fa escaping dei caratteri XML base, ma i percorsi che interpolano label testuali nel diagramma topology non escapano integralmente i valori.

export_tools.py calcola bounds da icone/label/disegni, incorpora simboli GNS3 come data URI base64, disegna link con stato, nodi e disegni ordinati per z e converte in PNG con CairoSVG. Il formato resource restituisce SVG/PNG in memoria; il tool export scrive file locali. La scrittura usa output_path + estensione senza verifica di directory o traversal. Nomi, label, style e SVG dei disegni provenienti dal controller sono inseriti in markup: un contenuto SVG controllato da progetto può produrre markup non valido o attivo quando il diagramma viene aperto in un renderer. Le dimensioni e gli offset sono stime approssimate.

### Notifiche e update checker

notification_manager.py mantiene un buffer in memoria (fino a 5000 eventi, poi trim verso 3000), fa streaming dal controller, ri-tenta con backoff e ferma i retry su 401/403. Il lettore diff avanza il cursore prima di applicare filtro e limite: eventi non corrispondenti o oltre il limite possono risultare già consumati nella successiva lettura diff. Se una sottoscrizione fallisce, stato e task possono divergere temporaneamente.

update_check.py legge metadata PyPI via HTTPS, limita l’attesa visibile a circa 300 ms, mette in cache l’esito per 6 ore, esegue recuperi lenti in background e può essere disattivato con GNS3_MCP_UPDATE_CHECK=false. Confronta versioni numeriche e ignora prerelease. Un problema di rete non deve bloccare la risposta di check.

### Tool accessori

- template_tools.py converte i template in TemplateInfo e restituisce JSON; è una funzione di lista, non CRUD template.
- resource_tools.py fornisce wrapper compatibilità per query_resource/list_projects/list_nodes/get_topology. La sua documentazione parla di risorse “25+”, ma il formato non è convertito in modo generico.
- tftp_tools.py e http_client_tools.py sono wrapper HTTP verso l’URL proxy fissato all’import da SSH_PROXY_URL o GNS3_HOST. La risoluzione URL dinamica è invece implementata più estesamente in ssh_tools.py e session_resources.py: gli endpoint non hanno tutti lo stesso resolver.
- batch_models.py descrive modelli ConsoleSend/Read/Keystroke, SSH command/disconnect, connection e drawing, ma il docstring avverte che i modelli non sono attivati come validazione.

## Analisi del servizio SSH proxy

### Processo e rete

ssh-proxy/server/main.py costruisce FastAPI, avvia SSHSessionManager, DockerProxyDiscovery e WidgetManager nel lifespan e li ferma alla chiusura. Uvicorn ascolta solo localhost:8080; Nginx pubblica 8022 come proxy unico e il demone tftpd espone 69/UDP. Il container usa network_mode: host e pid: host, monta il socket Docker e /opt/gns3-ssh-proxy. Il socket è montato read-only a livello filesystem, ma la socket Docker stessa permette richieste all’API del daemon e non equivale a una policy di sola lettura sulle operazioni Docker.

### Endpoint HTTP

| Route | Ruolo |
|---|---|
| GET /health, GET /version, GET /api/proxy-mode | Liveness, versione e distinzione proxy principale/lab |
| POST /ssh/configure | Crea o rimpiazza sessione SSH Netmiko |
| POST /ssh/send_command, POST /ssh/send_config_set | Comando o configurazione sulla sessione |
| POST /ssh/read_buffer | Legge il buffer sessione |
| GET /ssh/history/{node_name}, GET /ssh/history/{node_name}/{job_id}, GET /ssh/status/{node_name}, GET /ssh/job/{node_name}/{job_id} | Storico e stato/output job vincolati al nodo |
| POST /ssh/cleanup | Rimozione sessioni |
| GET /proxy/registry | Rileva e descrive proxy host/lab |
| POST /local/execute | Esegue comando shell nel container |
| POST /tftp | CRUD/status file nell’area TFTP |
| POST /http-client | Richieste/controlli HTTP(S) |
| POST /http-proxy | Registry gestione endpoint reverse proxy |
| POST/GET /api/widgets, GET /api/widgets/{id} | Gestione/lettura widget traffico |
| GET /api/bridges, GET /api/topology/{project_id}, GET /api/projects | Discovery ubridge e topology |
| GET /widgets | UI servita dal processo FastAPI |

FastAPI configura CORS con allow_origins=["*"] e non implementa autenticazione o autorizzazione applicativa. L’API key del server MCP non viene inoltrata né applicata a questo servizio. Va pertanto trattato come un endpoint di amministrazione di rete, non come servizio esponibile a reti non fidate.

### Sessioni, proxy e traffico

session_manager.py classifica errori Netmiko (auth, rifiuto, timeout, host irraggiungibile, altro), mantiene sessioni per node_name, connette con Netmiko in thread, applica TTL/healthcheck, esegue comandi e crea job asincroni con progress/output storico. La cronologia ha limiti configurabili; buffer massimo predefinito 10 MiB con trim a 5 MiB. Non è un database: riavvio del container perde sessioni/job. Il flag persist non costituisce, nel codice esaminato, un backend durevole per segreti e sessioni.

docker_discovery.py individua container proxy attivi filtrando l’immagine, usa Docker SDK e analizza mount/path per project_id/node_id, ricava host/porta console da GNS3 e restituisce registry. Per il controller usa HTTP e credenziali CONTROLLER_*; non è uniforme con GNS3_USE_HTTPS del server MCP. La disponibilità dipende da socket, permessi, convenzioni di naming/mount e API GNS3.

widget_manager.py ispeziona processi ubridge in /proc, risolve porta hypervisor locale e legge statistiche bridge; usa cache breve per discovery/stats. Crea disegni GNS3 ai punti intermedi dei link e aggiorna rate/counter, supporta chart bar/time-series e inversione. Mantiene JSON sotto /opt/gns3-ssh-proxy/widgets.json e polling periodico; shutdown elimina i disegni gestiti dal progetto e azzera lo stato, quindi i widget non sono conservati come contenuti stabili al riavvio. I contatori azzerati possono dare delta negativi.

Nginx esegue reverse proxy dinamico su /http-proxy/{ip}:{port}/..., sceglie HTTPS solo per porta 443 e disabilita verifica TLS backend. Il registry FastAPI è in memoria e non rigenera/ricarica una configurazione Nginx persistente, perciò descrizione/documentazione del proxy dinamico e routing realmente configurato non sono perfettamente allineati.

### Interfaccia web

ssh-proxy/static/index.html e app.js mostrano topology, progetti, bridge, selezione link e creazione/eliminazione widget; D3.js è caricato da CDN e il refresh è ogni 15 secondi. Il codice rileva se il processo è un proxy lab e mostra reindirizzamento/istruzioni. server/static/widgets.html è una seconda UI per selezionare progetto/link, creare, modificare o cancellare widget e leggere versione/stato. style.css definisce il tema. Sono interfacce amministrative senza autenticazione aggiuntiva rispetto alle route.

## Difetti, divergenze e limiti verificati staticamente

Le voci sotto descrivono codice presente, non necessariamente vulnerabilità già sfruttate. Priorità indica l’impatto potenziale in installazioni che espongano le relative superfici.

### Critici per l’esposizione del proxy

1. API SSH proxy non autenticata (ssh-proxy/server/main.py circa righe 150–160; compose e Nginx). CORS wildcard e assenza di auth consentono accesso alle route da chi raggiunge la porta 8022. MCP_API_KEY protegge solo /mcp o /sse del server MCP.
2. POST /local/execute avvia subprocess.run con shell selezionabile dal client, command e working_dir controllati dalla richiesta (main.py circa 733–820). È esecuzione di comandi sul container; la feature speciale è potente per progetto ma non va esposta a client non fidati.
3. TFTP API costruisce path come TFTP_ROOT / request.filename senza confinare il risultato alla root (circa 831–966). Un nome assoluto o traversal può uscire dalla directory prevista secondo la semantica Path del sistema.
4. /http-client e /http-proxy accettano destinazioni arbitrarie raggiungibili dal container (circa 981–1190 e Nginx 106–128); consentono richieste proxy/SSRF. Nginx inoltre disabilita verifica TLS upstream.
5. Docker socket, pid/host network e discovery ubridge rendono il container privilegiato rispetto a un normale servizio web. Il mount :ro non limita i comandi API del Docker daemon. Impatto dipende da host e rete.

### Errori funzionali e semantica

| Priorità | Riscontro | Effetto |
|---|---|---|
| Alta | ssh_tools.py:551–553 definisce ssh_read_buffer_impl con quattro argomenti, ma il batch la invoca con molti argomenti posizionali (circa 1088–1100). | Ogni operazione ssh di tipo read fallisce con TypeError prima di leggere. |
| Alta | Anche correggendo gli argomenti, ssh_tools.py:576–578 fa GET /ssh/buffer/{node}, mentre il proxy registra POST /ssh/read_buffer con ReadBufferRequest (ssh-proxy/server/main.py:375–376). | Client e server non condividono route/metodo per il read buffer; l’operazione resta inutilizzabile finché entrambi i lati non sono allineati. |
| Alta | drawing_tools.py:427–439 chiama validation_error con parameter e details, ma la firma error_utils.py:108–110 richiede message, parameter, value e non accetta details. | Batch con drawing_type mancante o non valido genera TypeError durante la prevalidazione invece di un errore JSON controllato. |
| Alta | link batch valida tutto contro il topology snapshot iniziale e poi invia chiamate sequenziali. | Non c’è transazione né rollback: errori dopo una o più modifiche producono effetto parziale; liberare una porta nel batch può non autorizzare la successiva connessione. |
| Media-alta | drawing batch crea oggetti uno per volta; interpreta in modo insufficiente risultati JSON di create_drawing_impl che contengono error. | Risultato può indicare successo per elementi non creati e il batch può lasciare disegni parziali. |
| Media | project(action="close") azzera current_project_id sempre (main.py:1009–1013), anche quando close_project_impl riporta fallimento. | Il progetto può risultare ancora aperto nel controller ma non più selezionato nel server; la selezione successiva può scegliere un altro progetto. |
| Media | notification_manager.py:160–161 avanza il cursore diff prima di applicare filtro e limite. | Eventi filtrati o oltre il limite possono non essere più visibili alla lettura diff successiva. |
| Media | query_resource accetta format ma ritorna il contenuto già formattato senza conversione. | Client che richiede JSON non deve presumere che una risorsa testuale/tabellare diventi JSON. |
| Media | export_tools.py inserisce label, style e SVG senza escaping completo e apre output_path direttamente. | Diagrammi corrotti o markup non sicuro quando provengono da dati di progetto; il tool può scrivere in percorsi scelti dall’agente/utente del tool. |
| Media | configure_ssh cattura l’HTTPException generata internamente e la converte in HTTP 500 (ssh-proxy/server/main.py:251–285). | Errori di connessione previsti, inizialmente modellati come 400, possono essere riportati come 500. |
| Media | /http-client action=status intercetta eccezioni e risponde success=True, reachable=False (ssh-proxy/server/main.py:1027–1044). | Il campo success significa che il controllo è stato gestito, non che la destinazione risponde; un consumer che guarda solo success interpreta male il guasto. |
| Media | Il server MCP, i tool e il proxy restituiscono errori attraverso stringhe JSON, HTTPException e dizionari non uniformi; exceptions.py non è il percorso unico. | Gli agenti devono interpretare molte forme diverse e la metadata capability può non corrispondere al risultato. |
| Bassa-media | node_file write verifica content con una condizione truthy. | Non consente di scrivere deliberatamente un file vuoto, pur essendo un contenuto valido per molte API file. |

### Limiti di sicurezza e trattamento dati

- La configurazione locale usa password GNS3 in ~/.gns3-mcp/.env; chmod 0600 è applicato su POSIX, non viene impostata una ACL Windows specifica. Il README del plugin può invece ricevere credenziali scritte dall’utente: l’MCP non redige o cifra il contenuto.
- La CLI server accetta anche --password (gns3_mcp/cli.py), che può finire nella lista argomenti del processo o nella history della shell. configure non offre questo flag e preferisce prompt nascosto/env.
- La CLI HTTP/SSE ha una protezione concreta: chiave obbligatoria, confronto constant-time e /health pubblico. La vecchia mcp-server/start_mcp.py usa direttamente mcp.streamable_http_app() in HTTP senza build_http_app e quindi non applica il middleware MCP_API_KEY; è un percorso legacy non equivalente al CLI corrente.
- SSH proxy URL, tftp_tools e http_client_tools in alcuni moduli sono calcolati a import-time da env. Modificare env dopo import non aggiorna tali costanti.
- HTTP(S) e SSH restituiscono output di dispositivi e comandi al chiamante MCP; l’output può includere dati sensibili, segreti o configurazioni.
- La stringa IP/configurazione generata per Docker non fa parsing/validazione IP completa e interpola i valori forniti. Evitare input non attendibile e verificare la sintassi della distribuzione container.
- Python package richiede >=3.10; plugin richiede >=3.12,<3.14 e uv può scaricare un runtime compatibile. Il proxy usa Python 3.13.

## Configurazione, packaging e distribuzione

### Comando configure

configure.py contiene una matrice per Claude Code/Desktop, Cursor, VS Code/Copilot, Windsurf/Devin, Cline, Kiro, OpenCode, Codex e Gemini CLI, più manual. Alias: devin→windsurf, copilot→vscode e claude-code→claude.

- La configurazione utente o progetto genera launch uvx gns3-mcp@latest di default, o versione fissata se auto-update viene disattivato.
- Gli entry point agent sono aggiornati solo nei campi che il programma gestisce; conserva gli altri server/chiavi. JSONC con commenti o file non validi non viene riscritto, ma viene stampato uno snippet manuale. Backup *.gns3-mcp-backup è creato solo alla prima modifica; file scritti via temporaneo e os.replace.
- Le regole dell’agente hanno blocchi marcati o file gestiti; configure può aggiornarle. Per Claude Code usa il comando claude quando presente.
- Settings precedence: flag > env > .env salvato > default. Password non è flag; arriva da env/prompt/salvataggio. check_login testa /v3/access/users/authenticate prima di salvare, salvo skip-check. dry-run non scrive ma può comunque interrogare GNS3.
- auto-update scarica/risolve release all’avvio tramite uvx, richiede rete e impedisce avvio offline se il pacchetto non è disponibile. Il checker PyPI del tool check è separato e non aggiorna il server.

### Packaging

- pyproject.toml dichiara versione 0.61.0, Python >=3.10, FastMCP, FastAPI, httpx, telnetlib3, Pydantic, dotenv, CairoSVG, Docker e tabulate; uvicorn è extra http.
- Dockerfile MCP installa dipendenze, copia gns3_mcp, legge package CLI e ascolta HTTP su 8000. Docker Compose aggiunge MCP_API_KEY e SSH proxy; il proxy ha host networking e volume Docker socket.
- plugin/ è un plugin Claude con pyproject/uv.lock, manifest, skill e icone. skill-plugin/ è il pacchetto solo skill pubblicato in parallelo; i file skill/icon sono sincronizzati da scripts/sync_skill_plugin.py.
- mcp-server/ è pacchetto MCPB legacy/compatibilità con manifest, entrypoint uv e un vecchio start_mcp.py. La build Windows MCPB usa scripts/prepare_mcpb.py e smoke_test_mcpb.py.
- SSH proxy ha proprio Dockerfile, requirements, docker-compose, entrypoint shell, Nginx e supervisord. Nginx gestisce web/API/proxy; supervisord mantiene FastAPI, tftpd e Nginx.
- .github/workflows pubblica PyPI/MCPB, aggiorna lock plugin, costruisce immagini Docker proxy/MCP e deploya sito statico GitHub Pages. Le pipeline non sono state eseguite nell’analisi.
- scripts/bump_version.py/check_version.py sincronizzano la versione tra package, plugin, skill plugin e manifest; check_changelog.py controlla voce changelog; update_plugin_lock.py cambia versione, rilancia uv lock e verifica pin; render_icon.py genera asset; prepare_mcpb.py prepara bundle; smoke_test_mcpb.py avvia controllo bundle.

## Stato della documentazione e delle proposte

- README.md e CHANGELOG.md sono gli indicatori più vicini alla versione corrente. La testa del changelog è 0.61.0 del 2026-11-16 e descrive auto-update, project selection stabile e riconnessione console.
- gns3_mcp/server/instructions.md e plugin skill contengono istruzioni operative moderne, ma le regole sono indicazioni all’agente, non validazione server-side. Alcune descrizioni promuovono “tutte validate prima” e batch atomici: la validazione avviene ma non garantisce atomicità.
- docs/README.md e docs/architecture/README.md dichiarano v0.11.0 e date 2025; ERROR_CODES.md è v0.20.0; docs/DI_USAGE_GUIDE.md è v0.50.0; ADR e component inventory descrivono line count e API storiche. Non assumere che tali numeri o tool menzionati rappresentino il checkout 0.61.0.
- DEPLOYMENT.md, ssh-proxy/README.md, tests/README.md e PORTABLE_SETUP.md conservano esempi e percorsi di release precedenti; servono come guida storica/operativa ma sono meno autorevoli del codice corrente.
- EXTENSION_PROPOSAL.md e GUI_EXTENSION_PROPOSAL.md erano file non tracciati prima di questa analisi. Sono proposte, non codice attivo. Il primo propone snapshot completi, capture, export/import, template, inventory e piano dichiarativo; il secondo propone automazione desktop GNS3 separata. Nessuna di queste estensioni è implementata dal checkout corrente.

## Inventario di copertura del codice

Ogni file di codice elencato è stato esaminato per l’intero intervallo indicato. I numeri di riga cambiano quando il file viene modificato; l’intervallo coincide con la lunghezza osservata del file nel commit identificato sopra.

### Pacchetto applicativo Python

| File | Righe esaminate | Area |
|---|---:|---|
| gns3_mcp/__init__.py | 1–20 | Versione pubblica |
| gns3_mcp/cli.py | 1–253 | Parsing opzioni, .env, avvio stdio/http/sse |
| gns3_mcp/configure.py | 1–1193 | Setup agente, percorsi, JSON/JSONC/TOML, credenziali, dry-run, update pin |
| gns3_mcp/server/__init__.py | 1–9 | Package/server export |
| gns3_mcp/server/app.py | 1–286 | AppContext, lifespan, task e progetto corrente |
| gns3_mcp/server/batch_models.py | 1–114 | Modelli descrittivi input batch |
| gns3_mcp/server/console_manager.py | 1–594 | Sessioni Telnet, buffer, timeout, reconnect |
| gns3_mcp/server/context.py | 1–204 | Singleton app, DI accessor, controllo progetto |
| gns3_mcp/server/di_container.py | 1–208 | Registry singleton/transient |
| gns3_mcp/server/error_utils.py | 1–354 | JSON error helpers |
| gns3_mcp/server/exceptions.py | 1–398 | Eccezioni di dominio |
| gns3_mcp/server/export_tools.py | 1–969 | SVG/PNG, diagramma in memoria e export file |
| gns3_mcp/server/gns3_client.py | 1–611 | Client REST httpx e auth |
| gns3_mcp/server/interfaces.py | 1–673 | Contratti client/session/resource/app |
| gns3_mcp/server/link_validator.py | 1–374 | Risoluzione porte e prevalidazione connessioni |
| gns3_mcp/server/main.py | 1–2595 | Registrazione MCP, wrappers, health, auth e entrypoint |
| gns3_mcp/server/models.py | 1–664 | Modelli dominio e validazione operazioni |
| gns3_mcp/server/notification_manager.py | 1–269 | Sottoscrizione stream, buffer e filtri |
| gns3_mcp/server/update_check.py | 1–123 | Version lookup/cache PyPI |
| gns3_mcp/server/prompts/__init__.py | 1–19 | Esportazione prompt |
| gns3_mcp/server/prompts/lab_setup.py | 1–764 | Coordinate, link, schemi IP, rendering prompt |
| gns3_mcp/server/prompts/node_setup.py | 1–504 | Workflow e comandi per configurare nodo |
| gns3_mcp/server/prompts/ssh_setup.py | 1–373 | Sequenze SSH per piattaforma |
| gns3_mcp/server/prompts/topology_discovery.py | 1–312 | Workflow di discovery |
| gns3_mcp/server/prompts/troubleshooting.py | 1–311 | Workflow diagnostico |
| gns3_mcp/server/resources/__init__.py | 1–10 | Package resources |
| gns3_mcp/server/resources/project_resources.py | 1–865 | Progetti, nodi, link, template, report e README |
| gns3_mcp/server/resources/resource_manager.py | 1–312 | Router URI |
| gns3_mcp/server/resources/session_resources.py | 1–642 | Sessioni console/SSH e proxy |
| gns3_mcp/server/tools/__init__.py | 1 | Package tools |
| gns3_mcp/server/tools/console_tools.py | 1–1302 | Operazioni console batch |
| gns3_mcp/server/tools/drawing_tools.py | 1–575 | Disegni e batch |
| gns3_mcp/server/tools/http_client_tools.py | 1–77 | Wrapper HTTP client proxy |
| gns3_mcp/server/tools/link_tools.py | 1–335 | List/batch link |
| gns3_mcp/server/tools/node_tools.py | 1–1564 | Create/set/delete/start node |
| gns3_mcp/server/tools/project_tools.py | 1–327 | Progetti |
| gns3_mcp/server/tools/resource_tools.py | 1–251 | Query e wrapper compatibilità |
| gns3_mcp/server/tools/ssh_tools.py | 1–1138 | Client del servizio SSH proxy |
| gns3_mcp/server/tools/template_tools.py | 1–50 | Lista template |
| gns3_mcp/server/tools/tftp_tools.py | 1–76 | Client TFTP proxy |

### Servizio SSH proxy e interfacce web

| File | Righe esaminate | Area |
|---|---:|---|
| ssh-proxy/server/docker_discovery.py | 1–236 | Ricerca container proxy e topologia |
| ssh-proxy/server/main.py | 1–1890 | FastAPI routes, startup, shell/TFTP/HTTP/widgets/UI |
| ssh-proxy/server/models.py | 1–642 | Request/response, sessioni/job/widget |
| ssh-proxy/server/session_manager.py | 1–948 | Netmiko, TTL, job e buffer |
| ssh-proxy/server/widget_manager.py | 1–1255 | ubridge, statistiche e disegni GNS3 |
| ssh-proxy/server/static/widgets.html | 1–558 | UI CRUD widget |
| ssh-proxy/static/index.html | 1–110 | UI traffic monitor |
| ssh-proxy/static/app.js | 1–878 | API browser, D3 topology, selection e refresh |
| ssh-proxy/static/style.css | 1–604 | Stile UI |

### Script e strumenti di manutenzione

| File | Righe esaminate | Area |
|---|---:|---|
| mcp-server/gns3_mcp_server.py | 1–12 | Entrypoint MCPB |
| mcp-server/start_mcp.py | 1–97 | Wrapper legacy, .env e trasporti |
| scripts/bump_version.py | 1–233 | Versioning multi-manifest |
| scripts/check_changelog.py | 1–134 | Validazione changelog |
| scripts/check_version.py | 1–179 | Coerenza versione/pin |
| scripts/get_version.py | 1–15 | Lettura versione |
| scripts/prepare_mcpb.py | 1–63 | Preparazione bundle MCPB |
| scripts/render_icon.py | 1–131 | Generazione varianti icona |
| scripts/smoke_test_mcpb.py | 1–62 | Avvio/check bundle |
| scripts/sync_skill_plugin.py | 1–73 | Copia e confronto skill-plugin |
| scripts/update_plugin_lock.py | 1–86 | Pin e lock plugin |

### Inventario dei test presenti (non eseguiti)

| File | Righe | Area dichiarata dal test |
|---|---:|---|
| tests/conftest.py | 1–133 | Fixture e setup import |
| tests/unit/test_client_texts.py | 1–182 | Istruzioni, prompt, stringhe e chiamate citate |
| tests/unit/test_configure.py | 1–578 | Config agent, file, impostazioni, dry-run e cancel |
| tests/unit/test_console_manager.py | 1–920 | Sessioni, reconnect, buffer, accesso concorrente |
| tests/unit/test_context.py | 1–261 | Singleton, accessor e progetto |
| tests/unit/test_current_project.py | 1–94 | Refresh e keep-alive progetto |
| tests/unit/test_di_container.py | 1–423 | Lifecycle DI, errori e integrazione |
| tests/unit/test_error_handling.py | 1–558 | Codici, helper e versioni |
| tests/unit/test_export_tools.py | 1–266 | SVG helpers e diagramma |
| tests/unit/test_gns3_client.py | 1–536 | Login, header, progetti, nodi, link, template, drawings, timeout |
| tests/unit/test_http_app.py | 1–63 | API key e health |
| tests/unit/test_link_validator.py | 1–475 | Porte, risoluzione, connect/disconnect |
| tests/unit/test_models.py | 1–570 | Modelli e validation |
| tests/unit/test_packaging.py | 1–227 | Env, manifest, lock, skill e icone |
| tests/unit/test_project_docs.py | 1–68 | Roundtrip README e perdita contenuto |
| tests/unit/test_resource_uris.py | 1–150 | Concordanza routes e risorse |
| tests/unit/test_tool_fixes.py | 1–706 | Timeout create, proprietà, delete pattern, project delete, batch fixes |
| tests/unit/test_update_check.py | 1–115 | Version compare, cache e notice |
| tests/unit/test_version.py | 1–95 | Coerenza versioni |
| tests/test_list_projects_summary.py | 1–123 | Script/integration progetto |
| tests/test_mcp_console.py | 1–150 | Integrazione console MCP |
| tests/test_mcp_server.py | 1–246 | Integrazione contro server/nodo GNS3 |
| tests/test_port_field.py | 1–204 | Test campo porta |
| tests/interactive_console_test.py | 1–131 | Sessione console manuale |
| tests/simple_console_test.py | 1–80 | Smoke console |
| tests/list_nodes_helper.py | 1–94 | Helper lista nodi |

La presenza dei test non prova che passino. In particolare non sono stati eseguiti test unitari o d’integrazione, e questi test non coprono integralmente il proxy SSH, Docker discovery, shell, TFTP traversal, proxy HTTP o la UI.

### Configurazioni, documenti e dati generati

Sono stati esaminati anche i file operativi: pyproject.toml (1–159), requirements.txt (1–22), pytest.ini (1–67), .pre-commit-config.yaml (1–30), justfile (1–264), Dockerfile (1–56), docker-compose.yml (1–58), ssh-proxy/Dockerfile (1–60), ssh-proxy/docker-compose.yml (1–35), ssh-proxy/config/nginx.conf (1–145), ssh-proxy/config/supervisord.conf (1–39), ssh-proxy/docker-entrypoint.sh (1–9), run-uvx.cmd (1–207), server.cmd (1–528), set-env-vars.ps1 (1–126), .env.example (1–80), mcp-server/manifest.json (1–166), plugin/pyproject.toml (1–17), plugin/.claude-plugin/plugin.json (1–51), .claude-plugin/marketplace.json (1–22), i quattro workflow .github/workflows, site/install.md (1–110), site/index.html (1–203) e le skill dei plugin (202 righe + 37 righe reference).

Altri artefatti letti come contesto: README.md (757 righe), CHANGELOG.md (oltre 3.100 righe), CLAUDE.md (620 righe), documentazione docs/, DEPLOYMENT.md, PORTABLE_SETUP.md, PUBLISHING.md, ERROR_CODES.md, GLOBAL_SKILL_INSTALLATION.md, docs/architecture e plugin/README.md. PNG/SVG di icone/preview e file uv.lock/plugin/uv.lock sono asset binari o lock generati: non sono logica applicativa; i lock fissano versioni/hash e sono stati controllati come artefatti di packaging.

## Confini della conclusione

Questa analisi è una fotografia tecnica del commit baseline sopra indicato, non della successiva working tree estesa. Descrive il comportamento osservabile nel codice esaminato e mette in evidenza divergenze verificabili tra componenti; non certifica installabilità, compatibilità con ogni minor di GNS3 3.x, sicurezza del deployment concreto o esito dei test. Le estensioni successive sono descritte e verificate separatamente nel [backlog](backlog.md); nessuna di esse è stata provata contro un controller GNS3 live.

## Aggiornamento working tree successivo alla baseline — A2a (2026-11-27)

Il checkout contiene ora il tool read-only `lab_inventory`, registrato in `gns3_mcp/server/main.py` e implementato in `gns3_mcp/server/tools/lab_inventory_tools.py`. Questa aggiunta è successiva alla baseline `db822e4` descritta sopra e non modifica la fotografia storica.

Il tool aggrega progetti visibili, topologia di un progetto esplicito o corrente, template, immagini del catalogo controller, definizioni appliance locali senza aggiornare il registry e compute. Se viene passato un `compute_id` esplicito, aggiunge immagini Docker, VM VirtualBox/VMware e interfacce host di quel compute. Le chiamate indipendenti riportano stato, API, ambito e timestamp; un errore su una fonte non cancella i dati delle altre.

La risposta usa allowlist per escludere usage dei template, variabili Docker, configurazioni iniettate, testo grezzo degli errori controller, indirizzi IP/MAC e percorsi dei file di cattura. Segnala l'occupazione porte derivandola dai link osservati. Non deduce che le immagini non-Docker siano disponibili sul compute, non stima risorse libere e non considera un inventario prova che il nodo si avvierà o che il guest sia pronto. `compileall` sui moduli nuovi/registrazione e `git diff --check` passano; non sono stati eseguiti test o chiamate a un controller GNS3 live.

## Aggiornamento working tree successivo alla baseline - A2b (2026-11-27)

Aggiunto il tool read-only `lab_preflight(candidates=[{node_name, template_id, compute_id}, ...])`, registrato in `main.py` e documentato in README/istruzioni. Il payload richiede da 1 a 32 candidati con nome univoco e ID template/compute espliciti; nessun progetto, nodo o link viene creato o modificato.

Il tool risolve il template esatto e il compute esatto, riporta connessione e capability, hardware dichiarato (incluso QEMU `maxcpus`) e verifica Docker, VM VirtualBox/VMware, mapping Cloud e riferimenti QEMU/IOS/IOU contro le fonti esistenti. Un asset provato mancante o non utilizzabile e bloccante; stati availability ignoti e match ambigui restano ignoti. Il catalogo controller-level non prova che un'immagine non-Docker sia presente sul compute. Risorse CPU sono solo contesto, perche il conteggio CPU riportato non determina capacita libera; memoria e disco del compute restano grezzi e senza unita inferite. Gli esiti distinguono `observed`, `estimated` e `unknown`, e nessuno dichiara readiness runtime. Le fonti in output riportano provenienza/stato/conteggio senza duplicare le liste complete.

Verifica statica: `python -m compileall -q gns3_mcp/server/tools/lab_preflight_tools.py gns3_mcp/server/tools/lab_inventory_tools.py gns3_mcp/server/main.py`, `git diff --check` e controllo whitespace del nuovo modulo passano. Nessun test automatico o controller GNS3 live e stato eseguito.

## Aggiornamento working tree successivo alla baseline - A2c (2026-11-27)

Aggiunto il tool read-only `lab_link_preflight(project_id=..., links=[...])`, registrato in `main.py` e documentato in README/istruzioni. L'input richiede un UUID di progetto esplicito e da 1 a 64 collegamenti fra nodi esistenti identificati da `node_id`. Ogni porta deve essere selezionata per nome esatto oppure con la coppia numerica `adapter_number`/`port_number`; l'allocazione automatica `auto` non è preflightabile. Non viene aperto il progetto e non vengono creati o modificati link.

Il tool legge le liste visibili di progetti, nodi e link, riusa `LinkValidator` per risolvere i selettori e confronta endpoint richiesti con porte descritte e link correnti. Una porta esplicitamente assente dalla lista completa o già occupata è bloccante; metadata assenti, malformati o ambigui restano `unknown`. Le prenotazioni vengono simulate per tutta la richiesta e ogni endpoint fisico richiesto più volte viene segnalato, inclusa una richiesta che usa la stessa porta a entrambe le estremità. Progetto non visibile è `unknown`, perché il filtro del controller può dipendere dai permessi.

Le GET di progetto, nodi e link sono richieste separate e non forniscono una snapshot atomica; una porta osservata libera può diventare occupata prima di una successiva mutazione. L'esito del preflight non riserva porte e non dimostra l'applicabilità del link da parte del controller o lo stato del guest. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/lab_link_preflight_tools.py gns3_mcp/server/main.py`, `git diff --check` e controllo whitespace del nuovo modulo passano. Nessun test automatico o controller GNS3 live è stato eseguito.

## Aggiornamento working tree successivo alla baseline - A3 (2026-11-27)

### A3a - Contratti esistenti di conferma, policy e batch

La revisione di `project_tools.py`, `node_tools.py`, `link_tools.py`, `drawing_tools.py`, `console_tools.py`, `ssh_tools.py` e `main.py` ha rilevato contratti non uniformi. I tool recenti per immagini, template, Docker e dischi QEMU usano spesso preview, fingerprint SHA-256 e riletture; `project(delete)` ha un dry-run senza fingerprint. `project(create)`, le principali operazioni di mutazione dei nodi, link, drawing e file, e molti comandi guest non condividono lo stesso gate di conferma.

I batch non sono transazioni. Link applica le operazioni in sequenza e, al primo errore di esecuzione, restituisce i completati e il primo fallimento; le operazioni successive non sono tentate e non c'e rollback. Il batch drawing puo interpretare una risposta JSON contenente `error` come successo perche controlla soprattutto le eccezioni. Il batch SSH `read` passa a `ssh_read_buffer_impl` piu argomenti di quelli accettati dalla sua firma e fallisce con `TypeError`. Console e SSH restituiscono esiti per indice, ma la sola policy read-first della console non e una policy generale di sola lettura. Tags, annotations MCP e `TOOL_REGISTRY` descrivono capabilities, non bloccano le chiamate.

### A3b1 - Preview e conferma per la creazione del progetto

`project(action="create")` ora restituisce prima una preview read-only con server, nome/path, numero di progetti visibili, progetto MCP selezionato, effetti create/open/cambio contesto e `plan_sha256`. La mutazione richiede `confirm=True` e l'hash esatto; prima di applicare rilegge progetti e selezione, e restituisce un nuovo piano senza mutare se il fingerprint cambia. L'output dichiara che la verifica usa i soli progetti visibili e non prenota atomicamente il nome contro altri client.

Creazione e apertura restano due richieste GNS3 separate. Se la create risponde con un ID ma l'apertura fallisce, il tool rilegge lo stato: se aperto, restituisce successo con warning; altrimenti restituisce `partial_success`, conserva l'ID e dice di non ripetere la create. I metadata del tool `project` non lo dichiarano piu idempotente e la discovery espone `plan`, `mutating` e conferma; istruzioni/README documentano il flusso.

Sono state corrette anche le descrizioni del batch link/SSH che lasciavano intendere un'esecuzione atomica. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/project_tools.py gns3_mcp/server/main.py gns3_mcp/server/tools/link_tools.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live e stato eseguito.

### A3b2 - Classificazione delle mutazioni legacy e A3b2a - Creazione confermata dei nodi

La mappatura statica separa le mutazioni per impatto e reversibilita. La creazione di un nodo e non idempotente: il POST puo essere seguito da PUT per nome/posizione e proprieta, e un fallimento successivo puo lasciare il nodo creato. La configurazione/stato dei nodi combina update e transizioni di runtime; la cancellazione esatta resta immediata mentre quella per pattern ha dry-run e conferma ma non fingerprint. Link e drawing eseguono batch/CRUD sequenziali senza rollback. Le scritture Docker node-file e project docs sono mutazioni dirette; `configure_network` riavvia il guest. Console, SSH, TFTP e HTTP sono comandi/scritture guest-side, da governare con la policy A3d. La sezione A3b2 di `backlog.md` registra la classificazione completa e le priorita residue.

`node(action="create")` restituisce ora un piano non mutativo e richiede `confirm=True` con `expected_plan_sha256` esatto. Template selezionabile per ID o nome esatto univoco; progetto corrente e compute sono risolti e riletti, e il fingerprint include le loro identita/stati, il record del template, l'inventario dei nodi, le coordinate e gli override. Progetto chiuso/non confermato, compute disconnesso o nome duplicato bloccano il create; connessione compute sconosciuta viene mostrata come warning. Il tool verifica ancora template, progetto, compute e collisione nome prima del POST. La chiave HMAC-SHA256 del piano e process-local per evitare hash offline dei valori degli override: un riavvio del server richiede una nuova preview. I valori arbitrari delle proprieta sono omessi dal preview; output di errore e proprieta non applicate redigono i valori e conservano ID/esiti utili. Le chiamate di creazione e update successive non sono atomiche e non possono escludere gare dopo l'ultima lettura.

Aggiornati tool schema/discovery, rimossa la falsa annotazione globale `idempotent` dal tool multi-action `node`, e aggiornati README e istruzioni. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live e stato eseguito.

### A3b2b - Cancellazione progetto con piano e riconciliazione (2026-11-27)

Il tool MCP `project(action="delete")` ora usa `delete_project_plan_impl` invece del percorso legacy diretto. Richiede un UUID o nome esatto univoco; il piano rifiuta identificatori non validi/ambigui e inventari incompleti. La preview identifica server, progetto, path, stato, lock, selezione corrente e impatto sul contesto MCP. Indica che la cancellazione rimuove irreversibilmente nodi, dischi e file. Se il progetto e aperto include il conteggio nodi e un fingerprint dei record osservati; per un progetto chiuso il conteggio resta esplicitamente unknown, perche il flusso non legge la topologia chiusa.

L'applicazione richiede `confirm=True` e `expected_plan_sha256` della preview. Prima del DELETE il tool rilegge metadata progetto, selezione MCP e inventario nodi; un piano cambiato restituisce una nuova preview senza cancellare. Dopo la richiesta DELETE rilegge la lista progetti visibili e distingue assenza verificata (anche se la risposta HTTP ha generato errore), progetto ancora visibile dopo errore con possibile cleanup parziale, risposta accettata ma cancellazione non osservata, e verifica impossibile. Se la cancellazione e verificata o l'esito resta incerto, il wrapper invalida selezione e sessioni MCP legate al progetto, evitando di conservare contesto potenzialmente stale.

Il controller non espone un DELETE condizionale legato al fingerprint, quindi resta una finestra TOCTOU tra l'ultima lettura e la mutazione. Il DELETE GNS3 puo inoltre fallire dopo avere rimosso alcuni file; il MCP non promette rollback e invita a ispezionare progetto/log prima di riprovare. Il helper `delete_project_impl` resta nel modulo per compatibilita interna, ma il tool registrato usa il nuovo percorso plan/reconcile.

Verifica statica: `python -m compileall -q gns3_mcp/server/tools/project_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live e stato eseguito. I criteri e la prossima attivita sono aggiornati nel [backlog](backlog.md).

### A3b2c - Cancellazione nodi con piano e riconciliazione (2026-11-27)

Il tool registrato `node(action="delete")` ora usa `delete_node_plan_impl`; il helper storico `delete_node_impl` rimane nel modulo per compatibilita interna, ma non e collegato all'entrypoint MCP. La richiesta accetta nome esatto, lista JSON di nomi o pattern e produce una preview con server, progetto, path/stato, selector, node ID, nome/tipo/stato/lock, compute/template e i link incidenti con endpoint/porte. Le proprieta arbitrarie del nodo non sono mostrate. Il piano HMAC-SHA-256 process-local include il record completo dei nodi/link e l'inventario; un riavvio invalida la conferma. Ogni DELETE richiede `confirm=True` e `expected_plan_sha256` esatto. Nomi espliciti non presenti sono riportati come skipped; nuovi nodi che corrispondono al pattern/nome dopo l'applicazione sono evidenziati.

Progetto non aperto, lock del nodo attivo o lock non osservabile bloccano il piano. L'implementazione controller GNS3 3.1 applica `open_required` e `frozen_guard`, rifiuta nodi locked, elimina prima ogni link incidente, rimuove il nodo in memoria, esegue la distruzione compute e salva il progetto. L'ordine significa che un errore durante la distruzione puo lasciare link cancellati mentre il nodo resta. Dopo la conferma MCP rilegge il piano; per batch, prima di ogni nodo restante controlla che target/progetto/link siano ancora quelli attesi, tenendo conto dei link gia rimossi dalle cancellazioni precedenti. Ogni chiamata e seguita dalla lettura di nodi e link: il tool classifica assenza, residui, errore, timeout e verifica impossibile separatamente; interrompe il batch sul primo esito incerto/parziale e pulisce sessioni SSH soltanto quando il nodo e assente. Se la richiesta fallisce ma il nodo non e piu nella topologia corrente, segnala warning e non afferma che la modifica sia persistita su disco. Le letture progetto/nodi/link sono richieste distinte e non formano uno snapshot transazionale.

Le cancellazioni REST non sono transazionali e GNS3 non espone una precondizione DELETE/ETag per legare il target al fingerprint; resta una finestra TOCTOU. `get_nodes`/`get_links` sono letture, non lock o prenotazioni, e un inventario assente dopo errore non certifica da solo la persistenza. Fonti controller 3.1: [DELETE route nodi](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/nodes.py), [Project.delete_node](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/controller/project.py) e [Node.destroy/delete](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/controller/node.py).

Discovery/schema, README e instructions sono stati aggiornati per richiedere preview e hash anche sulle cancellazioni esatte/lista JSON, oltre ai pattern. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live e stato eseguito. La prossima attivita e `node(action="set")`, registrata in [backlog.md](backlog.md).

### A3b2d - Modifica configurazione e stato dei nodi con piano (2026-11-27)

Il tool MCP registrato `node(action="set")` ora instrada a `set_node_plan_impl`. La prima invocazione e solo lettura e restituisce progetto/server, selettore, target node ID esatti, stato/tipo/compute/template/lock, campi e valori non sensibili, azione di stato e hash del piano. La chiamata di conferma ricostruisce il piano; modifiche a progetto, nodo, selector, proprieta o parametri invalidano la conferma. Il fingerprint usa HMAC-SHA-256 con chiave process-local e viene invalidato al riavvio. Valori arbitrari in `properties`, password e altri valori sensibili sono inclusi nel fingerprint, ma non restituiti nel preview, negli errori MCP o nel risultato di applicazione. I campi ammessi sono derivati dal `NodeUpdate` tipizzato; parametri espliciti prevalgono sulle chiavi omonime in `properties`.

Il preflight richiede un progetto aperto, blocca un progetto marcato locked, rifiuta un selettore senza target e segnala elementi esplicitamente richiesti ma mancanti. Un nome nuovo per piu nodi viene bloccato; collisioni con nodi esistenti bloccano la modifica. Le modifiche che richiedono compute fermo vengono bloccate su nodi avviati; i parametri RAM/CPU/disco/adapters e porte vengono limitati ai tipi node supportati. Per impostare `ports` su uno switch il progetto non deve avere link incidenti al nodo: gli ID dei link letti vengono inclusi nel piano, mostrati e ricontrollati subito prima del PUT. Link inventory e aggiornamento nodo restano richieste distinte, quindi un client concorrente puo ancora creare un link dopo il controllo.

Configurazione e transizione di stato sono eseguite come stadi distinti, nell'ordine configurazione poi stato. Il client espone `get_node_with_etag` e `update_node(..., if_match=...)`; la conferma usa ETag della GET singola e lo invia in `If-Match` per la PUT. Se il controller non restituisce ETag, la configurazione e bloccata; se l'ETag non corrisponde, GNS3 risponde HTTP 412 e la configurazione non viene applicata. Dopo PUT il tool rilegge il nodo e riporta campi mancanti/non applicati, senza riportarne i valori. Se PUT fallisce, la verifica e impossibile o dei campi requested non risultano applicati, l'azione start/stop/suspend/reload/restart successiva non viene tentata.

Le azioni runtime usano endpoint separati senza precondizione `If-Match`; restano esposte a TOCTOU dopo l'ultima lettura. La conferma riporta l'ordine per nodo, il batching e la non atomicita: per piu target, start/stop/suspend possono essere eseguiti in parallelo se richiesto; altre azioni procedono in sequenza. Per ciascun nodo il risultato separa configurazione, transizione, stato osservato, errore per tipo/status HTTP, campi non applicati e incertezza. Dopo ogni target il MCP rilegge il nodo; alla fine verifica i nuovi nodi che corrispondono al selettore e conserva gli elementi mancanti come skipped. La sequenza REST non ha rollback.

Il passaggio di codice ha inoltre corretto la verifica read-back in `_set_single_node_impl`: dopo la rifattorizzazione, un nome locale non piu definito (`nested_props`) avrebbe causato un errore interno dopo una PUT riuscita. Il controllo ora confronta tutti i campi top-level e nested del payload effettivamente inviato. La route MCP usa il planner nuovo; il vecchio `set_node_impl` resta nel modulo per compatibilita interna.

Aggiornati `IGns3Client`/`GNS3Client`, handler/schema e descrizioni del tool, README, instructions e backlog. Fonti server v3.1.0a7: [route nodi GET/PUT e lifecycle](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/nodes.py), [schema NodeUpdate](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/nodes.py), [controllo ETag/If-Match](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/dependencies/concurrency.py). Verifica statica: `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/gns3_client.py gns3_mcp/server/interfaces.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico o controller live eseguito.

## Aggiornamento working tree successivo alla baseline - A3b2e/A3b2f (2026-11-27)

A3b2e ha completato la classificazione read-only delle mutazioni residue. Il tool MCP `link(action="batch")` ora usa un percorso dedicato `link_batch_plan_impl`; il vecchio helper `set_connection_impl` resta nel modulo legacy ma non e piu collegato all'entrypoint MCP. `project_id` puo identificare esplicitamente il target batch, altrimenti viene usato il progetto selezionato.

La prima chiamata produce una preview HMAC-SHA-256 process-local senza mutare il controller. Il piano lega server, UUID progetto, richiesta normalizzata e fingerprint canonico di progetto/nodi/link; mostra le operazioni risolte, gli endpoint, il conteggio impatti e gli stati di presenza porte. La simulazione e ordinata: un disconnect libera le porte soltanto alla sua posizione nel piano, un connect prenota entrambi gli endpoint e blocca conflitti successivi. Link/nodi/progetti incompleti o coordinate malformate bloccano il piano. Se manca la lista porte, la presenza e riportata `unknown`; una lista esplicitamente vuota blocca una connessione.

La conferma ricostruisce il piano e richiede l'hash esatto. Prima di ogni POST/DELETE il tool rilegge progetto, nodi e link e si ferma se lo stato e cambiato. Dopo ogni richiesta rilegge la topologia e verifica la modifica; timeout/errori vengono riconciliati senza retry automatico e un esito non verificato interrompe il resto del batch. Ogni operazione resta una richiesta GNS3 separata, senza rollback o precondizione condizionale. La route nativa GNS3 `/links/batch` non viene usata: supporta solo create e non offre la riconciliazione per operazione richiesta dalla sequenza mista connect/disconnect. Le letture restano separate/non atomiche, quindi TOCTOU residua.

Aggiornati tool signature/description/tags e `TOOL_REGISTRY`, README e instructions. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/link_plan_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live e stato eseguito. La prossima attivita e A3b2g (drawing), seguita da A3b2h (README progetto) e A3c/A3d secondo il [backlog](backlog.md).

## Aggiornamento working tree successivo alla baseline - A3b2g (2026-11-27)

Il tool MCP `drawing` mantiene `list` read-only e instrada tutte le azioni mutative a `drawing_plan_impl`; non usa più i helper diretti create/update/delete/batch di `drawing_tools.py`. Il progetto si seleziona con `project_id` UUID oppure con il progetto MCP corrente. Il planner legge il progetto visibile, lo stato lock tramite GET dedicata e l'inventario completo dei drawing. Richiede progetto aperto e `locked=false`; se il target, lock o inventario non è leggibile non invia mutazioni.

Create, update e delete esatti producono anteprima e richiedono `confirm=True` con l'esatto `expected_plan_sha256`. La conferma HMAC-SHA-256 process-local vincola server, progetto, stato/lock, record completi dei drawing osservati (compreso l'SVG), operazione e payload richiesto. Un riavvio invalida la conferma. I batch accettano 1–64 definizioni create e applicano ogni drawing con POST separata; il planner rilegge prima di ogni request e dopo ogni operazione, controlla l'ID/delta del nuovo elemento o il target update/delete e arresta la sequenza in caso di errore, stato non riconciliabile o cambiamento concorrente. Gli esiti includono indici, ID quando osservabili, status per elemento e voci non tentate. Non ci sono rollback né retry ciechi.

Le geometrie create usano i generatori SVG esistenti e ora validano attributi che in precedenza erano interpolati direttamente. SVG forniti a update devono essere XML ben formato, sotto 256 KiB, con massimo 2048 elementi/profondità 32 e testo entro 8192 caratteri. Sono ammessi root SVG, raggruppamento e primitive grafiche/testuali esplicitamente allowlistate con attributi numerici, colore/font e trasformazioni limitati. DTD/entity, script/foreignObject, link o riferimenti esterni, event attributes, CSS/style, namespace non standard e attributi/elementi non supportati sono rifiutati. Questa è una safe subset esplicita: il tool non è un pass-through per ogni feature SVG. Anche il testo viene escaped dal generatore. I preview riportano solo hash/byte SVG e conteggio caratteri; i risultati di mutazione non includono il markup o il testo. Il resource `drawings://{project_id}/` continua a offrire i drawing completi per l'ispezione.

La lettura del lock riusa il route GET `/v3/projects/{project_id}/locked`, con privilege `Project.Audit`, poiché il campo non fa parte dello schema GET progetti; il valore booleano viene validato nel client e fingerprintato nel piano. Se il chiamante non può leggere il lock, il piano fallisce chiuso. Le routes drawings del controller v3.1.0a7 eseguono GET/POST/PUT/DELETE con privilege distinti, ma non espongono ETag/If-Match: dopo l'ultima GET un altro writer può ancora cambiare il target. Anche il lock, progetto e inventory sono richieste separate, non uno snapshot atomico.

Aggiornati client/interface con `get_project_locked`, wrapper/tag/schema e discovery del tool, generatori SVG, README, instructions e backlog. Il helper legacy `create_drawings_batch_impl` resta non registrato e mantiene il problema di interpretazione di JSON error; l'entrypoint MCP nuovo lo intercetta, mentre la pulizia di tale helper e l'uniformazione risultati restano in A3c. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/drawing_plan_tools.py gns3_mcp/server/main.py gns3_mcp/server/gns3_client.py gns3_mcp/server/interfaces.py gns3_mcp/server/export_tools.py` e `git diff --check` passano. Nessun test automatico o controller GNS3 live è stato eseguito.

Riferimenti GNS3 v3.1.0a7: [drawing routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/drawings.py), [drawing schema](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/drawings.py), [project locked endpoint](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py), [project schema](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/projects.py). La prossima attivita e A3c, secondo il [backlog](backlog.md).

## Aggiornamento working tree successivo alla baseline - A3b2h (2026-11-27)

`project_docs(action="update"|"append")` routes through `project_docs_plan_impl`; action `get` keeps the existing README read behavior. Both write actions accept an explicit project UUID or the selected project and can write a closed project: the GNS3 v3.1.0a7 project-file route reads/writes under the project directory without requiring the topology to be open. Content must be a UTF-8 string no larger than 1 MiB; an existing or proposed combined README larger than this limit blocks planning. Update accepts an empty string and creates/replaces an empty README. Append requires a non-empty Markdown block, combines it with the existing README on the server, and returns `already_satisfied` without writing when that exact block is already present.

The preview binds server URL, project ID/name/path/status, existence, and process-local HMAC-SHA-256 fingerprints plus byte/character counts for both current and proposed content. It does not return either README text or unkeyed content digests. Confirmation requires `confirm=True` and the exact `expected_plan_sha256`, rebuilds the plan from fresh project/file reads before POST, and rejects any change. Append detects an exact standalone Markdown block using normalized line endings, while preserving existing README bytes and formatting. The new `get_project_readme_state` preserves the difference between a missing file (HTTP 404) and an existing empty file, while the compatibility getter `get_project_readme` continues returning `""` for a missing file.

After POST the planner reads the file back even when the client reports failure/timeout: exact content is reported as success or observed effect after write error; unchanged prior state is `failed_no_change`; read failure or unexpected content is `uncertain` and does not suggest a blind retry. Previews, results, and errors include only keyed fingerprints, sizes, non-sensitive IDs/metadata, and exception types; they do not include content, unkeyed content digests, or raw exception text.

GNS3 v3.1.0a7 project-file GET requires `Project.Audit`, POST requires `Project.Modify`, GET returns 404 when the file is absent, and POST returns 204. The contract exposes no `If-Match`: a race remains between final GET and POST. Guest node files are outside this task. Updated `IGns3Client`, `GNS3Client`, `main.py`, `TOOL_REGISTRY`, README, instructions, and backlog. Static verification: `python -m compileall -q gns3_mcp/server/tools/project_docs_plan_tools.py gns3_mcp/server/main.py gns3_mcp/server/gns3_client.py gns3_mcp/server/interfaces.py` and `git diff --check` pass. No tests or live GNS3 controller were used.

Primary GNS3 v3.1.0a7 reference: [project routes, GET/POST files and status 404/204](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py#L865-L942). The next activity is A3c, per the [backlog](backlog.md).

## Aggiornamento working tree successivo alla baseline - A3c1-A3c5 (2026-11-27)

## Aggiornamento working tree successivo alla baseline - I3b (2026-11-27)

`project_docs(action="append", content=...)` adds one Markdown block to the README without requiring the model to read or resend the existing document. The planner reads the current README on the GNS3 server client side, builds the combined content in memory, and previews the target and keyed fingerprints/byte/character counts only. The existing README is preserved byte-for-byte; the new fragment uses the current line-ending style when appending. An exact standalone block already present returns `already_satisfied` and sends no POST. Append rejects empty fragments and applies the 1 MiB limit to the combined README.

Both `update` and `append` now return process-local HMAC-SHA-256 content fingerprints rather than unkeyed README digests. Preview binds server, project metadata, prior file existence/content and proposed result. Confirming requires `confirm=True` plus the exact `expected_plan_sha256`; the tool rereads state, rebuilds the plan and refuses changed state. After POST it rereads and compares exact content, reporting verified success, effect observed after a write error, unchanged previous state or uncertainty without exposing either document. The existing `get` action intentionally still returns the full README when explicitly called; it is not appropriate for prompt flows that only need to add notes. No `If-Match` exists for the project-file POST, so a final GET/POST race remains.

Updated the project_docs action schema, tool description, registry/discovery metadata, README and server instructions. I3a then updated the five workflow prompts to use append for notes and avoid get for README preservation. Verification: python -m compileall -q gns3_mcp/server/prompts gns3_mcp/server/main.py and git diff --check pass; a targeted search found no README get+update preservation flows, link calls missing action=batch, or immediate project/node mutations in these prompts. No tests or live GNS3 controller were used.

## Aggiornamento working tree successivo alla baseline - I3a (2026-11-27)

The Lab Setup, Node Setup, SSH Setup, Troubleshooting and Topology Discovery prompts now match the preview/confirm contracts. Project create, node create/set and ordered link batches are described as read-only previews followed by confirmation using the exact plan fingerprint from that request. The prompts warn that link batches are sequential and may partially apply without rollback. README notes use project_docs(append) with the same content on confirmation; no prompt reads the existing README only to preserve it, and an already-satisfied block requires no confirmation. Topology Discovery remains read-only while gathering facts.

---

## Aggiornamento working tree successivo alla baseline - A3c1-A3c5 (2026-11-27)

### A3c1 - Helper batch drawing legacy

`create_drawings_batch_impl` è ancora un helper interno non registrato come tool MCP. Ora valida l'intero input prima di qualunque richiesta REST, riusando il normalizzatore sicuro e tipizzato del planner pubblico (`_build_create_payload`) e il limite di 64 elementi. Riconosce `error` sia al livello esterno sia nel record `drawing`, estrae `drawing_id` dal livello corretto e restituisce esiti per indice/target, ID creati e operazioni successive `not_attempted`. Si ferma su errore, eccezione o risultato non verificabile; non dichiara il rollback e non restituisce l'SVG completo nel risultato sintetico. L'inventario drawing non viene riletto da questo percorso legacy, quindi una risposta d'errore può lasciare effetto incerto: controllare il progetto prima di ripetere. Il tool MCP continua a usare il planner A3b2g.

### A3c2/A3c3/A3c5 - Contratto ed esiti SSH

`ssh_read_buffer_impl` invia ora i filtri completi a `POST /ssh/read_buffer`; se `proxy` è omesso, usa il mapping associato al nodo e un override esplicito viene risolto tramite il registry del proxy. Le risposte JSON che contengono errori (incluso regex non valido) non vengono presentate come output valido. Il timeout predefinito di sessione del batch è stato allineato a 14400 secondi.

Il batch SSH valida tipi, campi e limiti di tutte le operazioni prima di inviare richieste, poi esegue in sequenza e riporta status per indice, tipo e nodo. Distingue completato, fallito, pending, incerto e non tentato; conserva `job_id` quando presente e interrompe l'invio dopo fallimento, job ancora attivo o risultato incerto. Le operazioni precedenti non vengono annullate. `configure`, `command`, `read`, `job_status` e `disconnect` hanno classificazioni basate sulle rispettive forme di risposta, non sulla sola assenza di eccezioni.

`job_status` è esposto come operazione read-only nel batch: usa il proxy mappato per `node_name`, richiede un `job_id` UUID canonico e chiama una route proxy scoped che cerca solo nella sessione di quel nodo. Il wrapper MCP valida comunque che `node_name` e `job_id` della risposta coincidano con la richiesta. Un job mancante per quel nodo (404) è distinto da un errore di trasporto o da un job terminato con errore. Per default vengono restituiti solo stato, timestamp, byte di output conservato e `output_truncated`; comando, output ed errore non sono inclusi. `include_output=true` abilita esplicitamente l'output bounded e l'eventuale errore. Anche l'API diretta del proxy applica lo stesso scope e opt-in; il precedente endpoint globale per UUID non esiste più.

### A3c4 - Discovery, istruzioni e metadata

Aggiornati schema e docstring del tool `ssh`, tabella README/instructions e `TOOL_REGISTRY` per elencare `read` e `job_status` e descrivere stop/assenza di rollback. Rimosse le annotation globali non valide per tutte le action di `link` e `drawing`; export diagrammi ora dichiara la scrittura di file locali e non è marcato idempotente/read-only. La discovery evidenzia come mutativi SSH, console, node files, TFTP e strumenti node e segnala `http_client` come read-only.

Verifica eseguita: compilazione statica dei moduli Python modificati e `git diff --check`. Nessun test automatico e nessun controller GNS3 o proxy live sono stati eseguiti.

La specifica di polling è limitata alla versione implementata del servizio SSH proxy nel repository. H1f4 aggiorna il contratto: `GET /ssh/job/{node_name}/{job_id}` e `GET /ssh/history/{node_name}/{job_id}` usano `SSHSessionManager.get_job(node_name, job_id)`; entrambe restituiscono `JobStatusResponse` senza command/output/error per default, con `include_output=true` esplicito per output/error. `output_size_bytes`, `output_truncated` e `output_evicted` restano sempre disponibili; un job evicted mantiene il proprio stato ma non il testo. Il vecchio lookup globale `GET /ssh/job/{job_id}` è stato rimosso.

## Aggiornamento working tree successivo alla baseline - A3d (2026-11-27)

Aggiunto `mutation_policy.py` con configurazione process-level `GNS3_MCP_MUTATION_POLICY=allow|read_only`. Il default `allow` mantiene il comportamento esistente; una policy non riconosciuta impedisce l'avvio attraverso `app_lifespan`. Ogni chiamata mutativa GNS3 passa da `guard_controller_mutation`: l'audit AST ha verificato 33 metodi di scrittura coperti su 33, escludendo autenticazione e il POST read-only di compatibilità immagini. Sono inclusi creazione/apertura/chiusura/cancellazione progetto, lifecycle/configurazione nodi, link, drawing, template, immagini, Docker, dischi, file nodo e README. Le preview non chiamano metodi mutativi e restano disponibili.

In `read_only`, l'intero batch console viene fermato prima dell'esecuzione se contiene `send`, `keystroke`, `send_and_wait` con comando o auto-paginazione; attese e letture pure restano disponibili. L'intero batch SSH viene fermato se contiene un `command`, inclusa l'esecuzione locale `node_name="@"`; non si tenta di classificare comandi arbitrari come `show`. Configurazione/lettura/disconnessione sessione e polling job restano disponibili. Tutte le richieste `http_client` a URL scelti dal chiamante sono bloccate, poiché il target può avere effetti anche per GET/HEAD. TFTP upload/delete e export topologia su filesystem locale sono bloccati. `node_file`, `project_docs` e tutte le altre scritture controller sono coperte ai confini GNS3Client.

`gns3_connection(action="check")` ora restituisce `mutation_policy` e `mutations_allowed`; startup, README, instructions, `.env.example`, tags e discovery indicano scope e default. La policy si applica alle invocazioni tramite MCP. Le route SSH-proxy raggiungibili direttamente, inclusa l'esecuzione locale, non condividono la configurazione MCP e richiedono controlli proxy/rete in H1. Verifica statica: `python -m compileall -q gns3_mcp/server`, `git diff --check`, audit AST dei 33 metodi mutativi e ricerca delle chiamate dirette/file writer nei moduli server passano. Nessun test automatico, controller GNS3 o proxy live è stato usato.

La prossima attività è C1c: apply/ripresa strutturale con conferma globale e riconciliazione per operazione, secondo il [backlog](backlog.md).

## Aggiornamento working tree successivo alla baseline - C1a (2026-11-27)

Completato il modulo `tools/lab_plan_tools.py` con schema Pydantic strict `LabPlanV1` (`schema_version="1.0"`): target progetto esistente/da creare, nodi con key/nome/template UUID/compute/coordinate/proprietà, link con riferimenti node-key e selettore porta esplicito, note testuali, README e intent di configurazione/verifica. Validazione cross-field rifiuta chiavi/nodi/link/note duplicati e riferimenti a nodi inesistenti; gli errori di validazione non includono i valori ricevuti. I limiti includono 128 nodi, 256 link, 128 elementi per gli altri gruppi e piano canonicalizzato massimo 1 MiB. `lab_plan(action="validate")` non accede al controller e presenta un riepilogo redatto. Fingerprint e digests di proprietà/nota/README/parametri usano HMAC process-local, così non espongono hash offline dei valori potenzialmente segreti; il riavvio invalida i fingerprint. Gli intent guest sono descritti ma non eseguibili prima dei workflow E1/E2. Registrati tool, README e instructions. Verifica statica: `python -m compileall -q gns3_mcp/server` e `git diff --check` passano; nessun test/controller live.

## Aggiornamento working tree successivo alla baseline - C1b (2026-11-27, completato staticamente)

Esteso `LabPlanV1` con README progetto e unicità delle note. `lab_plan(action="diff")` risolve target esistente/creabile e confronta nodi per nome case-insensitive, template/compute/proprietà/coordinate, link per endpoint fisici, disegni per SVG/coordinate e README per contenuto, controllando anche lock e rileggendo tramite `lab_preflight`/`lab_link_preflight`. Il riepilogo non espone proprietà, testo note/README o parametri; i fingerprint HMAC process-local non permettono verifiche offline dei contenuti. Ambiguità, conflitti, prerequisiti bloccati, dipendenze non ancora create e dati incompleti sono distinti; record annidati malformati e lock ignoti restano `unknown`. Configurazioni/verifiche sono `not_executable` fino a E1/E2. Nessuna apertura progetto o chiamata scrivente; le GET sono separate e il diff non riserva risorse. Verifica statica: `python -m compileall -q gns3_mcp/server` e `git diff --check` passano. Nessun test/controller live. Il controllo d'import runtime è stato tentato ma non disponibile: l'interprete predefinito non ha `pydantic` né `fastmcp` installati.

## Aggiornamento working tree successivo alla baseline - C1c (2026-11-27, completato staticamente)

`lab_plan` ora espone le azioni `validate`, `diff` e `apply`; le annotations MCP globali `read_only` sono state rimosse perché il tool combina letture e applicazione mutativa. Tags e `TOOL_REGISTRY` descrivono la superficie mista e `search_tools(capability=...)` confronta le capability senza distinzione di maiuscole/minuscole.

`lab_plan(action="apply", plan=..., confirm=False)` rilegge e restituisce il diff globale redatto e il relativo fingerprint HMAC process-local. L'applicazione richiede una seconda invocazione con `confirm=True` e `expected_diff_sha256` identico al fingerprint più recente. Un diff iniziale con `blocked`, `conflict` o `unknown` interrompe l'intera richiesta prima di ogni scrittura; le configurazioni e verifiche `not_executable` restano esplicitamente differite a E1/E2.

Ordine esecutivo: creazione progetto se richiesto; apertura/selezione esatta del progetto; nodi, con creazione e follow-up update controllato per le sole proprietà/coordinate dichiarate; collegamenti uno per volta; note; README. Ogni scrittura usa la preview e la conferma del planner esistente (`project`, `node`, `link`, `drawing`, `project_docs`). Dopo ogni preview locale viene riletto il diff globale e deve ancora coincidere con il baseline aggiornato; il planner conserva la propria conferma/fingerprint locale. Dopo ogni mutazione viene costruito un nuovo diff, verificato l'oggetto atteso e controllato che le altre sezioni non abbiano cambiamenti fuori dall'ambito consentito. Il nuovo fingerprint diventa la base della successiva mutazione. Progetto/nodi/link/note/README già conformi vengono saltati; niente eliminazioni implicite, retry ciechi, transazione o rollback. Gli esiti redatti per operazione distinguono `completed`, `already_satisfied`, `failed`, `uncertain` e `not_attempted`; risultati incerti fermano i passaggi seguenti e indicano come ottenere un nuovo diff per riprendere.

I limiti restano: i GET controller sono separati e non costituiscono uno snapshot atomico; le API senza `If-Match` conservano una finestra TOCTOU; una variazione concorrente durante la richiesta può fermare l'applicazione dopo mutazioni già completate. I fingerprint sono process-local e vanno rigenerati dopo il riavvio. Verifica statica: `python -m compileall -q gns3_mcp/server` e `git diff --check` passano. Nessun test automatico, controller GNS3 o proxy live è stato usato; il check d'import runtime non è disponibile nell'interprete predefinito per `pydantic` e `fastmcp` mancanti.

## Aggiornamento working tree successivo alla baseline - E1a2/E1a3 (2026-11-28, catalogo read-only)

Aggiunto `workflow_catalog.py` con modelli Pydantic strict/frozen, mapping immutabili e nove definizioni server-side versionate per configurazione IPv4 management e abilitazione/verifica SSH su IOS, NX-OS, Junos, RouterOS, Alpine/OpenRC e Debian/Ubuntu/systemd. Le definizioni contengono prerequisiti, effetti tipizzati, operation ID semantici, parametri registrati, prompt sorgente e limiti. Non contengono stringhe CLI/script, endpoint, credenziali o output guest. La coerenza tra schema parametri e modello validatore viene controllata all'import. Tutte le definizioni restano `catalog_only` finché E1b non fornisce un runner.

Registrato `workflow_catalog(action="list"|"detail"|"validate")` come tool read-only e aggiunto a `TOOL_REGISTRY`/`search_tools`. La lista espone profili piattaforma e workflow; il dettaglio riporta prerequisiti, passi semantici, schema parametri, limiti e stato di esecuzione; `validate` applica il modello strict registrato senza restituire valori. ID/piattaforma sconosciuti, mismatch e parametri invalidi producono esiti strutturati senza riecheggiare l'input o i dettagli Pydantic. Nessuna azione contatta controller GNS3, console, SSH o proxy. Il profilo EOS resta consultabile ma non ha un workflow SSH di enablement registrato; i profili per famiglia non attestano compatibilità con una specifica immagine/release.

Aggiornati README e instructions con limiti e modalità d'uso. Verifica statica: `python -m compileall -q gns3_mcp/server/workflow_catalog.py gns3_mcp/server/tools/workflow_catalog_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; ricerca nel catalogo non trova comandi/endpoint/credenziali incorporati. Nessun test automatico, import runtime, controller GNS3 o guest live è stato usato; l'interprete predefinito non ha `pydantic`/`fastmcp`.

## Aggiornamento working tree successivo alla baseline - H1b (2026-11-28, completato staticamente)

Il servizio SSH proxy richiede `PROXY_API_KEY` di almeno 32 caratteri senza CR/LF durante l'avvio e fallisce chiuso se manca. Un middleware FastAPI applica HTTP Basic (`proxy:<chiave>`) a tutte le route e a tutti i metodi tranne `GET`/`HEAD` sul solo path `/health`. Nginx ripete l'autenticazione sull'intero listener, inclusi UI statica, widget, endpoint FastAPI e reverse proxy dispositivo; soltanto la location esatta `/health` disabilita Basic auth. `Authorization` viene inoltrato alle route FastAPI protette ed eliminato per health e backend dispositivo. L'entrypoint genera l'hash APR1 per Nginx tramite stdin, non passa il segreto in argv, scrive il file con owner `root:www-data` e mode `0640`; `.gitattributes` impone LF agli script shell.

Il client MCP usa HTTPX Basic auth per tutti i consumer HTTP del proxy; la richiesta al probe pubblico `/health` resta anonima. Il client rifiuta chiavi assenti/corte o contenenti CR/LF e allega credenziali solo a URL HTTP(S) senza userinfo il cui hostname corrisponde a `SSH_PROXY_URL` oppure a un host nominato esplicitamente in `SSH_PROXY_ALLOWED_HOSTS`. Questo limita la divulgazione verso URL di proxy laboratorio restituiti dalla registry; l'allowlist non verifica l'identità del servizio dietro un hostname autorizzato. Il Compose principale passa la chiave al proxy e al MCP, mappa `GNS3_*` in `CONTROLLER_*` per discovery/widget e non inoltra più l'intero `.env` al proxy. I container proxy gestiti da GNS3 devono essere aggiornati out-of-band con la stessa `PROXY_API_KEY`; quelli esistenti privi del segreto ora non partono.

Le verifiche sono statiche: compilazione Python dei moduli toccati, enumerazione delle route FastAPI e delle location Nginx, verifica dei client HTTPX, `bash -n`, controllo attributi LF e `git diff --check` passano. Nessun test automatico, container, controller GNS3 o proxy live e stato avviato. Basic auth su HTTP non cifra il segreto: fuori da loopback occorrono rete fidata o TLS verificato. Restano H1d-H1i e H2a; il contratto MCP-proxy ha ancora route/porte disallineate registrate in backlog, quindi il completamento H1b non attesta il funzionamento end-to-end di quelle operazioni.


## Aggiornamento working tree successivo alla baseline - H1c (2026-11-28, completato staticamente)

Ritirata l'esecuzione locale arbitraria del proxy: FastAPI non espone piu `POST /local/execute`, i modelli `LocalExecuteRequest/Response` sono stati rimossi e il server MCP non offre piu un helper che accetta comando, lista shell, working directory o timeout arbitrari. Il tool SSH batch rifiuta il target riservato `@` durante la validazione dell'intero batch, prima di inviare richieste; i helper interni SSH restituiscono errore esplicito per lo stesso target. I comandi `subprocess.run` rimasti nel proxy sono operazioni del servizio con argomenti fissi e non ricevono una stringa di comando dal chiamante.

Per mantenere una diagnosi utile e stato aggiunto il tool read-only `proxy_ping` e l'endpoint proxy `POST /local/ping`. Il target deve essere un indirizzo IPv4/IPv6 letterale (nessuna risoluzione hostname); il chiamante puo chiedere 1-5 pacchetti con timeout per pacchetto di 1-5 secondi. Il processo `ping` parte con `asyncio.create_subprocess_exec`, senza shell o directory modificabile, ha una deadline complessiva e restituisce al massimo 4096 caratteri. Nginx inoltra l'esatto path `/local/ping` e risponde 404 per gli altri path `/local/*`; l'autenticazione FastAPI/Nginx e HTTP Basic del client provengono da H1b. `proxy_ping` puo usare il proxy host o un ID presente nel registry, soggetto alla allowlist host del client.

Il proxy dichiara la versione 0.5.13, successiva alla 0.5.12 della baseline. La richiesta ping rifiuta campi extra e coercizioni di tipo nel modello Pydantic.

Il tool resta una sonda ICMP verso un IP scelto dal chiamante; l'autenticazione non costituisce rate limit e la concorrenza/frequenza aggregate non sono limitate da H1c. H1f6 limita sessioni SSH e job attivi per proxy, ma non aggiunge un rate limit globale per il ping. Verifica statica: compilazione dei moduli Python modificati, ricerca di route/helper/esempi MCP shell residui e `git diff --check`; nessun test, container, proxy o controller live. La sezione iniziale continua a descrivere il commit baseline 0.61.0; questo addendum documenta il comportamento del working tree aggiornato.


## Aggiornamento working tree successivo alla baseline - H1d (2026-11-28, completato staticamente)

Il proxy separa ora il controllo JSON `POST /tftp` (list/delete/status) dai trasferimenti binari: `PUT /tftp/file?filename=...&overwrite=...` carica un body raw e `GET /tftp/file?filename=...` restituisce un file tramite `StreamingResponse` da un file descriptor aperto. I trasferimenti legacy upload/download su POST restituiscono 410. I nomi ammessi sono basename ASCII singoli, massimo 128 caratteri, senza `..`; root e file vengono aperti via dirfd con `O_NOFOLLOW`, il download accetta solo file regolari e lista/elimina non seguono symlink. Il controllo HTTP e autenticato via FastAPI/Nginx H1b.

Il default limita ogni file a 16 MiB, lo storage a 256 MiB e il numero di entry a 512; gli environment `TFTP_MAX_FILE_BYTES`, `TFTP_MAX_TOTAL_BYTES` e `TFTP_MAX_FILES` permettono limiti inferiori o maggiori entro cap hardcoded (16 MiB, 16 GiB e 4096 entry). L upload verifica Content-Length e il flusso effettivo, ha timeout, scrive su file temporaneo mode 0600 e pubblica atomicamente il file con mode 0640; sovrascrittura esplicita richiede `overwrite=true`. Le scansioni inventory sono limitate e rifiutano directory oltre il massimo configurato. Nginx impone 8 KiB ai controlli e 16 MiB al body file e disabilita request/response buffering sul percorso streaming. MCP usa byte raw per l upload e riceve il download in streaming, imponendo il limite prima di serializzare il contenuto base64 MCP.

Il daemon UDP e disabilitato per default (`TFTP_UDP_ENABLED=false`). Se abilitato, supervisor avvia `in.tftpd --foreground --listen --user tftp --secure ... --permissive` senza `--create`; il volume host dedicato e la root sono `root:tftp` mode 2750 e i file `root:tftp` mode 0640. La manpage Debian tftpd-hpa 5.2 specifica che `--secure` fa chroot alla directory, `--user` imposta UID/GID, `--permissive` si affida ai normali permessi Unix e senza `--create` il server non crea file; la manpage non documenta un limite byte per trasferimento. Il TFTP UDP non autentica i client, quindi quando opt-in il firewall host deve limitarlo a reti fidate. Device-to-proxy UDP uploads non sono supportati; il writer e l API HTTP autenticata.

Il delete HTTP rimuove il solo basename esatto e non esegue una scansione di inventario dopo la mutazione, evitando di restituire un errore causato da una scansione successiva a un delete riuscito. La root e montata separatamente dal resto di `/opt/gns3-ssh-proxy`; entrypoint valida il symlink sulla root, ripristina ownership/mode, rimuove file temporanei incompleti e valida environment limits. Aggiornati MCP tool schema/docs, discovery, README, instructions, SSH proxy README, `.env.example`, Compose, Dockerfile/supervisord, manifest e CLAUDE.

Verifiche statiche: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `bash -n ssh-proxy/docker-entrypoint.sh`, parsing JSON di `mcp-server/manifest.json`, `git diff --check` e ricerca dei riferimenti TFTP obsoleti. Nessun test automatico, container, proxy o controller GNS3 live e stato avviato. Il percorso UDP opzionale rimane senza autenticazione; i limiti byte sono applicati dal proxy HTTP, non dal protocollo TFTP UDP.

## Aggiornamento working tree successivo alla baseline - H1e1 (2026-11-28, completato staticamente)

Il client HTTP del proxy passa ora per una policy condivisa in `ssh-proxy/server/http_egress.py`. Una destinazione deve usare `http` o `https`, un IP letterale non scoped e appartenere a una rete in `HTTP_EGRESS_ALLOWED_CIDRS`; la lista vuota (default) nega ogni destinazione. Le porte HTTP e HTTPS hanno allowlist separate (`HTTP_EGRESS_HTTP_PORTS=80`, `HTTP_EGRESS_HTTPS_PORTS=443` di default), che non possono sovrapporsi. Loopback, link-local, multicast, unspecified, reserved e IPv4-mapped IPv6 sono sempre rifiutati; quindi DNS, nomi alternativi IPv4, userinfo e zone IPv6 non possono introdurre risoluzioni/rebinding o ambiguita.

`HTTPClientRequest` accetta solo `get` e `status`, ha TLS verification attiva per default e vieta campi JSON extra. Timeout, numero/byte dei custom header, lunghezza URL e response header restituiti sono bounded da impostazioni environment con hard cap. Header hop-by-hop, Host, Content-Length e Proxy-Authorization non sono accettati; la risposta espone solo una allowlist di header non sensibili. GET usa HTTPX streaming, verifica Content-Length e byte decodificati, e non restituisce body se supera `HTTP_EGRESS_MAX_CLIENT_RESPONSE_BYTES` (256 KiB default, 4 MiB hard cap). La deadline e totale; redirect sono esplicitamente disabilitati e `trust_env=False` impedisce che HTTP_PROXY/HTTPS_PROXY/ALL_PROXY reindirizzino l'egress. TLS verification puo essere disattivata solo per richiesta esplicita, per device lab con certificato self-signed.

La tool MCP riflette il nuovo default TLS, non registra body di errore o dettagli d'eccezione e chiama il proxy con `trust_env=False`; Compose passa al proxy soltanto le variabili della policy. Sono aggiornati `.env.example`, README principale, SSH proxy README, modello/tool description e registry. Al successivo avanzamento del working tree H1e2/H1e3 hanno rimosso l'egress diretto Nginx e aggiunto il relay bounded, descritti nella sezione seguente.

Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check` e ricerca dei call pattern legacy/default TLS passano. Nessun test, container, proxy, controller o destinazione HTTP live e stato avviato.

## Aggiornamento working tree successivo alla baseline - H1e2/H1e3 (2026-11-28, completato staticamente)

Il reverse proxy device non usa piu `proxy_pass` Nginx verso host e porta estratti dal path. La location `/http-proxy/` inoltra la richiesta all'upstream FastAPI fisso su loopback, con autenticazione Basic ereditata, metodi GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS e body limitato a 16 MiB. Il listener reverse proxy effettivo e 8022; descrizioni e URL generati sono stati riallineati. La location esatta `/http-proxy` non e inclusa: la gestione del registry MCP/proxy resta nel task H2a.

FastAPI espone route HTTP e WebSocket per il relay. `http_proxy_relay.py` riusa `HTTP_EGRESS_POLICY` di H1e1: host IP-literal soltanto, indirizzo nella allowlist CIDR, porte HTTP/HTTPS separate, nessun range speciale vietato e schema determinato dalla porta configurata. Il relay HTTP usa TLS verification obbligatoria, `trust_env=False`, nessun redirect automatico, timeout totale configurabile, header richieste/risposte limitati e lettura streaming raw con cap totale del body. I default sono 1 MiB request e 16 MiB response; hard cap rispettivamente 16 MiB e 64 MiB. Un Content-Length oltre il limite e un corpo che supera il cap sono rifiutati prima di esporre una risposta parziale. Metodi non consentiti vengono rifiutati sia da Nginx sia dalla registrazione FastAPI.

L'header `Authorization` (incluse le credenziali Basic del proxy) e gli header hop-by-hop/proxy non vengono inoltrati al device. `Location` e accettato solo se punta allo stesso IP/porta/scheme iniziale; redirect interni vengono risolti rispetto all'URL upstream e ribasati sotto il prefisso del device, mentre destinazioni esterne/non letterali sono soppresse. `Set-Cookie` elimina Domain e ribasa Path sul prefisso `/http-proxy/{target}`, isolando i cookie dei diversi device.

Le WebSocket sono mantenute per le UI supportate: Basic auth viene ricontrollata nel route WebSocket, un Origin presente deve coincidere con Host del proxy, e Nginx inoltra il Host esterno completo per includere la porta. Se Origin manca il client non-browser e ammesso ma resta autenticato. `ws`/`wss` usano lo stesso indirizzo/porta autorizzati e WSS verifica TLS; le credenziali del proxy e gli header `Sec-WebSocket-*` grezzi non sono inoltrati. Messaggi limitati a 256 KiB per default/1 MiB hard cap, code client/server a 4, timeout apertura massimo 10 s e durata sessione 1 ora default/24 ore hard cap. `websockets>=15,<18` e dichiarata direttamente; Uvicorn forza il backend websockets e applica un massimo inbound di 1 MiB e queue 4. Le quote aggregate di questi relay erano assenti nell'implementazione H1e3 e sono state aggiunte separatamente in H1e4; le quote SSH H1f6 restano indipendenti.

Aggiornati `ssh-proxy/server/main.py`, `http_proxy_relay.py`, `http_egress.py`, Nginx, supervisord, requirements, Dockerfile/Compose, `.env.example`, README e questo backlog. Variabili nuove: `HTTP_EGRESS_MAX_PROXY_REQUEST_BYTES`, `HTTP_EGRESS_MAX_PROXY_RESPONSE_BYTES`, `HTTP_EGRESS_MAX_WEBSOCKET_MESSAGE_BYTES` e `HTTP_EGRESS_MAX_WEBSOCKET_SECONDS`, con default dichiarati sopra. Verifiche statiche: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, route FastAPI HTTP/WebSocket presenti, Nginx senza `proxy_pass` variabile e senza `proxy_ssl_verify off`, limiti client/worker configurati. Nessun test automatico, container, Nginx runtime, proxy, controller o traffico device live e stato avviato.

### H1e4 — Quote di concorrenza dei relay HTTP e WebSocket (completata staticamente, 2026-11-28)

`HTTPEgressPolicy` legge `HTTP_PROXY_MAX_ACTIVE_REQUESTS` (default 4, configured range 1-128) e `HTTP_PROXY_MAX_ACTIVE_WEBSOCKETS` (default 16, configured range 1-64), rifiutando all'avvio combinazioni che superano il budget aggregato di payload HTTP (160 MiB) o quello delle code WebSocket (128 MiB). Il budget HTTP conta `active * max(2 * request_body_cap, request_body_cap + 2 * response_body_cap)`: la lettura request accumula in bytearray e converte in bytes, mentre il response mantiene i chunks e li concatena nel `Response`. Il budget WebSocket conta per connessione cinque messaggi inbound Uvicorn da 1 MiB e cinque messaggi upstream fino al massimo configurato, includendo un messaggio in volo per ciascun lato. I range numerici sono quindi soggetti alla relazione tra quota e cap per richiesta. `HTTP_PROXY_ADMISSION` mantiene contatori thread-safe distinti per il processo proxy. La prenotazione HTTP avviene solo dopo autenticazione FastAPI e validazione egress di target/metodo/header; l'overflow risponde 429 con codice stabile `HTTP_RELAY_LIMIT` senza contattare il device. `_AdmissionBoundResponse` conserva lo slot fino all'invio ASGI completo della risposta downstream e lo rilascia in `finally` anche in caso di disconnect/errore; eccezioni/cancellazione prima della costruzione della response rilasciano immediatamente il lease. Il relay WebSocket prenota dopo autenticazione, Origin e validazione del target; se saturo completa l'handshake e chiude con codice 1013, altrimenti libera lo slot in `finally` dopo close, timeout, disconnessione o errore. Le due classi di traffico non condividono quote.

I due Compose, entrambi gli `.env.example`, il Dockerfile, README proxy/MCP e instructions espongono i valori e i limiti di budget. Uvicorn nel Compose avvia un solo worker: il contatore e per processo proxy; processi o repliche indipendenti avrebbero quote separate. Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, ricerca delle route e dei percorsi di acquire/release, corrispondenza config/Compose/Dockerfile/docs; nessun test, proxy, container, controller o traffico live.

### H1f1 — Credenziali SSH e redazione (completata staticamente)

Nel working tree aggiornato, `SessionInfo` conserva soltanto `device_type`, `host` e metadati della sessione, non un'altra copia completa di `SSHDeviceConfig`. Il manager mantiene riferimenti temporanei ai valori username/password/secret della connessione attiva esclusivamente per redigere command, config history, output dei job e buffer; li rimuove al disconnect. Il client Netmiko conserva quanto gli serve per la sessione SSH già aperta. Il campo `persist` resta accettato per compatibilità ma è ignorato; status riporta sempre `false`, perché non esiste un meccanismo proxy di riconnessione che richieda credenziali salvate. `ssh(configure)` ora riceve solo riferimenti a file segreti montati lato server; H4d documenta il provider e i limiti di trasporto nella sezione successiva.

I percorsi SSH non registrano più comandi, output o messaggi eccezione grezzi; errori connection/setup e operation hanno dettagli generici. Gli errori di validazione `422` sulle route `/ssh/*` non riecheggiano il campo `input` di Pydantic. Job command/output e output buffer vengono redatti prima della conservazione/risposta con i valori credentiali noti e con pattern per assegnazioni comuni (username, password, secret, token, API key, community, authorization). L'errore regex del buffer non riflette il pattern né i dettagli del parser.

La redazione generica non può riconoscere ogni segreto applicativo arbitrario dentro qualunque output dispositivo; lettura buffer e output esplicitamente richiesto restano contenuti guest. Il secret provider e input protetto non sono inclusi in H1f1. Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check` e ricerche di campi SessionInfo/percorsi log SSH; nessun test, runtime, proxy o controller live.
Nota storica dell'audit H1f5: prima dell'estensione, `MAX_BUFFER_SIZE`, `TRIM_BUFFER_SIZE` e `MAX_HISTORY_JOBS` erano costanti del manager non collegate alle variabili Compose/.env e non esisteva un budget aggregato per output job. La correzione e i limiti effettivi sono descritti nella sezione H1f5 in fondo a questa appendice. Quote globali di sessioni/job, eviction TTL e shutdown drain sono descritti nella sezione H1f6.
Anche il wrapper MCP `configure` ora accetta dal proxy soltanto i campi di risposta previsti e convalida l'UUID di sessione; in caso di errore, body non JSON o transport failure non propaga response body, `response.text` o eccezioni grezze. I wrapper SSH di command/config/read/history/job/status/disconnect/cleanup restituiscono errori generici e non riflettono dettagli raw del proxy. Le operazioni che richiedono output lo restituiscono ancora esplicitamente; la redazione di segreti guest sconosciuti resta impossibile senza un canale/provider definito.

### H1f2 — Limiti SSH, regex e deadline (completata staticamente nel working tree, 2026-11-28)

Il proxy applica un middleware ASGI che limita i body delle route `/ssh/*` a 1 MiB anche quando `Content-Length` manca o il body arriva a chunk. I modelli Pydantic rifiutano campi extra e input fuori misura: nome nodo 128 caratteri, host 253, device type 64, username 128, password/secret 4096 byte UTF-8, command 16 KiB, configurazioni fino a 128 righe/64 KiB complessivi, timeout/pagine/context entro i limiti definiti in `ssh-proxy/server/ssh_limits.py`. La validazione SSH `422` restituisce testo fisso e non riflette i valori ricevuti.

Il filtro `read_buffer` usa il package `regex`, con input massimo 1 MiB, pattern fino a 256 caratteri e budget complessivo di 50 ms. Gli output persistiti nei job e restituiti dai buffer vengono troncati a 256 KiB UTF-8 con flag `output_truncated` e marcatore; l'output aggregato restituito da una singola chiamata MCP `ssh` è limitato a 512 KiB e i risultati successivi indicano l'output omesso. Questo riduce memoria conservata e dimensione serializzata, ma Netmiko materializza l'output interno prima che il manager possa applicare il cap.

Il parametro `expect_string` passa invece al matcher `re` di Netmiko 4.5.0, che esegue `re.search` sul buffer accumulato senza timeout per singolo match. MCP pre-valida l'intero batch prima di inviare richieste e il proxy ripete la validazione; il subset esclude gruppi, alternanza, braces, backreference, lookaround e più di un quantificatore. `read_timeout` è limitato a 900 secondi, ma non può interrompere un singolo match già avviato. Questa grammatica riduce i pattern di backtracking esponenziale più comuni senza porre un bound sul buffer transient gestito da Netmiko.

L'input MCP `ssh` è limitato a 32 operazioni e 256 KiB di testo. La somma dei `wait_timeout` dichiarati per i comandi superiore a 300 secondi viene rifiutata durante la validazione completa. Durante la dispatch è applicata una deadline wall-clock di 300 secondi: se scade, l'operazione avviata è `uncertain` (la richiesta può aver raggiunto il proxy e il job remoto può continuare) e le operazioni successive sono `not_attempted`. Un'eccezione inattesa del batch restituisce un messaggio fisso e la sola categoria generica `UnexpectedError`, senza `str(exception)`. Anche i wrapper SSH configure/read e `proxy_ping` sostituiscono con testo fisso qualunque eccezione di risoluzione proxy: il resolver può includere l'ID ricevuto o diagnostiche HTTPX e non deve rifletterli nei risultati MCP.

Per `read_buffer(mode="diff")`, una risposta senza filtro troncata a 256 KiB avanza il cursore solo per il prefisso effettivamente consegnato, così la lettura successiva continua dal suffisso non ancora restituito. Se il filtro produce una risposta troncata, la trasformazione (numeri di riga e contesto) non si può mappare in modo sicuro ai byte/caratteri originali: il cursore resta invariato e `diff_cursor_advanced=false` lo rende esplicito; gli altri mode restituiscono `null`. In questo modo il contenuto non inviato resta leggibile e il client può restringere il filtro o usare una modalità paginata.

Il polling MCP `job_status` conserva sempre il campo booleano `output_truncated` restituito dal modello proxy `Job`, anche quando il contenuto del job è escluso. `output_size_bytes` misura il testo bounded conservato dal proxy; l'output resta opt-in tramite `include_output=true`. Il batch `ssh` mantiene questi metadati nel risultato dell'operazione `job_status`, senza richiedere una seconda chiamata o esporre il testo guest. Sono state aggiornate descrizioni e istruzioni del tool, README, entrambe le copie della skill e il backlog dinamico.

Aggiornati `ssh-proxy/server/ssh_limits.py`, `models.py`, `main.py`, `session_manager.py`, `requirements.txt`, MCP `ssh_tools.py`/`main.py`, schema/descrizione tool, README/instructions dei due componenti, le due copie della skill `gns3-lab-automation`, backlog e questa analisi versione. Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, ricerche statiche dei limiti, dei riferimenti `expect_string`, dell'uso di `diff_cursor_advanced`, del polling job/batch e dell'unico caller di `get_buffer`, più parità delle skill; nessun test, import runtime, proxy/container o controller GNS3 live. H1f2a-e sono completate; H1f3a-b sono completate; H1f4 e il prossimo task del backlog.

### H1f3a — Serializzazione dei job SSH per nodo (completata staticamente, 2026-11-28)

`SSHSessionManager` ora applica un lock per node name a create/connect, health check, disconnect e chiamate Netmiko; nodi distinti restano concorrenti. Le operazioni command/config riservano un solo job attivo per sessione prima di rilasciare il lock di prenotazione, poi il worker mantiene il lock del target per tutta la chiamata bloccante. Un secondo command/config e un `configure` durante un job ricevono HTTP 409 con `SSH_SESSION_BUSY`; il client MCP preserva questo codice con un messaggio fisso, senza riflettere il body grezzo. Cleanup non disconnette sessioni occupate e le riporta nel campo `busy`.

Le chiamate Netmiko in thread sono schermate da `asyncio.shield`: la cancellazione del task attende la conclusione del worker prima del rilascio del lock; una connessione appena creata viene chiusa se il chiamante viene cancellato. Un job interrotto dopo il dispatch resta registrato come `failed` con messaggio che chiarisce l'outcome device-side incerto. Il drain ordinato durante shutdown, i limiti di sessioni/job e l'eviction TTL restano in H1f6; il confronto d'identità della configurazione e il force esplicito per target diversi sono descritti nella sezione H1f3b completata qui sotto.

Aggiornati `ssh-proxy/server/session_manager.py`, `models.py`, `main.py`, MCP `ssh_tools.py`/`main.py`, root/proxy README, instructions, entrambe le copie della skill e `backlog.md`. Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, ricerca dei call-site Netmiko e parità delle skill passano; nessun test, import runtime, proxy/container o controller live.

### H1f3b - Identita configurazione SSH e force esplicito (completata staticamente, 2026-11-28)

Il modello `SSHDeviceConfig` contiene solo sei parametri typed (`device_type`, `host`, `username`, `password`, `port`, `secret`); `session_timeout` è separato nella richiesta. `SSHSessionManager` calcola dalla rappresentazione JSON canonica di questi parametri e del timeout un HMAC-SHA-256 con chiave casuale effimera di processo, confrontato con `hmac.compare_digest`. Conserva soltanto il digest per il nodo; non serializza o salva la configurazione completa in `SessionInfo` o in un nuovo archivio. Il digest non è esposto e non è riutilizzabile offline dopo il riavvio.

Un nome nodo già associato a una sessione viene riusato soltanto se l'intero fingerprint coincide. Un mismatch senza force non esegue health check né modifica la sessione: il proxy restituisce HTTP 409 `SSH_SESSION_CONFIG_MISMATCH` con messaggio fisso e indica `force_recreate=true`. Una sessione occupata resta invece protetta da H1f3a e risponde `SSH_SESSION_BUSY` anche se force è richiesto. Il wrapper MCP mappa solo questi error code allowlisted senza esporre body/diagnostiche grezze; il parametro MCP `force` inoltra la sostituzione intenzionale.

H1f3a fornisce già il lock su disconnessione/recreate e cleanup non interrompe job attivi, mantenendo e dichiarando i nodi busy. Fingerprint e valori usati per la redazione vengono rimossi al teardown; il drenaggio shutdown è stato completato in H1f6. Verifica statica completata: compileall, `git diff --check`, ricerca dei punti di modifica della mappa sessioni/fingerprint e parità skill passano; nessun test, import runtime, proxy/container o controller live. Il rebind MCP fra proxy distinti resta in H2a.

### H1f5 - Retention SSH in UTF-8 bytes (completata staticamente, 2026-11-28)

`ssh-proxy/server/ssh_limits.py` legge e valida all'avvio `MAX_BUFFER_SIZE` (10 MiB default), `TRIM_BUFFER_SIZE` (5 MiB), `MAX_SESSION_JOB_OUTPUT_BYTES` (16 MiB) e `MAX_HISTORY_JOBS` (1000). I tre cap in byte accettano 256 KiB-64 MiB; il target di trim non puo superare il cap buffer; il conteggio history accetta 1-1000. Valori malformati o fuori intervallo impediscono l'avvio senza riflettere il valore configurato. I default sono passati da entrambi i Compose e dichiarati in Dockerfile/.env example.

`SSHSessionManager` misura il buffer e gli output job in byte UTF-8. Il buffer viene ridotto al suffix entro `TRIM_BUFFER_SIZE`; un eventuale code point spezzato all'inizio viene scartato, il cursore diff viene resettato e le letture future riportano il flag sticky `buffer_retention_truncated`. `buffer_size` e il numero di byte attualmente conservati. La risposta per singolo job rimane limitata a 256 KiB. Il budget aggregato per sessione fa evict del testo dei job completed/failed piu vecchi prima di aggiungere il testo recente; command, status, timestamp, errore e record restano disponibili. Job e history summary espongono `output_evicted` e `output_truncated`; l'output evicted ha size zero e resta vuoto anche quando viene richiesto esplicitamente. La retention per count scarta solo record non-running; se tutti i record fossero running, conserva il job attivo anche oltre il count configurato.

Il limite viene applicato dopo che Netmiko ha materializzato la risposta, quindi non limita il picco transient interno alla libreria. Il budget in-memory descritto riguarda i payload testuali UTF-8, non l'overhead Python degli oggetti. Quote globali di sessioni/job attivi, eviction periodica TTL e drain shutdown sono descritti nella sezione H1f6.

Aggiornati `ssh_limits.py`, `session_manager.py`, `models.py`, `main.py`, MCP `ssh_tools.py`, entrambi i Compose, Dockerfile, root/proxy `.env.example`, README/instructions/CLAUDE, skill duplicate, backlog e questa analisi. Verifiche statiche: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, ricerca dei call-site di retention e dei vecchi limiti, controllo delle quattro variabili nei due Compose e Dockerfile, coerenza delle route/modelli MCP-proxy e SHA-256 identiche delle skill. Nessun test automatico, import runtime, proxy/container o controller GNS3 live.

### H1f6 — Quote SSH, eviction TTL e shutdown drain (completata staticamente, 2026-11-28)

`ssh_limits.py` definisce quote per proxy di 4 sessioni e 4 job command/config attivi (configurabili 1-16), sweep TTL di 60 secondi (5-3600) e timeout drain shutdown di 30 secondi (1-900). Le risposte quota sono HTTP 429 con codici stabili; durante shutdown i nuovi configure e job vengono rifiutati con HTTP 503. Il limite di un job attivo per sessione resta in vigore. La retention massima configurata per sessione moltiplicata per il numero di sessioni non può superare 128 MiB UTF-8.

`SSHSessionManager` prenota i posti sessione prima di chiamare `ConnectHandler` e i posti job prima di registrare job/task, così chiamate concorrenti non superano i cap o pubblicano risorse parziali. `evict_expired_sessions()` rilegge TTL sotto il lock per-node e salta i target con job attivo; un sweeper in lifespan lo esegue periodicamente. Configure/riuso, command/config, letture buffer/status/history/job e completamento job aggiornano `last_activity`.

Alla chiusura, lifespan chiude l'ammissione, segnala il sweeper cooperativamente e attende job attivi, configure/ConnectHandler già entrati nel manager e sweeper per la deadline configurata. Non cancella i task rimasti oltre il timeout. La pulizia chiude le sessioni inattive e lascia intatti i target con lock o worker ancora in uso; se ConnectHandler restituisce una nuova connessione dopo l'inizio shutdown, la disconnette senza registrare la sessione. `persist` è mantenuto soltanto come input compatibile, senza storage o riconnessione durevole.

Aggiornati `ssh-proxy/server/ssh_limits.py`, `session_manager.py`, `main.py`, MCP `ssh_tools.py`, entrambi i Compose, Dockerfile, `.env.example`, README/instructions/CLAUDE, skill duplicate, `backlog.md` e questa analisi. Verifica statica: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `git diff --check`, ricerche statiche dei gate shutdown/sweeper e parità SHA-256 delle skill. Nessun test automatico, import runtime, proxy/container o controller GNS3 live.

## Aggiornamento working tree - H1g1a-c (2026-11-28, verifica statica)

Il registry dei proxy e stato separato dalla API Docker. PROXY_STATIC_REGISTRY accetta al massimo 64 KiB e 64 record con schema esatto (proxy_id, hostname, project_id, url), UUID validati, URL HTTP(S) origin con porta esplicita e senza userinfo, path, query o fragment. Chiavi JSON ripetute, ID duplicati, host invalidi e URL ambigui causano rifiuto fail-closed. Il mapping statico non autorizza da solo un host: il client MCP continua a controllare SSH_PROXY_URL o SSH_PROXY_ALLOWED_HOSTS prima di inviare Basic credentials.

La scoperta automatica opzionale vive in ssh-proxy/server/discovery_helper.py. Il worker non espone HTTP e implementa solo la scansione dei container GNS3 proxy, la verifica di immagine/entrypoint/mount, la lettura della porta console dal controller e la pubblicazione di campi allowlistati. Limita scansione, candidati e concorrenza; un refresh fallito lascia lo snapshot precedente fino alla scadenza di 180 secondi. Il file viene sostituito atomicamente e resta entro 64 KiB. Il servizio API non importa Docker SDK, non apre la socket e legge solo lo snapshot da volume read-only, senza seguire symlink e verificando tipo, dimensione, schema, timestamp e duplicati.

Entrambi i Compose standard rimuovono docker.sock e pid: host dal servizio API. Il worker ha un profilo Compose opzionale, root filesystem read-only, cap_drop ALL, no-new-privileges, quote di CPU/memoria/PID e nessun listener; resta collegato alla host network e riceve credenziali controller per la GET della porta console. Il mount docker.sock non diventa una policy Docker di sola lettura: un worker compromesso avrebbe l'autorita del Docker Engine. La separazione riduce l'esposizione della API pubblica e la superficie ordinaria, ma non attenua il privilegio del socket; PROXY_STATIC_REGISTRY rimane la modalita raccomandata. La trasmissione controller HTTP/TLS e separata in H1g4.

WIDGET_MANAGER_ENABLED e false per default; la sua inizializzazione e subordinata all'opt-in. I file docker-compose.widgets.yml, separati per Compose root e standalone, abilitano i widget e aggiungono pid: host solo quando l'utente li applica esplicitamente. Le guide e l'interfaccia non mostrano piu il mount socket/PID come requisito del profilo standard. Le route widget restituiscono servizio non disponibile se il manager e disattivato.

Aggiornati docker_discovery.py, discovery_helper.py, main.py, i due Compose standard e i relativi override widget, app.js, esempi env, README, instructions, backlog e questa appendice. Verifiche statiche: python -m compileall -q ssh-proxy/server, git diff --check, parsing YAML dei Compose/override e docker compose config --quiet per il Compose standalone con profilo discovery; nessun test automatico, container, proxy o controller live. Il Compose root non e stato avviato.

## Aggiornamento working tree - H1g2a-c e H1g3 (2026-11-28, verifica statica)

Il deployment Compose main e quello proxy-only ora avviano l API FastAPI e Nginx in container separati, senza supervisord. L API si inizializza come root soltanto per preparare hash Basic condiviso, directory di stato e ACL TFTP, poi `setpriv` passa all identita `gns3proxy` e rimuove il bounding set prima di Uvicorn. Nel Compose main l API ascolta solo su loopback 8080; Nginx/www-data espone 8022, usa il volume hash in sola lettura, non monta TFTP e conserva pid, buffer temporanei e body su `/tmp` tmpfs. La location `/http-proxy/` inoltra esplicitamente Authorization e intestazioni WebSocket verso l API.

La stessa immagine continua a supportare i nodi proxy Docker gestiti da GNS3, dove non e disponibile un sidecar Compose: `PROXY_RUN_MODE=lab` e il default, espone l API autenticata direttamente su `0.0.0.0:8022` e serve il viewer statico tramite FastAPI. La modalita main selezionata dai Compose usa `127.0.0.1:8080` e non monta gli asset statici nell API, poiche li serve Nginx.

Il volume TFTP mantiene setgid e gruppo writer dedicato; l entrypoint ricostruisce ACL POSIX per consentire a UID `tftp` soltanto lettura/ricerca, compresi i file creati in seguito dal writer. Controlla le ACL applicate e interrompe l avvio se il mount non rispetta la policy. Il servizio UDP e stato separato nel profilo opzionale `tftp-udp`, con filesystem e mount read-only, chroot, UID `tftp` e capability per bind/chroot/cambio identita; resta spento per default. La API non prova piu a rilevare Nginx o tftpd nel proprio namespace: i campi di stato sono `null` e riportano che il controllo live spetta a Compose. `PROXY_PING_ENABLED` e disattivato nel deployment standard; reload Nginx dalla API restituisce un errore esplicito poiche e un servizio separato.

Aggiornati Dockerfile, entrypoint API/Nginx, configurazione Nginx, main.py, widget state path, entrambi i Compose e override, `.env.example`, README, DEPLOYMENT, CLAUDE, istruzioni MCP e backlog; rimosso `config/supervisord.conf`. Verifiche statiche: `python -m compileall -q ssh-proxy/server gns3_mcp/server`, `bash -n` per entrambi gli entrypoint, `docker compose config --quiet` per Compose root e standalone con valori env temporanei eliminati e `git diff --check`. Nessun test automatico, container, servizio, proxy, controller o traffico live avviato; il supporto ACL del bind mount Linux specifico va verificato all avvio sul deployment destinatario.

## Aggiornamento working tree - H1g4 (2026-11-28, verifica statica)

Le chiamate HTTP verso il controller GNS3 del worker `discovery_helper` e del widget manager ora usano la configurazione condivisa `ssh-proxy/server/controller_config.py`. I default sono `CONTROLLER_SCHEME=https`, `CONTROLLER_VERIFY_SSL=true`, `CONTROLLER_ALLOW_HTTP=false`; la porta non impostata segue lo scheme (443 HTTPS, 80 HTTP). Scheme, booleani, host e porta sono validati e valori malformati fermano l'inizializzazione del client. `http` e rifiutato senza `CONTROLLER_ALLOW_HTTP=true`. HTTP abilitato e HTTPS con verifica disabilitata generano warning senza valori host o segreti. La configurazione dichiara username/password come campi non-repr; i segreti restano fuori da URL, argv e log applicativi.

Entrambi i client controller HTTPX impostano `verify` dalla configurazione, `trust_env=False` e `follow_redirects=False`. La verifica TLS avviene solo nelle richieste controller effettive: il servizio API standard non fa chiamate controller se widget e discovery sono disabilitati e si usa la registry statica. Le URL HTTP pubblicate per i proxy GNS3-managed sono destinazioni del servizio proxy, non chiamate al controller, e restano invariate. Le variabili sono propagate in entrambi i Compose e documentate negli env sample, README MCP/proxy, istruzioni e DEPLOYMENT; sono indipendenti da `GNS3_USE_HTTPS` del client MCP principale.

Verifiche: `python -m compileall -q ssh-proxy/server`; audit statico dei call-site HTTPX controller, senza URL controller HTTP hardcoded rimanenti; `docker compose config --quiet` su Compose root, root+widget override, standalone proxy e standalone+widget override; `git diff --check`. Il primo controllo Compose root ha richiesto una variante temporanea senza `env_file: .env` perche il checkout non contiene `.env`; per la validazione sono state usate chiavi temporanee solo nell'ambiente del processo. Nessun test automatico, import/runtime applicativo, container, servizio, proxy o controller live avviato. Il comportamento della catena certificati richiede un controller HTTPS disponibile e non e stato provato live.
## Aggiornamento working tree - H1g5 (2026-11-28, verifica statica)

Il listener Nginx del deployment main usa ora un template renderizzato in `/tmp/nginx-proxy.conf` dal suo entrypoint non-root. `SSH_PROXY_BIND_ADDRESS` e validato come IPv4 unicast specifico; hostname, IPv6, wildcard, multicast e riservati sono rifiutati. Il root Compose lo richiede perche il bind deve riferirsi a una scheda locale raggiungibile dal container MCP; `ssh-proxy/docker-compose.yml` standalone usa loopback come default. La healthcheck si connette al bind configurato. Il servizio FastAPI main resta host-network solo per la connettivita ai lab e ascolta unicamente `127.0.0.1:8080`. Nginx non ha capability, rootfs read-only e monta soltanto l'hash Basic in sola lettura e tmpfs.

Il servizio UDP TFTP e ancora opt-in e passa ora dal wrapper `tftp-udp-entrypoint.sh`, che valida `TFTP_UDP_BIND_ADDRESS` come IPv4 unicast e rifiuta wildcard; il default e `127.0.0.1`. Per accesso dai device l'operatore deve selezionare una scheda GNS3 locale e applicare firewall UDP/69 alle sole fonti lab fidate. Rimangono chroot, UID `tftp`, mount TFTP read-only, rootfs read-only e capability minime per bind/chroot/drop UID/GID. Il discovery helper non ha listener; usa host networking per parlare con controller/reti locali, cap_drop ALL e rootfs read-only, ma il mount docker.sock (anche `:ro`) conserva autorita completa Docker. Il mount tmpfs helper ora e esplicito, limitato a 16 MiB e noexec/nosuid/nodev. L'override widget aggiunge soltanto `pid: host` all'API quando esplicitamente abilitato. I proxy-node GNS3-managed continuano a servire API autenticata su `0.0.0.0:8022` dentro la rete Docker del nodo, con port mapping controllato da GNS3.

`network_mode: host` non supporta mapping firewall Compose; l'operatore deve limitare TCP/8022 ai client MCP fidati e UDP/69 ai segmenti/lab autorizzati. Il bind a una scheda evita gli altri indirizzi locali ma non sostituisce una allowlist di client nel firewall. API, Nginx, UDP e helper non hanno pubblicazioni `ports:` in modalita host.

Verifiche: `python -m compileall -q ssh-proxy/server`; `bash -n` su `docker-entrypoint.sh`, `nginx-entrypoint.sh` e `tftp-udp-entrypoint.sh`; `docker compose config --quiet` su root, root+widget, standalone e standalone+widget; `git diff --check`. Per la configurazione root e stata usata una copia temporanea senza `env_file: .env` perche il checkout non contiene quel file e chiavi placeholder solo in environment. Nessun test automatico, build immagine, `nginx -t`, container, servizio, proxy, controller o regola firewall live. La validazione del bind IP e statica e l'effettiva assegnazione dell'indirizzo va verificata sul sistema di deployment.

## Aggiornamento working tree - H1h (2026-11-28, verifica statica)

Il widget manager ora richiede, quando viene abilitato, una allowlist out-of-band `WIDGET_ALLOWED_PROJECT_IDS` con 1-64 UUID di progetto univoci e `WIDGET_OWNERSHIP_KEY` stabile di almeno 32 byte UTF-8. `PROXY_ID` e validato prima di essere usato nell'identita del marker. Le route e i cicli controller del manager canonicalizzano gli ID progetto/link/nodo/drawing/widget e rifiutano progetti fuori allowlist. La selezione del progetto non riduce i privilegi effettivi dell'account GNS3: il deployment dovrebbe usare un account dedicato con `Project.Audit`, `Node.Audit`, `Link.Audit`, `Drawing.Audit`, `Drawing.Allocate` per create/delete e `Drawing.Modify` per update, nei limiti dell'ACL disponibile nel controller.

Ogni SVG generato contiene in `<desc>` un marker HMAC-SHA-256 versione 2 legato a proxy, widget, progetto e link. Prima di modificare o cancellare un drawing il manager rilegge il record e verifica il marker con confronto costante. Non adotta, aggiorna o rimuove drawing legacy, alterati o non verificabili; i record di stato precedenti alla versione 2 non autorizzano la ricreazione di un disegno mancante. La chiave va conservata e mantenuta identica tra riavvii; se viene ruotata, i drawing esistenti diventano non verificabili e restano intatti per pulizia manuale.

Il file di stato passa allo schema 3.0 con record widget e `pending_creates`. La lettura rifiuta symlink, file non regolari, payload oltre 4 MiB e oltre 4096 record, applica il limite al read effettivo e interrompe l'avvio su stato corrotto/non leggibile. La scrittura valida scope e conteggi, preserva i record degli altri proxy, usa file temporaneo esclusivo mode 0600, fsync, replace atomico e fsync della directory quando supportato. Una create iniziale o di recovery persiste un intent prima di ogni POST. Timeout o esito non riconciliabile lascia un tombstone che viene associato solo a un unico marker firmato; zero o piu match bloccano ulteriori POST per quel link, anche dopo riavvio. La riconciliazione gestisce l'intent che coesiste col record widget attivo senza conflitto. Il fallimento della persistenza non autorizza create/delete che dipendono da quel salvataggio ed e riportato nelle risposte widget.

La recovery distingue il 404 dagli errori HTTP, timeout e problemi di trasporto: solo un 404 osservato prova l'assenza; gli altri esiti preservano lo stato senza delete/recreate. Se un link non esiste, viene cancellato soltanto il drawing con marker verificato; se manca un drawing, il recovery usa la prova locale versione 2 e un marker univoco. `delete_widget` salva la rimozione locale prima del DELETE, ripete la verifica ownership subito prima della mutazione e, se il controllo fallisce senza 404 prima dell'invio, ripristina il record quando la persistenza lo consente. Se l'esito del DELETE e incerto, rilegge il drawing e ripristina il record solo se il marker firmato e ancora presente. Le mutation/recovery/update del manager sono serializzate; shutdown ferma il loop, salva lo stato e non modifica i drawing GNS3.

Le risposte non espongono il modello interno `WidgetInfo`: `WidgetPublicInfo` restituisce solo identificatori e attributi necessari alla UI, omettendo bridge, porta ubridge, statistiche raw e stato interno. `/api/projects` restituisce solo ID/nome/stato allowlisted; `/api/topology/{project_id}` limita progetto, nodi, link ed endpoint a campi UI allowlisted e canonicalizza gli ID; `/api/bridges` interroga e restituisce soltanto bridge associabili a node ID presenti nei progetti autorizzati e non include piu la porta TCP interna. Errori topologia/progetti/widget non riflettono eccezioni controller grezze; il GET del singolo widget valida l'UUID prima della lookup.

Aggiornati `widget_manager.py`, `main.py`, `models.py`, Compose root/standalone, env sample, README proxy, DEPLOYMENT, `backlog.md` e questa analisi. Verifica statica: `python -m compileall -q ssh-proxy/server`, `git diff --check`, `docker compose config --quiet` sui profili root+widget e proxy-only+widget con valori di validazione temporanei, audit dei call-site POST/PUT/DELETE e delle route/output pubblici. Nessun test automatico, controller GNS3, proxy o container live. GNS3 drawings v3.1.0a7 non hanno ETag/If-Match: permane una finestra TOCTOU rispetto a mutazioni concorrenti esterne al processo; il lock locale non la elimina.

## Aggiornamento working tree - H1i (2026-11-28, verifica statica)

Le due UI trattano contenuti del controller e messaggi API come input non fidato. In `app.js` i dialoghi usano `textContent` e `replaceChildren`; il rendering HTML dei bridge escaped nome, label e metriche. La selezione e l'aggiornamento dei link non interpolano ID nei selettori CSS e le URL di topology codificano il project ID come segmento. `getMainProxyUrl` costruisce il link dallo stesso URL di origine, accetta solo HTTP(S) e una porta composta da 1-5 cifre valida, elimina userinfo/path/query/fragment e rifiuta la stessa origin; il viewer non esegue piu il fetch cross-origin del `/version` Basic-auth.

La pagina widgets e servita da `ssh-proxy/static/widgets.html`; CSS e JavaScript sono asset esterni. La location Nginx esatta `= /widgets` inoltra solo l'HTML a FastAPI, mentre `/widgets.css` e `/widgets.js` restano nella root statica. Il vecchio HTML duplicato in `server/static` e stato rimosso. `widgets.js` usa event delegation invece di handler inline; i valori dinamici nelle righe/tabella vengono escaped nei contesti testo e attributo, gli errori sono mostrati con `textContent`. I sink `innerHTML` restanti ricevono costanti statiche o template con ogni campo dinamico escaped.

Rimosso `CORSMiddleware` con wildcard e credentials. Il middleware FastAPI rifiuta metodi mutativi quando `Sec-Fetch-Site` indica un contesto diverso da same-origin/none o quando `Origin` non coincide esattamente per schema e authority col proxy ricevuto; i client server-to-server senza metadati browser restano utilizzabili. Nginx preserva Host con porta e invia `X-Forwarded-Proto` al gateway, necessari al confronto dietro reverse proxy.

Nginx applica CSP e security headers alle risposte pubbliche; il listener API-only applica policy corrispondente nel middleware. La CSP vieta script inline/handler, plugin, framing e form cross-origin; consente lo script D3 da `d3js.org`, style-attribute inline necessari al comportamento D3, risorse data per immagini/font e connessioni solo same-origin. `/http-proxy/` riceve gli header anti-sniff/referrer/frame/permissions ma conserva la CSP del device. La UI Swagger/Redoc FastAPI e disabilitata perche usa bootstrap inline incompatibile con CSP; `/openapi.json` autenticato resta disponibile. CORS non e necessario per le UI, che ora chiamano solo la propria origin.

Modificati `ssh-proxy/server/main.py`, `ssh-proxy/config/nginx.conf`, `ssh-proxy/static/app.js`, `index.html`, `style.css`, i nuovi asset widgets, il backlog e questa analisi. Verifiche statiche: `python -m compileall -q ssh-proxy/server`, `node --check` sui due script UI, scansioni di CORS/handler inline/stili inline/sink DOM, controllo del routing esatto `/widgets` e asset, conteggio degli ID pagina e `git diff --check` passano. Nessun test automatico, browser, runtime, container, proxy o controller live.


## Aggiornamento working tree - H2a1 route SSH e lifecycle per nodo (2026-11-28, verifica statica)

La matrice caller → metodo/path → FastAPI → Nginx è stata riallineata per SSH:

| Consumer MCP/resource | Metodo e path proxy | FastAPI | Nginx |
|---|---|---|---|
| configure SSH | POST /ssh/configure | POST /ssh/configure | location /ssh/ inoltra al gateway FastAPI |
| command/config set | POST /ssh/send_command, POST /ssh/send_config_set | route POST corrispondenti | stessa location autenticata |
| buffer tool/resource | POST /ssh/read_buffer con node_name e filtri nel JSON | ReadBufferRequest tipizzato | stessa location autenticata |
| status/history/job/output | GET /ssh/status/{node_name}, /ssh/history/{node_name}[/{job_id}], /ssh/job/{node_name}/{job_id} | route scoped già esistenti | stessa location autenticata |
| session inventory resource | GET /proxy/registry, poi GET /ssh/sessions su ogni proxy scelto | registry e nuova route di session list | /proxy/ e /ssh/ inoltrate con Basic auth |
| disconnect singolo, rebind e node delete | DELETE /ssh/session/{node_name} | nuova route esatta; 200 con status disconnected/already_disconnected, 409 SSH_SESSION_BUSY | stessa location autenticata |
| cleanup globale esplicito | POST /ssh/cleanup | route esistente, scope keep_nodes/clean_all | stessa location autenticata |

GET /ssh/sessions restituisce solo SessionStatusResponse per sessioni attive. SessionManager.list_session_infos crea uno snapshot ordinato senza chiamare get_session_info e quindi senza aggiornare last_activity/TTL. Il buffer MCP/resource ora usa la POST effettivamente implementata e passa i campi supportati; la tabella risorse non presume più last_command, che non appartiene al response model.

Il teardown per nodo è ora idempotente e distinto dal cleanup globale. Il proxy chiama disconnect_session(node_name), che serializza con l I/O Netmiko e restituisce 409 se esiste un job attivo. Sessione assente è un 200 esplicito; un 404 della route non è considerato teardown riuscito. Il client valida node_name e status prima di modificare il mapping. In un rebind con mapping noto, un lock MCP per nodo serializza configure/disconnect/node-delete; prima elimina la sessione sul vecchio proxy, poi configura il target e pubblica il nuovo mapping soltanto dopo un session UUID valido. Se il teardown o la risposta del nuovo target falliscono, il mapping precedente resta disponibile e il risultato espone rebind_incomplete, indicando se il vecchio target è stato rimosso o se il target nuovo è incerto. Se il mapping è assente, non si presume una sessione sul proxy host: una prima configure verso un proxy di laboratorio procede direttamente e il mapping resta assente finché la risposta non è valida.

Dopo la cancellazione di un nodo, il cleanup usa solo il proxy associato al nome nodo (o SSH_PROXY_URL come fallback), senza enumerare o disconnettere sessioni con lo stesso nome su tutti i proxy. Elimina il mapping solo dopo una risposta 200 DisconnectResponse valida; in caso di busy, 404, transport error o risposta non valida mantiene la route precedente per consentire riconciliazione. La route globale /ssh/cleanup resta disponibile soltanto per richieste esplicite.

La location Nginx autenticata /ssh/ inoltra i nuovi metodi GET e DELETE insieme alle route già esistenti; non è stata aperta una location aggiuntiva. FastAPI applica l autenticazione H1b anche alle nuove route.

Verifiche statiche: `python -m compileall -q gns3_mcp/server ssh-proxy/server` e `git diff --check`; la scansione dei consumer MCP/resource e delle route ha trovato corrispondenza per lista sessioni, buffer e disconnect. Nessun test automatico, import runtime, proxy, container o controller live è stato eseguito. Il mapping inizialmente limitato al nome nodo è stato esteso da H2a4 con identità per progetto e recovery bounded.
## Aggiornamento working tree - H2a4, H2a2 e H2a3 (2026-11-28, verifica statica)

### Identità e recovery SSH per progetto

Il proxy usa `ProjectNodeIdentity(project_id, node_name)` come chiave immutabile per sessioni, connessioni, lock, fingerprint credenziali e job attivi. `project_id` è UUID canonico; le richieste legacy senza progetto restano nel namespace semplice `node_name` e non vengono associate automaticamente a un progetto. Tutte le route operative SSH accettano `project_id` come query e restituiscono/verificano la stessa identità nella risposta. `GET /ssh/sessions` restituisce uno snapshot senza aggiornare il TTL; cleanup scoped non attraversa altri progetti, mentre lo shutdown è l'unico percorso che esplicita `all_scopes`.

Il mapping dell'AppContext usa `(project_id, node_name) -> proxy_url`. `ssh_proxy_state.py` costruisce i client con Basic auth, `follow_redirects=False` e `trust_env=False`; ogni URL di registry è validata e limitata agli host autorizzati. Il reader impone limiti JSON, rifiuta chiavi duplicate, valida l'intero envelope `/proxy/registry`, ogni record e ogni sessione, confronta `count`, UUID e scope, limita numero di sessioni/record, parallelismo e deadline complessiva. `host_only` è inventario completo del solo proxy host se non si attende il helper; con `PROXY_DISCOVERY_HELPER_REQUIRED=true`, snapshot helper assente/stale rende l'inventario incompleto anche quando esistono record statici.

Il recovery ricostruisce il mapping solo dopo aver letto l'intero inventario autorizzato e aver trovato una sola sessione con project/node esatti. Nessuna corrispondenza consente una nuova configure solo dopo scansione completa; sessioni legacy omonime, duplicati, schema errato, registry non disponibile, timeout o risultati multipli bloccano le operazioni che richiederebbero un proprietario. Le risposte operative e le risorse status/history/buffer/job verificano `project_id` e `node_name`; gli ID nodo nei path sono URL-encoded e gli errori risorsa non riflettono testo grezzo del proxy.

Configure, rebind, disconnect, delete-node cleanup e cleanup progetto sono serializzati per coppia progetto/nodo. Un rebind A→B rimuove prima la sessione esatta da A e pubblica B solo dopo risposta configure valida con session UUID canonico; busy/failure mantiene il mapping precedente. Delete progetto, dopo assenza verificata nel controller, scandisce ogni proxy autorizzato e disconnette solo sessioni del project UUID eliminato. Il risultato distingue cleanup completo, busy, parziale e inventario incompleto; mapping non confermati restano disponibili. Se l'inventario completo prova che non esiste una sessione, status restituisce `connected=false` e disconnect è idempotente senza contattare un target.

### Matrice caller → route → Nginx → autenticazione

| Consumer | Richiesta MCP → proxy | Route FastAPI | Nginx e autenticazione |
|---|---|---|---|
| SSH configure | POST `/ssh/configure?project_id={uuid}` | POST `/ssh/configure` | `/ssh/` → upstream fisso; Basic richiesta |
| SSH command/config | POST `/ssh/send_command` o `/ssh/send_config_set?project_id={uuid}` | POST corrispondenti | `/ssh/`; Basic richiesta |
| Buffer tool/resource | POST `/ssh/read_buffer?project_id={uuid}`, filtri nel JSON | POST `/ssh/read_buffer` | `/ssh/`; Basic richiesta |
| Session status/history | GET `/ssh/status/{node}` o `/ssh/history/{node}?project_id={uuid}` | GET corrispondenti | `/ssh/`; Basic richiesta |
| Job status/output | GET `/ssh/job/{node}/{job_id}` o `/ssh/history/{node}/{job_id}`, con scope/query opt-in output | GET scoped corrispondenti | `/ssh/`; Basic richiesta |
| Inventory resource/recovery | GET `/proxy/registry`, poi GET `/ssh/sessions` su ogni proxy autorizzato | GET corrispondenti; risposta aggregata e filtrata MCP | `/proxy/` e `/ssh/`; Basic richiesta |
| Disconnect/rebind/node-delete | DELETE `/ssh/session/{node}?project_id={uuid}` sul proxy proprietario | DELETE scoped; 200 `disconnected`/`already_disconnected`, 409 `SSH_SESSION_BUSY` | `/ssh/`; Basic richiesta |
| Cleanup per progetto | GET registry/sessioni, poi DELETE esatto per ogni sessione del progetto | GET/DELETE sopra; nessuna pulizia globale implicita | `/proxy/` e `/ssh/`; Basic richiesta |
| Ping diagnostico | POST `/local/ping` | POST `/local/ping` | location esatta `/local/ping`; Basic richiesta |
| HTTP client | POST `/http-client` | POST `/http-client` | `/http-client`; Basic richiesta |
| TFTP list/status/delete, upload, download | POST `/tftp`, PUT `/tftp/file`, GET `/tftp/file` | route FastAPI corrispondenti | location `/tftp`/`/tftp/file`; Basic richiesta |
| Relay device HTTP/WebSocket | path `/http-proxy/{ip}:{port}/...` | route HTTP e WebSocket `/http-proxy/{host_port}[/{path}]` | solo prefisso slash `/http-proxy/` verso gateway fisso; Basic richiesta |
| Health | GET o HEAD `/health` | route health | location esatta, unica eccezione pubblica GET/HEAD |

FastAPI verifica la chiave per ogni route protetta anche in modalità API-only GNS3-managed. Nginx non usa una destinazione proxy ricavata dal path; il relay device è validato dal gateway. L'inventario risorse globale resta esplicito se `project_id` manca; il filtro presente ma vuoto/malformato è rifiutato e non si allarga a tutti i progetti.

### Endpoint legacy HTTP proxy e porte

La route di gestione esatta `POST /http-proxy`, il dizionario registry in-memory e i modelli esclusivi sono stati rimossi dopo una ricerca repository-wide senza consumer. Restano le route HTTP/WebSocket `/http-proxy/{ip}:{port}/...`, il relay bounded FastAPI e la location Nginx `/http-proxy/`; non richiedono registrazione device. Non è stata aggiunta una location per il percorso esatto senza slash.

La porta pubblica/esterna del proxy è 8022 (Nginx in Compose main; FastAPI diretto in modalità API-only GNS3-managed). FastAPI nel Compose main è upstream privato su loopback:8080. La scansione attiva non trova `8023` né una variabile configurabile `API_PORT`. `API_BIND_PORT` esiste soltanto come variabile interna dell'entrypoint e assume 8080 in modalità `main` o 8022 in modalità `lab`; il README proxy lo dichiara esplicitamente. Le menzioni 8023 negli archivi storici non sono state riscritte.

Verifica H2a: `python -m compileall -q gns3_mcp/server ssh-proxy/server`, `git diff --check` e ricerche statiche su client HTTP proxy, route FastAPI, location Nginx, `8023`, `API_PORT`, route/modelli registry legacy e riferimenti mapping node-only. Nessun test, import runtime, browser, proxy, container, Compose o controller live è stato avviato. Lo stato SSH proxy è effimero e il recovery dipende dalla raggiungibilità degli inventari autorizzati; un inventario incompleto fallisce chiuso. La Basic auth non cifra il traffico HTTP, come già documentato in H1.

## Aggiornamento working tree - H4d e H2a4c (2026-11-28, verifica statica)

### Segreti guest SSH mediante riferimenti esterni

`gns3_mcp/server/guest_secrets.py` introduce un provider read-only per file montati e gestiti fuori dal MCP. `GNS3_MCP_GUEST_SECRET_DIR` identifica la directory; i riferimenti accettano solo basename ASCII fino a 64 caratteri. Il provider apre file regolari senza seguire symlink (su POSIX usa directory/file descriptor e `O_NOFOLLOW`; su Windows rifiuta reparse point e confronta l'identità del file aperto), legge al massimo 4097 byte per rilevare overflow e accetta un singolo valore UTF-8 non vuoto, senza NUL/CR/LF, fino a 4096 byte. Gli errori escludono path, riferimento e contenuto. Non conserva, provisiona o ruota segreti.

`ssh(configure)` accetta in `device_dict` solo `device_type`, `host`, `username` e `port`; richiede `password_secret_ref` e consente `enable_secret_ref` opzionale. Campi raw `password`/`secret` sono respinti, inclusi quelli annidati nel dizionario dispositivo. L'intero batch viene validato; gli URL target di tutte le configure vengono risolti e controllati prima del dispatch; tutti i file riferiti sono letti prima di eseguire operazioni. Il server costruisce il payload proxy con i valori soltanto al momento della configure. Le credenziali non vengono aggiunte ai risultati MCP.

La Basic auth del proxy non cifra il trasporto. HTTP è consentito soltanto per URL `localhost` o IP loopback; i target remoti richiedono HTTPS con verifica CA. La risoluzione di un `proxy_id` legge prima la registry da `SSH_PROXY_URL` usando Basic auth, quindi anche tale endpoint deve essere HTTPS verificato o loopback. `SSH_PROXY_CA_BUNDLE` permette una CA privata e la validazione di ogni configure viene ripetuta prima della recovery o di qualsiasi teardown/rebind. Tutti i client HTTPX proxy mantengono `trust_env=false` e redirect disabilitati. I proxy GNS3-managed scoperti automaticamente annunciano HTTP: per inviare credenziali serve un gateway TLS autorizzato con certificato trusted. Compose documenta `docker-compose.guest-secrets.example.yml`, che concede solo i segreti dichiarati al servizio MCP; il file source e la rotazione restano responsabilità del provider/orchestrator esterno.

Aggiornati `ssh_tools.py`, `ssh_proxy_client.py`, nuovo `guest_secrets.py`, Compose, `.env.example`, README, DEPLOYMENT, instructions, manifest, prompt, skill duplicate, docs del proxy e diagrammi PlantUML/SVG. PlantUML 1.2024.8 ha rigenerato i diagrammi Node Setup e SSH Setup.

### Regressione sintattica preesistente

La verifica completa aveva rilevato in `ssh-proxy/server/session_identity.py` una riga finale contenente i caratteri letterali `\n`, presente già nel commit iniziale e non riportata dalla diff; il modulo non compilava. H2a4c ha rimosso la riga e normalizzato il newline finale. La ricerca statica non trova altre righe Python standalone con `\n`.

Verifiche: `python -m compileall -q gns3_mcp/server ssh-proxy/server`, `git diff --check`, parsing della manifest JSON e dei due file Compose YAML, parità SHA-256 delle copie skill e scansioni statiche di schema/secret references. Nessun test automatico, import runtime, proxy, container, Compose o controller live. L'adattatore non cifra i secret file source né gestisce la loro rotazione.

## Aggiornamento working tree - E2b/E2c/E2c1 (2026-11-28, verifica statica)

`gns3_mcp/server/wait_utils.py` centralizza un waiter state-based: usa un deadline monotono, backoff 0,25-2 secondi, deadline di polling massimo 300 secondi, timeout per lettura di 10 secondi e una lettura finale bounded. L'esito distingue `reached`, `timed_out`, `not_found`, `unknown` e `read_error`; non include exception text o payload grezzi. Il timeout dichiarato limita l'intervallo di polling, mentre la lettura finale può aggiungere fino a 10 secondi per riconciliare una transizione al limite.

`node(action="set")` ora osserva l'esito controller-reported di start, stop, suspend, reload e restart. Restart procede alla POST start solo dopo aver letto `stopped` per lo stesso project/node ID; timeout, assenza o errore di lettura non autorizzano l'avvio. Il percorso create/rename fa la PUT solo dopo lo stop osservato e riporta in warning l'avvio non confermato. `node_file(configure_network)` non avvia dopo stop ignoto; dichiara separatamente file scritto, stop e start. Lo stato GNS3 non dimostra la readiness del sistema operativo o della rete guest.

Aggiunto il tool read-only `node_wait(project_id, node_id, target_status, timeout_seconds)`, che richiede UUID canonici esatti e non cambia la selezione progetto. Permette di continuare a osservare un avvio scaduto senza reinviare start. È registrato nella discovery `search_tools`, nel README e nelle instructions.

Verifica statica: `python -m compileall -q gns3_mcp/server` e `git diff --check`; nessun test automatico, import runtime, controller, proxy o servizio live. L'interprete predefinito non carica le dipendenze Pydantic/FastMCP per una verifica di import.

## Aggiornamento working tree - E2d/E2e e B7b (2026-11-28, verifica statica)

Il batch SSH include `job_wait`: attende lo stato del job attraverso la route scoped a progetto/nodo/job, pinna il progetto selezionato, rispetta il budget batch complessivo e non restituisce output guest. Gli stati del job e i metadati troncamento/eviction restano distinti; il timeout può includere una lettura finale bounded.

Il flusso Docker pull non invia più `progress_id`, poiché la route GNS3 v3.1.0a7 inoltra solo `{"image": image}`. Corretto anche il recheck del pull: `current_existing` viene assegnata dopo la lettura valida dell'inventario, prima del fingerprint e del POST. Il pull non richiede una subscription controller; prima di inviare registra in `AppContext.docker_pull_tracker` un ID locale casuale, fingerprint e conteggio dei match esatti pre-pull. Il tracker è in memoria di processo, limitato a 128 operazioni con TTL di 30 minuti; i record non conservano l'inventario completo, output o payload degli eventi. Un errore durante il POST è riportato come `submission_uncertain`, perché la richiesta potrebbe essere stata accettata prima del timeout.

`docker_image_pull_status` richiede `compute_id`, reference esatta e `operation_id`; può attendere fino a 30 secondi, con ogni lettura inventario limitata a 10 secondi. Confronta fingerprint e numero dei match prima/dopo: `observed_present` e `observed_changed` sono osservazioni, `pending_or_unobserved` copre assenza/immutabilità e casi ambigui o letture fallite non vengono convertiti in completamento. Tutti gli esiti riportano `completion_verified=false` e `causal_completion_verified=false`. Le notifiche, quando disponibili, sono ridotte a count, stato allowlisted e timestamp per compute/reference esatti; non sono correlazione e il payload raw non viene restituito. Il riavvio del processo, la scadenza o l'eviction del record rendono l'operation ID non disponibile; il tracking non persiste e non prova causalità.

Aggiornati tracker, `AppContext`, interfaccia/client GNS3, tool MCP, registry, README, instructions e backlog. Verifiche statiche: `python -m compileall -q gns3_mcp/server`, `git diff --check` e ricerca di `progress_id`/descrizioni di correlazione obsolete nei call-site e nelle istruzioni. Nessun test automatico, import runtime, controller, proxy o servizio live.

## Aggiornamento working tree successivo alla baseline - E1b1 (2026-11-28, verifica statica)

Aggiunto `gns3_mcp/server/tools/workflow_runner_tools.py` e registrato `workflow_run` in `gns3_mcp/server/main.py`. Il primo runner eseguibile è limitato al workflow `gns3.guest.management_ipv4.configure.cisco_ios`; l'id canonico è condiviso con il catalogo e `WorkflowDefinition` consente lo stato `executable` solo per quell'ID. `workflow_catalog` ora indica disponibilità per definizione e `validate` distingue `valid_executable` dagli altri workflow, che restano `catalog_only`. Il runner non accetta CLI, script, endpoint o segreti forniti dal chiamante.

`workflow_run` richiede project/node UUID canonici espliciti, progetto aperto e selezionato, non locked, nodo avviato con console Telnet e nome non ambiguo. L'input è validato dal modello workflow strict e accetta prefix 1-32; il chiamante deve attestare famiglia IOS, release compatibile esatta e mapping management su `GigabitEthernet0/0`. La compatibilità effettiva e l'attestazione non sono rilevabili dal controller. La policy `read_only` blocca il workflow prima dei comandi console. Deadline totale 240 secondi; letture console/controller bounded (massimo 10 secondi salvo prompt/command bounded), comandi IOS server-owned seriali e arresto su errore, prompt assente, timeout, cambio target o policy non più consentita. Preview e conferma usano HMAC-SHA-256 process-local; riavvio invalida il piano.

Il preflight legge prompt privilegiato, `show ip interface brief` e `show running-config interface GigabitEthernet0/0`; il parser richiede una sola riga interfaccia e una sola configurazione interpretabile, confronta l'indirizzo osservato tra le due fonti e rifiuta configurazioni DHCP/negoziate/secondarie o ambigue. Netmask e indirizzo devono corrispondere esattamente. Il parsing di `show ip interface brief` conserva lo stato a più token `administratively down`; `already_satisfied` richiede indirizzo/netmask esatti e stato non amministrativamente disabilitato. I comandi di configurazione sono fissati dal server: `configure terminal`, selezione interfaccia, indirizzo/netmask, `no shutdown`, `end`. Dopo l'applicazione, il workflow ripete entrambi i read-back e dichiara `completed` solo se l'indirizzo, la netmask e la condizione amministrativa risultano osservati. Ogni prova riporta workflow/requisito, target, operation/command ID e fingerprint HMAC; output console e comandi non sono restituiti in evidenza. Non salva la startup configuration, non configura gateway/route e non prova reachability. La netmask è letta dalla configurazione corrente, poiché `show ip interface brief` non la mostra; il riferimento Cisco documenta entrambe le semantiche: [show running-config interface](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/fundamentals/command/cf_command_ref.pdf) e [show ip interface brief / interfaccia](https://www.cisco.com/c/en/us/td/docs/switches/lan/catalyst3850/software/release/3se/consolidated_guide/configuration_guide/b_consolidated_3850_3e_cg/b_consolidated_3850_3e_cg_chapter_0100.html).

`_auto_connect_console` in `console_tools.py` usa ora `urlsplit(...).hostname`, evitando lo split manuale della URL e supportando hostname IPv6 senza esporre userinfo. Aggiornati catalogo, wrapper MCP, `TOOL_REGISTRY`, README e instructions. Verifiche statiche: `python -m compileall -q gns3_mcp/server`, `git diff --check` e ricerche di documentazione/ID; nessun test automatico, import runtime, controller GNS3, proxy o console guest live. Le helper console MCP e `workflow_run` condividono un lock rientrante per nodo che serializza read, send, wait e disconnect; la deadline totale include l'attesa del lock. La chiusura lifecycle diretta delle sessioni può ancora invalidare una console in corso e viene rilevata dal recheck target; un altro operatore/controller conserva una finestra TOCTOU. L'implementazione resta single-operator per processo HTTP: la selezione del progetto è condivisa.

La revisione finale limita ogni risposta guest del workflow a 256 KiB UTF-8 e rifiuta encoding, stati o layout IOS non riconosciuti. L'evidenza di un comando il cui dispatch/readback è incerto conserva workflow/requisito, target, command ID, fingerprint keyed, stato e condizione, senza output grezzo. La serializzazione usa un token oggetto effimero associato al lock attivo per consentire ai task `asyncio.wait_for` del runner di entrare negli helper senza riacquisire il lock; il token non è esposto nello schema MCP e un task senza token o proprietario corretto resta in attesa. La lettura statica ha trovato e corretto un deadlock della prima bozza, che aveva consentito rientro soltanto allo stesso task mentre `wait_for` crea task figli.

## Aggiornamento working tree successivo alla baseline - E1b2a RouterOS IPv4 (2026-11-28, verifica statica)

Il catalogo e il runner ora rendono eseguibile anche `gns3.guest.management_ipv4.configure.mikrotik_routeros`. Il supporto si limita alle release RouterOS 7.13+ dichiarate `stable` o `long-term`; il runner legge `/system/resource/get version` e richiede corrispondenza letterale con la release attestata dal chiamante. L'attestazione non prova la compatibilita del modello o dell'immagine guest.

Il target richiede progetto/nodo UUID canonici esatti, progetto selezionato/aperto e non locked, nodo avviato con console Telnet, nome non ambiguo e prompt RouterOS nel menu radice. Il mapping iniziale e `ether1`, osservata come interfaccia di tipo `ether` e non appartenente a `/interface/bridge/port`. I comandi di inventario sono fissati dal server e usano `:serialize to=json` con `print as-value`; il parser accetta una sola array JSON, valida i record IPv4 canonici e richiede `actual-interface` osservata. Il controllo separa tutte le address assegnate dall'insieme statico/valido/abilitato filtrato dal RouterOS. Un'unica entry esatta su `ether1` restituisce `already_satisfied`; qualsiasi altro indirizzo, record ambiguo, mismatch, bridge membership, JSON inatteso o errore resta bloccante/unknown e non produce un'aggiunta.

Se `ether1` e vuota e verificata come interfaccia L3, la preview mostra un singolo comando server-owned `/ip/address/add address=<ipv4>/<prefix> interface=ether1`. La conferma HMAC process-local rilegge release, prompt, interfaccia, bridge e inventory prima del dispatch; la lock console condivisa con gli helper mantiene la sequenza seriale. Un timeout dopo dispatch e `uncertain`, senza retry automatico; il read-back richiede che la richiesta sia la sola address statica, valida e abilitata. Non vengono eseguiti enable/disable, rimozione, route, gateway o save della configurazione, e l'indirizzo osservato non prova link-state o reachability.

La revisione statica ha corretto il validator del catalogo, che inizialmente autorizzava lo stato `executable` soltanto per IOS, allineandolo all'allowlist dei due runner. Il filtro RouterOS per l'inventario utilizzabile usa condizioni `where` esplicite congiunte; il parser JSON rifiuta array malformate e valori `actual-interface` mancanti. Documentazione di `:serialize`, `as-value` e `/system/resource/get version` verificata nella [Scripting Manual MikroTik](https://manual.mikrotik.com/docs/developer-guides/scripting/), proprieta `actual-interface` nella pagina [IP Addressing](https://help.mikrotik.com/docs/spaces/ROS/pages/328247/IP%20Addressing), prompt e sintassi CLI nella [Command Line Interface](https://help.mikrotik.com/docs/spaces/ROS/pages/328134/Command%2BLine%2BInterface), JSON da RouterOS 7.13 nel [changelog ufficiale](https://forum.mikrotik.com/t/v7-13-5-stable-is-released/171923).

Aggiornati `workflow_catalog.py`, il runner RouterOS, dispatcher, `workflow_run` help, README, instructions, baseline e backlog. Verifiche statiche: `python -m compileall -q gns3_mcp/server`, `git diff --check` e ricerche di coerenza ID/disponibilita; nessun test automatico, import runtime, controller GNS3, proxy o console guest live. Grammatica e output CLI restano da validare con una matrice guest RouterOS reale prima di ampliare piattaforme o release; in questa attivita non e stata avviata alcuna console.


## E1b2b Alpine IPv4: audit statico del mapping candidato (2026-11-28)

Il workflow `gns3.guest.management_ipv4.configure.linux_alpine_openrc` e ancora `catalog_only`. Il prompt `gns3_mcp/server/prompts/node_setup.py` presume `eth0`, root, `/etc/network/interfaces` e il servizio `networking`; scrive il file per intero con heredoc e invoca `/etc/init.d/networking restart`, senza leggere il contenuto precedente e senza un predicato di successo machine-checkable. Non va generalizzato a qualsiasi Linux. `node_file` non colma il gap per un normale guest Alpine/QEMU: l'implementazione accetta solo nodi Docker/VPCS e usa l'API file del nodo.

La documentazione ufficiale Alpine descrive il baseline `lo` + `eth0` DHCP, l'editing di `/etc/network/interfaces` e l'applicazione tramite servizio networking. Il tool upstream `setup-interfaces` supporta `-i` per leggere da stdin e scrivere `/etc/network/interfaces`, e `-r` per riavviare il servizio. OpenRC documenta `rc-update` e l'associazione servizi/runlevel. Questo rende plausibile un mapper server-owned per una sottofamiglia circoscritta, con un comando che genera il file previsto senza CLI fornita dal chiamante.

Per un runner sicuro servono comunque precondizioni strette: attestare la release Alpine esatta e `linux_alpine_openrc`; osservare UID root, `eth0` di tipo Ethernet, `ifupdown-ng`, `setup-interfaces`, init script `networking` e sua attivazione al boot; accettare il file solo quando corrisponde al baseline DHCP canonico (o trattare la configurazione statica esatta richiesta come gia soddisfatta); bloccare altri file, indirizzi statici differenti, interfacce aggiuntive, gateway e backend alternativi. La preview deve mostrare la sostituzione persistente e l'eventuale `rc-update add networking boot`; la conferma deve rileggere target, release, servizio, file e address. Il read-back deve provare il file statico atteso e un unico IPv4 richiesto su `eth0`. Un esito del restart/console senza read-back esatto resta incerto e non va ritentato automaticamente.

Nessun guest Alpine e stato avviato o interrogato. Le fonti upstream descrivono le opzioni del tool, ma non convalidano il comportamento CLI di ogni immagine GNS3; il supporto resta limitato e condizionato ai criteri statici/runtime dell'attivita E1b2b. Fonti: [Alpine Networking handbook](https://docs.alpinelinux.org/user-handbook/0.1a/Installing/manual.html), [`setup-interfaces` manuale upstream](https://github.com/alpinelinux/alpine-conf/blob/master/doc/setup-interfaces.8.scd), [OpenRC handbook](https://docs.alpinelinux.org/user-handbook/0.1a/Working/openrc.html), [`rc-update` manuale upstream](https://github.com/OpenRC/openrc/blob/master/man/rc-update.8).


## E1b2b Alpine/OpenRC management IPv4 runner (2026-11-28, verifica statica)

`workflow_run` ora include `gns3.guest.management_ipv4.configure.linux_alpine_openrc`. Il runner e volutamente limitato: richiede `ID=alpine`, release `/etc/alpine-release` canonica e identica all'attestazione, UID 0, prompt shell root, interfaccia Ethernet `eth0`, `ifupdown-ng`, `setup-interfaces` disponibile in `/sbin` o `/usr/sbin` con opzioni `-i` e `-r`, e init script OpenRC `networking`. Il file `/etc/network/interfaces` deve essere un file regolare non symlink, in directory regolare non symlink, e contenere soltanto loopback e `eth0` nel baseline DHCP canonico oppure la richiesta statica esatta. Altri contenuti, file assente, manager/backend alternativo, indirizzo statico diverso, gateway, interfacce aggiuntive, inventario IPv4 ambiguo o output non riconosciuto bloccano il runner.

La preview mostra il comando server-owned che scrive via stdin il file statico canonico per `lo` e `eth0`, poi invoca `setup-interfaces -i -r`; se `networking` non e gia nel runlevel `boot` o `default`, mostra anche `rc-update add networking boot`. L'indirizzo e la netmask sono costruiti dal validatore typed; il chiamante non fornisce CLI o contenuto file. La conferma HMAC process-local ripete il preflight completo, verifica policy e target prima di ogni dispatch e rilegge file, runlevel e indirizzo live dopo i passaggi. Timeout/esito guest non provato resta incerto o parziale senza retry cieco; le risposte omettono output guest grezzo e legano prova a fingerprint keyed.

Il read-back richiede file statico esatto, `networking` abilitato all'avvio e l'unico IPv4 richiesto su `eth0`. Non configura gateway/DNS, non prova link o reachability e non supporta file personalizzati, IPv6, pi? interfacce, altri backend OpenRC o servizi di rete alternativi. Il reboot e l'effettiva disponibilita del guest non sono stati provati in questa sessione.

Fonti ufficiali: [Alpine Networking handbook](https://docs.alpinelinux.org/user-handbook/0.1a/Installing/manual.html) documenta file `interfaces`, restart e runlevel; [manuale upstream `setup-interfaces`](https://github.com/alpinelinux/alpine-conf/blob/master/doc/setup-interfaces.8.scd) descrive `-i` da stdin e `-r`; [OpenRC handbook](https://docs.alpinelinux.org/user-handbook/0.1a/Working/openrc.html) e [rc-update manuale](https://github.com/OpenRC/openrc/blob/master/man/rc-update.8) descrivono gestione servizi/runlevel.

Aggiornati catalogo, dispatcher, runner, descrizioni MCP, README, instructions, backlog e questa analisi. Verifiche statiche: `python -m compileall -q gns3_mcp/server` e `git diff --check`; nessun test automatico, import runtime, controller GNS3 o guest Alpine live.


## E1b2c Alpine/OpenRC OpenSSH service workflow (2026-11-28, verifica statica)

`workflow_run` esegue `gns3.guest.ssh_service.enable.linux_alpine_openrc` soltanto su Alpine/OpenRC con release esatta attestata e nel range iniziale 3.22.x-3.24.x. Il target GNS3 richiede project/node UUID esatti, progetto aperto/selezionato e unlocked, nodo started con console Telnet, prompt shell root e UID `id -u` uguale a 0. L'attestazione strict include `platform_variant="linux_alpine_openrc"`, `guest_release` esatto, `package_repository_reachable=true` e `ssh_account_provisioned=true`; repository e account sono affermazioni dell'operatore, non stati guest verificati dal runner. Nessuna password o chiave viene richiesta.

La lettura server-owned controlla `/etc/os-release`, `/etc/alpine-release`, package `openssh-server`, eseguibile `sshd`, init script `/etc/init.d/sshd` regolare/eseguibile/non symlink, `rc-service`/`rc-update`, stato servizio, symlink `/etc/runlevels/default/sshd`, presenza di una regular file `ssh_host_*_key`, e risultato di `sshd -T`/`sshd -t`. Output e campi sono delimitati da marker e parser strict. Il controllo `rc-service sshd status` riconosce solo exit code 0 come active e i codici OpenRC 3/16 come stopped/inactive; codici 4/8/32 o altri esiti restano unknown/conflict e bloccano le scritture. Un file non-symlink preesistente nel percorso del runlevel default che non sia un symlink servizio e un conflitto.

La preview HMAC elenca solo mutazioni mancanti: `apk add openssh` se il server non e installato, `rc-service sshd start` se non e active e `rc-update add sshd default` se il symlink di runlevel non e presente. L'install e bounded a 120 secondi e l'intero workflow a 360 secondi. Ogni dispatch ricontrolla policy, target, release e stato; segue read-back prima del passo successivo e al completamento. Un errore o timeout viene fermato senza retry automatico; dove possibile si prova un read-back read-only e si restituisce solo un riepilogo allowlistato. Il lock console per nodo e condiviso con gli altri workflow/operazioni console. Sotto `GNS3_MCP_MUTATION_POLICY=read_only` il runner si ferma prima di inviare comandi.

Il read-back verifica package installato, `sshd` valido, config syntax/runtime valida, chiave host privata presente, servizio active e runlevel `default`. OpenRC `sshd.initd` genera host key mancanti e verifica la configurazione nel pre-start; questo puo creare materiale chiave nel guest, ma nessuna chiave o output console grezzo viene restituito. Il workflow non crea utenti/password/authorized keys, non modifica `sshd_config`, porta, firewall o routing e non prova login SSH o reachability di rete. La presenza del servizio e delle chiavi non equivale a un accesso remoto funzionante.

Verifiche svolte solo staticamente: `python -m compileall -q gns3_mcp/server`, `git diff --check`, ricerche di registrazione/catalogo/runner e revisione dei mapping/limiti. Nessun test automatico, import runtime, controller, proxy o console guest live. Fonti ufficiali: pacchetti [`openssh-server` Alpine 3.22](https://pkgs.alpinelinux.org/package/v3.22/main/x86_64/openssh-server), [3.23](https://pkgs.alpinelinux.org/package/v3.23/main/x86_64/openssh-server), [3.24](https://pkgs.alpinelinux.org/package/v3.24/main/x86_64/openssh-server); [OpenRC `openrc-run(8)`](https://github.com/OpenRC/openrc/blob/master/man/openrc-run.8) per i codici di `status`; [Alpine `sshd.initd`](https://github.com/alpinelinux/aports/blob/master/main/openssh/sshd.initd) per generazione chiavi e test di configurazione pre-start.


## I3c Integrazione dei runner nel prompt Node Setup (2026-11-28, verifica statica)

Il prompt `node_setup` ora instrada IPv4 management IOS, RouterOS e Alpine, oltre all'enablement SSH Alpine, ai workflow server-owned già eseguibili tramite `workflow_catalog(detail)` e `workflow_run`. Gli esempi richiedono project/node UUID esatti, parametri strict e attestazioni coerenti con il runner; il ciclo mostra prima una preview senza mutazione e richiede una nuova chiamata identica con `confirm=true` e il `expected_plan_sha256` appena emesso. Le attestazioni platform/release/interface e quelle Alpine `package_repository_reachable`/`ssh_account_provisioned` sono dichiarazioni dell'operatore: il prompt richiede di verificarle, ma il runner non usa tali dichiarazioni come prova autonoma di compatibilità, account o login remoto.

Le sequenze console raw per IPv4 e enablement SSH sono state rimosse da Node Setup. La console resta per l'attesa di boot e per i soli dialoghi iniziali, come il rifiuto dell'initial configuration dialog IOS. SSH IOS/RouterOS, Debian/Ubuntu e le varianti senza runner restano `catalog_only`/out-of-band. Il prompt canonicalizza l'IPv4, rifiuta prefix `/0`, evita di dichiarare il setup completato prima che l'utente applichi le azioni e non assume che SSH ascolti sulla porta 22: la nota README richiede stato/porta osservati o `not verified`.

Aggiornati il prompt, la descrizione MCP, README, instructions e `mcp-server/manifest.json`. Verifiche statiche: `python -m compileall -q gns3_mcp/server`, `git diff --check`, parsing JSON del manifest e ricerca mirata senza sequenze IP/SSH CLI nel prompt Node Setup; nessun test automatico, import runtime, controller, proxy o guest live.

## E1b2d Audit read-only del workflow SSH NX-OS (2026-11-28)

Il catalogo contiene `gns3.guest.ssh_service.enable.cisco_nxos` in stato `catalog_only`; non esiste un runner NX-OS e durante questo audit non e stato modificato codice applicativo. Il workflow semantico prevede attesa del prompt, verifica/creazione chiave, enablement SSH, persistenza e verifica del servizio. Il prompt `gns3_mcp/server/prompts/ssh_setup.py` invece invia senza attese `configure terminal`, `feature ssh`, `ssh key rsa 2048`, `end` e `copy running-config startup-config`.

La guida ufficiale per Cisco Nexus 9000 NX-OS 10.4(x) dichiara SSH server enabled e chiave RSA da 1024 bit come impostazioni predefinite. Per generare una chiave RSA da 2048 bit, `ssh key rsa 2048` e supportato; `force` e necessario per sostituire una chiave esistente. La procedura del vendor disabilita SSH prima della generazione, poi lo riabilita e verifica la chiave/servizio. Le verifiche documentate includono `show ssh server`, `show ssh key` e `show running-config security [all]`. La specifica guida virtuale NX-OSv 10.4(x) descrive le famiglie 9300v/9500v, ma il repository non seleziona o attesta un preciso modello immagine/release GNS3. Cisco pubblica esempi di output CLI/NX-API per `show ssh server` e `show ssh key` in documentazione di un ramo precedente, ma questi esempi non stabiliscono il formato esatto sulla immagine GNS3 target.

L'esempio esistente quindi non fornisce un ramo idempotente o read-back: la chiave predefinita può essere già presente e non verra sostituita senza `force`; il prompt non controlla il risultato dei comandi. Inoltre `copy running-config startup-config` salva l'intera configurazione in esecuzione, non soltanto SSH, e potrebbe rendere persistenti modifiche estranee al workflow. Una rotazione RSA sarebbe inoltre un cambio dell'identita host osservata dai client; il flusso non ha una policy o un opt-in separato per questa conseguenza.

Decisione: mantenere il workflow `catalog_only`, senza marcarlo scartato. La capability NX-OS e supportata dal vendor e potenzialmente automatizzabile, ma serve prima fissare una precisa immagine Nexus 9000v e release GNS3, verificare su quella combinazione il prompt e gli output parsabili di `show ssh server`/`show ssh key`, definire il ramo gia-conforme e i conflitti, e separare la sostituzione della chiave host dall'enablement. La persistenza va rimossa dal workflow oppure presentata come effetto globale che richiede un consenso/attestazione espliciti; non va implicata in `ensure SSH`.

Fonti primarie: [Cisco Nexus 9000 NX-OS Security Configuration Guide 10.4(x), SSH/Telnet](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/security/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-104x/m-configuring-ssh-and-telnet.html), [Cisco Nexus 9000v (9300v/9500v) Guide 10.4(x)](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/configuration/n9000v-n9300v-n9500v/cisco-nexus-9000v-9300v-9500v-guide-release-104x.html), [NX-OS 10.4(x) show-command reference](https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/104x/command-reference/show/b_n9k_show_commands_104x/m_s_showcmds.html) e [Cisco NX-API CLI SSH examples](https://developer.cisco.com/docs/cisco-nexus-9000-series-nx-api-cli-reference/latest/ssh-commands/).

Verifica locale limitata alla lettura statica di catalogo, prompt e dispatcher disponibili; non sono stati eseguiti test, import runtime, comandi guest, controller GNS3 o console. Gli audit Junos, Debian/Ubuntu ed EOS sono documentati nelle sezioni E1b2e-g seguenti.


## E1b2e Audit read-only del workflow SSH Junos (2026-11-28)

Il catalogo contiene `gns3.guest.ssh_service.enable.juniper_junos` in stato `catalog_only`. `ssh_setup.py` invia in un unico batch `configure`, `set system services ssh` e `commit and-quit`; non osserva il prompt tra i comandi, il diff candidate, l'esito del commit o lo stato del servizio dopo la mutazione. L'account e il metodo di autenticazione devono essere predisposti separatamente.

La documentazione Juniper conferma che SSH si abilita con `set system services ssh` e si applica con un commit. Nel normale `configure` il database candidate è condiviso: il commit può includere tutte le modifiche candidate presenti, anche fatte da altri utenti/applicazioni. La modalità `configure exclusive` blocca gli altri editor finché resta attiva; `configure private` isola la copia candidate e applica le modifiche della propria sessione, ma sono possibili conflitti se cambia la configurazione attiva. Il catalogo/runner correnti non gestiscono né un private candidate né lock, `show | compare`, conflitti concorrenti o rollback.

Decisione: mantenere il workflow `catalog_only`, senza scartarlo. In principio è implementabile; per renderlo eseguibile serve fissare un'immagine/release GNS3 (incluso il ramo Junos OS vs Junos OS Evolved), definire un runner con modalità candidate isolata o lock esplicito, controllare che la diff contenga solo l'intento SSH, fermarsi su conflitti e verificare in modo parsabile servizio/configurazione/account prima e dopo il commit. Nessun guest è stato avviato o interrogato.

Fonti primarie: [Juniper remote access](https://www.juniper.net/documentation/us/en/software/junos/junos-getting-started/topics/task/remote-access.html), [configure command reference](https://www.juniper.net/documentation/us/en/software/junos/cli-reference/topics/ref/command/configure.html), [configure command overview](https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/configure-command.html), [candidate configuration locking/private copy](https://www.juniper.net/documentation/us/en/software/junos/junos-xml-protocol/topics/task/junos-xml-protocol-configuration-locking-unlocking.html) e [commit configuration](https://www.juniper.net/documentation/us/en/software/junos/cli/topics/topic-map/junos-configuration-commit.html).


## E1b2f Audit read-only del workflow SSH Debian/Ubuntu systemd (2026-11-28)

Il catalogo contiene `gns3.guest.ssh_service.enable.linux_debian_ubuntu_systemd` in stato `catalog_only`. Il prompt dichiara installazione, start ed enablement di `openssh-server`/`ssh`, ma non fissa `ID`/`VERSION_ID`, manager pacchetti, unità systemd effettiva o un parser di stato; richiede account già predisposto e repo raggiungibile come prerequisiti.

Le fonti ufficiali confermano `openssh-server` come pacchetto server e `ssh.service` nelle release Debian bookworm/trixie e Ubuntu Jammy/Noble esaminate. Questo non rende uniforme il modello di avvio: i file package includono anche `ssh.socket`; Ubuntu da 22.10 usa socket activation per default, e Noble usa un generator che deriva l'ascolto dalla configurazione SSH. In modalità socket il demone può essere inattivo finché non arriva una connessione, quindi il predicato `systemctl is-active ssh.service` fallisce pur con il listener predisposto. Debian supporta anch'essa l'attivazione socket e installa le unità sia service sia socket. L'installazione via apt può inoltre applicare maintainer scripts, generare chiavi e interagire con la policy locale di start; non è un semplice cambio di stato della sola unità.

Decisione: mantenere il workflow combinato `catalog_only`, senza scartarlo. L'audit conferma che esistono mapping di package/unità per release precise, ma non autorizza una sequenza generica `apt install`/`systemctl start ssh.service` per immagini arbitrarie. Un runner futuro deve separare i profili per distribuzione/release e service-vs-socket, osservare stato package/unità/chiavi/configurazione, gestire package-manager failure e policy di avvio in modo fail-closed, e definire il read-back senza dichiarare reachability o login remoto. Nessun guest Debian/Ubuntu è stato interrogato.

Fonti primarie: [Ubuntu OpenSSH server guide](https://ubuntu.com/server/docs/service-openssh/), [Ubuntu socket activation (22.10+)](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189), [Ubuntu Jammy package file list](https://packages.ubuntu.com/jammy/arm64/openssh-server/filelist), [Ubuntu Noble package file list](https://packages.ubuntu.com/noble-updates/amd64/openssh-server/filelist), [Debian bookworm package file list](https://packages.debian.org/bookworm/amd64/openssh-server/filelist), [Debian trixie package file list](https://packages.debian.org/trixie/amd64/openssh-server/filelist), [Debian trixie package metadata](https://packages.debian.org/trixie/openssh-server) e [Debian bookworm OpenSSH post-install script](https://sources.debian.org/src/openssh/1%3A9.2p1-2%2Bdeb12u10/debian/openssh-server.postinst/).


## E1b2g Audit read-only del prompt SSH Arista EOS (2026-11-28)

Il profilo `arista_eos` è esposto nel catalogo piattaforme, ma non esiste un workflow EOS di enablement SSH. Il prompt `ssh_setup.py` manda `configure`, `management ssh`, `idle-timeout 0`, `exit`, `end` e `write memory` senza attese o read-back. Il manuale Arista consultato indica SSH enabled per default. L'esempio quindi non abilita il servizio: modifica il timeout idle (zero rimuove la scadenza configurata) e salva l'intera configurazione globale.

Decisione: non aggiungere un workflow di enablement duplicato per una capability già attiva per default; il prompt corrente non è un mapping appropriato per `ensure SSH`. Non si marca come scartata una futura gestione del timeout: può essere una funzionalità separata solo con un requisito esplicito, immagine/release esatta, stato iniziale e conseguenze di persistenza verificate. Nessun comando è stato inviato a un guest EOS.

Fonte primaria già presente nei Riferimenti: [Arista EOS Connection Management](https://www.arista.com/en/um-eos/eos-connection-management).

### Chiusura audit E1b2

E1b2d-g concludono l'audit read-only delle varianti SSH residue. I runner eseguibili rimangono IOS IPv4, RouterOS IPv4, Alpine/OpenRC IPv4 e Alpine/OpenRC OpenSSH. NX-OS, Junos e Debian/Ubuntu restano `catalog_only` per condizioni verificabili/persistenza o matrice release-unità non definite; EOS non necessita del workflow di enablement rappresentato dal prompt. Nessuna di queste capacità è stata marcata tecnicamente impossibile. Prossima attività: C1e, stato runtime desiderato e ordine delle dipendenze nel piano dichiarativo; quindi C1d, configurazione guest e verifiche strutturate.


## C1e Stato runtime e dipendenze nel piano dichiarativo (2026-11-28, verifica statica)

Esteso `LabNodeSpec` con `desired_runtime_state` (`started`/`stopped`, opzionale per conservare i piani esistenti) e `depends_on` (chiavi locali del piano). La validazione strict rifiuta dipendenze duplicate, mancanti o autoreferenziali, dipendenze prive di stato esplicito, un nodo desiderato `started` che dipenda da un nodo non desiderato `started`, e grafi ciclici. L'ordinamento stabile rispetta l'ordine del piano tra nodi pronti: creazione/update e start seguono il topologico, gli stop seguono l'inverso.

Il diff aggiunge a ogni nodo coinvolto lo stato desiderato/osservato e distingue `already_satisfied`, `start_candidate`, `stop_candidate`, `prepare_stop`, `dependency_pending`, `unknown` e `blocked`. I soli stati applicabili sono gli stati stabili `started` e `stopped`; `suspended`, transizioni, inventari malformati e identità non esatte non autorizzano lifecycle. Le osservazioni runtime di tutti i nodi inventariati sono incluse nel diff/fingerprint quando il piano richiede runtime reconciliation. Un update di proprietà compute-backed su un nodo attivo richiede che il piano dichiari lo stato finale; senza dichiarazione il diff blocca l'intera apply. Per gli update con riavvio, i dipendenti attivi vengono fermati prima del prerequisito e ripristinati nel corretto ordine.

L'apply conserva la conferma globale C1c e riusa `set_node_plan_impl` (`node(action="set")`) per ogni stop/start: preview locale, verifica che il diff globale sia ancora quello approvato, conferma locale, attesa E2 e read-back. Il delta lifecycle ammesso riguarda solo lo stato dell'esatto nodo target; l'inventario degli altri nodi deve restare invariato. Le dipendenze vengono ricontrollate come `started` osservato immediatamente prima dello start del dipendente. Sequenza: open/select, stop inversi, create/update topologico, link/note/README, start topologici. Un errore o risultato incerto arresta le operazioni successive e richiede un nuovo diff/hash per riprendere. Nessuna rollback o atomicità; uno stato GNS3 `started` non prova readiness del sistema guest o reachability dei servizi. Gli intent guest E1/E2 restano separati e deferred.

Aggiornati `lab_plan_tools.py`, schema/descrizione/registry MCP, README, instructions e backlog. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/lab_plan_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test automatico, import runtime, controller, compute o guest live. L'interprete predefinito non ha `pydantic`/`fastmcp`, quindi non è stata eseguita una verifica d'import runtime.

## C1d Configurazioni e verifiche guest nel piano dichiarativo (2026-11-28, verifica statica)

`LabConfigurationIntent` e `LabVerificationIntent` ora includono `prerequisite_attestations`. La validazione risolve l'ID nel catalogo locale E1, applica lo schema strict dei parametri e, per un runner eseguibile, la stessa normalizzazione esatta delle attestazioni già usata da `workflow_run`. Ogni nodo referenziato deve dichiarare `desired_runtime_state="started"`; nessun avvio viene inferito dagli intent. Riepiloghi e diff restituiscono solo chiavi e fingerprint HMAC process-local di parametri/attestazioni. `validate` non accede al controller o al guest.

Il diff non interroga la console: usa catalogo, policy, lock del progetto e stato runtime GNS3 osservato. Gli intent eseguibili risultano `dependency_pending` finché il nodo esatto non è conforme alle proprietà e osservato `started`; poi risultano `ready`, senza affermare che la configurazione guest sia presente. `GNS3_MCP_MUTATION_POLICY=read_only` blocca gli intent eseguibili prima delle scritture. Gli entry `catalog_only`/senza runner restano `not_executable`; l'applicazione strutturale indipendente può proseguire e l'esito complessivo resta `partial`.

L'apply esegue, in ordine dichiarato, tutte le configurazioni dopo le operazioni strutturali e gli start C1e; le verifiche seguono le configurazioni e sono esclusivamente preview/read-only. Per una configurazione il runner E1 crea il proprio preview/HMAC; MCP rilegge il diff globale e lo confronta con la conferma utente prima di passare l'hash locale al runner, che rifà il preflight, serializza per nodo, applica i soli comandi server-owned e verifica lo stato guest. Una verifica passa soltanto se il preview restituisce `already_satisfied`; un preview con delta non viene mai confermato. Il budget complessivo guest per una singola apply è 360 secondi, condiviso tra intent; lock, limiti comando e read-back interni restano quelli di E1.

Le risposte delle operazioni conservano solo identificativi di requisito/operazione/comando e fingerprint keyed di comando/output; i contenuti console, valori di parametro e attestazioni non vengono inclusi. Dopo errore, variazione globale o esito incerto l'apply si ferma, classifica gli intent successivi `not_attempted` e richiede un nuovo `diff` e una nuova conferma. Non c'è rollback: un nuovo tentativo è sottoposto al nuovo preview E1 e non ritenta alla cieca. Lo stato GNS3 `started` non prova la readiness applicativa; la verifica prova soltanto i predicati osservabili dichiarati dal singolo workflow.

Aggiornati `workflow_catalog.py` (validatore condiviso di attestazioni), `workflow_runner_tools.py`, `lab_plan_tools.py`, registry/help MCP, README, instructions e backlog. `python -m compileall -q gns3_mcp/server` e `git diff --check` passano. Nessun test automatico, import runtime, controller, compute, console o guest live; l'interprete predefinito non dispone di `pydantic`/`fastmcp` per import runtime.

## C5 — Ciclo snapshot GNS3 esposto da MCP (2026-11-28, verifica statica)

### Superficie e modelli

`gns3_mcp/server/tools/snapshot_tools.py` implementa il tool `snapshot` con azioni `list`, `get`, `create`, `delete` e `restore`. Il tool è registrato in `main.py` e nel `TOOL_REGISTRY`; le risorse `projects://{project_id}/snapshots/` e `projects://{project_id}/snapshots/{snapshot_id}` sono collegate a `ResourceManager` e a `project_resources.py`. Le due risorse usano lo stesso reader bounded e allowlistato del tool. `get` non invoca un endpoint item inesistente: seleziona uno UUID dalla lista del progetto. `SnapshotInfo` riflette i campi pubblici (`snapshot_id`, `project_id`, `name`, `filename`, `description`, `created_at` come Unix integer e `created` opzionale); UUID, timestamp, testo e filename vengono validati, i filename con path component vengono omessi e il numero di record è limitato a 500.

L'inventario richiede il project UUID canonico, identifica una singola corrispondenza nella lista progetti e verifica i record snapshot contro il progetto. I risultati non includono URL archive o errori grezzi. `list/get` dichiarano `Snapshot.Audit`; create/delete dichiarano `Snapshot.Allocate`; restore dichiara `Snapshot.Restore` e richiede anche `Snapshot.Allocate` quando deve creare il checkpoint.

### Create e delete

Le mutazioni sono preview/confirm: il piano è canonicalizzato, firmato con HMAC-SHA-256 e chiave effimera del processo; l'utente ripete gli stessi argomenti con `confirm=true` e il valore esatto `plan_sha256` come `expected_plan_sha256`. Un hash assente o diverso non muta. Prima dell'applicazione si rilegge il progetto, il lock e l'inventario snapshot; create legge anche lo stato dei nodi. Entrambe le azioni richiedono progetto aperto, non locked e `GNS3_MCP_MUTATION_POLICY` permissiva. Create richiede node type/runtime noti e VM/emulatori fermati; i tipi noti always-running sono trattati separatamente, i tipi o stati ignoti bloccano. Il nome è un basename ASCII conservativo perché il server deriva da esso il path dell'archivio.

Create usa una deadline MCP di 185 s (HTTP 180 s); delete usa 45 s. Timeout ed eccezioni non producono retry automatico: una rilettura inventario cerca la nuova entry univoca con il nome esatto o verifica che l'ID eliminato sia assente. Risposta e read-back sono riportati distintamente. Il controller non fornisce ETag/If-Match sulle snapshot, quindi resta una finestra TOCTOU dopo l'ultima lettura. Le snapshot sono archivi di progetto: non includono immagini o snapshot annidati; il server esclude anche VirtualBox linked clone dal proprio export.

### Restore e checkpoint

Restore richiede UUID canonici per progetto e snapshot. La preview lega target server, progetto e impostazioni pubbliche (incluso `auto_start`), lock, elenco snapshot, stato e identità dei nodi, e un fingerprint privato di nodi/link/disegni/README. Il README viene letto via streaming con cap di 1 MiB applicato durante il trasferimento; il client non riceve i byte nella preview e si espongono solo conteggi e presenza. La firma è process-local e le letture controller sono separate, non atomiche.

Se il progetto è aperto/sbloccato, runtime noto e nessun emulatore attivo, MCP pianifica un checkpoint preventivo, usando un nome univoco derivato dal target e dall'inventario o un nome ASCII esplicito. Il restore viene fermato se la richiesta di creazione non ha avuto risposta di successo, se il nuovo record non è osservato esattamente una volta, se la rilettura fallisce o se cambiano progetto, inventario, runtime, topologia, README, lock o target. Se emulatore/i sono attivi, la preview predefinita blocca e propone una nuova preview con `allow_without_checkpoint=true`; questo accetta esplicitamente il rischio di perdere stato volatile perché il controller chiude il progetto. Un tipo/stato ignoto resta bloccante e non ammette opt-out. Nodi always-running noti non vengono classificati come emulatori arrestabili.

Prima della POST restore, il tool rifà tutte le letture necessarie e consente come unica differenza nell'inventario snapshot il nuovo checkpoint. La POST `/v3/projects/{project_id}/snapshots/{snapshot_id}/restore` ha timeout client di 180 s, deadline MCP di 185 s e nessun retry automatico. Se la policy di mutazione cambia in tempo reale o c'è drift, l'azione non viene inviata e l'eventuale checkpoint resta disponibile. Dopo la chiamata il tool non presume atomicità: legge il progetto e prova a rileggere nodi/link/disegni/snapshot; verifica stato `opened`, forma degli inventari e presenza di target/checkpoint. Solo risposta GNS3 riuscita con ID progetto corrispondente e read-back coerente produce `completed_payload_unverified`; gli altri casi sono `partial_or_uncertain`, senza tentare rollback o ripetizione cieca.

Il read-back verifica disponibilità e riferimenti, non il contenuto dei byte importati. Non esiste un endpoint GNS3 per confrontare l'archivio ripristinato. Lo schema mostra `auto_start` corrente: il controller lo conserva durante close/import/open e può riavviare nodi all'apertura. La fingerprint C5 non comprende tutti i file presenti su compute remoti e non è un token condizionale GNS3; un writer concorrente può ancora intervenire tra l'ultima lettura e la POST. L'operazione resta non transazionale; errori di cleanup su compute remoti non danno sempre prova controller-side completa.

### Descrizione snapshot non supportata sulla baseline

L'audit C5f ha confrontato il tag ufficiale GNS3 `v3.1.0a7` con il ramo di sviluppo `3.1`. Nel tag sono presenti POST create, GET list, DELETE e POST restore, ma non PUT item né schema `SnapshotUpdate`; `SnapshotCreate` del tag accetta `description` nel modello ma la route passa soltanto il nome a `project.snapshot`, quindi non applica la descrizione. Il PUT description compare nel ramo di sviluppo, senza una release minima supportata identificata. C5f è perciò scartata per la baseline corrente e potrà essere riaperta quando una release dichiarata supportata esponga il route e schema. Delete/recreate non equivale all'update perché cambia l'identità dello snapshot.

Riferimenti upstream verificati: [snapshot routes v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/snapshots.py), [snapshot schema v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/snapshots.py), [Snapshot implementation v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/snapshot.py), [project lifecycle v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py), [export project v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/export_project.py), [snapshot routes branch 3.1](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/snapshots.py).

Aggiornati client e interfaccia, modello `SnapshotInfo`, tool/resource manager, registry/help, README, instructions, questo documento e backlog. Verifica statica: `python -m compileall -q gns3_mcp/server/tools/snapshot_tools.py gns3_mcp/server/gns3_client.py gns3_mcp/server/interfaces.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test automatico, import runtime, controller GNS3, compute o guest live è stato eseguito. Il tag upstream è stato letto per l'audit, ma non è stato interrogato un controller operativo.


## C2b - Duplicazione controllata di un progetto (2026-11-28, verifica statica)

Il tool esistente `project` include l'azione `duplicate`; non e stato aggiunto un secondo tool dedicato. La action chiama `project_duplicate_impl` in `gns3_mcp/server/tools/project_duplicate_tools.py`, che usa il nuovo metodo tipizzato `IGns3Client.duplicate_project` / `GNS3Client.duplicate_project` e la route nativa `POST /v3/projects/{project_id}/duplicate` con `{name, reset_mac_addresses}` e deadline HTTP di 300 secondi. La mutation guard condivisa rispetta `GNS3_MCP_MUTATION_POLICY`; se `read_only` blocca il metodo prima della richiesta, il risultato dichiara `blocked` e nessuna duplicazione inviata.

Il preflight presenta anche i privilegi di lettura richiesti: `Project.Audit`, `Node.Audit`, `Link.Audit`, `Drawing.Audit` e `Snapshot.Audit`, perche il piano legge lock/README, nodi, link, disegni e snapshot. La route duplicate richiede `Project.Audit` e controlla separatamente `Project.Allocate` in `/projects` oppure su una resource pool che contiene il source; lo scope del privilegio non e verificabile in anticipo dal client, quindi il controller resta l'autorita finale.

Il preflight richiede un project UUID canonico visibile una sola volta, source gia `opened`, nome destinazione Unicode alfanumerico sicuro/distinto (massimo 128 caratteri) e non presente nell'inventario visibile (case-insensitive), lock osservato `false`, e letture riuscite di nodi, link, drawings, snapshots e README entro 1 MiB. Gli inventari hanno cap record e il payload canonico privato ha cap 16 MiB. UUID/nome/stato dei nodi sono validati; tipi o stati runtime ignoti bloccano. I tipi emulatori attivi devono risultare `stopped`; i tipi GNS3 always-running ammessi sono distinti e devono avere uno stato noto. La route non viene usata per aprire un source chiuso, evitando il comportamento upstream che lo apre temporaneamente e puo lasciarlo aperto se una duplicazione fallisce.

La preview mostra source/destinazione, opzione MAC, conteggi e privilegi richiesti senza restituire proprieta, contenuto README o dati arbitrari. Un HMAC-SHA-256 process-local lega server, source, lock, inventari inclusi README, opzione MAC e ID progetti visibili; la conferma richiede `expected_plan_sha256` esatto, rifacendo tutto il preflight sotto un lock process-local prima della POST. Il duplicato non viene aperto e `AppContext.current_project_id` non cambia. Dopo la richiesta si rilegge l'elenco progetti: l'identita e verificata tramite UUID, nome esatto e stato `closed`; errori, timeout, rinomina automatica per collisione, inventory non leggibile o risultati incoerenti sono riportati come incerti/parziali e non autorizzano retry cieco.

Limiti: la disponibilita del nome non e una reservation atomica e puo esserci una gara dopo l'ultima lettura. Il fingerprint comprende il README ma non file arbitrari del progetto: l'API pubblica non offre listing generico delle directory project, e la verifica postduplicazione non confronta ogni byte. Le immagini base restano dipendenze esterne; GNS3 puo scegliere fast copy locale o fallback export/import per compute remoti. Un timeout dopo l'invio puo aver creato il progetto. C2c rimane responsabile del manifest live; C3 dell'ispezione dei membri dell'archivio, evitando la duplicazione di logiche.

Riferimenti primari: [project routes v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py), [project schema v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/projects.py), [project duplication implementation v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py).

Verifiche statiche eseguite: `python -m compileall -q gns3_mcp/server` e `git diff --check` passano. Nessun test automatico, import runtime o controller/compute/progetto GNS3 live e stato eseguito; l'interprete predefinito non ha `pydantic`/`fastmcp`.

## C2c - Manifest read-only delle dipendenze di progetto (2026-11-28, verifica statica)

`project_manifest(project_id=...)` e un nuovo tool separato da `lab_inventory`: richiede un UUID progetto canonico, controlla che compaia una sola volta nell'inventario visibile e non usa mai `AppContext.current_project_id`. Non apre, seleziona, modifica o riserva il progetto. L'implementazione `gns3_mcp/server/tools/project_manifest_tools.py` riusa `_collect`, converter e allowlist in `lab_inventory_tools.py`, `_needed_controller_images` del preflight e `_cloud_interface_preflight` per i controlli cloud, evitando di esporre le inventories globali complete come risultato.

Fonti lette con timestamp: `GET /v3/projects`, `/v3/version`, progetto lock, nodi, link, disegni, snapshot, templates e solo i tipi di immagine riferiti. Il template e correlato esclusivamente con `template_id`; il compute effettivo deriva dal `compute_id` del nodo, poi viene letto per ID. Se la relazione e assente, ambigua, fuori limite o non osservabile resta unknown/partial. Il risultato riporta anche lo stato connesso, capability allowlistate e riferimenti di asset verificati al compute esatto.

Per QEMU/Dynamips/IOU vengono confrontati path e tipo esatti col catalogo immagine controller-level; anche una entry `available` non prova la presenza o leggibilita sul compute. Docker confronta `image`, VirtualBox `vmname`, VMware `vmx_path` con la rispettiva inventory del compute effettivo. Cloud confronta i riferimenti Ethernet/TAP e bridge del template correlato con l'inventory interfacce; eventuali mapping specifici del nodo non sono risolti da questo join e la raggiungibilita UDP non e verificata. Template defaults e node properties per gli asset immagine/VM sono due riferimenti separati. IOU license, binari emulatori, avvio guest, service readiness e capacita allocabile restano non verificati.

Disegni sono ridotti a ID/geometria/lock senza SVG o testo; snapshot a ID/timestamp senza nomi o descrizioni. Nomi progetto/nodo/template e riferimenti asset sono accettati solo come stringhe stampabili con limiti di lunghezza; password, environment/config guest, host IP/MAC, README e messaggi API grezzi non vengono serializzati. Nella sezione coverage il risultato e sempre `partial`: GNS3 richiede un path noto per leggere un file progetto e non espone listing generico; README non viene letto e membri archivio sono demandati a C3.

Le letture applicano concorrenza massima 8, timeout per richiesta di 20 secondi e deadline aggregata di 180 secondi; le fonti che restano in coda oltre la deadline sono unknown. La normalizzazione limita nodi 2.000, link 10.000, disegni 5.000, snapshot 500, template 20.000, immagini 20.000 per tipo, compute 32 e richieste inventory asset/interfacce per-compute 64. Nota storica C2c: l'implementazione iniziale materializzava il JSON con `response.json()` prima dei cap record. C2d ha poi aggiunto il cap streaming per tutte le risposte HTTP del manifest senza cambiare il percorso buffered dei consumer preesistenti.

`main.py` registra il tool e il suo descriptor read-only per `search_tools`; README e instructions descrivono input, provenienza, limiti e i dati esclusi. Il conteggio statico passa da 41 a 42 tool descriptors; URI-risorsa e prompt restano 27 e 5. Riferimenti upstream della baseline: [project routes GNS3 v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py), [snapshot routes GNS3 v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/snapshots.py) e [compute routes GNS3 v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/computes.py).

Verifiche statiche: `python -m compileall -q gns3_mcp/server` e `git diff --check` passano; controllo statico tool wrapper/descriptor e documentazione completato. Nessun test automatico, import runtime, controller, compute o guest live e stato eseguito. La baseline upstream e riferita al tag 3.1.0a7; C2c non interroga un server operativo.

## C2d - Cap streaming per le risposte JSON d'inventario (2026-11-28, verifica statica)

Il manifest usa un limite di 8 MiB per ciascuna risposta JSON. `GNS3Client._get_json` è condiviso dai metodi typed per progetti, lock, snapshot, nodi, link, immagini controller, template, compute, inventari asset per-compute, drawings e versione. Il parametro `max_response_bytes` è opt-in e compare nell'interfaccia; i consumer che lo omettono continuano a usare `AsyncClient.get` e `response.json()` come prima. Non è stato esposto un URL/path generico alla tool MCP.

Con il limite attivo, il client invia `Accept-Encoding: identity`, controlla `Content-Length` prima di leggere quando presente, poi controlla ogni chunk prima di aggiungerlo al buffer; l'iterazione è limitata a chunk di 64 KiB. Una risposta compressa inattesa viene rifiutata, evitando di dover decomprimere un body non bounded. Soltanto dopo aver terminato il trasferimento entro il budget il metodo passa i byte a `json.loads`; shape e schema continuano a essere validati dai metodi typed e dai converter del manifest. Status HTTP non riuscito è sollevato prima di consumare il body. Il context manager dello stream lo chiude in caso di status, body oversized, timeout o cancellazione; il timeout e la deadline aggregata del manifest restano esterni via `asyncio.wait_for`.

I 64 accessi asset/interfacce per-compute sono un limite alle richieste pianificate: deadline e stato del compute possono impedire che tutte vengano effettivamente inviate, e le fonti individuali riportano l'esito osservato. Il body cap riduce la materializzazione HTTP per fonte. C2e applica anche un cap al JSON aggregato emesso dal tool dopo l'espansione.

Verifica statica: `python -m compileall -q gns3_mcp/server`, `git diff --check`, controllo AST della corrispondenza firme `IGns3Client`/`GNS3Client` e dei call-site manifest. Nessun test, import runtime, server GNS3, compute o guest live eseguito.

## C2e - Cap dei byte del manifest MCP (2026-11-28, verifica statica)

Il manifest serializzato ha un limite di 4 MiB UTF-8. `_json` usa `JSONEncoder.iterencode` e conta i byte prima di accodare ciascun frammento; se il payload oltrepassa il limite, smette di costruire il JSON completo e genera un riepilogo valido, con `status=partial`, `manifest_output_truncated`, cap, conteggio dei nodi/link/disegni/snapshot e delle dipendenze omesse, sorgenti con i loro stati/count e copertura file. Il riepilogo limita anche la lista `partial_sources` a 64 e gli status per-compute a 32, dichiarando i record non riportati. Un fallback d'emergenza conserva almeno target, soglia e conteggi nel caso in cui il riepilogo superi il budget; sotto soglia il risultato completo rimane invariato.

Per evitare una crescita sproporzionata dei Cloud mapping espansi su ogni nodo, il manifest restituisce al massimo 64 port mapping per template. Se il template ne dichiara di piu, la verifica viene dichiarata `mapping_truncated_not_fully_checked`, le interfacce non sono segnate verificate e `cloud_template_mapping_truncated` appare tra le fonti parziali.

Verifica statica: `python -m compileall -q gns3_mcp/server`, `git diff --check` e controllo AST dei percorsi di serializzazione/fallback. Nessun test, import runtime, controller, compute o guest live eseguito.

## C3b — Ispezione locale bounded di archivi GNS3 (2026-11-28, verifica statica)

`gns3_mcp/server/tools/project_archive_tools.py` aggiunge `project_archive(action="inspect", file_path=...)`, un tool read-only senza dipendenza da `AppContext` o chiamate REST. L'accesso è disattivato senza `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS`; il file deve essere un normale `.gns3project` risolto sotto una root esplicita. Il file viene aperto una volta, il descrittore viene usato per hash e scansione, e size/inode/mtime vengono confrontati alla fine per rilevare modifiche durante la lettura. Non viene esposto il path completo, né estratto o caricato alcun membro.

La scansione è serializzata a un worker per processo e avviene fuori dall'event loop. Calcola SHA-256 a blocchi, prevalida EOCD/ZIP64 e limita il byte count della central directory a 64 MiB e il numero di membri al cap configurato prima di istanziare `ZipFile`. Rifiuta archivi multi-disk, record o offset incoerenti, metadati discordanti local/central, dati non riconosciuti fra i membri, sovrapposizioni, directory ambigue e metodi compressione non supportati. Tutti i payload sono poi decompressi a blocchi di 64 KiB e verificati per dimensione e CRC; i file standard passano da `ZipExtFile`, il metodo ZIP Zstandard 93 da un `zstandard.ZstdDecompressor.stream_reader` locale con finestra massima di 64 MiB, senza il monkey-patch globale di `zipfile` fornito da `zipfile-zstd`. Il parser accetta un solo `project.gns3` nella root dell'archivio, come prodotto dall'exporter GNS3 esaminato.

I nomi ZIP devono essere relativi POSIX canonici: sono rifiutati path assoluti, drive/colon, backslash, NUL/controlli, componenti vuote/dot/traversal, duplicati e collisioni case-insensitive anche sui prefissi. I file speciali sono rifiutati; i symlink sono ammessi solo con target UTF-8 relativo, massimo 4 KiB e normalizzazione lessicale contenuta nella root. Il JSON `project.gns3` ha cap fisso 4 MiB, chiavi duplicate vietate, richiede `type=topology`, project UUID canonico, versione/revision e array topologici validi con cap record. Il manifest include conteggi topologici, ID template/compute e basename di un allowlist di campi immagine; omette proprietà arbitrarie, variabili, credenziali, configurazioni guest, link/drawing payload e percorsi. Le dipendenze sono solo evidenza dell'archivio e non provano disponibilità su controller o compute. La risposta è limitata a 2 MiB e 1.000 path di membri e riferimenti per categoria. `member_summary.symlink_count` riporta il conteggio totale anche quando la lista membri è troncata; il consumer d'import può quindi bloccare qualsiasi symlink.

Configurazione documentata in `.env.example`/README: archive compresso 20 GiB di default, membro e totale espansi 40 GiB, 20.000 entry, 1.800 secondi; range configurabili sono validati. Dipendenza diretta `zstandard>=0.25.0` aggiunta a `pyproject.toml` e `requirements.txt`; `uv.lock` aggiornato e riallineato da package `gns3-mcp` 0.54.2 a 0.61.0. `main.py`, `TOOL_REGISTRY`, README e instructions includono il nuovo tool e i suoi limiti.

Riferimenti primari: [exporter GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/export_project.py), [CPython 3.10 zipfile](https://raw.githubusercontent.com/python/cpython/3.10/Lib/zipfile.py), [documentazione python-zstandard 0.25.0](https://python-zstandard.readthedocs.io/en/latest/decompressor.html). Verifica statica: `python -m compileall -q gns3_mcp/server/tools/project_archive_tools.py gns3_mcp/server/main.py`, `git diff --check`, coerenza lock tramite `uv lock`, conteggio AST delle registrazioni/descriptors. Nessun test automatico, import runtime, controller/compute/guest live o archivio utente è stato aperto.

## C3c — Export bounded di progetto verso file locale (2026-11-29, revisione statica)

Il tool già registrato `project_archive` ora espone `action="export"` oltre all'ispezione C3b. `main.py` richiede `project_id` UUID canonico esplicito e `output_path`; l'azione non usa il progetto MCP selezionato. La preview mostra controller, identità/stato progetto, destinazione esatta, conteggi osservati, opt-in immagini/snapshot, cap e side effect. L'HMAC SHA-256 process-local lega controller, UUID/nome/stato, fingerprint privato dell'inventario, destinazione, opzioni e limite; la conferma richiede il digest esatto e scade al riavvio del processo.

`IGns3Client.export_project_archive` e `GNS3Client.export_project_archive` implementano `GET /v3/projects/{uuid}/export` con parametri `include_images`, `include_snapshots` e `compression=zip`. Il client richiede `Accept-Encoding: identity`, verifica status, tipo MIME `application/gns3project`, content encoding e lunghezza dichiarata, poi legge chunk da 64 KiB senza materializzare il corpo, controlla il massimo compresso prima della scrittura, applica il timeout HTTP e restituisce byte totali e SHA-256. Le scritture su file avvengono in thread e sono attese anche in caso di cancel per non lasciare una scrittura concorrente sul file descriptor.

La preview/confirm usa l'allowlist distinta `GNS3_PROJECT_EXPORT_ALLOWED_DIRS`, disattivata per default. La directory deve esistere ed essere sotto una root risolta; il nome deve terminare con `.gns3project` e non deve esistere già. La conferma richiede progetto `opened`, lock noto e assente, inventari bounded e lock per ogni nodo/disegno noto; tutti i tipi emulati `qemu`, `docker`, `dynamips`, `vpcs`, `vmware`, `virtualbox`, `iou` devono risultare `stopped`. L'MCP non ferma nodi, non sblocca il progetto e non cambia selezione. Le letture stato hanno deadline 180 secondi e cap per risposta JSON/README. `GNS3_MCP_MUTATION_POLICY=read_only` blocca l'export locale.

Il file viene scritto in un temporaneo `mkstemp` nella directory di destinazione, con permessi iniziali restrittivi. Dopo `flush`/`fsync`, C3b esamina l'intero ZIP bounded senza estrarlo: dimensioni, SHA-256 del file, membri/integrità e UUID nel `project.gns3` devono coincidere con lo stream e il progetto richiesto. La tool rilegge poi stato e fingerprint; `os.link` nella stessa directory pubblica atomicamente senza sostituire un nome già apparso, quindi elimina il nome staging. Errori e cancellazioni passano da cleanup finale del temporaneo; un errore di cleanup viene riportato. L'output MCP usa il manifest redatto C3b e il limite di 2 MiB, senza contenuto payload.

Limiti/caveat verificati sul contratto sorgente GNS3 v3.1.0a7: la route richiede `Project.Audit`, rifiuta progetti considerati running, chiama `project.dump()` prima dello stream, esporta ZIP/DEFLATE quando richiesto e non ha cap byte lato server. L'esportazione può quindi salvare la topologia lato controller anche se il trasferimento locale fallisce. Il controllo runtime MCP ispeziona stato e lock prima/dopo, ma le GET separate non sono una snapshot atomica e resta una finestra TOCTOU; l'API non espone inventario di tutti i file arbitrari di progetto, perciò i membri nel risultato sono quelli effettivamente presenti nell'archivio. Il controller non permette di esportare direttamente un progetto running; il preflight MCP è più restrittivo imponendo stato `opened` e lock assente. Le immagini e gli snapshot restano esclusi salvo opt-in indipendenti. Il cap compresso deriva da `GNS3_PROJECT_ARCHIVE_MAX_BYTES` (default 20 GiB); il decoder riusa i cap membro/aggregato/entry/deadline C3b; `GNS3_PROJECT_EXPORT_TIMEOUT` ha default 1.800 secondi e range 5-7.200.

Riferimenti primari: [route progetti GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/api/routes/controller/projects.py), [exporter GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/export_project.py), [controller progetto GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/project.py), [stato nodi GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/node.py). Nessun test automatico/import runtime/controller/compute/guest live è stato eseguito.

## C3d — Import bounded come nuovo progetto (2026-11-29, revisione statica)

`project_archive(action="import", file_path=...)` riusa l'allowlist locale `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS` e lo scanner C3b. Ogni preview e conferma riapre e valida integralmente lo stesso archivio: ZIP/ZIP64, struttura, nomi, payload, size/CRC, SHA-256, `project.gns3` e manifest. Il path locale completo non è restituito. Il manifest alimenta il report di versione/revision, topologia, template UUID, compute source, asset basename e conteggi per categoria; l'inventario target confronta template esatti, project UUID/nome, versione server e compute connessi. Le letture JSON GNS3 usano identity encoding e cap di 8 MiB; la lista compute è stata estesa con l'argomento opzionale `max_response_bytes` senza cambiare i caller esistenti.

La preview assegna un UUID v4 esplicito, distinto dal progetto nell'archivio, e l'HMAC SHA-256 process-local lega UUID, nome, server, digest/size del file, manifest, categorie, stato inventariato, opzioni immagini, limite byte e timeout. La conferma deve ripetere UUID, nome/opzioni e digest; il target viene riletto una seconda volta subito prima della POST. Collisioni UUID/nome, template mancanti o riferimenti incompleti, riferimenti compute ignoti, assenza di compute connessi per una topologia con nodi e revisioni topology future bloccano senza upload. La route richiede `Project.Allocate`; il client non può provare permessi effettivi su resource pool e il listing progetti può essere filtrato dall'account, quindi questi limiti sono mostrati nel preview.

L'import rifiuta ogni symlink, revisione topology sopra 10, entry snapshot non trattate dal percorso GNS3 e archivi snapshot di un progetto sorgente diverso. C3d6b abilita i soli `.gns3snapshot`/`.gns3project` direttamente sotto `snapshots/`: il parser C3b li mette in staging temporaneo durante la stessa scansione CRC del progetto, poi li valida come archivi completi prima della preview. Massimo 100 archivi snapshot; byte compressi complessivi, byte espansi complessivi, entry aggregate, central directory aggregate (64 MiB) e deadline sono condivisi fra progetto e snapshot. Il preview/HMAC include hash e riepilogo di ogni snapshot, dipendenze unite di template/compute/asset, topologie e immagini. Symlink nei nested, revisioni future e snapshot a un ulteriore livello bloccano l'import, perché GNS3 v3.1.0a7 normalizza solo il livello diretto. File `images/` del progetto o snapshot bloccano per default; `allow_image_import=true` accetta esplicitamente possibili effetti sul catalogo globale. Il conteggio GET `/v3/images` è advisory e non attesta le collisioni filesystem; se l'inventario è inaccessibile il piano lo dichiara `unavailable`. Un mismatch versione archive/controller è visibile ma non è considerato prova né di compatibilità né di incompatibilità. GNS3 riassegna compute, può creare progetti remoti/trasferire file, rigenera ID topologici e tiene il progetto chiuso con `auto_open` e `auto_start` disattivati; non vengono aperti progetti né cambiate selezioni MCP.

C3d7 è stata scartata per il contratto GNS3 v3.1.0a7: l'importer visita snapshot solo al primo livello e `regenerate_topology_ids()` sostituisce node/link/drawing UUID con nuovi UUID casuali senza restituire la mappatura. Un rewriter MCP non può propagare prima della POST gli ID finali del padre agli archivi snapshot discendenti; inoltre l'export nativo crea snapshot senza includere snapshot precedenti. L'alternativa è appiattire la storia con GNS3 (ripristinare lo stato desiderato, creare nuovi snapshot diretti e riesportare) oppure importare un singolo stato come progetto separato. La profondità superiore a un livello resta quindi bloccata.

`GNS3Client.import_project_archive` invia un solo `POST /v3/projects/{uuid}/import` come `application/zip`, con `Content-Length` esatto, cap locale e hash SHA-256 durante i chunk da 64 KiB; verifica hash e assenza di byte extra prima di inviare l'ultimo chunk. Le seek/read su thread sono protette dalla cancellazione asincrona; non ci sono retry. La risposta JSON richiede status 201, MIME JSON e identity encoding, con cap di 1 MiB; il wrapper applica `GNS3_PROJECT_IMPORT_TIMEOUT` (default 1.800 s, range 5–7.200) all'intero POST. Dopo ogni richiesta tentata il tool riconcilia l'UUID esatto via inventario bounded e riporta `created`, `partial` o `uncertain`; non tenta rollback o retry. Se l'UUID non è osservabile, directory/compute remoti parziali non sono esclusi e l'operatore deve ispezionare GNS3 prima di riprovare.

Riferimenti primari: [route import GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/api/routes/controller/projects.py), [importer GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/import_project.py), [creazione snapshot GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/snapshot.py), [exporter GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/export_project.py) e [loader topology GNS3 v3.1.0a7](https://raw.githubusercontent.com/GNS3/gns3-server/v3.1.0a7/gns3server/controller/topology.py). Verifiche locali: `compileall`, parse AST, controllo duplicate literal dict keys e `git diff --check` passano; Ruff/uv non sono installati nell'ambiente. Nessun test automatico, import runtime, controller/compute/guest live o archive utente è stato eseguito.


## C3e - Revisione end-to-end di export/import archivio (2026-11-29, revisione statica)

### Superficie MCP e controller

`main.py` registra una sola volta `project_archive` con le azioni `inspect`, `export` e `import`; `TOOL_REGISTRY` elenca le stesse azioni e le capability read-only, archive-validation, dependency-manifest, mutazione confermata e bounded streaming. L'ispezione e locale e read-only. Export e import ricevono il client typed e seguono la mutation policy e le conferme previste. Il client espone soltanto le route GNS3 fisse `GET /v3/projects/{project_id}/export` e `POST /v3/projects/{project_id}/import`. Non esiste un tool MCP per leggere o scrivere path arbitrari sul filesystem del controller o di un compute.

L'export richiede UUID progetto canonico esplicito, progetto aperto e unlocked e nodi emulati fermi. La preview HMAC lega server, stato/inventario osservato, destinazione allowlisted e opt-in immagini/snapshot. Il client richiede ZIP/DEFLATE e identity encoding, applica cap byte e deadline sullo stream; il tool usa staging locale, scanner C3b, recheck dello stato e pubblicazione atomica senza overwrite. L'export e correttamente trattato come mutazione: il controller GNS3 v3.1.0a7 invoca `project.dump()` e puo salvare la topologia anche se il trasferimento locale fallisce.

L'import richiede un file regolare `.gns3project` sotto `GNS3_PROJECT_ARCHIVE_ALLOWED_DIRS`, scansione completa bounded prima di preview e conferma, un UUID v4 nuovo e libero, HMAC del piano esatto e una singola POST ZIP. Il preflight controlla collisioni, dipendenze template/compute, symlink, revisioni topology non supportate e snapshot diretti ammessi; le immagini richiedono opt-in esplicito. GNS3 richiede `Project.Allocate`, rigenera gli ID topology, riassegna i compute, puo creare directory remote/trasferire file e modificare il catalogo immagini globale. Non offre transazione o rollback. Il tool riconcilia l'UUID esatto e riporta `created`, `partial` o `uncertain`; non ritenta automaticamente.

### Cancellazione durante l'import

L'audit ha rilevato che `CancelledError` dopo l'inizio della POST chiudeva il file ma saltava la riconciliazione UUID usata dopo timeout/errore. C3e1 ora conserva la cancellazione, chiude la sorgente locale nel `finally`, avvia `_reconcile_project()` per l'UUID esatto e attende con `asyncio.shield`; l'helper interroga l'inventario progetti entro una deadline massima di 10 secondi. Terminata la riconciliazione, il tool rilancia la stessa `CancelledError`. Una seconda cancellazione interrompe l'attesa del tool ma lascia proseguire il task shielded, che resta bounded. La cancellazione non viene convertita in successo e la POST non viene ritentata.

In questo caso il chiamante MCP non puo ricevere l'esito della riconciliazione e potrebbe non ricevere alcuna risposta. Prima di riprovare, l'operatore deve controllare l'UUID della preview e gli effetti su controller/compute. La riconciliazione osserva soltanto la lista progetti visibile all'account: non prova che non esistano directory remote o altri effetti parziali e non offre rollback.

### Discovery, configurazione e documentazione

README, istruzioni server, descriptor/help e questa analisi descrivono le azioni, la mutation policy, le allowlist separate input/output, gli effetti GNS3 e il comportamento in caso di cancellazione. `.env.example` documenta i default configurabili: archive compresso 20 GiB, limite 40 GiB per membro e aggregato espanso, 20.000 entry e deadline scanner/export/import di 1.800 secondi; le deadline export/import ammettono 5-7.200 secondi. I cap fissi restano 64 MiB per la central directory, 4 MiB per `project.gns3` e 2 MiB per l'output MCP. Gli snapshot diretti condividono i budget cumulativi e sono limitati a 100 archivi; livelli piu profondi sono bloccati perche GNS3 genera nuovi UUID casuali senza esporre la mappatura necessaria a riscrivere i discendenti.

Verifica statica C3e: `python -m compileall -q gns3_mcp/server`, parsing AST di `main.py`, controllo statico di registrazione/descriptor, `git diff --check` e ricerca mirata di documentazione obsoleta. Nessun test automatico, import runtime, controller/compute/guest live o archivio utente e stato usato. I controlli attestano coerenza statica, non il comportamento end-to-end contro un server operativo.


## C4a - Audit del contratto progetto GNS3 v3.1.0a7 (2026-11-29, sola lettura)

### Route, schema e concorrenza

Le route ufficiali [projects.py v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py) e [schemas/controller/projects.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/projects.py) espongono:

- `GET /v3/projects/{project_id}`: richiede `Project.Audit`, restituisce `Project` e un ETag della rappresentazione `project.asdict()`.
- `PUT /v3/projects/{project_id}`: richiede `Project.Modify`, accetta il modello parziale `ProjectUpdate` e restituisce Project con un nuovo ETag. `project_id` e `path` sono esclusi dal payload update. `If-Match` e opzionale lato GNS3; se presente un mismatch risponde 412. `serialize_updates(project:{id})` serializza check ETag e update nello stesso processo/server, ma senza If-Match un client puo sovrascrivere una modifica precedente.
- `GET /v3/projects/{project_id}/stats`: richiede `Project.Audit`; `ProjectStats` contiene cinque interi: nodes, links, drawings, snapshots e markers.
- `GET /v3/projects/{project_id}/locked`: richiede `Project.Audit`, ma la proprieta consultata e decorata `open_required`, quindi lo stato si legge solo a progetto aperto. La risposta e un booleano, senza owner, lease o dettaglio dei lock individuali.
- `POST /v3/projects/{project_id}/lock` e `/unlock`: il codice route dichiara `Project.Modify` e risponde 204. La docstring della route lock dice erroneamente `Project.Audit`; la dipendenza eseguibile e `Project.Modify`.

### Semantiche e side effect osservati nel sorgente

La [Project implementation v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py) definisce `stats()` come lunghezze di `_nodes`, `_links`, `_drawings`, `_snapshots` e somma dei marker presenti nei link caricati. `close()` chiama `reset()`, che svuota questi dizionari; l'endpoint stats quindi puo restituire cinque zeri per un progetto chiuso, anche se `project.gns3` contiene una topologia. Il MCP deve trattare i conteggi come unavailable per progetto closed, non interpretarli come conteggi reali del file su disco. La route stats non porta ETag e non fornisce snapshot atomico.

`Project.lock()`/`unlock()` sono open-required, modificano ogni `Node.locked` e `Drawing.locked`, emettono notifiche per item cambiato e chiamano `dump()`. `Project.locked` e vero solo se ogni node e drawing e locked; per un progetto vuoto ritorna false. Un lock parziale ritorna anch'esso false, percio il booleano non descrive l'inventario di ogni lock e non identifica chi li ha impostati. `unlock()` rimuove tutti i lock manuali: non e un rilascio di lease posseduta dall'MCP. Le route lock/unlock non hanno If-Match, owner token o operazione condizionale; un errore dopo la mutazione puo produrre effetto parziale e il client deve riconciliare senza retry cieco.

`ProjectUpdate` eredita i campi della base progetto: nome, auto_close/auto_open/auto_start, impostazioni della scena/griglia, supplier e variables; non include created_by nel modello update. `Project.update()` notifica `project.updated` con `self.asdict()` e salva topology; quando variables e non vuoto, inoltra inoltre i valori ai compute gia inizializzati. Una failure compute puo quindi avvenire dopo che il cambiamento e stato notificato e salvato sul controller. Poiche `asdict()` contiene variables, il broadcast puo esporre i valori ai client che ricevono le notifiche.

### Confronto con le superfici MCP presenti

`IGns3Client` e `GNS3Client` hanno gia `get_project_locked(project_id)`, usato dai preflight mutativi, dal manifest, dall'export, dalle snapshot e dal planner. Non sono presenti metodi typed per GET/PUT metadata o GET stats, ne tool standalone lock/unlock. `project(action="list")` restituisce il modello MCP `ProjectInfo`, che omette variables e lock ma, prima di C4b, conteneva path e filename. Anche `projects://{project_id}` e la variante dettagliata di `projects://` inoltravano raw i record e potevano esporre path e valori variables. C4b interviene su questi output ordinari; i preview espliciti di create/delete possono continuare a mostrare il path esatto per la revisione del target.

La sequenza C4 fissata nel backlog ha completato la redazione delle risorse e dei normali output ProjectInfo (C4b), le statistiche native (C4c) e GET/PUT metadata typed (C4d). C4d richiede If-Match e blocca update quando le variables possono essere ribroadcastate; la rinomina è protetta da validazione comune, controllo bounded di nome/file e read-back del `.gns3`. L'attività corrente è C4e: lock/unlock preview-confirm con inventory/recheck/read-back; il lock owner è scartato per contratto privo di owner/lease (C4e1). C4f deve valutare separatamente la sicurezza variables e il broadcast non redatto. Nessun controller live è stato interrogato.

## C4b - Redazione dei dettagli progetto (2026-11-29)

### Risorse MCP

`projects://` usa un inventario limitato a 8 MiB e 5.000 record. Il percorso tabellare continua a emettere solo status, nome e URI. La variante dettagliata e `projects://{project_id}` restituiscono un'allowlist tipizzata (UUID, nome/status bounded, opzioni auto e impostazioni scena/griglia bounded) e non inoltrano il dizionario GNS3. Sono esclusi `path`, `filename`, `created_by`, la logo del supplier, i nomi/metadata delle variables e i valori di `variables[].value`. Il riepilogo variables espone solo count e numero di valori non null, con stato `unknown`/`incomplete` se la forma non e interamente osservabile; `values_redacted` e sempre esplicito. La lista rifiuta inventory oltre cap o record malformati invece di saltarli.

### Tool progetto e preview intenzionali

`ProjectInfo` non include piu `path` o `filename`, percio list JSON e risposte di open/create non li serializzano. Errori delle risorse di dettaglio riportano la categoria dell'eccezione e non il testo grezzo. Il preview `project(action="create")` puo riportare il percorso di destinazione fornito perche e parte del target da confermare; i preview espliciti di delete riportano il path server per consentire all'operatore di rivedere il target on-disk prima della conferma. Questi preview mutativi sono distinti dai dettagli/inventari ordinari e non rendono il path disponibile tramite le risorse di sola lettura.

Verifica statica C4b: `python -m compileall -q gns3_mcp/server`, audit AST delle registrazioni e usi `ProjectInfo`, `git diff --check` e ricerca mirata dei campi path/variables sulle superfici coinvolte. Nessun test automatico, import runtime o controller live.

## C4c - Statistiche native di progetto (2026-11-29)

### Contratto GNS3 v3.1.0a7

La route ufficiale [`GET /v3/projects/{project_id}/stats`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py) richiede `Project.Audit` e restituisce lo schema [`ProjectStats`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/projects.py): esattamente `nodes`, `links`, `drawings`, `snapshots` e `markers`, tutti interi. L'implementazione [`Project.stats()`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py) conta gli oggetti in memoria (`len` di nodes/links/drawings/snapshots e somma dei marker sui link). La chiusura chiama `reset()` che svuota questi oggetti: il controller puo quindi restituire cinque zeri per un progetto chiuso, che non descrivono la topologia persistita.

### Client e tool MCP

`ProjectStats` usa cinque interi strict, non negativi, capped a 2.147.483.647 e `extra="forbid"`. `GNS3Client.get_project_stats()` richiede UUID canonico, usa la route fissa e legge JSON in streaming con limite di 4 KiB. Il tool separato read-only `project_stats(project_id)` prima legge l'inventario bounded (8 MiB, 5.000 record), richiede lo stato `opened`, chiama stats e rilegge lo stato. Se il progetto e closed, scompare o lo stato non e osservabile, il tool restituisce `unavailable` senza conteggi. Errori di inventario/schema/API riportano solo la categoria dell'errore.

La doppia osservazione riduce il rischio di presentare gli zeri restituiti dopo una chiusura concorrente, ma non e atomica: GNS3 non espone un ETag/If-Match per stats e un client puo cambiare il progetto fra le letture. `available` significa quindi solo che il progetto e stato osservato aperto prima e dopo la GET stats, non che i conteggi siano una fotografia transazionale.

README, instructions, descrizione tool read-only e `TOOL_REGISTRY` documentano la funzione. Verifica statica C4c: `python -m compileall -q gns3_mcp/server`, parse AST, controllo dei cinque campi ProjectStats e presenza client/tool/registry, `git diff --check`. Nessun test automatico, import runtime o controller live.

## C4d - Metadata progetto, conferma condizionale e rinomina file (2026-11-29)

### Contratto upstream e side effect

Nel tag GNS3 v3.1.0a7 `ProjectUpdate` eredita `name: Optional[str]` senza limiti di basename, lunghezza o caratteri dal `ProjectBase`. Il setter `Project.name` imposta `_filename = name + ".gns3"` e, quando cambia il filename, costruisce i path con `os.path.join` e chiama `shutil.move` per rinominare il file topology. Se lo spostamento fallisce, il server ripristina `_filename` ma lascia aggiornato `_name`; il PUT puo quindi produrre uno stato parziale. La route `PUT /v3/projects/{id}` serializza la mutazione per progetto e supporta If-Match, ma non rende atomica la rinomina rispetto a file creati da altre route/client. La GET file `GET /v3/projects/{id}/files/{file_path}` permette un controllo puntuale di presenza nel progetto senza scaricare il contenuto.

Fonti upstream: [`Project.name` e `Project.update()`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py), [`ProjectBase`, `ProjectUpdate` e `Project.filename`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/projects.py), [`PUT project` e `GET project file`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py).

### Superficie MCP

`is_safe_project_name()` applica un'unica policy a create, duplicate, metadata update e import archive: 1-128 caratteri alfanumerici/Unicode oppure spazio, punto, underscore e trattino interni; primo/ultimo carattere alfanumerico; niente slash/backslash, controlli, punteggiatura finale o nomi device Windows riservati. La validazione del tool create avviene prima di leggere il controller; `ProjectMetadataChanges` e il preflight duplicate/import difendono anch'essi i relativi confini prima della mutazione.

`project_metadata(action="get")` restituisce una allowlist typed per UUID canonico e bounded GET (2 MiB), ETag privato e riepilogo variables senza valori. Filename/path restano esclusi; viene esposta solo l'osservazione booleana `project_filename_matches_name`. L'update ammette nome, flag auto e impostazioni scena/griglia, vieta null, extra e modifiche supplier/variables/path, richiede preview HMAC process-local, conferma hash esatta e If-Match obbligatorio dal GET della stessa invocazione di conferma.

Il rename preflight richiede filename corrente coerente, un inventario progetti limitato a 8 MiB/5.000 record con UUID/nome tutti validi, il progetto target presente con nome atteso, nessun altro nome uguale case-insensitive, file topology corrente presente e file candidato assente. Il controllo file usa la route GET con response aperta in streaming e chiusa agli header, senza leggere o restituire i byte. La preview indica l'effetto `Project.name` sul file. Dopo il PUT il tool rilegge metadata e verifica sia la coerenza filename/nome sia la presenza del nuovo `.gns3`; un esito non verificato non viene dichiarato successo.

La guard C4d1 resta obbligatoria: `Project.update()` emette `project.updated` con l'intero `self.asdict()`, che contiene variables. Ogni update metadata viene quindi bloccato se il controller riporta valori variabile o se lo stato non e osservabile, anche se il chiamante non ha richiesto il campo name. L'ETag non protegge l'inventario di altri progetti ne la route file: un client esterno puo creare collisioni tra preflight e PUT; GNS3 non offre una prenotazione atomica, rollback o verifica transazionale del filesystem. Filename/path non vengono esposti nei risultati.

Verifica statica C4d: `python -m compileall -q gns3_mcp/server`, `git diff --check`, audit AST di campi allowlist/client/tool/registry e ricerca dei call-site di create/duplicate/import/update. Nessun test automatico/import runtime o controller GNS3 live.

## C4e - Lock/unlock controllato del progetto (2026-11-29)

### Contratto upstream v3.1.0a7

Le route [`GET /v3/projects/{project_id}/locked`, `POST .../lock` e `POST .../unlock`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py) richiedono rispettivamente `Project.Audit` e `Project.Modify`; lock/unlock rispondono 204. Il controller [`Project.lock()`, `Project.unlock()` e `Project.locked`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py) agisce su tutti i disegni e nodi, emette un evento per ogni elemento modificato e salva la topologia. `Project.locked` richiede progetto aperto, vale false se non ci sono elementi, e altrimenti true soltanto se ogni nodo e disegno e locked. Di conseguenza false non distingue un progetto tutto unlocked da lock parziali.

I campi individuali sono disponibili nelle risposte controller dei nodi e dei disegni; entrambi i modelli mantengono `locked` come booleano. Il contratto API non fornisce un owner, una lease, una versione di lock o `If-Match` sulle route di lock. Questi endpoint sono operazioni bulk non condizionali: la verifica MCP riduce le gare, ma non puo renderle atomiche contro altri client. Fonti: [`Node.locked`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/node.py), [`Drawing.locked`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/drawing.py).

### Implementazione MCP

`GNS3Client.lock_project()` e `unlock_project()` usano le route fisse, UUID canonico e guard di `GNS3_MCP_MUTATION_POLICY`; le firme sono nella `IGns3Client`. Il tool `project_lock(action="get"|"lock"|"unlock", project_id=...)` richiede un progetto osservato `opened` prima e dopo la lettura. Usa GET dell'aggregato e liste node/drawing con limite di 8 MiB per response e 5.000 record combinati; rifiuta forme inattese, UUID invalidi/duplicati e lock state non booleani. Verifica anche che l'aggregato corrisponda ai lock item; eventuali divergenze bloccano invece di essere reinterpretate.

`get` restituisce solo conteggi e stato aggregate (locked, unlocked, partially_locked o empty), senza esporre UUID dei membri. `lock`/`unlock` restituiscono prima un piano HMAC process-local che lega server, progetto, azione, UUID ordinati e stato di ogni node/drawing. La conferma richiede `confirm=True` e l'hash esatto; il tool rilegge il progetto e tutti i lock item immediatamente prima della POST e restituisce un nuovo piano se rileva drift. Le mutazioni del tool vengono serializzate per project_id all'interno del processo MCP. Nessun item (progetto vuoto) o tutti gli item gia nel target produce un no-op senza POST.

Dopo la POST il tool rilegge bounded stato progetto, aggregato e inventari. L'esito `success` richiede la stessa membership dei node/drawing e lo stato richiesto su tutti gli item; se la POST fallisce ma il read-back mostra l'effetto viene dichiarato separatamente. Topologia cambiata, risposta persa o read-back incompleto non sono successi impliciti e non inducono retry automatici. Se la chiamata viene cancellata dopo che la POST potrebbe essere partita, MCP tenta una sola riconciliazione bounded in background e poi propaga la cancellazione; un secondo cancel non cancella la lettura gi? avviata. La serializzazione locale non coordina altri tool che mutano topologia, la GUI o altri client GNS3; resta una finestra TOCTOU tra ultimo preflight e POST. Il tool non attribuisce l'owner del lock, che upstream non espone.

Tool registry/discovery, README e instructions descrivono tutte le azioni, privilegi, limiti, semantica empty/partial e conferma. Verifica statica C4e: `python -m compileall -q gns3_mcp/server`, parsing AST dei moduli coinvolti, controllo statico di metodo/interface/tool/registry e `git diff --check`. Nessun test automatico, import runtime o controller GNS3 live.

## C4f - Aggiornamento project variables non sicuro nella baseline (scartato)

Nel tag v3.1.0a7 non e stato trovato un endpoint controller dedicato che aggiorni solo le variables o che consenta di sopprimere/redigere la notifica. La route `PUT /v3/projects/{id}` passa per `Project.update()`: confronta `self.asdict()`, chiama `emit_controller_notification("project.updated", self.asdict())` prima del dump e il metodo `asdict()` contiene `variables`. Anche una modifica a un altro campo puo quindi diffondere i valori già configurati. Il controller emette inoltre `project.opened` con `self.asdict()` dopo aver caricato la topologia.

La route `POST /v3/projects/{id}/files/{file_path}` scrive byte sul filesystem del progetto, ma non aggiorna l'istanza `Project` in memoria. `Project.open()` carica il file e successivamente fa `dump()` della topologia; inoltre emette `project.opened` con il dict completo. Modificare direttamente `.gns3` non offre quindi una via sicura: crea divergenza fra file e memoria, rischia di essere sovrascritto e non elimina l'esposizione alla riapertura. Non esporre un update variables nella baseline v3.1.0a7; mantenere il guard C4d1 quando valori sono configurati o lo stato e unknown. Riaprire solo se upstream introduce update selettivo con evento redatto/opt-out.

Fonti upstream: [`Project.update()`, `Project.open()` e `Project.asdict()`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py), [`PUT project` e scrittura project-file](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py). La decisione e limitata alla versione auditata; nessun controller live.

## C4g - Redazione project variables nelle notifiche MCP

`NotificationManager` prima bufferizzava e restituiva invariato ogni evento JSON del controller, inclusi `project.updated`, `project.opened` e `project.created` contenenti `Project.asdict().variables`. C4g applica ricorsivamente una redazione prima del buffer: ogni chiave `variables`, in qualsiasi evento, viene sostituita da `status`, `count`, `configured_value_count` e `values_redacted`; non conserva nomi o valori. Liste malformate producono summary `unknown` senza il payload originale. `notification(read)`, `find_event()` e i consumer del buffer vedono solo il dato già redatto. I log delle righe JSON malformate non riportano il contenuto grezzo.

Questo riduce l'esposizione dalla superficie MCP ma non cambia i broadcast inviati dal controller GNS3 a GUI o altri client: non rende sicure le mutazioni upstream che emettono il dict completo, e C4f resta scartata. Verifica statica C4g: `python -m compileall -q gns3_mcp/server`, parse AST del NotificationManager/tool, audit dei call-site buffer/read/find_event e `git diff --check`; nessun test automatico, import runtime o controller GNS3 live.

## D1a - Reset console per un nodo esatto

GNS3 v3.1.0a7 espone `POST /v3/projects/{project_id}/nodes/{node_id}/console/reset`, richiede `Node.Console` e risponde 204. `Node.reset_console()` inoltra la richiesta solo se la console controller e configurata come `telnet` o `ssh`; l'attesa sul compute e limitata a 240 secondi. La route non espone un campo di stato che consenta di rileggere se il reset sia effettivamente avvenuto.

Il client/interface typed espone `reset_node_console()` con mutation policy e timeout di lettura 250 secondi. `node(action="reset_console", node_name=...)` accetta un nome esatto nel progetto attualmente selezionato: il preview vincola progetto, nodo, console e ID della sessione MCP attiva con HMAC process-local; conferma e recheck precedono un unico POST. Inventari progetto/nodi sono capped a 8 MiB. Solo console telnet/SSH con porta valida sono eleggibili. Per risultato HTTP 204 viene chiusa la sessione MCP catturata tramite il suo session ID, non una sessione successiva associata allo stesso nome. Timeout, errore di trasporto o 5xx sono `uncertain`, non vengono ritentati e avviano la chiusura della sessione catturata. La rilettura successiva verifica la presenza del target, non prova lo stato del reset; se la pulizia della sessione fallisce il risultato e `partial`.

Verifica statica D1a: `python -m compileall -q gns3_mcp/server`, parsing AST dei moduli interface/client/main/node_tools, controllo AST di mutation guard, route e risposta 204, tool wiring, decorator di serializzazione, preview/hash/recheck/dispatch unico/esiti incerti e `git diff --check` passano. Nessun test automatico, import runtime, controller, compute o guest live.

## D1b - Duplicazione nativa di un nodo

### Contratto GNS3 v3.1.0a7

Il controller espone `POST /v3/projects/{project_id}/nodes/{node_id}/duplicate`, richiede `Node.Allocate`, accetta soltanto `{x, y, z}` e risponde con il nodo creato e HTTP 201. Il progetto deve essere aperto. Il controller deep-copia `node.asdict(topology_dump=True)`, rimuove gli identificatori univoci (UUID, nome, MAC e ID application/compute/Dynamips), imposta nuove coordinate e `locked=false`, genera un nome libero e crea prima il record del nodo nel progetto. Poi inoltra al compute selezionato una richiesta `/duplicate` che usa il nuovo UUID. La route non duplica i link.

Al tag verificato esiste la route compute `/duplicate` per QEMU, Dynamips, IOU, Docker, VPCS, Ethernet switch, Ethernet hub, Frame Relay switch e ATM switch. Non esiste per Cloud, NAT, VirtualBox o VMware. Il manager compute base richiede che il nodo sorgente sia `stopped` e copia il working directory conservando i symlink; il manager Dynamips gestisce separatamente i contenuti startup/private configuration del router. Se la directory sorgente non esiste, il manager base non copia file. Il controller prova a eliminare il record del clone per `ControllerNotFoundError`/`ControllerError`, ma questo cleanup non copre in modo garantito crash, cancellazioni o tutti i fallimenti compute. La duplicazione può quindi lasciare un record controller parziale oppure effetti sul compute non attestabili con certezza. La matrice è specifica di GNS3 v3.1.0a7 e va rivalutata su altre versioni.

Fonti primarie: [route controller nodes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/nodes.py), [schema `NodeDuplicate`](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/nodes.py), [controller project duplication](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/project.py), [compute base manager](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/compute/base_manager.py), [Dynamips manager](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/compute/dynamips/__init__.py). Le route compute per ciascun tipo sono elencate nella matrice upstream D1 del `backlog.md`.

### Implementazione MCP

`IGns3Client.duplicate_node()` e `GNS3Client.duplicate_node()` sono typed e usano la route fissa; la mutazione passa dalla guard `GNS3_MCP_MUTATION_POLICY`. La risposta deve avere HTTP 201, encoding identity, corpo JSON object massimo 2 MiB e UUID nodo valido per essere verificata; il client usa timeout 300 secondi (connect 10) e non ritenta.

`node(action="duplicate")` richiede il nome esatto del nodo nel progetto selezionato. Il preflight osserva inventario progetto e nodi bounded, lock progetto/nodo, stato sorgente, compute connesso e `missing_image`; procede solo quando `missing_image` è esplicitamente `false`, bloccando sia immagine mancante sia stato sconosciuto. L'azione blocca ogni tipo fuori allowlist, inclusi Cloud/NAT/VirtualBox/VMware, stato sorgente diverso da `stopped`, progetto chiuso/locked, nodo locked/lock unknown e compute non connesso/unknown. Le coordinate predefinite sono x+100, y invariata, z+1; coordinate esplicite devono essere interi. La preview HMAC process-local mostra il tipo, stato, posizione, nome/ID, compute e nomi di un campione limitato delle chiavi `properties`, ma non i valori. Descrive nome assegnato da GNS3, UUID/MAC/application/Dynamips rigenerati, clone sbloccato, assenza di link duplicati e possibile copia di file/configurazioni compute.

La conferma richiede il fingerprint SHA-256 del piano corrente; il piano lega server, progetto, record sorgente, compute, inventario completo dei nodi e coordinate. Una rilettura integrale deve corrispondere prima dell'unica POST. Dopo ogni esito, compresa cancellazione, errore e timeout, il tool effettua una sola rilettura bounded dell'inventario (deadline 20 secondi): se GNS3 ha restituito un UUID e il record con quell'ID corrisponde per tipo, compute, stato `stopped`, coordinate e lock state, l'esito è `completed`. UUID non restituito/non valido, read-back fallito o drift sono `partial_or_uncertain`. I nuovi nodi che coincidono per tipo/compute/coordinate sono esposti solo come candidati; non viene affermato che siano stati creati da questa richiesta. Un 4xx senza candidato visibile è `failed`; gli altri casi incerti richiedono ispezione manuale. Tutti i percorsi evitano retry automatici. Se il chiamante cancella il tool, viene completato un read-back bounded e protetto da ulteriore cancellazione, poi la cancellazione iniziale viene propagata.

### Limiti e verifica

Il recheck e la POST non sono atomici: la route nativa non accetta ETag/If-Match/idempotency key e resta una finestra TOCTOU con altri client. Il read-back prova che il record risponde all'UUID restituito e corrisponde ai campi controllati, non certifica la completezza dei file compute, il contenuto delle configurazioni, l'assenza di collisioni guest o la causalità di candidati apparsi dopo una risposta persa. L'API non espone una verifica generale del working directory o di tutti i file duplicati. Il tool non duplica link e non restituisce valori properties.

Verifica statica D1b: `python -m compileall -q gns3_mcp/server`, parsing AST dei moduli interface/client/main/node_tools, audit di guard, route/201, limite risposta e timeout, wiring tool, allowlist/preflight, fingerprint/recheck, singolo dispatch e read-back, oltre a `git diff --check`. Nessun test automatico, import runtime, controller, compute o guest live.

## D1c - Isolamento e ripristino selettivo della connettività

GNS3 v3.1.0a7 implementa `POST /nodes/{node_id}/isolate` sospendendo in sequenza tutti i link incidenti e `POST /nodes/{node_id}/unisolate` riattivandoli tutti. Il controller non conserva lo stato precedente per-link e le operazioni native non sono transazionali; il percorso MCP evita entrambe le route e usa invece `PUT /links/{link_id}` con `If-Match` per ciascun link. Riferimenti primari: [route controller nodes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/nodes.py), [schema link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [route link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py) e [stato suspend del link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py).

`node(action="isolate", project_id=..., node_id=...)` richiede UUID canonici espliciti, identità controller riconosciuta, progetto aperto/unlocked, inventari completi e al massimo 64 link incidenti. Il piano comprende nodo, stato progetto, endpoint e stato suspend di ogni link, strong ETag obbligatorio per i soli link mutati; il parser valida il dettaglio safe, ma il fingerprint conserva solo i campi operativi necessari; il fingerprint HMAC process-local richiede una conferma esatta. Sono selezionati soltanto i link inizialmente attivi; quelli già sospesi restano intatti. Prima di ciascun PUT il tool rilegge progetto/lock e link, applica `If-Match` a un solo ramo e riconcilia con un read-back bounded anche dopo timeout, errore o cancellazione; il read-back post-cancel è shielded prima di propagare la cancellazione. Gli update sono sequenziali; il primo esito stale, failed, partial o uncertain ferma la sequenza senza rollback o retry.

La preview restituisce `isolation_id`, un handle HMAC opaque process-local vincolato al piano. Un registro in memoria con TTL fisso di 24 ore e cap di 256 handle conserva solo i link per cui il PUT è stato acknowledged, l'identità del link/endpoint è rimasta uguale e il read-back osserva `suspend=true`. Handle scaduti o persi dopo riavvio non consentono il restore. `node(action="restore_connectivity", project_id=..., node_id=..., isolation_id=...)` rilegge l'inventario, richiede che i target registrati siano ancora incidenti con gli stessi endpoint, rileva i link già attivi e propone PUT condizionali `suspend=false` soltanto per quelli pendenti. La conferma usa un nuovo fingerprint e rilegge prima dell'esecuzione. Link rimossi o con endpoint diversi bloccano l'intero piano; un handle concorrente in uso viene rifiutato. Lo stato attivo osservato dopo dispatch restore riconcilia la voce anche quando manca l'ack, senza attribuire causalità. Il registro resta single-process e non è durevole.

Per la lettura servono `Project.Audit`, `Node.Audit` e `Link.Audit`; gli update richiedono `Link.Modify` e `GNS3_MCP_MUTATION_POLICY=allow`.
Ogni richiesta HTTP ha timeout 12 s e la sequenza di dispatch ha deadline 180 s; il read-back bounded di un PUT gia possibile viene comunque completato fino al proprio timeout prima della risposta; i read snapshot e inventory sono bounded a 8 MiB e il risultato MCP a 128 KiB. Nessuna funzione espone il `unisolate` nativo. Dopo un outcome ambiguo l'operatore deve ispezionare i link; un handle valido può ripristinare soltanto gli ID causalmente registrati. Il recheck progetto/endpoint e il successivo PUT non sono una transazione con le mutazioni di altri client, ma l'ETag previene update concorrenti sul singolo link.

Verifica statica D1c: `python -m compileall -q gns3_mcp/server`, parsing AST/wiring per `node` e registry, uso di mutation guard e PUT condizionale `If-Match`, cap/TTL del handle, stop nativo `unisolate` assente, read-back protetto da cancellazione e whitespace, oltre a `git diff --check`. Nessun test automatico, import runtime, controller, compute o guest live.

## D3b - Dettaglio link e filtri disponibili

### Contratto GNS3 v3.1.0a7

Il controller espone `GET /v3/projects/{project_id}/links/{link_id}` con privilegio `Link.Audit`; restituisce il link ed un ETag. `GET .../{link_id}/available_filters` usa lo stesso privilegio e restituisce capability e parametri dei filtri effettivamente applicabili al link. Il dettaglio GNS3 comprende campi operativi, link-style, endpoint, filtri e metadata di cattura, incluso `capture_file_path` con il percorso locale del controller/compute. Il payload filtri ha `type`, `name`, `description` e parametri `{name,type,minimum,maximum,unit}`. Fonti primarie: [route controller links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [schema labels.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/labels.py). Nessuna chiamata a controller live.

### Implementazione MCP

`GNS3Client.get_link_with_etag()` canonicalizza e quota i due UUID, limita il body a 512 KiB e conserva l'ETag; `get_link_available_filters()` usa il medesimo target esatto e un body massimo di 256 KiB. `link(action="detail"|"filters")` richiede entrambi gli UUID canonici, usa un deadline di 20 secondi e valida lo shape con modelli strict/extra-forbid. Il dettaglio ammette solo i campi noti della schema v3.1.0a7, corrispondenza del link/progetto e al massimo due endpoint; filtri e stringhe sono limitati e i tipi filtro sono allowlistati. La risposta ha massimo 768 KiB e restituisce solo `etag_available`, non il token opaco, per consentire al successivo flusso D3c di gestirlo internamente.

`capture_file_path` e i corpi `markers` non vengono restituiti. L'audit del wiring ha trovato lo stesso path nelle superfici pregresse `link(action="list")` e risorsa `links://`; il campo e stato rimosso dal modello MCP `LinkInfo` e i rispettivi risultati typed ora lo omettono anch'essi. Il filename di cattura è esposto solo se è un basename ASCII `.pcap` bounded; stringhe che possono contenere un path sono redatte da D4b. `capture_compute_id` resta disponibile. Errori HTTP 403/404, timeout, schema sconosciuto e limiti superati hanno risultati categorizzati senza body upstream.

Verifica statica D3b: `python -m compileall -q gns3_mcp/server`, audit AST e wiring `IGns3Client`/`GNS3Client`/tool/registry, riferimenti di `capture_file_path`, schema/allowlist/limiti e `git diff --check`. Nessun test automatico, import runtime o controller live. Il modello rispecchia il contratto GNS3 v3.1.0a7: versioni future che aggiungono campi o nuovi tipi di filtro richiedono aggiornare audit e allowlist prima dell'esposizione MCP.

## D3c - Update condizionale di un singolo link

### Contratto e decisioni upstream

In GNS3 v3.1.0a7 `PUT /v3/projects/{project_id}/links/{link_id}` accetta `LinkUpdate` e restituisce il link aggiornato con ETag. `If-Match` viene verificato se fornito ma non e obbligatorio nel controller; il client MCP lo richiede sempre e rifiuta un ETag assente, weak o wildcard. Il tool ammette un solo ramo mutativo tra `suspend`, `filters`, `link_style` e `show_filters_icon`. Esclude `nodes` (etichette endpoint), `markers` e qualsiasi forwarding generico. Un 412 marca il piano stale; non si ripete la PUT.

L'update `link_style` del controller sostituisce lo stile, non applica un patch field-level. L'input MCP e quindi un patch strict limitato ai campi noti, ma prima della PUT il server unisce i campi forniti allo stile osservato e mostra il risultato completo. I filtri sono anch'essi una sostituzione completa: le capability per-link di `available_filters` determinano quali tipi e parametri sono ammessi; i conteggi minimi seguono `packet_filter_validation.py` v3.1.0a7. Il preflight limita valori e body, applica limiti dinamici disponibili, normalizzazione inattivi e dipendenze tra filtri (`reorder` richiede `delay`; `gemodel` e `packet_loss` sono mutuamente esclusivi; `window_drop.period >= outage`). Il server GNS3 rimane autorita finale per semantica/datapath e sintassi BPF.

La normalizzazione upstream rimuove alcuni filtri disattivati (per esempio valori iniziali zero); l'anteprima riporta il risultato effettivo. `window_drop` e speciale: la sua pianificazione e relativa al momento dell'applicazione, quindi rispedire la stessa configurazione riavvia la singola finestra di outage. Questo caso non e trattato come no-op; la GET successiva puo verificare la configurazione, non il timer runtime.

Fonti primarie: [route links.py v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema links.py v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [implementazione controller link.py v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py) e [validazione filtri v3.1.0a7](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/utils/packet_filter_validation.py). Nessuna chiamata a controller live.

### Implementazione MCP e garanzie

`IGns3Client.update_link_with_etag()` e `GNS3Client.update_link_with_etag()` inviano un PUT bounded da massimo 64 KiB con header `If-Match` obbligatorio, UUID canonici, un singolo ramo allowlistato, policy guard e status 200 esatto. La risposta e limitata a 512 KiB. Il tool `link(action="update")` richiede UUID progetto/link espliciti, stato progetto `open` e non locked, dettaglio strict con due endpoint, capability per-link quando aggiorna i filtri, e un ETag strong. La preview HMAC process-local copre origine controller, progetto, link, ETag, branch, valori richiesti/effettivi e capability; l'ETag raw resta interno. Alla conferma il tool rilegge progetto/lock/link/capability e confronta il fingerprint prima di una sola PUT condizionale.

Dopo ogni dispatch, anche su timeout, eccezione HTTP o risposta malformata, segue un read-back bounded; dopo cancellazione il read-back viene schermato e poi la cancellazione viene propagata. Se lo stato del ramo coincide con l'effetto richiesto e il read-back e valido, l'esito e `completed`; un 412 e `stale_plan`; un errore 4xx con ramo invariato e `failed`; ogni divergenza o read-back non disponibile e `partial_or_uncertain`. Non si eseguono retry o rollback automatici. La condizionalita protegge il record link nella finestra fra GET ed update; il check project status/lock e separato e non e atomico. `capture_file_path`, corpi markers ed ETag non compaiono nei risultati.

Verifica statica D3c: compilazione `compileall`, controllo AST/wiring client/interface/tool/registry, audit di allowlist/branch singolo/If-Match/limiti/recheck/read-back/cancellazione, controllo documentazione e `git diff --check`. Nessun test automatico, import runtime, controller, compute o guest live. Il compilatore Python non verifica il comportamento runtime FastMCP; i filtri BPF e la compatibilita del datapath restano da verificare sul controller/compute effettivo.

## D3d - Reset controllato di un link

In GNS3 v3.1.0a7 `POST /v3/projects/{project_id}/links/{link_id}/reset` richiede `Link.Modify`, ha risposta predefinita HTTP 200 e restituisce lo schema `Link`. La route non dichiara un parametro `If-Match` e non effettua un confronto ETag; il reset nativo agisce sul backend del link ed e non atomico. Il contratto di reset e documentato nelle [route controller links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py) e [implementazione controller link.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py). La sequenza puo interrompere temporaneamente il collegamento; un errore durante la ricreazione puo produrre un esito parziale.

`IGns3Client.reset_link()` e `GNS3Client.reset_link()` accettano solo UUID canonici, inviano un solo POST al path fisso con guard di mutation policy, richiedono status 200 e leggono la risposta JSON con cap di 512 KiB e timeout HTTP di 60 secondi. Il tool `link(action="reset")` richiede `project_id` e `link_id` espliciti, snapshot typed strict dei due endpoint, progetto open/unlocked e ETag strong. Il fingerprint HMAC process-local include controller, progetto, link completo allowlisted, ETag e semantica del reset, mentre l'output espone solo la presenza dell'ETag. Alla conferma il tool rifà snapshot e confronto immediatamente prima del dispatch, controlla la mutation policy e invia una sola richiesta; non trasmette `If-Match`, che l'endpoint non supporta.

Dopo ogni possibile POST il tool attende un read-back bounded e shielded, anche se la richiesta è fallita, ha superato il timeout o è stata cancellata; in caso di cancellazione propaga poi `CancelledError`. Lo stato `acknowledged` richiede HTTP 200/risposta typed con identità ed endpoint esatti e GET successiva che ritrova lo stesso link; `failed` richiede un errore 4xx e snapshot completo invariato; ogni altro caso e `uncertain`. Non esistono retry o rollback automatici. Il GET/ETag finale riduce la finestra di gara ma non e una precondizione atomica: una mutazione concorrente dopo il recheck resta possibile. Servono `Project.Audit`, `Link.Audit`, `Link.Modify` e `GNS3_MCP_MUTATION_POLICY=allow`.

Verifica statica D3d: `python -m compileall -q gns3_mcp/server`, AST/wiring tra interface/client/tool/main/registry, controlli su route unica, status/body cap, UUID, strong ETag, mutation guard, preview/conferma, recheck, read-back shielded e classificazione outcome; `git diff --check`. Nessun test automatico, import runtime, controller, compute o guest live.

## D4a - Audit upstream della cattura pacchetti

Audit read-only del tag GNS3 v3.1.0a7. `POST /v3/projects/{project_id}/links/{link_id}/capture/start` richiede `Link.Capture`, risponde 201 e restituisce `Link`; `.../capture/stop` richiede lo stesso privilege e risponde 204. `LinkCapture` prevede `data_link_type: str = "DLT_EN10MB"`, `capture_file_name: Optional[str]` e `wireshark: bool`, senza enum DLT o constraints sul nome. `UDPLink` seleziona un endpoint avviato e inoltra nome/DLT al compute; l'endpoint QEMU crea il path con `os.path.join(capture_working_directory, capture_file_name)`. Perciò il MCP accetta solo un basename ASCII `.pcap` ristretto e non accetta path caller-supplied; l'API non permette di verificare se il basename remoto esista già, perciò l'operatore deve fornire un nome nuovo e la sua unicità resta non verificata.

`GET .../capture/file` usa `application/vnd.tcpdump.pcap`, richiede `Link.Capture`, controlla l'esistenza del file lato controller e consente il download anche durante la cattura, quando i byte possono essere parziali. `GET .../capture/stream` richiede cattura attiva e capture-node, inoltra lo stream compute con `timeout=None` e non impone cap byte/tempo. D4c usa la route file solo dopo aver osservato `capturing=false`; D4e resta responsabile dello stream live.

`POST .../capture/wireshark/restart` richiede `Link.Capture` e bearer JWT, risponde 200 con il solo status, mentre il controller invia separatamente una notifica contenente `ws_url`. Prima di D4d il NotificationManager non redigeva tale URL; D4d aggiunge la redazione ricorsiva prima che gli eventi siano bufferizzati. La vista effettiva è un WebSocket separato non gestito da una tool MCP. Lo stop chiude anche Web Wireshark. Start non chiede al viewer di partire, così il lifecycle MCP corrente evita una seconda fase di side effect viewer; se il controller perde la risposta dopo l'avvio sul compute, il read-back può non provare la cattura e resta possibile un file remoto residuo.

Fonti primarie: [route controller links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema LinkCapture](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [implementazione controller Link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py), [UDPLink](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/udp_link.py), [QEMU compute routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/compute/qemu_nodes.py). Nessuna chiamata a controller live.

## D4b - Lifecycle MCP di start/stop

`IGns3Client` e `GNS3Client` aggiungono `start_link_capture` e `stop_link_capture`. Start invia un solo POST con `DLT_EN10MB`, `wireshark=false`, filename con pattern ASCII ristretto, body di risposta capped a 512 KiB e status 201 esatto; stop invia un POST senza body e richiede status 204 esatto. Entrambi canonicalizzano UUID e passano la mutation guard.

La nuova tool `link_capture(action="start"|"stop")` richiede project/link UUID espliciti. Il dettaglio stato esistente `link(action="detail")` non viene duplicato. Preview HMAC lega controller, progetto, link typed, ETag, azione, nome e opzioni; la mutation è bloccata se il progetto non è open/unlocked, manca l'ETag forte, start è già attivo, stop non è attivo o il filename è invalido. Alla conferma si ripetono le letture bounded e si invia al massimo una richiesta. Le route non supportano `If-Match`, quindi permane una gara TOCTOU dopo il recheck.

Ogni possibile dispatch è seguito da GET bounded e shielded quando il chiamante cancella la request. `acknowledged` richiede la risposta upstream esatta e lo stato letto: start deve mostrare cattura attiva, stesso filename ed un compute ID; stop deve mostrare `capturing=false`. Un errore 4xx con stato identico è `failed`, altrimenti è `uncertain`; non ci sono retry o rollback. Un avvio parziale può lasciare un file sul compute anche se la cattura non risulta attiva. Il risultato riporta progetto/link/endpoint, filename sicuro e capture compute, mai path remoto, bytes PCAP, URL Web Wireshark o notifiche raw; `remote_filename_uniqueness_verified=false` resta esplicito.

`LinkInfo` e `LinkDetailSnapshot` ora redigono `capture_file_name` se non è un basename PCAP ASCII bounded, anche su link list/detail/risorsa; `capture_file_path` e marker body restano omessi. README, instructions, TOOL_REGISTRY, indice funzionalità e backlog sono aggiornati. Verifiche: compileall, AST/wiring/guard/route/status/cap/fingerprint/recheck/read-back/redaction assertions e `git diff --check`. Nessun test automatico, import runtime o controller/compute/guest live.
## D4c - Download PCAP locale bounded

`IGns3Client.download_link_capture_file` e `GNS3Client` richiedono UUID progetto/link canonici e trasferiscono `GET /v3/projects/{project_id}/links/{link_id}/capture/file` con response streaming a chunk di 64 KiB. Il client richiede status 200, `Content-Type: application/vnd.tcpdump.pcap`, `Content-Encoding` assente/identity, `Accept-Encoding: identity`; valida `Content-Length` come intero decimale, rifiuta valori oltre cap e confronta il totale ricevuto con la lunghezza dichiarata. Ogni chunk e controllato prima della scrittura, il write viene completato in thread e shielded contro cancellazione, e i byte effettivamente scritti alimentano conteggio e SHA-256. Lo stream vuoto e rifiutato. Timeout HTTP e deadline wall-clock sono bounded; errori/timeout/cancel chiudono la response e non effettuano retry.

`link_capture(action="download")` condivide la tool start/stop e richiede project/link UUID espliciti, `output_path`, preview e conferma con lo stesso `expected_plan_sha256`. E una scrittura locale e quindi `GNS3_MCP_MUTATION_POLICY=read_only` la blocca. `GNS3_PCAP_EXPORT_ALLOWED_DIRS` e disattivata per default; le directory devono esistere ed essere risolte, il target deve restare sotto una root allowlistata e avere basename ASCII `.pcap` sicuro (con nomi Windows riservati esclusi). File esistenti o symlink target non vengono sovrascritti. Il fingerprint HMAC include l'esatto path risolto, controller/progetto/link, dettaglio typed/ETag, cap e timeout; il path completo non entra in preview, errori o output.

Il progetto deve essere visibile e open, il link deve riportare `capturing=false` e il modello deve esporre un basename remoto PCAP ASCII safe. Il controller costruisce il path servito da `capture_file_name`, campo non vincolato nell upstream; se il nome e assente, path-like o redatto, il tool blocca il download invece di chiedere al controller di leggere un percorso arbitrario. La tool rilegge stato prima del dispatch e dopo lo stream; se la cattura o lo stato osservabile cambia, il file staged e eliminato. Il trasferimento usa le primitive locali condivise con D4e per staging temporaneo nella directory destinazione, `flush`/`fsync` e `os.link` no-overwrite; se il filesystem non supporta hard link, il trasferimento fallisce senza pubblicare. La risposta riporta solo nome destinazione, byte, SHA-256 e metadati sicuri del link; non restituisce path locali/remoti o pacchetti. Un eventuale fallimento di cleanup espone solo il basename del file temporaneo.

Cap e deadline: `GNS3_PCAP_EXPORT_MAX_BYTES` default 20 GiB, range 1 byte-100 GiB; `GNS3_PCAP_EXPORT_TIMEOUT` default 1.800 s, range 5-7.200; `GNS3_PCAP_EXPORT_ALLOWED_DIRS` richiede una o piu directory locali separate dal path separator del sistema. L API non espone un inventario PCAP remoto: il basename safe non prova che il file sia nuovo o non riusato. Il contenuto viene hashato ma non analizzato con un validatore della struttura PCAP. La route GNS3 non supporta lettura condizionale: il recheck riduce ma non elimina la gara con un altro client che avvii una cattura dopo il controllo; il server puo comunque avere servito dati mentre la cattura era attiva. La variante `/capture/stream` live rimane fuori da D4c.

Verifiche D4c: compileall, AST/wiring interface-client-tool-registry/config, controlli statici per status, media type/encoding/Content-Length, cap chunk, timeout/cancel, allowlist/path, preview HMAC, stato pre/post, staging/fsync/no-overwrite, output redatto e `git diff --check`. Nessun test automatico, import runtime, controller o compute live.

## D4d - Restart Web Wireshark status-only

`IGns3Client.restart_link_capture_viewer` e `GNS3Client` aggiungono il POST autenticato alla route di restart Wireshark. La richiesta usa UUID canonici, Bearer JWT, body di risposta bounded a 64 KiB e timeout; accetta soltanto HTTP 200 con JSON esattamente `{"status":"restarted"}`. La mutation guard resta attiva nel client e il tool applica `GNS3_MCP_MUTATION_POLICY=allow` prima del dispatch.

`link_capture(action="restart_viewer")` richiede project/link UUID espliciti, progetto open/unlocked, cattura attiva e strong ETag per il recheck, oltre a preview HMAC e conferma esatta. Rilegge progetto/link prima dell'unico POST. La route non accetta `If-Match`; persiste una finestra di gara dopo il controllo. Non viene inviato un retry e ogni errore dopo l'avvio della richiesta è `uncertain`, perché GNS3 non espone stato del browser/session WebSocket. Un ACK viene descritto solo come status accettato dal controller, senza affermare che una finestra sia stata aperta o collegata. Output, piano e messaggi di errore non includono URL né notifiche raw.

`NotificationManager` redige ricorsivamente le chiavi `ws_url`, `websocket_url` e `websocketurl`; redige inoltre valori `url`/`uri` con schema `ws` o `wss`. La trasformazione avviene all'ingestione prima del buffer condiviso, quindi `notification(read)` e `find_event` non possono restituire tali endpoint. Le notifiche controller verso altri client non vengono modificate.

Verifiche D4d: compileall, parse AST, controlli statici su route/headers/status-only/client/interface/registry, preflight e conferma HMAC, policy/recheck/dispatch singolo, redazione all'ingestione e docs, più `git diff --check`. Nessun test automatico/import runtime/controller o browser live.

## D4e - Stream PCAP live bounded e parziale

`IGns3Client.stream_link_capture` e `GNS3Client` aggiungono `GET /v3/projects/{project_id}/links/{link_id}/capture/stream` per UUID canonici. Il client invia Bearer, `Accept: application/vnd.tcpdump.pcap` e `Accept-Encoding: identity`; accetta solo status 200, media type PCAP esatto ed encoding assente/identity. Lo stream usa chunk da 64 KiB, hash SHA-256 dei byte scritti, cap massimo e deadline wall-clock tramite `asyncio.wait_for` compatibile con Python 3.10; il response è chiuso quando finisce il byte budget o la deadline cancella il reader. Un timeout o `httpx.TransportError` dopo dati ricevuti restituisce solo la parte già scritta con ragione safe, senza retry; cancellation del chiamante propaga dopo chiusura e il tool elimina lo staging.

`link_capture(action="stream")` condivide `GNS3_PCAP_EXPORT_ALLOWED_DIRS`, `GNS3_PCAP_EXPORT_MAX_BYTES` e `GNS3_PCAP_EXPORT_TIMEOUT` con il download, e richiede nuovo output path `.pcap`, project/link UUID, project open/unlocked, `capturing=true`, `capture_compute_id` osservato, preview HMAC e conferma. Il link non deve esporre un remote filename safe: la stream route usa `capture_node`, non il path PCAP memorizzato. La tool ripete il check prima del GET e legge link state dopo lo stream; se il read-back fallisce conserva comunque i byte locali e indica state `unavailable`, perché l'artefatto richiesto è intenzionalmente parziale. Una cattura fermata da un altro client può terminare la risposta: il MCP non invia stop e riporta lo stato post-stream quando osservato.

Solo byte > 0 vengono pubblicati. D4c e D4e usano primitive comuni per creare staging nella directory destinazione, scrivere/flush/fsync e pubblicare con `os.link` senza overwrite. Il file viene sempre riportato come `partial=true` e `completeness_verified=false`; `truncated` è true per byte cap, deadline, errore upstream, o EOF mentre la cattura è ancora attiva/ignota. EOF pulito non prova completezza e un file non viene descritto come PCAP strutturalmente validato. Output: basename locale, bytes, hash, termine safe, stato capture post-stream e flags partial/truncated; nessun full path, URL, raw response o packet bytes.

Verifiche D4e: compileall, parsing AST, asserzioni statiche su route/header/status/media/cap/deadline/cancel/hash, interface-client-tool-registry, policy/preview/recheck, stato before/after, staging/fsync/no-overwrite, metadata parziale e docs/config, più `git diff --check`. Nessun test automatico/import runtime/controller/compute live.

## Addendum 2026-11-29 - Audit marker e inventario read-only D5b1

Questo addendum descrive il codice sorgente corrente oltre al commit di baseline indicato all'inizio del documento. La versione del pacchetto resta 0.61.0; l'aggiunta D5b1 non viene presentata come release pacchettizzata.

### Contratto upstream verificato (GNS3 v3.1.0a7)

- `GET /v3/projects/{project_id}/links/{link_id}/markers` restituisce i marker del link e richiede `Link.Audit`.
- `GET /v3/projects/{project_id}/markers` aggrega i marker del progetto in chiavi `{link_id}/{marker_name}` e richiede `Project.Audit`.
- `GET /v3/projects/{project_id}/marker-definitions` restituisce le definizioni globali e i `link_ids` che ne hanno una copia ereditata; richiede `Project.Audit`.
- CRUD marker per-link richiede `Link.Modify`; le route marker non accettano `If-Match`. Le definizioni globali usano `Project.Modify`: create le propaga a tutti i link, update sincronizza le copie ereditate, pause/resume agiscono sulle copie e delete le rimuove. Sono superfici mutative distinte dal generic link update MCP.
- Il marker contiene BPF, tag, stato enabled, hints UI, capture node, direzione e data-link type. Un update BPF può rimuovere e ricreare il marker uBridge, perdendo la cattura precedente; il marker globale si chiama `global-{definition_name}` nei link.
- Le notifiche `marker.match` non arrivano dal normale stream progetto: GNS3 offre un WebSocket separato `/notifications/markers/ws` con `Project.Audit`.
- Il replay richiede che i marker del tag siano tutti in pausa. La route `range` non limita la timeline. La route `frames` filtra per timestamp e applica `limit` soltanto dopo `_merged_frames`, che legge e unisce le catture marker; i PCAP remoti vengono trasferiti integralmente al controller. Perciò il limite della risposta MCP non limiterebbe il carico upstream: il replay HTTP diretto è stato escluso dal backlog D5c per v3.1.0a7. D5e valuta separatamente una possibile analisi offline dei PCAP già esportati con limiti locali verificabili.

Fonti primarie: [route projects.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py), [route links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema links.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [controller link.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py) e [controller marker_replay.py](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/marker_replay.py).

### Implementazione D5b1 nel MCP

`IGns3Client` e `GNS3Client` aggiungono tre GET espliciti e limitati a byte: marker per link, marker aggregati di progetto e definizioni progetto. Il client canonicalizza UUID, usa `_get_json` in streaming con `Accept-Encoding: identity` e rigetta shape non oggetto. `link_markers(action="link"|"project"|"definitions", project_id=..., link_id=...)` è un tool read-only separato; il dettaglio link esistente continua a esporre solo `markers_present`.

`TrafficMarkerSnapshot`, `ProjectTrafficMarkerSnapshot` e `MarkerDefinitionSnapshot` sono modelli strict `extra="forbid"`. Il tool verifica nomi marker (incluso il prefisso upstream `global-`), UUID di link/nodo, corrispondenza tra chiave aggregata e payload, duplicati e limiti record. L'allowlist non include `capture_file_path`, URL, raw PCAP o campi futuri non analizzati. BPF è limitato a 4.096 caratteri; ogni JSON GNS3 e l'output MCP sono limitati a 2 MiB, il progetto a 5.000 marker aggregati, il singolo link a 128 marker e le definizioni a 256. Ogni GET ha timeout di 20 secondi e l'operazione un deadline totale di 25 secondi.

Tutti gli input richiedono `project_id` UUID canonico; `action="link"` richiede anche `link_id` canonico. L'azione link usa solo la route esatta protetta da `Link.Audit`; le azioni project/definitions usano `Project.Audit`. Non viene eseguita una lettura extra dell'inventario progetti. Le route marker non offrono ETag e un altro client può modificare l'inventario durante la lettura; il risultato dichiara `snapshot_atomic=false`. I permessi 403 vengono ridotti a categorie sicure; non si riportano messaggi grezzi del controller.

`README.md`, `gns3_mcp/server/instructions.md`, `TOOL_REGISTRY` e `backlog.md` documentano la nuova superficie. Verifiche D5b1: compilazione statica, parsing AST, controlli statici route/client/interface/tool/registry/modelli/limiti/redazione/docs e `git diff --check`; nessun test, import runtime o controller GNS3 live.

### Implementazione D5b2b - create marker per-link

`link_markers(action="create")` aggiunge un solo marker privato a un link esatto. Il modello `TrafficMarkerCreateRequest` e strict e bounded: nome ASCII 1-32, BPF ASCII stampabile 1-4096, UUID canonico esplicito del capture node, tag non negativo, colore esadecimale, highlight limitato a un giorno, direzione e DLT allowlist. I nomi con prefisso `global` sono riservati. Il tool non accetta un parametro enabled: in GNS3 v3.1.0a7 lo schema della richiesta include `enabled`, ma la route non lo inoltra a `link.start_marker`; il server quindi crea sempre enabled. `action="update"` permette di disattivarlo dopo la creazione.

Il preflight legge con limiti byte e deadline l'inventario progetti, lock, link con ETag, nodi/porte e marker del link. Verifica progetto aperto e sbloccato, identita link/progetto, appartenenza dei nodi allo stesso progetto, corrispondenza esatta delle due porte, collisione nome e capture node endpoint con tipo supportato upstream. Il campo GNS3 `NodePort.data_link_types` e una mappa etichetta-token, non una lista: il tool verifica che Ethernet pubblicizzi `DLT_EN10MB` e che il capture node esponga il DLT seriale selezionato. Il body POST e limitato a 16 KiB, la risposta POST a 512 KiB, output create a 64 KiB e le inventory marker/relative uscite a 2 MiB. Il snapshot HMAC process-local viene riletto integralmente prima della mutation. Conferma esatta e `GNS3_MCP_MUTATION_POLICY=allow` precedono una sola POST senza retry; dopo qualunque esito possibile viene letta la lista marker per riconciliare l'omonimo marker. Timeout/risposta ambigua non autorizzano un secondo invio.

La risposta espone solo la proiezione strict del marker, nessun path/PCAP. `acknowledged` prova l'ack HTTP e la corrispondenza di stato sul controller, non il completamento del PUT NIO sui compute o un packet match. Su link gia attivi il controller aggiorna sequenzialmente i due endpoint senza rollback: un errore intermedio puo lasciare uno stato parziale. La route marker non accetta `If-Match`; resta una gara esterna dopo la rilettura. Read e output restano bounded e il risultato dichiara `snapshot_atomic=false`.

Aggiornati `models.py`, `interfaces.py`, `gns3_client.py`, `tools/marker_tools.py`, `main.py`, registry, README, instructions e backlog. Verifiche statiche D5b2b: `python -m compileall -q gns3_mcp/server`, parsing AST e asserzioni statiche su schema strict/interface-client/tool-registry, shape mappa DLT, identity di progetto, mutation-policy, recheck, singola POST, read-back shielded, assenza del parametro enabled ignorato da upstream e documentazione; `git diff --check` passa. Nessun test automatico/import runtime/controller live.

Fonti D5b2b: [route marker per-link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema marker](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [schema nodi/porte](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/nodes.py) e [UDPLink](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/udp_link.py).

### Implementazione D5b2c - update marker per-link

`link_markers(action="update")` esegue un patch typed di un marker privato su un solo link. `TrafficMarkerUpdateRequest` ammette BPF, tag, enabled, direzione, colore e highlight; richiede almeno un campo, rifiuta campi extra, BPF vuoto/non stampabile e null esplicito sui campi che GNS3 non puo cancellare. Nel tool MCP i campi null sono trattati come omessi; `direction="both"` e il valore esplicito per azzerare il filtro. `GNS3Client` inoltra un null direzione esplicito se il modello typed viene usato direttamente; il route upstream distingue il null da un campo omesso tramite `model_fields_set` e lo normalizza a entrambe le direzioni. Tag/color/highlight non sono azzerabili nell'API v3.1.0a7. Nome, capture node e DLT sono create-only.

Il preflight limita e rilegge inventario progetti, lock, dettaglio link/endpoint con ETag e inventario marker; blocca progetto chiuso/locked, nome riservato globale, marker ereditato e capture node mancante/estraneo agli endpoint. Calcola la patch effettiva rispetto allo stato corrente e rimuove i valori gia uguali, in particolare BPF/tag/direction che l'upstream passerebbe comunque al rebuild. Il piano HMAC process-local include stato, ETag, marker prima, patch richiesta/effettiva e side-effect; conferma esatta, re-read e mutation policy precedono un solo PUT. Le route marker non supportano If-Match, quindi rimane una finestra di gara dopo il recheck.

Il body PUT e limitato a 16 KiB, la risposta JSON a 512 KiB, il preflight a 120 s con letture da 20 s, il dispatch a 62 s e l'output update a 64 KiB; la lista marker ha limite 2 MiB. Dopo il dispatch segue sempre read-back bounded e shielded anche in timeout/errore/cancellazione. Esito `acknowledged` conferma PUT e stato marker sul controller soltanto: `UDPLink.update_marker` aggiorna prima il record, invia il rebuild/toggle al compute in best-effort e ingoia gli errori compute. BPF/tag/direction effettivamente cambiati possono flushare e riaprire il PCAP di quel marker; i marker fratelli non vengono ricostruiti. `enabled` fa toggle senza chiudere la cattura; color/highlight restano dati controller/UI e non sono inviati a uBridge. Non si invia retry automatico e non si espone il path PCAP.

Aggiornati `models.py`, `interfaces.py`, `gns3_client.py`, `tools/marker_tools.py`, `main.py`, registry, README, instructions, analisi versione e backlog. Verifiche statiche: `python -m compileall -q gns3_mcp/server`, parsing AST e asserzioni di wiring/schema strict, limiti request/response/output, endpoint PUT unico, policy, HMAC/recheck, blocco ereditati, omissione campi rebuild invariati, read-back bounded/shielded e documentazione; `git diff --check` passa. Nessun test automatico/import runtime/controller/compute/guest live.

Fonti D5b2c: [route update marker](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py), [schema MarkerUpdate](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/links.py), [sentinel e semantica link](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/link.py) e [implementazione UDPLink](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/udp_link.py).

### Implementazione D5b2d - delete marker privato per-link

`link_markers(action="delete")` rimuove un marker privato da un link esplicito. Il tool canonizza progetto/link UUID e valida il nome, rilegge stato progetto/lock, link con ETag e marker esatto con limiti e deadline; blocca progetto chiuso/locked, marker ereditati o col prefisso riservato `global`, capture node mancante/non appartenente agli endpoint, e policy mutazioni non `allow`.

Il preview HMAC process-local include controller, stato progetto/lock, link/ETag, marker prima e gli effetti: operazione irreversibile; il controller rimuove lo stato del marker e chiede al compute di cancellare il relativo PCAP; la route upstream ingoia gli errori compute e non offre `If-Match`. La conferma esatta ripete l'intero preflight e invia una sola DELETE. Il client canonizza gli UUID, quota il nome e accetta esclusivamente HTTP 204; la risposta viene chiusa senza leggere alcun body e non esistono retry automatici. Il dispatch ha deadline 62 s; progetto e marker hanno cap rispettivi 8 MiB/2 MiB, ogni lettura 20 s, l'operazione 120 s e l'output 64 KiB.

Dopo ogni dispatch possibile, anche errore, timeout o cancellazione, il tool esegue read-back bounded e shielded dell'inventario marker. `acknowledged` richiede HTTP 204 e marker assente dal controller; `failed` richiede errore 4xx e marker invariato; tutti gli altri casi sono `uncertain`. Il risultato dichiara sempre `pcap_deletion_verified=false`, non restituisce path e non afferma che il file compute sia stato eliminato. Il marker controller può risultare assente anche quando il compute ha fallito; perciò un caso incerto richiede ispezione prima di qualsiasi nuovo tentativo. Rimane TOCTOU da altri client tra rilettura e DELETE.

Aggiornati `interfaces.py`, `gns3_client.py`, `tools/marker_tools.py`, `main.py`, `TOOL_REGISTRY`, README, instructions e backlog. Verifiche statiche: compileall del server, parsing AST/assertions di schema input per action, singolo DELETE/204, canonicalizzazione e quote del target, HMAC/re-read finale/policy/read-back bounded e shielded, trattamento separato PCAP/controller, registry e documentazione; `git diff --check` passa. Nessun test automatico/import runtime/controller/compute/guest live.

Fonti D5b2d: [route delete marker](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py) e [UDPLink.stop_marker](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/controller/udp_link.py). Il controller rimuove prima lo stato marker e tratta la richiesta compute di stop/delete del PCAP come best-effort; l'HTTP 204 non attesta la rimozione fisica.
