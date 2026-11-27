# Backlog dinamico di GNS3 MCP

> Fonte di verità operativa per le estensioni dell'MCP. Questo file sostituisce la proposta statica; aggiornare qui stato, decisioni e prossime attività durante l'implementazione.

## Regole di gestione del backlog

- Prima di iniziare o riprendere il goal, e subito dopo una compattazione del contesto, rileggere questo file per intero, in particolare **Stato corrente**, **Registro attività** e **Registro funzionalità**.
- Procedere nell'ordine indicato in **Sequenza di lavoro**. Se una dipendenza tecnica impone un cambio d'ordine, registrare il motivo e la nuova sequenza qui prima di proseguire.
- Non dichiarare un elemento completato finché l'implementazione è presente e verificata nel codice. Aggiornare il registro nella stessa attività in cui si conclude la funzionalità.
- Ogni funzione conclusa va marcata [x] con nota della verifica e dei file/capacità interessati. Una funzione tecnicamente impossibile o non supportata va marcata [-], con motivo riproducibile, versione/endpoint analizzato e alternativa se disponibile. Un limite temporaneo resta aperto o bloccato, non scartato.
- Nuove capacità fattibili scoperte durante l'analisi vanno aggiunte al registro con ID nuovo, motivazione, criteri di accettazione e dipendenze prima di implementarle. Le funzioni già presenti nella baseline non vanno aggiunte come duplicati.
- Usare [~] per l'attività in corso e [!] solo per un impedimento tecnico che richiede una dipendenza esterna. Ogni cambio di stato deve avere una nota nel **Diario**.
- Aggiornare **Stato corrente** e **Prossima attività** prima di fermarsi o cedere il lavoro. Questo mantiene il goal riprendibile anche dopo la compattazione.

### Convenzione degli stati

| Marcatore | Stato | Regola |
|---|---|---|
| [ ] | Da fare | Funzionalità non implementata o non ancora completata |
| [~] | In corso | Lavoro attivo; indicare attività e prossima azione |
| [x] | Completata | Implementata e verificata; registrare evidenza |
| [-] | Scartata | Impossibilità/limite tecnico documentato; spiegare perché |
| [!] | Bloccata | Dipendenza esterna o informazione mancante; non usare per semplice difficoltà |

## Stato corrente

- **Goal:** rendere GNS3 MCP capace di preparare e gestire laboratori end-to-end, mantenendo questo backlog aggiornato.
- **Baseline:** versione 0.61.0, commit db822e468277c5b374455be0530bf5cdbc274bd8; analisi completa in [GNS3-MCP-ACTUAL-VERSION.md](GNS3-MCP-ACTUAL-VERSION.md).
- **Stato:** B1, B2, B3a, B4a, B4b, B5a1, B5a1b, B5a2, B5b, B5a3a-d2, B5a3e1/e2/e3, F1, F3, F3b, B6a, B6b0-b3 e B7a-d implementati e verificati staticamente; B5a3f e B6a1 scartati per limiti tecnici documentati del servizio GNS3 3.1. A1/A1a1-a2/A1b/A1c, H1a e H4a/H4b implementati/documentati e verificati staticamente. A2a (`lab_inventory`), A2b (`lab_preflight`) e A2c (`lab_link_preflight`) implementate/documentate e verificate staticamente. A3a, A3b1, A3b2a-d, A3b2f-h, A3c1-c5 e A3d1-d5 implementate/documentate e verificate staticamente; A3b2e audit completato. C1a/C1b completate; C1c attiva. A1a3 resta futura per sessioni HTTP indipendenti. Nessun test automatico o controller GNS3 live; Ruff e dipendenze runtime non sono installati nell'interprete predefinito.
- **Attivita corrente:** [~] C1c - apply e ripresa strutturale confermati, con planner esistenti e riconciliazione per operazione.
- **Prossima attivita:** progettare C1c riusando i planner project/node/link/drawing/README senza mutazioni non confermate; poi E1/E2 e C1d configurazioni/verifiche.
- **Ultimo aggiornamento:** 2026-11-27.

## Registro attività

- [x] BL-01 — Convertire la proposta statica in backlog.md, mantenendo il catalogo tecnico.
- [x] BL-02 — Fissare baseline, regole per aggiornamenti, stati e ripresa dopo compattazione.
- [x] B1 — Inventario immagini controller-level. Verifica: route e filtri confrontati con OpenAPI ufficiale v3.1.0a7; modello, client, tool e documentazione aggiunti; nessuna prova runtime su controller live.
- [-] B1b — Presenza fisica di immagini non-Docker per singolo compute non verificabile dal contratto API pubblico v3.1.0a7: Image non contiene compute_id e Compute non espone un inventario immagini. I template hanno compute_id ma non provano che il file sia presente. Le immagini Docker hanno invece un endpoint per-compute separato (F3). Riaprire se una versione supportata espone evidenza verificabile.
- [x] B2 — Verifica di compatibilità e requisiti immagine. Verifica: OpenAPI v3.1.0a7 conferma catalogo dimensioni e check MD5 1–1000; client/tool/modelli aggiunti; nessun controller live.
- [x] B3a — Upload streaming controllato di un'immagine utente. Verifica: byte streaming con limiti, allowlist, preview, confirm/overwrite; py_compile e diff whitespace passano; nessun server GNS3 live.
- [ ] B3b — Sincronizzazione immagini e consultazione job asincroni; dipende dall'ambito per-compute B1b/F1/F3.
- [x] B4a — Catalogo locale, dettaglio e installazione appliance come template. Verifica: OpenAPI v3.1.0a7, URL di download rimossi dai dettagli, versione selezionabile e conferma; py_compile e git diff --check passano; nessun controller live.
- [x] B4b — Creazione guidata template via POST /v3/images/install da checksum disponibili. Verifica: anteprima/compatibilità, conferma esatta dell'insieme atteso e risposta tipizzata; endpoint globale dichiarato nel risultato; py_compile e git diff --check passano; nessun controller live.
- [x] B5a1 — Creazione template QEMU custom da immagine GNS3 già disponibile. Verifica: schema del server branch 3.1 e OpenAPI v3.1.0a7 controllati; immagine/path/nome versione verificati, piano SHA-256 e conferma implementati; py_compile e git diff --check passano, niente controller live.
- [x] B5a2 — Update, duplicazione e cancellazione controllati. Verifica: metodi client/interface e tool con conferma SHA-256, protezione builtin e `prune_images=false`; codice controller 3.1 rifiuta delete su template usati; py_compile e git diff --check passano; nessun controller live.
- [x] B5a1b — Slot QEMU multipli e modalità di avvio (HDB/HDC/HDD, CD-ROM, kernel/initrd/BIOS). Verifica: ogni path è confrontato con un'immagine QEMU disponibile; fingerprint include tutti gli slot e checksum; py_compile e git diff --check passano; nessun controller live.
- [x] B5a3 — Creazione template non-QEMU, scomposta in incrementi con schemi e prerequisiti distinti.
- [x] B5a3a — Template Dynamips da immagine IOS indicizzata. Verifica: sette platform, opzioni platform-specific, slot/WIC e immagine IOS esatta; `py_compile` e `git diff --check` passano; nessun test/controller live.
- [x] B5a3b — Template IOU da immagine IOL indicizzata. Verifica: path esatto, RAM/NVRAM, adapter, config basename, console e conferma; licenza/runtime dichiarati non verificati; `py_compile` e `git diff --check` passano; nessun test/controller live.
- [x] B5a3c — Template Docker; dipende da F1 e B7 (compute esplicito, immagine installata/pull verificato). Verifica: tool typed con controllo compute/image e piano hash, documentato e compilato staticamente; nessun controller live.
- [x] B5a3c1 — Campi Docker avanzati (`extra_hosts`, volumi, configurazioni iniettate, adattatori custom e console AUX). Verifica registrata nel diario; tool, discovery e documentazione aggiornati, controlli statici passati.
- [x] B5a3d — Template VirtualBox/VMware; dipende da F1 e F3 (compute e VM inventariata), diviso per schema. Verifica: entrambi i tool typed con inventario esatto, conferma hash e docs; `py_compile` e `git diff --check` passano, nessun compute live.
- [x] B5a3d1 — Template VirtualBox con `vmname` esatto da `compute_vm_inventory`. Verifica: impostazioni typed, validazione custom adapters, preflight/inventario e hash riconfermati, tool/documenti; `py_compile` e `git diff --check` passano, nessun compute live.
- [x] B5a3d2 — Template VMware con `vmx_path` esatto da `compute_vm_inventory`. Verifica: campi typed schema 3.1, path remoto esatto, preflight/hash e docs; `py_compile` e `git diff --check` passano, nessun compute live.
- [x] B5a3e — Template custom VPCS, Ethernet hub/switch e Cloud; riusare i template builtin per l'uso standard, aggiungere solo la personalizzazione mancante; scomposto dopo l'analisi degli schemi GNS3 3.1.
- [x] B5a3e1 — Template VPCS typed: `base_script_file`, console e avvio automatico console; usa B5b per gestire il contenuto dello script senza duplicare file API. `py_compile` e `git diff --check` passano; nessun controller live.
- [x] B5a3e2 — Template Ethernet hub/switch con numero e nomi porte; switch con VLAN, modalità access/802.1Q/QinQ ed EtherType tipizzati. `ethernet_hub_template_create` e `ethernet_switch_template_create` hanno validazione typed e anteprima hashata; `py_compile` e `git diff --check` passano; nessun controller live.
- [x] F3b — Inventario read-only delle interfacce network di un compute tramite endpoint di forward GNS3 fisso; output non restituisce IP/MAC/netmask e verifica statica passata.
- [x] B5a3e3 — Template Cloud con mapping typed Ethernet/TAP/UDP; richiede F3b per associare interfacce/bridge al compute scelto e descrivere i peer UDP non verificabili.
- [-] B5a3f — Template custom NAT, Frame Relay switch, ATM switch e TraceNG non supportati dalla mappa di schemi del servizio Template API nel branch GNS3 3.1; riusare i builtin disponibili per NAT/Frame Relay/ATM. Riaprire se il server aggiunge schemi di creazione supportati.
- [x] B5b — Elenco/lettura/scrittura base configuration per template; UUID e basename validati, contenuto limitato e scrittura legata a preview/conferma.
- [x] B6 - Creazione e manutenzione dischi QEMU completate nei limiti API documentati; VMDK non supportato dal backend GNS3 3.1.
- [x] B6a - Immagine QEMU vuota nel catalogo controller: tool/client/interface typed, basename ASCII sicuro, collisione, piano SHA-256 con conferma e rilettura; compilazione e whitespace passano, senza controller live.
- [-] B6a1 - VMDK blank-image creation via the v3.1 catalog and node-local routes: server enum `vdmk` is passed directly to `qemu-img`, while official QEMU documents `vmdk`. Use B3a to upload a pre-created VMDK until GNS3 fixes the mapping.
- [x] B6b - Gestione dischi QEMU locali completata: create, resize e delete con preflight, conferma e riconciliazione.
- [x] B6b0 - Verifica identita e scope globale con GET /v3/access/users/me; fail-closed senza superadmin per resize/delete.
- [x] B6b1 - Creazione disco locale: `qemu_node_disk_create`, client/interface e GET node files; basename safe, collision check, piano SHA-256, conferma e verifica post-creazione. `py_compile`, `git diff --check` e whitespace passano; nessun controller live.
- [x] B6b2 - Resize disco locale: richiede identita superadmin verificata e scansiona i nodi QEMU di tutti i progetti controller, inclusi i progetti chiusi; confronta slot, backing-file e opzioni, richiede nodo fermo, blocca riferimenti e possibili overlay linked-clone, usa preview SHA-256 e riconcilia inventario file. La capacita virtuale finale non e esposta dall'API. `py_compile` e `git diff --check` passano; nessun controller live.
- [x] B6b3 - Delete disco locale: superadmin richiesto, scansione globale fail-closed, target QEMU fermo, riferimenti/overlay bloccanti, conferma SHA-256, DELETE e verifica assenza disco + sidecar. Resta documentata la gara senza ETag e l'impossibilita di provare alias filesystem; `py_compile` e `git diff --check` passano, nessun controller live.
- [x] A1 — Profili controller e target server/progetto/compute espliciti; singolo contesto operatore per processo HTTP.
- [x] A1a - Profili controller nominati; un processo per controller e un contesto operatore per processo HTTP.
- [x] A1a1 - Un processo MCP per profilo controller fisso; configurazione e manager restano confinati al processo. Docs: profili separati per processo/server entry; ogni processo resta legato a un controller.
- [x] A1a2 - Modello single-operator per HTTP/SSE documentato e segnalato all'avvio: i client dello stesso processo condividono project selection, manager e stato proxy. Processi, listener, chiavi MCP e credenziali distinti per contesti indipendenti.
- [ ] A1a3 - Isolamento per MCP session nel medesimo processo HTTP: stato di progetto, console, notifiche, risorse e SSH proxy separati e teardown/eviction affidabile. Opzionale; non necessario finché si mantiene il modello single-operator.
- [x] A1b - Selezione esplicita progetto: open via UUID o nome univoco, close via UUID o progetto corrente, delete via UUID o nome univoco; nomi duplicati rifiutati. Se piu progetti sono aperti all'avvio non ne viene scelto uno arbitrariamente. Cleanup staticamente verificato di console e notifiche del solo progetto invalidato.
- [x] A1c - Identita non sensibile del profilo/server nei risultati e nella diagnosi; riusare gns3_connection status dove sufficiente. Gia presente: gns3_connection(check/retry/reconnect) espone il server URL senza credenziali; nessun campo duplicato.
- [x] A2 — Inventario unificato e preflight dei prerequisiti; A2a/A2b/A2c completate e verificate staticamente.
- [x] A2a — Snapshot read-only aggregato di progetto, topologia, template, immagini, appliance locali e compute; estensioni per-compute soltanto su target esplicito. `lab_inventory` implementata, discovery/docs aggiornati; `compileall` e `git diff --check` passano; nessun test/controller live.
- [x] A2b - Preflight tipizzato dei candidati per template, compute, capability, risorse dichiarate e asset supportati; evidenze e limiti di readiness espliciti, nessuna mutazione. Verifica statica con `compileall` e `git diff --check`; nessun test o controller live.
- [x] A2b1 - Input tipizzato `{node_name, template_id, compute_id}`, risoluzione esatta template/compute, stato connessione/capability e contesto CPU/RAM dichiarato; nessuna stima di capacita libera. `lab_preflight` registrato e documentato; compilazione e diff check statici passano.
- [x] A2b2 - Check esatto degli asset Docker/VirtualBox/VMware/Cloud sul compute e delle immagini QEMU/IOS/IOU nel catalogo controller; la localizzazione ignota delle immagini resta esplicita. Asset sicuramente assenti/non utilizzabili bloccano; stati ignoti o ambigui restano unknown.
- [x] A2c - Preflight read-only di link e porte per nodi esistenti, con progetto esplicito e simulazione di occupazioni; `lab_link_preflight` completa e verificata staticamente.
- [x] A2c1 - Risolvere gli endpoint da node_id e selettore porta esplicito; distinguere esistenza porta osservata da metadata assenti. `lab_link_preflight` implementato, registrato e documentato; compilazione e `git diff --check` passano.
- [x] A2c2 - Confrontare occupazione link esistenti e prenotazioni dell'intera richiesta; link occupati e conflitti batch bloccano, endpoint/link incompleti restano unknown. `compileall`, `git diff --check` e controllo whitespace passano.
- [x] A3 — Piano, anteprima, policy e conferme uniformi; A3a/A3b/A3c/A3d completate e verificate staticamente.
- [x] A3a — Mappatura read-only dei contratti di preview/confirm, mutazioni e batch. Evidenza: `project_tools.py`, `node_tools.py`, `link_tools.py`, `drawing_tools.py`, `console_tools.py`, `ssh_tools.py`, `main.py` e `TOOL_REGISTRY`; nessun endpoint mutativo chiamato.
- [x] A3b1 — Preview e conferma con fingerprint per creazione progetto, includendo l'effetto di auto-open e cambio contesto MCP. Criteri: niente mutazione senza `confirm` e hash del piano; collisione nome e stato progetto riletti; piano cambiato richiede una nuova conferma; create riuscita/open fallita riportata come esito parziale senza perdere l'ID creato. Verifica: compileall e git diff --check passano; nessun test/controller live. Resta la gara sul nome non prenotabile atomicamente.
- [x] A3b2 - Mappate le mutazioni legacy di progetto/nodo/link/drawing/file e classificati target, impatto, reversibilita e rischio; task separati per i diversi contratti senza duplicare i flussi hashati.
- [x] A3b2a - Preview/conferma HMAC-SHA-256 per `node(action="create")`; risoluzione univoca di progetto/template/compute, collisione nome, rilettura prima dell'applicazione, valori arbitrari delle proprieta redatti e limiti di parzialita documentati. Verifica: `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test o controller live.
- [x] A3b2b - Preview/fingerprint SHA-256 e conferma per `project(action="delete")`, preservando la selezione esplicita e indicando l'impatto su nodi/dischi/file; target e inventario nodi riletti, piano cambiato bloccato e DELETE riconciliato con la lista progetti. `compileall` e `git diff --check` passano; nessun test/controller live. Restano la finestra TOCTOU dell'API e la possibilita di cleanup parziale dichiarate.
- [x] A3b2c - Preview/fingerprint HMAC-SHA-256 process-local e conferma per ogni `node(action="delete")` (nome, lista JSON o pattern); mostra ID/stato/lock e link incidenti, blocca progetto chiuso e nodi con lock ignoto/attivo, rilegge il piano prima di applicare e riconcilia ogni DELETE. Le GET progetto/nodi/link restano separate e non atomiche. Verifiche statiche con `compileall` e `git diff --check`; nessun test/controller live. L'API non offre precondizione condizionale; il controller elimina prima i link, quindi un errore puo lasciare effetti parziali.
- [x] A3b2d - Preview/fingerprint HMAC process-local e riconciliazione per `node(action="set")`; configurazione e transizioni restano distinte, valori arbitrari redatti, esiti per nodo, ETag/If-Match per PUT e blocco se l'ETag manca. Modifiche porte switch bloccate con link connessi e ricontrollate prima del PUT. Azioni di stato non condizionali; TOCTOU e assenza rollback documentati. `compileall` e `git diff --check` passano; nessun test/controller live.
- [x] A3b2e - Audit read-only e scomposizione delle mutazioni residue completati. Link batch usa GET iniziali e mutazioni sequenziali senza simulazione risultante; la route GNS3 nativa `/links/batch` accetta solo create, continua dopo errori per-link e non e transazionale, mentre DELETE non offre If-Match. Drawing CRUD/batch e diretto, senza ETag; SVG testo escapea il contenuto ma non tutti gli attributi generati, e update accetta SVG arbitrario. README progetto viene sovrascritto con POST senza If-Match e puo contenere segreti. `node_file`/`configure_network` modificano il guest e restano in A3d. Scomposto in A3b2f per link, A3b2g per drawing e A3b2h per README; JSON errore batch drawing resta in A3c. Fonti primarie GNS3 v3.1.0a7 aggiunte ai riferimenti; nessuna mutazione/test.
- [x] A3b2f - Preview HMAC-SHA-256 process-local e conferma per `link(action="batch")`; piano lega server/progetto, richiesta, nodi/link e porte risolte, simula connect/disconnect in ordine, blocca conflitti e riferisce porte unknown se metadata assenti. Rilettura prima di ogni mutazione, verifica dopo ogni POST/DELETE, stop su esito non riconciliato e nessun retry cieco. API link batch nativa non usata per conservare sequenza mista e riconciliazione per operazione. `compileall` e `git diff --check` passano; nessun test/controller live. Restano GET separate/TOCTOU, endpoint senza If-Match e assenza rollback.
- [x] A3b2g - `drawing` instradato a preview/conferma HMAC process-local e riconciliazione per create/update/delete singolo e batch fino a 64 elementi. Il piano lega server/progetto/lock, snapshot integrale dei drawing e richiesta; update/delete richiedono UUID esatto. SVG generato e fornito viene limitato e validato contro un sottoinsieme XML/SVG sicuro; SVG/testo sono redatti e riassunti con hash/dimensioni. Ogni richiesta REST è preceduta da una rilettura e seguita da riconciliazione; i batch si fermano all'esito fallito/incerto senza retry cieco. GNS3 v3.1.0a7 non offre ETag per drawings. Verifica statica: compileall dei moduli planner/client/interface/wrapper e `git diff --check`; nessun test/controller live. L'helper legacy non registrato è stato corretto in A3c1; l'entrypoint MCP continua a usare il planner riconciliato.
- [x] A3b2h - `project_docs(action="update")` usa preview e conferma HMAC process-local legate a server/progetto/stato, esistenza e hash dei README precedente e proposto; nessun testo README o errore grezzo nei preview/risultati. Nuovo `get_project_readme_state` distingue 404/file assente da README vuoto; supporta sostituzione con stringa vuota e limita README corrente/nuovo a 1 MiB. Rilegge piano prima del POST e il file dopo ogni esito, classificando success, effetto osservato dopo errore, mancato cambiamento e incertezza senza retry cieco. GNS3 project-file POST non ha If-Match, quindi resta TOCTOU; non comprende file guest. `compileall` sui moduli planner/main/client/interface e `git diff --check` passano; nessun test/controller live.
- [x] A3c - Esiti batch coerenti, helper drawing legacy, SSH read/job polling e metadata/atomicita; sotto-task A3c1-A3c5 completati e verificati staticamente.
- [x] A3c1 - Helper batch drawing legacy: validazione completa tipizzata prima delle chiamate, errori top-level/annidati, ID annidati, esiti per indice/target e arresto con resto `not_attempted`; nessun SVG completo nei risultati.
- [x] A3c2 - SSH read usa POST /ssh/read_buffer con tutti i filtri e proxy del nodo per default; override esplicito supportato; timeout sessione batch allineato al default documentato di 14400 secondi.
- [x] A3c3 - SSH batch valida l'intera richiesta prima di eseguire, interpreta error JSON e forme di risposta per operation type, restituisce completed/failed/pending/uncertain/not_attempted con target e job_id; arresto dopo errore/job attivo/incertezza; nessun rollback.
- [x] A3c4 - Descrizioni, discovery e metadata allineati; annotations globali rimosse dai tool a action miste; export è riconosciuto come scrittura di file locale e non è etichettato idempotente/read-only.
- [x] A3c5 - Polling `job_status` disponibile nel batch SSH sul proxy mappato al nodo; UUID richiesto, stato/timestamp/byte output per default, output completo solo con `include_output=true`; job mancante e fallimento terminale distinti.
- [x] A3d — Policy server-side configurabile su mutazioni controller e guest completata con A3d1-A3d5 e verificata staticamente; accesso diretto al proxy SSH resta in H1.
- [x] A3d1 — `GNS3_MCP_MUTATION_POLICY=allow|read_only`, default `allow`, errore startup su valori sconosciuti, guard comune e policy visibile nella diagnosi `gns3_connection(check)`.
- [x] A3d2 — Guard ai confini client per 33/33 metodi GNS3 mutativi mappati; preview e POST read-only di compatibilità non sono bloccati.
- [x] A3d3 — Console, SSH command e HTTP a URL arbitrari fail-closed in read-only; batch misti rifiutati integralmente prima dell'esecuzione.
- [x] A3d4 — TFTP upload/delete ed export diagramma locale bloccati; node_file e project_docs coperti dal guard GNS3Client. Route proxy dirette registrate in H1.
- [x] A3d5 — README, instructions, `.env.example`, diagnosi e registry aggiornati; audit statico di tool/action e chiamate scriventi completato.
- [~] C1 — Piano dichiarativo, diff e applicazione idempotente; C1a/C1b completate, C1c attiva, C1d dipende da E1/E2.
- [x] C1a — Schema strict v1, canonicalizzazione, errori senza input ricevuti, fingerprint HMAC redatto e README progetto; compileall e diff check passano, nessun test/controller live.
- [x] C1b — Diff read-only di target progetto/nodi/link/disegni/README, con fingerprint redatti e preflight riusati; verifiche statiche annotate nel diario.
- [ ] C1c — Apply/ripresa strutturale con conferma globale, planner esistenti e riconciliazione per operazione.
- [ ] C1d — Applicazione di configurazioni e verifiche dichiarative; dipende da E1/E2.
- [ ] E1/E2 — Workflow verificabili e attese strutturate su eventi/stato.
- [ ] H1/H2/H3/H4/H5 — Hardening del proxy, validazione, retry, segreti e compatibilità.
- [x] H1a — Tutti gli entrypoint MCP HTTP/SSE passano dalla factory con controllo `MCP_API_KEY`; `/health` resta l'unico percorso pubblico. Verificato staticamente anche il wrapper legacy `mcp-server/start_mcp.py`.
- [x] H4a - Nessuna password GNS3 in argv o messaggi help; configurazione via environment/.env/secret store, senza segreti nei tool. Tre entrypoint server: password solo via environment/.env; compileall e ricerca statica passano.
- [x] H4b - Helper di test e guide devono leggere il segreto da GNS3_PASSWORD; nessuna password di test in argv o command line subprocess. Secret letto da env e inoltrato ai processi figli via env; ricerca residui, compileall e diff check passano.
- [ ] C2/C3/C4/C5 — Duplica/export/import/backup, metadati progetto e snapshot.
- [ ] D1/D3/D4 — Operazioni aggiuntive nodi/link e catture PCAP.
- [ ] E3/E4/E5 — File nodo, trasferimenti configurazione e report/audit.
- [x] F1 — Inventario/stato/capacità compute. Verifica: `compute_inventory` list/get, stato runtime, uso risorse e capabilities opzionali; dati sensibili omessi; `py_compile` e `git diff --check` passano; nessun controller live.
- [ ] F2 — Posizionamento dei nodi e dipendenze compute.
- [x] F3 — Inventari VM VirtualBox/VMware per compute; non sovrapporre le immagini Docker già coperte da B7. Verifica: metodi typed client/interface, modelli, tool read-only con target esplicito, discovery e documentazione; `py_compile` e `git diff --check` passano, nessun compute live.
- [ ] F4 — Pool risorse e impostazioni GNS3 VM.
- [x] B7 — Gestione immagini Docker per compute, scomposta in inventario, pull, load archivio e rimozione controllata. Verifica: tool registrati/discovery/documentati; compilazione Python e `git diff --check` passano; nessun controller live.
- [x] B7a — Inventario read-only delle immagini Docker per compute. Verifica: tool MCP, modello, client/interface tipizzati, target compute esplicito, registrazione discovery e documentazione; `py_compile` e `git diff --check` passano; nessun controller live.
- [x] B7b — Pull asincrono e verifica dell'esito, diviso in invio e consultazione correlata.
- [x] B7b1 — Preview/conferma con hash inventario, richiede `update_existing` per aggiornare riferimenti già installati e invia un `progress_id` univoco.
- [x] B7b2 — Lettura evento `docker.image.pull` per `progress_id`, attesa limitata e controllo della reference nell'inventario dopo completed.
- [x] B7c — Load controllato di archivio locale `docker save`, con preview tag e inventario prima/dopo.
- [x] B7c1 — Manifest tar/gzip letto senza estrazione, con limiti, tag validati e collisioni normalizzate/visibili.
- [x] B7c2 — Streaming confermato al compute, checksum byte-per-byte e verifica diff inventario dopo risposta API.
- [x] B7d — Rimozione Docker controllata, divisa in preflight e applicazione/riconciliazione. Verifica: preview con dipendenze template, conferma hash, DELETE e verifica/riconciliazione inventario; compilazione Python e `git diff --check` passano; nessun controller live.
- [x] B7d1 — Preview exact ref, template referenti e force limitato al guard dei template.
- [x] B7d2 — DELETE confermato, verifica inventario e riconciliazione in timeout/conflitto.
- [ ] D5/D6 — Marcatori/replay e simboli; valutare il caso d'uso prima di implementare.
- [ ] G1/G2/G3 — API amministrative/controller; solo con profilo opt-in.
- [ ] I1/I2/I3 — Rifinitura tool, risorse e prompt dopo la maturazione dei flussi.
- [ ] I4 — GUI separata: non implementare nel nucleo salvo nuovo requisito esplicito.

## Registro funzionalità

Questa checklist ha una voce per ogni estensione descritta nel catalogo sottostante. Il catalogo spiega il comportamento e i criteri; il registro è la vista compatta da aggiornare quando una funzione viene implementata o scartata.

- [x] A1 — Profili di connessione e destinazione esplicita; singolo contesto operatore per processo HTTP.
- [x] A1a - Profili controller nominati con modello single-operator per server HTTP.
- [x] A1a1 - Un processo MCP per profilo controller fisso; configurazione e manager restano confinati al processo. Docs: profili separati per processo/server entry; ogni processo resta legato a un controller.
- [x] A1a2 - Modello HTTP single-operator per processo: i client condividono progetto selezionato, manager e stato SSH proxy; documentazione, help e warning runtime indicano processi/listener/API key/credenziali distinti per contesti indipendenti.
- [ ] A1a3 - Isolamento effettivo per sessione MCP nello stesso processo HTTP, inclusi stato progetto, sessioni console/notifiche/SSH e cleanup. La API `Context.session_id` esiste nella dipendenza minima, ma serve riprogettare ownership e lifecycle di tutti i manager.
- [x] A1b - Selezione esplicita progetto: open via UUID o nome univoco, close via UUID o progetto corrente, delete via UUID o nome univoco; nomi duplicati rifiutati. Se piu progetti sono aperti all'avvio non ne viene scelto uno arbitrariamente. Cleanup staticamente verificato di console e notifiche del solo progetto invalidato.
- [x] A1c - Identita non sensibile del profilo/server nei risultati e nella diagnosi; riusare gns3_connection status dove sufficiente. Gia presente: gns3_connection(check/retry/reconnect) espone il server URL senza credenziali; nessun campo duplicato.
- [x] A2 — Inventario e controllo prerequisiti.
- [x] A2a — Inventario aggregato read-only con fonti, timestamp, stato parziale e redazione dei campi sensibili; verificato staticamente e documentato.
- [x] A2b - Preflight tipizzato dei candidati per template, compute, capability, risorse dichiarate e asset supportati; evidenze e limiti di readiness espliciti, nessuna mutazione. Verifica statica con `compileall` e `git diff --check`; nessun test o controller live.
- [x] A2b1 - Input tipizzato `{node_name, template_id, compute_id}`, risoluzione esatta template/compute, stato connessione/capability e contesto CPU/RAM dichiarato; nessuna stima di capacita libera. `lab_preflight` registrato e documentato; compilazione e diff check statici passano.
- [x] A2b2 - Check esatto degli asset Docker/VirtualBox/VMware/Cloud sul compute e delle immagini QEMU/IOS/IOU nel catalogo controller; la localizzazione ignota delle immagini resta esplicita. Asset sicuramente assenti/non utilizzabili bloccano; stati ignoti o ambigui restano unknown.
- [x] A2c - Preflight read-only di link e porte per nodi esistenti, con progetto esplicito e simulazione di occupazioni; `lab_link_preflight` completa e verificata staticamente.
- [x] A2c1 - Risolvere gli endpoint da node_id e selettore porta esplicito; distinguere esistenza porta osservata da metadata assenti. `lab_link_preflight` implementato, registrato e documentato; compilazione e `git diff --check` passano.
- [x] A2c2 - Confrontare occupazione link esistenti e prenotazioni dell'intera richiesta; link occupati e conflitti batch bloccano, endpoint/link incompleti restano unknown. `compileall`, `git diff --check` e controllo whitespace passano.
- [x] A3 - Anteprima, applicazione e policy; A3a/A3b1/A3b2a-h e A3c1-A3c5 e A3d1-A3d5 completate.
- [x] B1 — Inventario immagini controller-level.
- [-] B1b — Localizzazione immagini non-Docker per compute: non attestata dall'API pubblica esaminata; si mantiene il catalogo controller-level. Docker resta in F3.
- [x] B2 — Compatibilità e requisiti immagini: tool catalog/check, validazione checksum e risposta tipizzata.
- [x] B3a — Upload streaming da directory autorizzate con preview, conferma e gestione collisioni.
- [ ] B3b — Image sync e job status asincroni per compute/directory.
- [x] B4a — Catalogo appliance locale (senza aggiornare registry), dettaglio senza URL download e creazione template con conferma/versione esplicita.
- [x] B4b — Preview e conferma dei match disponibili per creazione template; l'API GNS3 opera globalmente sui checksum corrispondenti.
- [x] B5a1 — Template QEMU custom da immagine disponibile, con check controller-level, preview e conferma vincolata al piano.
- [x] B5a2 — Aggiornamento metadati, duplicazione e rimozione template; builtin protetti, conferma vincolata al piano, immagini mai potate implicitamente.
- [x] B5a1b — Gestione dei riferimenti QEMU a dischi secondari, CD-ROM, kernel, initrd e BIOS, con boot priority e opzioni UEFI/TPM.
- [x] B5a3 — Creazione template non-QEMU, con tipi e prerequisiti distinti.
- [x] B5a3a — Creazione template Dynamips da IOS già indicizzato, platform-specific e confermata.
- [x] B5a3b — Creazione template IOU da immagine già indicizzata.
- [x] B5a3c — Creazione template Docker con immagine verificata sul compute, compute_id esplicito, preview/conferma e campi core tipizzati.
- [x] B5a3c1 — Configurazioni avanzate Docker secondo schema, con validazione path/size e redazione contenuti.
- [x] B5a3d — Creazione template VirtualBox/VMware con VM verificata sul compute.
- [x] B5a3d1 — Template VirtualBox da `vmname` inventariato e target compute verificato.
- [x] B5a3d2 — Template VMware da `vmx_path` inventariato e target compute verificato.
- [x] B5a3e — Personalizzazione template VPCS/Ethernet/Cloud oltre i builtin riusabili; scomposto in e1/e2/e3.
- [x] B5a3e1 — VPCS custom tramite script base, console e console-auto-start typed; contenuto gestito da B5b. Tool typed, preview/hash, conferma e registrazione/doc aggiornati; `py_compile` e `git diff --check` passano.
- [x] B5a3e2 — Mapping porte Ethernet hub/switch, incluso VLAN/tagging QinQ per switch; tool typed registrati/documentati con preview/hash e controlli statici passati.
- [x] B5a3e3 — Mapping Cloud Ethernet/TAP/UDP con preflight interfacce host.
- [x] F3b — Inventario network interfaces per compute; route fixed-path riusata dal piano Cloud, nessun endpoint arbitrario; metodi typed, modello redatto, tool e docs compilati staticamente.
- [-] B5a3f — Creazione template custom per NAT/Frame Relay/ATM/TraceNG non esposta dal servizio GNS3 3.1.
- [x] B5b — Gestione base configuration per template; nessun endpoint DELETE.
- [x] B6 - Creazione e manutenzione dischi QEMU completate nei limiti API documentati; VMDK non supportato dal backend GNS3 3.1.
- [x] B6a - Creazione confermata di immagini QEMU vuote di catalogo nei formati supportabili dal backend; basename safe, controllo collisioni, piano SHA-256, conferma e verifica inventory implementati. `py_compile` e `git diff --check` passano; nessun controller live.
- [-] B6a1 - VMDK blank-image creation via the v3.1 catalog and node-local routes: server enum `vdmk` is passed directly to `qemu-img`, while official QEMU documents `vmdk`. Use B3a to upload a pre-created VMDK until GNS3 fixes the mapping.
- [x] B6b - Gestione dischi QEMU locali completata: create, resize e delete con preflight, conferma e riconciliazione.
- [x] B6b0 - Scope globale sicuro per le operazioni distruttive QEMU; endpoint current-user e guard superadmin descritti nel diario.
- [x] B6b1 - Creazione disco locale con nome sicuro, collisione, anteprima SHA-256 e verifica post-creazione; tool/client/interface/documentazione aggiornati e controlli statici passati.
- [x] B6b2 - Resize disco locale: richiede identita superadmin verificata e scansiona i nodi QEMU di tutti i progetti controller, inclusi i progetti chiusi; confronta slot, backing-file e opzioni, richiede nodo fermo, blocca riferimenti e possibili overlay linked-clone, usa preview SHA-256 e riconcilia inventario file. La capacita virtuale finale non e esposta dall'API. `py_compile` e `git diff --check` passano; nessun controller live.
- [x] B6b3 - Delete disco locale: superadmin richiesto, scansione globale fail-closed, target QEMU fermo, riferimenti/overlay bloccanti, conferma SHA-256, DELETE e verifica assenza disco + sidecar. Resta documentata la gara senza ETag e l'impossibilita di provare alias filesystem; `py_compile` e `git diff --check` passano, nessun controller live.
- [x] B7 — Gestione immagini Docker per compute; prerequisito di B5a3c.
- [x] B7a — Inventario immagini Docker per compute con reference, ID, dimensione in byte e timestamp disponibili.
- [x] B7b — Pull immagine con correlazione progressi e verifica osservabile; richiede sottoscrizione notifiche controller.
- [x] B7b1 — Pull preview/confirm, senza considerare il POST come completamento.
- [x] B7b2 — Stato via `docker.image.pull` filtrato per `progress_id` e controllo inventario.
- [x] B7c — Load streaming da archivio `docker save` fornito dall'utente.
- [x] B7c1 — Ispezione limitata di `manifest.json`, tag e collisioni con nomi Docker normalizzati.
- [x] B7c2 — Upload streaming hash-verificato e verifica inventario dopo load.
- [x] B7d — Delete preview/confirm, protezione immagini referenziate/usate e force esplicito.
- [x] B7d1 — Ref/compute/template preview con controllo force semantico.
- [x] B7d2 — DELETE e verifica/ripresa senza retry cieco.
- [x] A3a — Inventario read-only dei contratti preview/confirm/hash, tool mutativi, risultati batch e policy esistenti; metadata MCP distinti da enforcement runtime.
- [x] A3b1 — Preview e conferma SHA-256 per `project(action="create")`, includendo server, nome/path, progetti visibili, selezione corrente, auto-open e cambio contesto MCP. Verifica: compileall e git diff --check passano; nessun test/controller live. Resta la gara sul nome non prenotabile atomicamente.
- [x] A3b2 - Mutazioni legacy suddivise per contratto: A3b2a-d, A3b2f-h implementate; A3b2e audit completato.
- [x] A3b2a - Preview/conferma HMAC-SHA-256 per `node(action="create")`; progetto/template/compute esatti, collisione nome, rilettura prima del POST e dei follow-up, valori delle proprieta redatti; limiti sequenziali documentati. Verificato con compileall e git diff check, senza test o controller live.
- [x] A3b2b - Anteprima/fingerprint SHA-256 e conferma per delete progetto esatto, con stato/progetto e inventario nodi riletti, impatto irreversibile chiarito e riconciliazione dopo esiti API incerti. Compileall e diff check statici passano; nessun test/controller live.
- [x] A3b2c - Preview HMAC-SHA-256 e conferma per delete nodo singolo/lista/pattern; impatto sui link connessi, stato/lock, project target, stop su esito incerto e riconciliazione per nodo. `compileall` e diff check statici passano; nessun test/controller live.
- [x] A3b2d - Preview/fingerprint HMAC process-local per `node(set)`, valori arbitrari redatti, PUT configurazione con ETag/If-Match, azioni runtime separate e non condizionali, esiti per nodo e guard/rilettura dei link per modifica porte switch. Verifica statica e revisione del percorso applicativo completate; nessun test/controller live.
- [x] A3b2e - Audit e scomposizione completati: link, drawing e README hanno endpoint/garanzie differenti e sono task distinti; file guest-side resta in A3d. Limiti SVG e assenza ETag registrati; JSON errore drawing resta in A3c.
- [x] A3b2f - Piano/fingerprint/conferma HMAC e riconciliazione link batch ordinati; occupancy simulata, no retry cieco, TOCTOU/API non transazionale documentata. Verifica statica, senza test/controller live.
- [x] A3b2g - Preview/confirm HMAC process-local e riconciliazione per drawing CRUD e create batch; SVG validato in safe subset, contenuto redatto, project lock letto dall'endpoint dedicato, no ETag e parzialita batch esplicita. Compileall e diff check passano; nessun test/controller live.
- [x] A3b2h - Preview/confirm HMAC process-local per aggiornamento README; hash/dimensioni senza testo, stato esistenza distinto da file vuoto, limite 1 MiB, controllo stato prima del POST e readback esatto dopo. Esiti/errori redatti, nessun retry cieco. La route non offre If-Match (TOCTOU); file guest esclusi. Compileall e `git diff --check` passano, nessun test/controller live.
- [x] A3c - Esiti batch coerenti, helper drawing legacy, SSH read/job polling e metadata/atomicita; A3c1-A3c5 completate e verificate staticamente.
- [x] A3c1 - Helper drawing legacy con validazione completa prima della mutazione, JSON error esterni/annidati, ID corretti e stop/report per indice.
- [x] A3c2 - SSH read allineato alla route POST con filtri; proxy mappato al nodo per default e timeout sessione 14400 secondi.
- [x] A3c3 - SSH batch pre-valida tipi/campi, interpreta gli esiti per operation type e si ferma su failed/pending/uncertain, mantenendo target e job_id; nessuna transazione/rollback.
- [x] A3c4 - Tool schema, discovery, istruzioni e annotazioni coerenti con action miste e scrittura locale export.
- [x] A3c5 - Polling job SSH per nodo con job UUID, default redatto, output opt-in e distinzione fra job assente, proxy error e terminal failure.
- [x] A3d — Policy read-only server-side su scritture GNS3, guest e file invocati dai tool MCP completata; comandi guest e HTTP arbitrari sono fail-closed.
- [x] A3d1 — Configurazione `GNS3_MCP_MUTATION_POLICY=allow|read_only`, helper comune, default `allow` e invalidità fail-fast all'avvio.
- [x] A3d2 — Guard runtime su 33/33 metodi GNS3Client scriventi; preview e letture restano disponibili.
- [x] A3d3 — Guard console/SSH/HTTP e rifiuto completo dei batch che contengono input guest o comandi non classificabili.
- [x] A3d4 — TFTP upload/delete ed export locale protetti; node_file/project_docs passano dal guard GNS3Client. Route proxy dirette restano in H1.
- [x] A3d5 — Configurazione, documentazione, diagnosi e registry riallineati; audit statico delle scritture completato.
- [~] C1 — Piano dichiarativo, diff e apply idempotente; C1a/C1b completate, C1c attiva e C1d dipendente da E1/E2.
- [x] C1a — Schema v1 per progetto, nodi, template/compute espliciti, proprieta redatte, coordinate, link per endpoint, disegni, README e intenzioni config/verifica; limiti e riferimenti cross-field validati, HMAC process-local evita digest offline dei campi sensibili.
- [x] C1b — Diff read-only di target progetto/nodi/link/disegni/README; identità node per nome univoco, link per coppia endpoint; conflitti/ambiguità non diventano create automatiche. Riusa `lab_preflight` e `lab_link_preflight`; dettagli ed evidenza di verifica nel diario.
- [ ] C1c — Apply confermato e riprendibile per progetto/nodi/link/note, senza duplicati e con stati completed/already_satisfied/failed/uncertain/not_attempted; niente retry cieco o rollback dichiarato.
- [ ] C1d — Runner di configurazione e verifica con output/evidenze, riusando console/SSH e attese E1/E2 sotto mutation policy.
- [ ] C2 — Duplicazione progetto e manifest dipendenze.
- [ ] C3 — Export/import e backup/restore progetto.
- [ ] C4 — Statistiche, metadati e lock progetto.
- [ ] C5 — Ciclo snapshot MCP completo.
- [ ] D1 — Duplica/isola nodo, reset console e batch controller.
- [ ] D2 — Operazioni specifiche per emulatori.
- [ ] D3 — Dettaglio/modifica/reset e filtri link.
- [ ] D4 — Cattura, recupero e streaming PCAP.
- [ ] D5 — Marcatori e replay.
- [ ] D6 — Gestione simboli personalizzati.
- [ ] E1 — Workflow configurazione e verifiche con evidenze.
- [ ] E2 — Attese su eventi/stati e job asincroni.
- [ ] E3 — API file nodo oltre il caso Docker.
- [ ] E4 — Trasferimento configurazioni via SFTP/SCP o metodi device.
- [ ] E5 — Report operativo e audit esportabile.
- [x] F1 — Inventario/stato/capacità compute: `compute_inventory` list/get; preflight e targeting restano A2/F2/B7.
- [ ] F2 — Posizionamento nodi e dipendenze compute.
- [x] F3 — Inventari VM VirtualBox/VMware per compute; Docker è gestito solo da B7.
- [x] F3b — Inventario interfacce network di compute; endpoint di forward fixed-path dedicato per template Cloud.
- [ ] F4 — Pool risorse e impostazioni GNS3 VM.
- [ ] G1 — Impostazioni e operazioni globali controller.
- [ ] G2 — Utenti, ruoli, ACL e API key.
- [ ] G3 — Endpoint specializzati aggiunti dalla API/versione.
- [ ] H1 — Autenticazione, autorizzazione e hardening SSH proxy.
- [x] H1a — Controllo `MCP_API_KEY` uniforme su tutti gli entrypoint HTTP/SSE del server MCP; chiave a livello processo, senza identità/isolamento per singolo client.
- [ ] H2 — Schemi MCP e validazione runtime/risultati coerenti.
- [ ] H3 — Errori parziali, retry sicuri e riconciliazione.
- [ ] H4 — Protezione credenziali e dati sensibili.
- [ ] H5 — Rilevamento compatibilità/versioni e matrice supportata.
- [ ] I1 — Discovery e semantica tool coerenti.
- [ ] I2 — Risorse read-only per inventari.
- [ ] I3 — Prompt e istruzioni aggiornati.
- [ ] I4 — Automazione GUI separata e opzionale.

## Sequenza di lavoro

1. **Immagini read-only:** B1 controller-level, B1b limitazione per-compute registrata, poi B2. Prima si scopre cosa esiste e a quale livello è visibile, poi si verifica la compatibilità.
2. **Upload e creazione dispositivi:** B3a, B4a/B4b, B5a1/B5a2/B5a1b/B5b, B5a3a-f e le estensioni per-compute F1/F3/F3b/B7a-d sono completate o scartate come registrato sopra. B5a3e3 Cloud e B6a sono completati; B6a1 VMDK resta scartato. B6b0-b3 (create/resize/delete disco QEMU locale con guard superadmin) sono completati; resta la sincronizzazione immagini B3b, dipendente dalle API per-compute.
3. **Profili e flusso da zero:** A1a1 (processo fisso per controller), H4a (password server mai in argv), H4b (test helper mai in argv), H1a (API key su ogni entrypoint HTTP/SSE), A1a2 (modello single-operator HTTP), A2a (inventario aggregato), A2b (preflight candidati), A2c (preflight porte/occupazioni), A3a, A3b1, A3b2a-h, A3c1-A3c5 e A3d1-A3d5 sono completati. A1a3 resta opzionale e differita per isolamento MCP-session. C1a/C1b sono completate; ordine corrente: C1c (apply/ripresa strutturale), E1/E2 e prerequisiti H2/H3/H5, quindi C1d (workflow guest e verifiche); C1 resta incompleta fino a C1d.
4. **Recupero e portabilità:** C5, C2, C3, C4.
5. **Operazioni avanzate di laboratorio:** D1–D6, E3–E5, F2 e inventari VM F3; F1 è anticipato come prerequisito.
6. **Amministrazione e funzioni opzionali:** F4, G1–G3, I1–I4.

Se un item dipende da un altro, annotare la dipendenza nel diario e aggiornarne l'ordine qui, senza eliminare la traccia della sequenza originale.

## Diario

- 2026-11-26 — Creato backlog.md trasferendo il catalogo da EXTENSION_PROPOSAL.md. Fissati stati, criteri di accettazione e regola di rilettura dopo compattazione. Registrate tutte le estensioni già identificate; B1 è il primo task di prodotto in corso.
- 2026-11-26 — L'OpenAPI pubblico v3.1.0a7 definisce GET /v3/images con filtri image_type, availability e name. Lo schema Image non contiene compute_id: B1 è stato ristretto all'inventario controller-level; aggiunto B1b per la localizzazione per compute, senza inferenze non supportate.
- 2026-11-26 — Completato B1 con tool image_inventory, metodo client, contratto IGns3Client, modello ImageInfo e aggiornamento README/istruzioni. Verifica statica del diff e confronto con OpenAPI pubblico; niente test o server GNS3 live. B1b scartato per la mappatura non-Docker per-compute sulla API pubblica esaminata: Image e Compute non forniscono tale relazione; l'API Docker per-compute resta in F3.
- 2026-11-26 — Completato B2: aggiunti metodi client per catalogo e compatibilità, modelli, tool image_compatibility con azioni catalog/check e validazione MD5 1–1000; aggiornati README e istruzioni. Schema confrontato con OpenAPI v3.1.0a7; nessun test o controller live.
- 2026-11-26 — Avviato B3: esaminare l'API di upload e i limiti di accesso locale/streaming prima di scrivere immagini sul controller.
- 2026-11-26 — Lo schema ufficiale v3.1.0a7 per upload usa body application/octet-stream, parametro image_path, flag install_appliances e subdirectory; richiede Image.Allocate. B3a implementato con basename, allowlist directory, preview, conferma, overwrite esplicito, streaming, timeout e limite dimensione. B3b (sync job) resta separato.
- 2026-11-26 — B3a compilato con py_compile e controllato con git diff --check; Ruff non disponibile. Nessun test automatico o controller GNS3 live eseguito. Avviato B4 per verificare API appliances senza assumere il download di asset.
- 2026-11-26 — Completati B4a/B4b: catalogo appliance locale, dettaglio senza URL download, installazione template con versione/conferma e creazione template dai checksum già disponibili con preview e conferma dell'insieme atteso. Il tool dichiara che `/v3/images/install` è globale; tra preview e POST resta una finestra di gara perché l'API non riceve l'insieme confermato. OpenAPI v3.1.0a7 consultata; `py_compile` e `git diff --check` passano; niente test/controller live. Avviato B5, scomposto in CRUD template (B5a) e base configuration (B5b) per tracciare separatamente ciascun risultato.
- 2026-11-26 — Analisi B5 della OpenAPI v3.1.0a7 e del sorgente ufficiale GNS3 branch 3.1: template API consente create/update/delete/duplicate con schemi diversi per `template_type`; QEMU può riferire immagini tramite proprietà `*_image`. Non esiste un endpoint read-only separato per verificare l'uso, ma il servizio DELETE del branch 3.1 rifiuta la cancellazione se un progetto usa il template; `prune_images` va comunque forzato a false. Base-config è per-template e non ha DELETE. Scomposto B5a in QEMU (B5a1), mutazioni generiche (B5a2), altri tipi (B5a3), lasciando B5b separato.
- 2026-11-26 — Completato B5a1: tool `qemu_template_create`, metodo `create_template`, validazione enum/limiti QEMU, corrispondenza esatta con immagine QEMU `available`, collisione nome/versione e preview SHA-256 ricontrollato prima del POST. Payload MCP limitato a campi tipizzati; non trasferisce immagini e non inventa il compute. README/istruzioni/analisi baseline aggiornati. `py_compile` e `git diff --check` passano; nessun test o controller live. Avviato B5a2.
- 2026-11-26 — Completato B5a2: `template_manage` aggiorna metadati consentiti, duplica e cancella template non builtin. Ogni mutazione richiede preview e hash del piano, rilegge lo stato, non pota immagini e informa che l'API non ha una precondizione condizionale per eliminare la gara fra lettura e mutazione. Il servizio GNS3 3.1 rifiuta delete se un progetto usa il template. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B5a1b.
- 2026-11-26 — Estensione dinamica B5a1b: l'API QEMU supporta più immagini/slot (dischi secondari, CD-ROM, kernel, initrd e BIOS), mentre il primo tool copre solo HDA. La capacità è fattibile ma distinta e resta in coda per non dichiarare supporto parziale come completo.
- 2026-11-26 — Completato B5a1b: `qemu_template_create` ora controlla separatamente HDA/HDB/HDC/HDD, due CD-ROM, kernel, initrd e BIOS; include boot priority, command line, UEFI e TPM. Ogni immagine deve avere path QEMU esatto e stato available; il piano include checksum e associazione slot. Verifiche statiche passate; nessun test/controller live. B5b anticipa B5a3 perché la base-config API non dipende dagli inventari per-compute che serviranno per Docker/VirtualBox/VMware.
- 2026-11-26 — Completato B5b: aggiunti `get_template_base_configs`, `get_template_base_config`, `update_template_base_config` e tool MCP list/get/update. UUID e basename sono validati; i builtin sono protetti; lettura e scrittura applicano un limite UTF-8 di 256 KiB; la preview espone hash e richiede conferma del piano prima del PUT. Il PUT può creare un file, l'API non ha DELETE né precondizione condizionale; la risposta get può contenere segreti. Rilettura del file prima della conferma; resta una finestra di gara tra lettura e PUT. Sorgente GNS3 branch 3.1/OpenAPI v3.1.0a7 consultati. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviata mappatura B5a3 per tipi e prerequisiti.
- 2026-11-26 — Scomposto dinamicamente B5a3 dopo aver confrontato `TemplatesService.TEMPLATE_TYPE_TO_SCHEMA`, gli schemi Pydantic per tipo e i builtin nel sorgente GNS3 3.1. La creazione Dynamips/IOU richiede un'immagine IOS/IOL indicizzata e presente sul controller; Docker dipende dall'inventario/pull per-compute; VirtualBox/VMware da inventari VM per-compute. VPCS, Ethernet hub/switch, Cloud hanno schemi custom, ma i builtin vanno riusati per l'uso standard. NAT/Frame Relay/ATM sono builtin; NAT/Frame Relay/ATM/TraceNG non hanno schema di creazione nel servizio 3.1. B5a3f scartata per l'API corrente, non per il riuso dei builtin.
- 2026-11-26 — Completato B5a3a: aggiunto `dynamips_template_create` e supporto typed per tutte le sette piattaforme branch 3.1, RAM/NVRAM, chassis o NPE/midplane, I/O memory, slot/WIC, console/AUX, Idle-PC, dischi e file config con basename sicuro. Il tool valida immagine IOS esatta `available`, collisione nome/versione e piano SHA-256 riconfermato. Il controller verifica anche il proprio file locale al POST; il compute remoto resta non verificato. Aggiornati README, istruzioni e nota baseline. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B5a3b.
- 2026-11-26 — Completato B5a3b: aggiunto `iou_template_create` con path IOL esatto da inventario disponibile, parametri RAM/NVRAM, Ethernet/serial adapters, config basename, keepalive e console; preview con hash e conferma. Il risultato avverte che licenza `.iourc` e runtime sul compute non vengono verificati. Introdotto helper comune per template da singola immagine, così Dynamips e IOU condividono matching immagine, collisione, fingerprint e conferma. README, istruzioni e nota baseline aggiornati. `py_compile`, `git diff --check` e controllo whitespace dei file nuovi passano; nessun test/controller live. Anticipato F1 perché B5a3c (Docker) richiede una destinazione compute conosciuta.
- 2026-11-26 — Aggiornata la dipendenza Docker/VM per evitare sovrapposizione fra B7 e F3: B7 è l'unica voce per immagini Docker e F3 copre soltanto gli inventari VM VirtualBox/VMware. La loro sequenza ora dipende prima da F1.
- 2026-11-26 — Riletto integralmente backlog.md dopo la compattazione. Riallineato F1 al codice già presente (`compute_inventory` list/get): inventario, connessione, uso risorse e capabilities; preflight cross-resource resta in A2/F2/B7. Sorgente GNS3 branch 3.1 verifica GET `/v3/computes` e dettaglio compute; nessun controller live.
- 2026-11-26 — Esteso dinamicamente B7 in quattro funzioni verificabili: Docker inventory, pull con eventi correlati, load streaming da archivio `docker save`, delete controllato. Route e schema ufficiali branch 3.1 consultati; pull/delete richiedono notifiche e protezioni aggiuntive, quindi B7a è il task corrente.
- 2026-11-26 — Scomposto B7b dopo aver verificato che POST pull risponde 204 mentre l'esito viene emesso in seguito come evento `docker.image.pull`; aggiunti B7b1 (invio confermato) e B7b2 (correlazione, attesa e verifica inventario). Dipende dalla sottoscrizione controller NotificationManager già esistente.
- 2026-11-26 — Completato B7a: aggiunti `docker_image_inventory`, `ComputeDockerImageInfo`, `get_compute_docker_images` in interface/client, discovery e documentazione. Richiede compute_id esplicito, restituisce i campi documentati e dichiara `size` in byte; `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B7b.
- 2026-11-26 — Completati B7b1/B7b2: `docker_image_pull` costruisce preview SHA-256, impedisce un pull implicito che aggiorni un riferimento già presente, richiede subscription controller collegata e invia UUID progress_id. `docker_image_pull_status` cerca eventi buffered correlati, opzionalmente attende fino a 30 secondi, non tratta assenza di eventi come fallimento e controlla inventario dopo l'evento completed. Per eventi correlati a target/input diversi non esegue la verifica. Aggiornati NotificationManager, client/interface, tool, discovery, README e istruzioni. `py_compile`/`git diff --check` passano; nessun test/controller live. Avviato B7c.
- 2026-11-26 — Scomposto B7c aggiungendo B7c1 manifest/conflict preview e B7c2 stream/verification: un archivio `docker save` consente di identificare i tag prima di inviarlo e prevenire sostituzioni implicite. Si analizza solo manifest.json entro 1 MiB, con al massimo 16 header/1 MiB di prefisso; nessun layer viene estratto localmente. Il confronto tag replica la normalizzazione di GNS3 3.1; le collisioni richiedono `allow_replace` in un piano nuovo.
- 2026-11-26 — Completati B7c1/B7c2: `docker_image_load` riusa `GNS3_IMAGE_UPLOAD_ALLOWED_DIRS`, limiti dimensione/timeout, SHA-256 e streaming client; conferma legata a file, tag, collisioni e inventario. Il client confronta hash preflight e bytes trasmessi; dopo 204 rilegge inventory e segnala tag verificati/mancanti, nuovi riferimenti e ID cambiati. Se il load o la rilettura falliscono, il risultato dichiara incertezza e invita a ispezionare prima di ripetere. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B7d.
- 2026-11-26 — Scomposto B7d in preflight (B7d1) e delete/reconcile (B7d2). Route ufficiale controller 3.1: DELETE richiede `Compute.Modify`, controlla i template e, anche con force, il compute rifiuta immagini usate da container fermi o avviati. Force vale solo per il guard dei template; registrata questa distinzione prima dell'implementazione.
- 2026-11-26 — Completato B7d1/B7d2: `docker_image_delete` richiede compute e reference esatti, confronta l'inventario con i template Docker normalizzando i riferimenti, lega force e dipendenze al piano SHA-256, poi invia DELETE solo dopo nuova lettura coerente. Dopo DELETE o errore/timeout rilegge l'inventario per verificare assenza/presenza o dichiarare esito ignoto. Aggiunti tool MCP, discovery, README, istruzioni e nota baseline. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B5a3c (template Docker).
- 2026-11-26 — Completato B5a3c1: aggiunti AUX, extra_hosts con indirizzi IP validi, extra_volumes limitati a path assoluti container senza `..`, extra_configs con target validati e limite totale 1 MiB, custom adapters con chiavi/range/MAC verificati. Configurazioni e ambiente entrano nel piano SHA-256 e vengono redatti dai preview, dalle risposte di creazione e dagli errori API. Schema Docker e common schema 3.1 consultati; `py_compile` e `git diff --check` passano, nessun test/controller live. Avviato F3 (inventari VM VirtualBox/VMware).
- 2026-11-26 — Completato F3: `compute_vm_inventory` espone le route per-compute `/virtualbox/vms` e `/vmware/vms`, con record tipizzati (`vmname`/RAM grezza; `vmname`/`vmx_path`), target esplicito e gestione stato/capabilities. Aggiornati modelli, interface/client, discovery, README e istruzioni. Route e schemi GNS3 branch 3.1 consultati; `py_compile` e `git diff --check` passano, nessun compute live. Scomposto B5a3d in B5a3d1 VirtualBox e B5a3d2 VMware per i diversi schemi.
- 2026-11-26 — Completato B5a3d1: aggiunto `virtualbox_template_create`, verifica il nome VM esatto nell'inventario del compute e controlla stato/capability, collisioni e fingerprint prima del POST. Supporta proprietà typed (RAM, linked clone, adapters, tipo, console, headless, chiusura, porte e custom adapters) e conferma SHA-256 con nuovo preflight. Il RAM dell'inventario è mostrato grezzo e non viene inferito come unità/template setting; GNS3 template service non verifica l'esistenza VM, quindi il MCP lo controlla immediatamente prima della creazione. Aggiornati discovery, README e istruzioni; schema route/controller 3.1 consultati, `py_compile` e `git diff --check` passano, nessun compute live. Avviato B5a3d2.
- 2026-11-26 — Completato B5a3d2: aggiunto `vmware_template_create`, usa solo `vmx_path` esatto nell'inventario del compute selezionato, verifica capability/connessione/collisioni e include lo stato nel piano SHA-256. Supporta proprietà VMware typed, enum adapters/console/close, custom adapters e setting linked clone/headless/porte; ricontrolla il percorso subito prima del POST senza aprirlo localmente. GNS3 non verifica nel create service che il VMX esista ancora. Aggiornati discovery, README e istruzioni; schema controller/compute 3.1 consultato, `py_compile` e `git diff --check` passano; nessun compute live. Avviato B5a3e per analizzare tipi custom oltre i builtin.
- 2026-11-26 — Completato B5a3c core: aggiunto `docker_template_create` con `compute_id` obbligatorio, verifica compute/capability e reference Docker esatta presente nell'inventario del target, collisione nome/versione e piano SHA-256 riconfermato dopo nuova lettura. Supporta proprietà typed core, senza pull implicito; le variabili ambiente sono fingerprintate e redatte dall'output. Aggiornati discovery, README, istruzioni e nota baseline. Schema e route controller 3.1 consultati; `py_compile` e `git diff --check` passano, nessun test/controller live. Lo schema espone anche opzioni avanzate non ancora coperte: aggiunto B5a3c1 per valutarle con limiti e trattamento sicuro di path/config.

- 2026-11-26 — Riallineato B5a3c1 a completato (era rimasto [~] nella checklist malgrado implementazione e diario). Analizzati gli schemi ufficiali GNS3 3.1: VPCS espone base script e console; hub mappa porte; switch mappa porte e VLAN/tagging; Cloud mappa Ethernet/TAP/UDP. Scomposto B5a3e in e1/e2/e3 e aggiunto F3b perche' template Cloud richiede target compute e preflight di interfacce/bridge. Il forward controller e' documentato in OpenAPI 3.1.0a7 e il compute implementa `GET /network/interfaces`; MCP lo esporra' attraverso un solo endpoint fixed-path, non tramite proxy libero. Riferimenti: `vpcs_templates.py`, `ethernet_hub_templates.py`, `ethernet_switch_templates.py`, `cloud_templates.py`, `cloud_nodes.py`, `controller/compute.py` nel branch ufficiale `3.1`.

- 2026-11-26 - Completato B5a3e1: aggiunto `vpcs_template_create` con base_script_file a basename sicuro, console telnet/ssh/none, console_auto_start, metadata, compute opzionale e piano SHA-256 con controllo nome/versione e preflight compute. B5b gestisce il contenuto del file script. Registrati tool/discovery e aggiornati README, instructions e baseline. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato B5a3e2.
- 2026-11-26 - Completato B5a3e2: aggiunti `ethernet_hub_template_create` (mapping 1-64, indici contigui, nomi unici) e `ethernet_switch_template_create` (access/dot1q/qinq, VLAN 1-4094, EtherType ammessi e vincolo QinQ). Entrambi verificano compute opzionale, capability, collisioni e preview SHA-256 prima della create; builtin riusabili per il caso standard. Registrati in discovery e documentazione. `py_compile` e `git diff --check` passano; nessun test/controller live. Avviato F3b.
- 2026-11-26 - Completato F3b: aggiunto `get_compute_network_interfaces` sul solo percorso `/v3/computes/{compute_id}/compute/network/interfaces` e `compute_network_interface_inventory` per compute esplicito. Il modello restituisce nome/tipo e metadati safe, ignora IP/MAC/netmask e segnala che bridge/link-state possono non essere forniti da compute legacy. Registrati modello, interface/client, tool/discovery, README e istruzioni. `py_compile` e `git diff --check` passano; nessun controller live. Avviato B5a3e3 Cloud.

- 2026-11-26 - Completato B5a3e3: `cloud_template_create` usa mapping Ethernet/TAP/UDP typed, `compute_id` esplicito, verifica le interfacce e i bridge via F3b e non asserisce raggiungibilita UDP. Il fingerprint include solo nome/tipo/ruolo bridge, non metriche volatili. README, istruzioni e baseline aggiornati; `py_compile` e `git diff --check` passano; nessun controller live. B6 scomposto dinamicamente: OpenAPI v3.1.0a7 espone POST `/v3/images/qemu/{image_path}` (B6a, `Image.Allocate`) e POST/PUT/DELETE `/v3/projects/{project_id}/nodes/{node_id}/qemu/disk_image/{disk_name}` (B6b, `Node.Allocate`). Schemi e route GNS3 branch 3.1 consultati; avviato B6a.
- 2026-11-26 - Estensione dinamica B6a1 scartata per VMDK: GNS3 3.1 enumera `vdmk` e lo passa direttamente a `qemu-img`, mentre QEMU documenta `vmdk`; le route catalogo e node-local non offrono una correzione client. Alternativa: caricare un VMDK gia creato con B3a. Riferimenti: schema/backend GNS3 3.1 e https://www.qemu.org/docs/master/tools/qemu-img.html.
- 2026-11-26 - Completato B6a: aggiunti `qemu_image_create`, `create_qemu_image` e il contratto interface. Il tool accetta formati supportabili, basename sicuro, opzioni typed, controllo collisioni, piano SHA-256 con conferma e rilettura catalogo; esiti verificati, non verificati, ignoti e ambigui distinti. Redatti anche path UNC. README, istruzioni e nota baseline aggiornati. `py_compile`, `git diff --check` e controllo whitespace del file nuovo passano; nessun test/controller live. B6b avviato per verificare preflight e garanzie sui dischi locali.
- 2026-11-26 - Scomposto dinamicamente B6b in create (b1), resize (b2) e delete (b3): route controller/compute branch 3.1 e schema QemuDiskImage esaminati. Il create controlla collisione solo nel compute; resize aggiunge `+extendM` e rifiuta il nodo running; delete cancella file e sidecar md5 senza guard per stato/uso. La lista file per nodo puo supportare il preflight; l'MCP deve fail-closed se l'inventario dei riferimenti non basta. B6a1 copre il VMDK per entrambe le route perche schema/backend condividono l enum `vdmk`. Riferimenti ufficiali: controller nodes.py, compute qemu_nodes.py, qemu_vm.py, qemu_disk_image.py nel branch 3.1.

- 2026-11-26 - Completato B6b1: aggiunti `qemu_node_disk_create`, `create_qemu_node_disk_image` e `get_node_files` con contratto interface; target progetto corrente, nome esatto nodo QEMU, compute/status espliciti, basename safe e inventory del node working directory. Preview SHA-256 lega node/stato/nome/opzioni; collisioni bloccate, POST confermata e risultato riconciliato via file list. Errori remoti non escono come testo grezzo; VMDK omesso. README e istruzioni aggiornati. `py_compile`, `git diff --check` e whitespace passano; nessun test/controller live. Avviato B6b2.
- 2026-11-27 - Completato B6b2: aggiunti `qemu_node_disk_resize`, PUT client/interface e discovery. Il preflight legge nodi di tutti i progetti visibili, confronta i percorsi QEMU HDA-HDD/CD-ROM/kernel/initrd/BIOS e le opzioni esplicite, richiede disco presente e nodo fermo, blocca riferimenti esterni e overlay linked-clone; conferma SHA-256 e riconciliazione file implementate. Il controller accetta `extend` in MiB e `qemu-img` aggiunge `+extendM`; il file inventory non prova la capacita virtuale finale. Aggiornati README, instructions, baseline e catalogo. `py_compile`, `git diff --check` e whitespace passano; nessun test/controller live. Avviata analisi B6b3.

- 2026-11-27 - Estensione dinamica B6b0: la scansione dei progetti non e globale per gli utenti ordinari nel controller 3.1. Il sorgente ufficiale di `GET /v3/projects` applica visibilita per identita/ACE/pool, mentre i superadmin ricevono tutti i progetti; `GET /v3/access/users/me` e `schemas.User` espongono `is_superadmin`. La lista nodi funziona anche per progetti chiusi. Aggiunti `get_current_user` in client/interface e guard fail-closed condiviso da resize/delete; entrambe le operazioni ora richiedono superadmin per iniziare e ripetere il preflight. Fonti: route users.py/projects.py/nodes.py e schema controller/users.py del branch ufficiale 3.1.
- 2026-11-27 - Completato B6b3: `qemu_node_disk_delete` con preflight controller-wide superadmin, guard del nodo QEMU fermo, blocco su riferimenti/slot/options e overlay linked-clone possibili, preview SHA-256, DELETE e riconciliazione di disco e sidecar `.md5sum`. Aggiornati tool descriptions, discovery, README, instructions e baseline. `py_compile`, `git diff --check` e controllo whitespace passano; nessun test/controller live. Il controller non espone una precondizione per DELETE: finestra TOCTOU e alias filesystem sono limiti dichiarati. Prossima attivita: A1.
- 2026-11-27 - Avviata A1 dopo il completamento di B6b0-b3. Prima di scegliere la forma dei profili, mappare come configurazione, AppContext, autenticazione, ConsoleManager, notifiche e project selection dipendono dall'unica istanza GNS3Client. Nessun parametro di tool deve contenere password/token e il cambio target non deve riusare stato di progetto o console di un altro server.
- 2026-11-27 - Scomposta dinamicamente A1 dopo aver mappato l'architettura: il server costruisce una sola GNS3Client/AppContext globale; il progetto selezionato, ConsoleManager e NotificationManager condividono quello stato. A1a richiede quindi isolamento prima del cambio dinamico di server; A1b separa subito la destinazione progetto tramite UUID; A1c deve riusare `gns3_connection(check)` e non duplicarne lo stato. F2 resta la fonte per il posizionamento compute. Avvio A1b.
- 2026-11-27 - Completata A1b: `project(open)` risolve ID esatto o nome univoco; close e delete accettano UUID espliciti e il delete per nome fallisce in caso di omonimi. L'avvio non sceglie un progetto arbitrario se ne trova piu di uno. Il cambio target chiude sessioni console e cancella solo la subscription di progetto lasciata/invalidata, preservando controller e stream indipendenti. Error guidance, instructions, README, tool schema e baseline aggiornati. `python -m compileall -q gns3_mcp/server`, `git diff --check` e whitespace passano; nessun test/controller live. Attivata A1a per definire isolamento/configurazione dei profili prima di qualsiasi selezione controller.
- 2026-11-27 - Analisi A1a: il codice registra un solo FastMCP e crea un solo GNS3Client/AppContext nel server lifespan; ConsoleManager, NotificationManager, stato SSH e risorse usano manager/globali di processo. Le docs ufficiali FastMCP descrivono il lifespan come eseguito una volta per server, indipendentemente dai client: https://gofastmcp.com/docs/v3/servers/lifespan. La strada immediata e un processo MCP per profilo nominato, ciascuno con environment/credenziali distinti; un server HTTP condiviso non isola il current_project_id tra client. Aggiunta A1a2 per l isolamento HTTP e A1a1 come attivita corrente.
- 2026-11-27 - Completata A1a1: README e instructions descrivono un MCP server/processo per controller fisso, configurato con environment e manager indipendenti; per altri controller si registra un altra voce MCP. Documentato che un processo HTTP condivide progetto corrente e session manager tra i suoi client, quindi non va usato come profili isolati. `gns3_connection(check)` identifica il target tramite server URL, percio A1c e stata riallineata a gia presente. Verifica: revisione statica docs, `git diff --check`; nessun client MCP esterno avviato. Prossima: H4a.
- 2026-11-27 - Scoperta dinamica H4a durante l analisi profili: `gns3_mcp/cli.py`, `gns3_mcp/server/main.py` e il wrapper legacy `mcp-server/start_mcp.py` accettano `--password`, anche se README raccomanda di tenere la password in `.env` perche argv e visibile agli altri processi. H4a aggiunta al registro; pianificata dopo la documentazione A1a1 e prima di A1a2.
- 2026-11-27 - Completata H4a: rimossi i flag `--password` da `gns3_mcp/cli.py`, `gns3_mcp/server/main.py` e `mcp-server/start_mcp.py`; app_lifespan legge solo l environment, il modulo diretto carica la configurazione prima dei tool, e README/help aggiornati. `python -m compileall -q gns3_mcp/server gns3_mcp/cli.py mcp-server/start_mcp.py`, `git diff --check` e ricerca statica dei flag negli entrypoint passano; nessun test/controller live.
- 2026-11-27 - Scoperta dinamica H4b: gli helper `tests/test_mcp_server.py` e `tests/list_nodes_helper.py` accettano password con `--password`; alcune guide di test ripetono questa forma e un subprocess concatena il valore in argv. Aggiunto task per passare il segreto in environment e correggere guide/workflow; non verranno eseguiti test.
- 2026-11-27 - Completata H4b: `tests/test_mcp_server.py` legge `GNS3_PASSWORD` e la passa al subprocess tramite environment, `tests/list_nodes_helper.py` usa environment/.env, e README/ALPINE guide/CI snippet non espongono piu `--password`. `python -m compileall -q` sui due helper, `git diff --check`, whitespace e ricerca `--password` nei helper/docs passano. Nessun test e stato aggiunto o eseguito. Prossima attivita: A1a2.
- 2026-11-27 - Analisi A1a2: FastMCP 2.13.0.2 espone `Context.session_id`, ma il suo lifespan costruisce il contesto una volta per server; il repo ha un solo `AppContext.current_project_id`, `ConsoleManager` indicizzato per nome nodo, `NotificationManager` con un solo stream/buffer/read cursor, resource callbacks globali via `_app`, e sessioni SSH mantenute dal proxy esterno. Un isolamento effettivo sarebbe tecnicamente possibile solo riprogettando ownership, accesso di tool/risorse e cleanup/eviction per tutti questi componenti; non viene scartato come impossibile. Si fissa ora il modello HTTP single-operator per processo e si conserva A1a3 come estensione opzionale per futuro multi-client indipendente. Fonti primarie FastMCP: codice tag v2.13.0.2 `Context.session_id` e `FastMCP._lifespan_manager`; link in riferimenti.
- 2026-11-27 - Scoperta dinamica H1a durante A1a2: `mcp-server/start_mcp.py` avviava HTTP/SSE tramite `mcp.streamable_http_app()`/`mcp.sse_app()` evitando `build_http_app()` e quindi il controllo `MCP_API_KEY` già presente negli entrypoint correnti. La factory condivisa ora è usata anche dal wrapper legacy; `/health` resta l'unico percorso aperto. Il warning runtime e help chiariscono che la chiave è process-level, non un'identità per client. Aggiornati README, instructions e nota baseline.
- 2026-11-27 - Completata A1a2/H1a: documentato e segnalato all'avvio il singolo contesto operatore per processo HTTP/SSE; il wrapper legacy richiede ora la stessa API key. Verifiche statiche: `compileall` sui tre entrypoint Python coinvolti, `git diff --check`, ricerca dei costruttori ASGI diretti nel wrapper legacy e confronto delle descrizioni. Nessun test o controller live. A1a3 resta opzionale e differita; prossima attività A2.
- 2026-11-27 - Avviata A2: inventariare le primitive già presenti per compute, immagini/appliance, template, progetto/nodi, interfacce e porte; separare dato osservato, stima e requisito non verificabile. Definire sotto-task e criteri prima di estendere tool o introdurre duplicati.
- 2026-11-27 - Analisi A2 e scomposizione dinamica: esistono già tool specializzati per compute/capability (F1), immagini controller-level (B1), Docker/VM/interfacce per-compute (B7a/F3/F3b), template, progetti/nodi/link e report topologico. L'immagine non-Docker non è associabile in modo provato a un compute; usage CPU/memoria è percentuale senza risorsa prenotabile, e memory/disk capability hanno unità grezze. `LinkValidator` verifica porte e stato corrente, ma la richiesta batch non viene simulata dopo ogni operazione. Aggiunti A2a per snapshot aggregato e parziale senza duplicare le API, A2b per requisiti template/compute/asset e A2c per preflight link/porte con rilevamento conflitti interni. A2a è ora il task corrente; nessun endpoint di mutazione verrà chiamato.
- 2026-11-27 - Completata A2a: aggiunto `lab_inventory` con snapshot read-only di progetti visibili, progetto/topologia selezionati, template, catalogo immagini, appliance locali (`update=false`) e compute; inventari Docker/VirtualBox/VMware/interfacce vengono interrogati solo con `compute_id` esplicito. Ogni fonte ha API/scope/timestamp/stato proprio, gli errori sono isolati e non includono testo grezzo; campi template/node/appliance/image sono allowlistati per escludere usage/env/config, indirizzi IP/MAC e percorsi di cattura. Occupazione porte derivata dai link presenti nello snapshot. Aggiunta registrazione/discovery e aggiornati README, instructions e appendice working-tree di `GNS3-MCP-ACTUAL-VERSION.md`. `python -m compileall -q gns3_mcp/server/tools/lab_inventory_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test o controller live. Il tool non stima risorse né dimostra presenza per-compute delle immagini non-Docker; prossimo task A2b.
- 2026-11-27 - Durante l'analisi A2b è stato rilevato e corretto un campo asset omesso dall'allowlist A2a: il template IOU usa la proprietà `path` e il template QEMU usa `cdrom2_image`. Entrambi ora compaiono come riferimenti sanitizzati nello snapshot; non cambiano la conclusione che la presenza per-compute IOU/QEMU resta ignota.
- 2026-11-27 - Scomposta A2b in A2b1 (input tipizzato e risoluzione template/compute/capability) e A2b2 (asset-specifici per compute e immagini controller-level). La scansione dei tool create template conferma chiavi distinte per QEMU/Dynamips/IOU/Docker/VirtualBox/VMware/Cloud; i check per-compute esistenti vanno riusati come fonte semantica, senza chiamare tool via stringa JSON o inferire risorse allocate. A2b1 è ora il sotto-task attivo.
- 2026-11-27 - Completata A2b1/A2b2: aggiunti `LabNodeCandidate` e tool read-only `lab_preflight`, con risoluzione esatta template/compute, connessione/capability, risorse dichiarate, check Docker/VM/Cloud e match immagini controller-level. Le immagini non-Docker per-compute e le risorse libere restano `unknown`; availability ignota e record ambigui non vengono trattati come blocchi certi, mentre asset dichiarati missing/unavailable/invalid bloccano. Le capability CPU sono solo contesto, non una soglia allocabile. Fonti primarie GNS3 branch 3.1: schema immagini (enum availability) e schema QEMU (`cpus`/`maxcpus`).
- 2026-11-27 - Registrati `lab_preflight` in `main.py`/discovery e aggiornati README, instructions e appendice `GNS3-MCP-ACTUAL-VERSION.md`. Le fonti sono riassunte (API/scope/timestamp/stato/count) senza ripetere inventari interi; candidati e check conservano evidenza. `python -m compileall -q gns3_mcp/server/tools/lab_preflight_tools.py gns3_mcp/server/tools/lab_inventory_tools.py gns3_mcp/server/main.py`, `git diff --check` e whitespace del modulo nuovo passano. Nessun test o controller live. A2b completata; attivata A2c.
- 2026-11-27 - Analisi dinamica A2c: LinkValidator risolve port-name/adapter e verifica lo snapshot corrente, ma non aggiorna la propria occupancy map dopo ciascun connect richiesto. GNS3 branch 3.1 permette GET di nodi e link anche a progetto chiuso; LinkNodeCreate accetta coppia numerica oppure port_name e offre anche `port="auto"`. Il nuovo preflight richiedera un `project_id` esplicito, usera solo selettori espliciti (auto non determina un endpoint prima della POST), riusera il resolver e simulera tutti gli endpoint candidati contro link correnti e prenotazioni interne, senza mutazioni. A2c divisa in A2c1/A2c2.
- 2026-11-27 - Precisata la semantica A2c1: le route nodi e link sono due GET indipendenti e non forniscono una snapshot transazionale; gli output dichiareranno il limite. Una lista porte esplicitamente vuota attesta zero porte, mentre campo assente, malformato o ambiguo resta unknown.
- 2026-11-27 - Completata A2c1: `lab_link_preflight` accetta progetto esplicito, ID nodo e selettore porta name/numerico; legge progetti, nodi e link senza aprire o mutare il progetto. Matching porta esatto con `LinkValidator`, porte mancanti/malformate/ambigue distinte da assenza dimostrata. Registrazione MCP/discovery, README, instructions e appendice baseline aggiornati. `python -m compileall -q gns3_mcp/server/tools/lab_link_preflight_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live. Attivata A2c2 per convalidare occupancy esistente e prenotazioni batch.
- 2026-11-27 - Completata A2c2/A2c: l'occupazione è costruita solo da endpoint link esistenti con coordinate valide; link malformati rendono unknown l'endpoint coinvolto o il progetto se non è possibile localizzarlo. Ogni porta risolta viene prenotata in memoria per l'intera richiesta; conflitti tra link o ai due capi dello stesso link bloccano. Evidenza certa di porta occupata prevale sull'incertezza di altri link, mentre dati incompleti non vengono trattati come porte libere. Il risultato dichiara le GET separate/non atomiche e non costituisce prenotazione. Verifica: compilazione del modulo/server, `git diff --check` e whitespace del modulo nuovo passano; nessun test/controller live. Prossima attività A3.
- 2026-11-27 - Avviata A3: mappare i contratti esistenti di preview/conferma, hash, mutazioni batch e policy per individuare un primo standard coerente senza duplicare le salvaguardie. Prima analisi read-only, nessun test o mutazione GNS3.
- 2026-11-27 - A3a completata dopo l'ispezione di `project_tools.py`, `node_tools.py`, `link_tools.py`, `drawing_tools.py`, `console_tools.py`, `ssh_tools.py`, `main.py` e `TOOL_REGISTRY`. Confermati i percorsi diretti e le difformita batch: link restituisce i completati e il primo fallimento ma applica sequenzialmente; drawing puo segnare come successo una risposta JSON con `error`; SSH batch `read` chiama `ssh_read_buffer_impl` con piu argomenti della firma; gli esiti guest sono per indice ma non protetti da policy globale. I tag/annotations MCP non bloccano invocazioni. Nessun endpoint mutativo o test eseguito. A3 suddivisa in A3b1/b2, A3c e A3d; attivato A3b1.
- 2026-11-27 - Completata A3a con revisione del codice corrente: le estensioni recenti per immagini/template/Docker/dischi usano spesso preview+SHA-256 e rilettura; `project(delete)` ha dry-run senza fingerprint, `project(create)` e `node(create/set/delete esatto)`, link e drawing CRUD sono diretti; console/SSH eseguono batch guest con regole non equivalenti. Il modello link restituisce completed+prima failed ma opera sequenzialmente; drawing controlla `error` solo tramite eccezione e quindi puo classificare come success una risposta JSON d'errore; console/SSH producono esiti per elemento, con policy read-first solo al primo accesso console. `TOOL_REGISTRY`/MCP annotations sono descrittivi e incoerenti con tool a piu azioni, non enforcement. Nessun controller mutato o test eseguito. Scomposta A3 in A3b1, A3b2, A3c e A3d; A3b1 attiva.
- 2026-11-27 - A3a: confermata anche la firma incompatibile nel percorso SSH batch `read` (il chiamante passa filtri oltre gli argomenti supportati); questo problema e incluso nei criteri A3c.
- 2026-11-27 - Completata A3b1: `project(action="create")` ora restituisce un piano read-only con server, nome/path, conteggio dei progetti visibili, selezione precedente, effetti e hash SHA-256. Nessuna create/open avviene senza `confirm=True` e hash esatto; alla conferma rilegge progetti e selezione e rifiuta un piano cambiato. Il nome non puo essere prenotato atomicamente dall'API; il limite e mostrato. Se il progetto e creato ma open fallisce, il tool tenta la sola riconciliazione read e conserva l'ID nel risultato `partial_success`/`success_with_warning`. Corrette metadata/description discovery del tool project e le promesse di atomicita link/SSH nelle istruzioni/docstring. Verifica: `python -m compileall -q gns3_mcp/server/tools/project_tools.py gns3_mcp/server/main.py gns3_mcp/server/tools/link_tools.py` e `git diff --check` passano; nessun test/controller live. Attivata A3b2 per classificare le mutazioni legacy.
- 2026-11-27 - A3b2: classificati staticamente i contratti legacy. `node(create)` e non idempotente e combina create con PUT successive, quindi una failure puo lasciare il nodo; `node(set)` miscela configurazione e transizioni di stato; exact delete e immediata mentre pattern delete ha solo confirm senza fingerprint. Link batch e drawing CRUD/batch sono sequenziali senza rollback; node-file/project-docs sono scritture dirette e configure_network riavvia il guest; console/SSH/TFTP/HTTP restano policy A3d. Registrato A3b2a per dare prima preview/fingerprint e conferma a node create, prioritario per il flusso da zero. Corretto anche il titolo A2 nel catalogo, rimasto indietro rispetto ad A2c. Nessuna mutazione GNS3 o test eseguiti.
- 2026-11-27 - Completata A3b2a: `node(action="create")` ora usa preview e conferma HMAC-SHA-256 process-local, selezione template per ID o nome univoco, fingerprint di progetto/template/compute/inventario nodi/coordinate/proprieta e riletture prima del create; blocca nome duplicato e target offline, redige i valori arbitrari e conserva il node ID quando un update successivo fallisce. Sono stati mantenuti il timeout recovery e le chiamate di applicazione esistenti; la sequenza resta non atomica. Discovery, README, instructions e appendice baseline aggiornati; la falsa annotation globale `idempotent` e stata rimossa. `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live. A3b2b avviata per aggiungere fingerprint/reconcile al delete progetto, oggi solo dry-run/confirm.
- 2026-11-27 - Completata A3b2b: `project(action="delete")` ora mostra server, UUID/nome/path/stato/lock, selezione corrente, effetto sul contesto MCP e contenuti irreversibilmente rimossi; il conteggio nodi e fingerprintato solo se il progetto e aperto, altrimenti resta unknown. `confirm=True` richiede l'esatto `expected_plan_sha256`; il tool rilegge metadata e inventario nodi e rifiuta un piano cambiato. Dopo DELETE rilegge i progetti visibili: distingue successo verificato, DELETE fallita con progetto ancora visibile (possibile cleanup parziale), risposta accettata ma non riconciliata e outcome ignoto. La selezione MCP viene invalidata se il progetto sparisce o l'esito non e verificabile. Gli inventari incompleti falliscono chiusi. Aggiornati tool schema/discovery, README, instructions e appendice baseline. `python -m compileall -q gns3_mcp/server/tools/project_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live. L'API non offre DELETE condizionale e non puo escludere la gara TOCTOU. Attivata A3b2c per delete singolo/pattern dei nodi.
- 2026-11-27 - Completata A3b2c: `node(action="delete")` ora restituisce prima un piano HMAC-SHA-256 process-local e richiede `confirm=True` con hash esatto per nome, lista JSON e pattern; la conferma e invalida dopo riavvio del server. Il piano lega progetto/stato, selezione dei node ID con record fingerprintati e ogni link incidente; mostra stati, lock, compute/template e porte degli endpoint senza esporre proprieta arbitrarie. Progetto chiuso, node locked o lock ignoto bloccano. Il controller GNS3 3.1 richiede progetto aperto, blocca nodi locked ed elimina prima i link incidenti, per poi distruggere il nodo e salvare il progetto; un errore puo quindi lasciare link rimossi con nodo ancora presente. Il tool rilegge prima dell'applicazione e tra i membri di un batch, si ferma al primo esito non riconciliato, rilegge nodo/link dopo ogni DELETE, pulisce SSH solo quando il nodo e assente e segnala nuovi match per pattern/nome. Una risposta di errore con target assente resta warning perche l'inventario corrente non prova persistenza su disco ed e conteggiata tra gli esiti incerti. GNS3 non offre DELETE condizionale; resta TOCTOU. La funzione diretta `delete_node_impl` e mantenuta per compatibilita interna, ma la registrazione MCP usa solo il piano nuovo. Aggiornati schema/discovery, README, instructions e baseline. `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live. Attivata A3b2d per `node(set)`.
- 2026-11-27 - Avviata analisi A3b2d: `node(action="set")` esegue nello stesso helper un PUT di configurazione seguito, se richiesto, da start/stop/suspend/reload/restart. Gli output legacy includono valori arbitrari (`properties`, inclusi possibili segreti) e l'azione viene validata dopo il PUT, quindi un'action invalida puo lasciare configurazione applicata. Verificato il tag ufficiale GNS3 `v3.1.0a7`: GET `/v3/projects/{project_id}/nodes/{node_id}` restituisce un ETag; PUT supporta `If-Match`, serializza update per nodo e restituisce 412 se l'ETag e cambiato. Aggiunto al piano A3b2d il requisito di sfruttare questa precondizione per il PUT e mantenere distinti gli endpoint di stato, che non offrono If-Match. Nessuna modifica al codice MCP ancora.
- 2026-11-27 - Completata A3b2d: `node(action="set")` ora richiede preview e hash HMAC process-local; mostra target/campi e valori sicuri, ma redige proprieta arbitrarie e credenziali. La conferma rilegge progetto, nodi e singoli record; usa GET ETag e PUT `If-Match`, blocca se l'ETag manca e riconcilia campi applicati, azione di stato, warning e incertezze per nodo. Configurazione precede l'azione e una configurazione fallita/non applicata impedisce la transizione richiesta. I nodi switch con porte da modificare devono essere senza link; gli ID link sono fingerprintati e ricontrollati subito prima del PUT. Start/stop/suspend/reload/restart restano endpoint non condizionali e la sequenza non e atomica. Durante la revisione e stato corretto un riferimento a variabile locale rimossa nel helper legacy, che poteva trasformare un PUT riuscito in errore interno. Aggiornati README, instructions, schema/docstring e appendice baseline. `python -m compileall` e `git diff --check` passano; nessun test/controller live. Attivata A3b2e per classificare le mutazioni residue di link, drawing e file.
- 2026-11-27 - Completato A3b2e: audit read-only di link, drawing e file. La API GNS3 v3.1.0a7 offre una route create-link batch con risultati per elemento ma senza atomicita; il delete link non e condizionale. Drawing non ha ETag e il percorso locale SVG richiede validazione di attributi e markup; i project docs sono un POST README senza If-Match e possono contenere segreti. Separati A3b2f link (attivo), A3b2g drawing e A3b2h README; node_file/configure_network resta sotto A3d. Nessun codice applicativo, test o controller live modificato.
- 2026-11-27 - Completato A3b2f: `link(action="batch")` richiede ora preview e conferma HMAC process-local. Il piano simula connect/disconnect nell'ordine fornito, lega i target/endpoint allo snapshot e consente project_id esplicito; prima di ogni singola chiamata rilegge lo stato, dopo la chiamata riconcilia la topologia e si ferma su esito incerto senza retry. La porta senza metadata resta unknown; una lista porte vuota blocca. Si e scelto di non usare la route nativa `/links/batch`, dato che la sequenza MCP puo includere delete e necessita verifica dopo ogni REST request. Aggiornati discovery/schema, README, instructions e appendice baseline. Verifica: compileall e git diff --check; nessun test/controller live. Attivata A3b2g per drawing.
- 2026-11-27 - Completata A3b2g: il tool `drawing` ora usa piano HMAC process-local per create/update/delete e batch create fino a 64; fingerprint include server, progetto, lock ottenuto dalla route GET dedicata, inventario completo (incluso SVG) e payload. SVG generato e ricevuto viene limitato/validato contro un safe subset XML/SVG; markup e testo non appaiono nei preview/risultati. Update/delete richiedono UUID esatto; conferma ricostruisce lo snapshot e ogni POST/PUT/DELETE e seguita da verifica delta/ID. Batch sequenziale con stop su errore/incertezza, nessun retry cieco o rollback. GNS3 v3.1.0a7 non espone ETag per drawings; GET separate lasciano TOCTOU. Aggiunto `get_project_locked` typed perche il campo non e restituito dalla lista progetti. README, instructions, main/discovery, client/interface, export helper e baseline aggiornati. `compileall` sui moduli coinvolti e `git diff --check` passano; nessun test/controller live. Il helper drawing legacy resta da correggere/ritirare in A3c, ma non e piu chiamato dal tool MCP. Attivata A3b2h per README progetto.

- 2026-11-27 - Completata A3b2h: `project_docs(action="update")` ora usa preview/conferma HMAC process-local legate a server, metadata/stato progetto e hash/dimensioni dei contenuti precedente e proposto; il testo README non compare in preview, risultato o errore. `get_project_readme_state` distingue README assente (404) da file vuoto, mentre il getter preesistente conserva la compatibilita `""` per assenza. Accettata stringa vuota e introdotto limite di 1 MiB per README attuale/proposto; conferma ricostruisce il piano e readback esatto riconcilia anche una risposta/timeout di scrittura. Status separati per success, effetto osservato dopo errore, nessun cambiamento e outcome incerto. Progetto/file non richiede topologia aperta secondo la route project-file; POST richiede Project.Modify e manca If-Match, quindi resta la gara TOCTOU. File guest esclusi (A3d). Aggiornati planner/client/interface/wrapper/discovery, README, instructions, baseline e backlog. `python -m compileall -q gns3_mcp/server/tools/project_docs_plan_tools.py gns3_mcp/server/main.py gns3_mcp/server/gns3_client.py gns3_mcp/server/interfaces.py` e `git diff --check` passano; nessun test/controller live. Prossima attività A3c.
- 2026-11-27 - Avviata A3c: rivedere helper drawing legacy, SSH `read` e shape dei risultati batch rispetto agli esiti realmente applicati; correggere difetti riproducibili senza eseguire test o controller. A3b2h completata e documentata; A3c attiva.
- 2026-11-27 - Scomposta dinamicamente A3c in A3c1-A3c4 dopo l ispezione dei percorsi batch. Il drawing legacy legge l ID dal livello sbagliato e non riconosce errori top-level/annidati; il tool pubblico resta instradato al planner A3b2g. SSH read passa filtri oltre la firma e il proxy espone POST `/ssh/read_buffer`; la sessione configurata va instradata tramite mapping, e il default batch (1800s) diverge dal valore documentato (14400s). SSH batch conta come successo errori JSON e command pending, e continua a inviare richieste; per ridurre sovrapposizioni si definisce stop su failure/pending con indici successivi not_attempted. Le annotations MCP di link/drawing sono globali ma le action sono miste; export topology scrive file locali malgrado read_only. Nessuna modifica applicativa in questa fase.
- 2026-11-27 - Estensione dinamica A3c5: il batch SSH ora deve fermarsi e restituire job_id se una richiesta non e terminata; l helper `ssh_get_job_status_impl` esiste ma non e registrato nel tool e usa sempre il proxy host. La route proxy `GET /ssh/job/{job_id}` cerca il job nelle sessioni locali e restituisce il modello completo Job. Aggiunto polling `job_status` legato a node_name/proxy mapping, con status e tempi senza command/output per default; output solo su richiesta esplicita.
- 2026-11-27 - Raffinamento dinamico A3c3: la validazione preliminare esistente controllava solo alcuni campi; un parametro opzionale malformato in un'operazione successiva poteva far fallire una richiesta dopo gli effetti delle precedenti. Prima dell'esecuzione SSH si validano quindi tipi e limiti dei parametri per tutti gli elementi, oltre a classificare i risultati JSON per tipo di operazione. Nessuna chiamata al controller/proxy per questa analisi.
- 2026-11-27 - Completate A3c1-A3c5: il batch drawing legacy usa la validazione tipizzata del planner e restituisce esiti/ID/stop; SSH read usa la POST e i filtri corretti con proxy per nodo; il batch pre-valida tutti i parametri e classifica completati/falliti/pending/incerti/non tentati; job_status interroga il proxy associato, redige output di default e distingue job assente, errori proxy e fallimento terminale. Allineati docstring, schema tool, discovery, README/instructions e annotation dei tool misti/export. `python -m compileall -q gns3_mcp/server/tools/drawing_tools.py gns3_mcp/server/tools/ssh_tools.py gns3_mcp/server/main.py` e `git diff --check` passano. Nessun test o controller/proxy live. Attivata A3d.
- 2026-11-27 - Mappatura dinamica A3d: l'AST dei tool MCP ha individuato azioni controller mutative in project/node/link/drawing, immagini, dischi, template, base-config, node_file e project_docs; le chiamate HTTP scriventi sono metodi distinti di `GNS3Client`, mentre POST di autenticazione e compatibilità sono letture/handshake e non vanno bloccati. Console/SSH sono batch misti, TFTP usa upload/delete sul proxy e l'HTTP client effettua GET verso URL scelti dal chiamante; export_topology_diagram scrive file locali. A3d viene suddivisa in policy comune, guard client GNS3, canali guest non classificabili, file/proxy/export e audit/docs. In read-only si nega un batch prima dell'esecuzione se contiene una singola azione mutativa; le route del proxy chiamate direttamente restano in H1 e non devono essere dichiarate coperte dalla policy MCP. Nessuna mutazione, test o controller/proxy live.
- 2026-11-27 - Riletto integralmente backlog.md dopo la compattazione: confermati A3d completata e C1 come prossima attivita; riallineati gli stati storici residui A2/A3, e avviata l'analisi C1 prima di modificare codice.
- 2026-11-27 - Analisi C1 prima dell'implementazione: inventariati `lab_inventory`, `lab_preflight`, `lab_link_preflight`, planner confermati di project create, node create, link batch, drawing e project README. Il project create puo aprire e selezionare un nuovo progetto; il node planner richiede progetto aperto, template/compute espliciti e nome univoco; link planner riconcilia operazioni in sequenza ma non offre rollback. Identita recuperabili: nome nodo esatto e coppia di endpoint/porte; il controller non conserva una chiave logica arbitraria. Le configurazioni guest e le verifiche necessitano workflow E1/E2, quindi C1 e stata scomposta in schema (C1a), diff read-only (C1b), apply/ripresa strutturale (C1c) e integrazione config/verifiche post-E1/E2 (C1d). Gli stati `unknown`/conflitto non autorizzano mutazioni, i segreti sono fingerprintati/redatti e nessuna API REST generica viene introdotta.
- 2026-11-27 - Completata C1a: aggiunti `LabPlanV1` e modelli strict per target project esistente/da creare, nodi, link/porte, note, intent configurazione e verifica; validazione cross-field di chiavi/nodi/link univoci, riferimenti node-key e dimensione canonicalizzata massima 1 MiB. `lab_plan(action="validate")` restituisce riepilogo senza proprieta, testo nota o parametri; HMAC process-local protegge fingerprint e digest da verifiche offline, invalidati al riavvio. Tool/discovery, README, instructions e nota versione aggiornati. `python -m compileall -q gns3_mcp/server` e `git diff --check` passano; nessun test/controller live. Attivata C1b.
- 2026-11-27 - Completata C1b: `lab_plan(action="diff")` legge inventario progetti, lock e stato di nodi/link/drawing/README, risolve progetto esistente o da creare e riusa i preflight A2 per nodi mancanti e link. Le differenze di proprietà sono subset dichiarativi e fingerprintati HMAC; coordinate e identità template/compute vengono confrontate senza aggiornare. I link sono identificati dagli endpoint/porte fisici; i duplicati pianificati o osservati ambigui sono conflitti. Note generate confrontando SVG e coordinate, README letto con distinzione file assente/vuoto; intent guest restano `not_executable`. Record incompleti/malformati, lock ignoti e risposte non canoniche non possono diventare create/successi; restano `unknown`. Nessuna chiamata scrivente e nessuna apertura progetto. Aggiornati tool/discovery, README, instructions, baseline e registro. `python -m compileall -q gns3_mcp/server` e `git diff --check` passano. Nessun test/controller live; import runtime non disponibile perché l'interprete predefinito non ha `pydantic`/`fastmcp`. C1a/C1b completate; C1c attiva.
---

## Catalogo tecnico delle estensioni

## Scopo e perimetro

Questo documento è il catalogo unico delle estensioni funzionali che si possono valutare per portare GNS3 MCP da operatore di un progetto già predisposto a strumento capace di preparare, configurare, avviare, verificare e trasferire laboratori dalla chat.

La baseline è il checkout descritto in [GNS3-MCP-ACTUAL-VERSION.md](GNS3-MCP-ACTUAL-VERSION.md): versione 0.61.0, commit db822e468277c5b374455be0530bf5cdbc274bd8, analizzato il 26 novembre 2026. La documentazione dell'API GNS3 consultata espone una specifica v3.1.0a7; ogni endpoint va verificato sulla versione effettiva del controller prima di implementarlo. Questo è un catalogo di proposte, non dichiara che tali estensioni esistano già.

L'obiettivo è elencare capacità concrete senza riproporre strumenti già presenti. Le funzionalità amministrative, la GUI e le operazioni distruttive restano aree separate dal normale flusso di creazione di un laboratorio.

## Risposta breve: gestione delle immagini

Sì. Si può estendere l'MCP per gestire immagini che l'utente ha già e può usare: immagini già presenti sui compute GNS3 oppure file forniti dall'utente e trasferibili al server. GNS3 pubblica API per elencare e verificare la compatibilità delle immagini, caricarle o sincronizzarle, installarle da definizioni appliance, creare dischi QEMU e rimuovere immagini. Espone inoltre inventario, installazione appliance e gestione dei template.

Il flusso non consiste nel passare un file immagine direttamente a un progetto. L'MCP dovrebbe verificare dove si trova il file, il compute di destinazione, formato e compatibilità, spazio e checksum; quindi collegarlo a un template con tipo di nodo, memoria, CPU, console, schede e parametri appropriati. Solo allora può creare nodi da quel template. GNS3 documenta sia la gestione centralizzata delle immagini sia il legame fra immagine e impostazioni del template QEMU.

La guida Image Manager elenca, tra i formati, .bin, .image, .iol, .qcow2 e .vmdk. L'elenco non va assunto come garanzia che ogni estensione o compute sia compatibile: prima dell'installazione si deve usare il controllo di compatibilità del controller e verificare la versione GNS3.

Il file deve essere accessibile al processo MCP o trasferibile con l'API dal client; se è già su un compute remoto, il flusso deve poterlo individuare lì senza copiarlo inutilmente. L'MCP non dovrebbe cercare, scaricare o distribuire immagini soggette a licenza: lavora con file forniti o autorizzati dall'utente e ne conserva hash e provenienza. La disponibilità e i formati accettati dipendono dal controller, dal compute e dal tipo di nodo.

## Legenda

| Stato | Significato |
|---|---|
| **Presente** | Esposto oggi dall'interfaccia MCP 0.61.0. Non va ricreato come estensione. |
| **Parziale** | Esistono primitive o implementazioni interne, ma non il flusso MCP completo necessario. |
| **Mancante** | Non è esposto o implementato nel server corrente. |
| **Opzionale** | Utile a specifici utenti o amministratori; non è necessario per il flusso base di laboratorio. |
| **Da verificare** | L'API pubblica corrente lo elenca, ma payload, limiti e compatibilità vanno provati sulla versione GNS3 supportata. |

## Baseline: capacità già disponibili

Queste capacità fanno parte del prodotto corrente e vengono trattate come prerequisiti o componenti da riusare, non come nuove proposte:

- Connessione e stato del controller, autenticazione, retry/reconnect e rilevamento della versione.
- Elenco, creazione, apertura, chiusura e cancellazione di progetti. L'apertura usa un nome esatto; molte operazioni successive dipendono dal progetto selezionato nel contesto.
- Elenco nodi, creazione da template già esistente, lettura e modifica di proprietà, avvio/arresto/sospensione/riavvio e cancellazione. Sono supportati batch e selezione per pattern; la cancellazione per pattern ha anteprima e conferma.
- Lettura dei link e batch di collegamento/scollegamento, con prevalidazione parziale.
- CRUD dei disegni, note/README del progetto ed esportazione del diagramma SVG/PNG.
- Console Telnet batch, sessioni e buffer; SSH via proxy per comandi, configurazione, stato, cronologia e job.
- Lettura/scrittura di file per nodi Docker e configurazione di rete Docker.
- Operazioni client TFTP e HTTP attraverso il proxy.
- Elenco e dettaglio dei template, risorse di progetto/nodi/link/disegni/sessioni/proxy e report topologico; notifiche MCP; prompt guidati; ricerca e query delle risorse.

La lettura degli snapshot esiste in parte nel client/codice risorse, ma non è una funzionalità MCP registrata. Perciò il ciclo snapshot è **mancante**, non “già supportato”. I tool batch attuali non garantiscono transazioni atomiche. L'analisi dettagliata dei limiti è in [GNS3-MCP-ACTUAL-VERSION.md](GNS3-MCP-ACTUAL-VERSION.md).

## Indice di copertura delle aree GNS3

| Area | Stato MCP 0.61.0 | Estensione senza duplicazioni |
|---|---|---|
| Connessione e selezione laboratorio | Connessione presente; progetto corrente mantenuto nel contesto | Profili server e destinazione esplicita server/progetto/compute |
| Progetti | CRUD base presente | Statistiche, modifica metadati, lock, duplica, export/import e backup |
| Nodi | CRUD operativo, proprietà e stati presenti | Duplica, isolamento, creazione batch dichiarativa, controlli specializzati, file GNS3 oltre Docker |
| Link e topologia | Elenco, connessione/sconnessione e disegni presenti | Modifica/filtri/reset, PCAP, statistiche e marcatori |
| Template | Lettura presente; creazione nodo da template presente | Crea, duplica, modifica, elimina, base config e validazione |
| Immagini e appliance | Nessun flusso MCP d'inventario/installazione/trasferimento | Inventario, compatibilità, upload/sync, installazione controllata e template |
| Snapshot | Non esposti come tool o risorse | CRUD completo, restore e checkpoint |
| Compute e risorse | Non esposti come inventario/capacità gestita | Stato, capacità, immagini, VM, Docker, pool e posizionamento |
| Configurazione apparati | Canali console/SSH presenti | Libreria verifiche, profili dichiarativi, trasferimento file non Docker |
| Portabilità | Export del solo diagramma | Export/import/duplica progetto e manifest dipendenze |
| Controller e accesso | Non esposti come gestione amministrativa | Impostazioni, utenti, ACL e API key come profilo opzionale |
| Sicurezza del proxy | Protezioni non uniformi; dettagli nell'analisi corrente | Autenticazione/autorizzazione, confinement, allowlist e audit come prerequisiti |

## Catalogo delle estensioni

### A. Fondamenta per operare sul laboratorio corretto

#### A1. Profili di connessione e destinazione esplicita — Completato con modello single-operator HTTP

Scomposizione dinamica: **A1a** profili controller e contesto operatore per processo; **A1b** project_id esplicito nella selezione/apertura, chiusura e cancellazione (completato); **A1c** etichetta diagnostica del server senza credenziali. Il compute_id rimane un target esplicito nelle API specializzate B7/F3; il posizionamento dei nodi resta F2 per evitare doppioni.
- **A1a1 (completata, documentata):** ogni controller/profile viene avviato come una voce MCP e un processo dedicato, con il proprio environment e AppContext; non esiste selezione dinamica del controller dentro un processo.
- **A1a2 (completata, verifica statica):** HTTP/SSE è single-operator per processo. Gli handler ricevono il medesimo AppContext di lifespan; project selection, console, buffer/cursore notifiche, risorse e stato SSH proxy non sono segregati per MCP session. La `MCP_API_KEY` è condivisa dal processo e autentica l'accesso, non fornisce identità per client. README/instructions/help lo dichiarano e `build_http_app()` emette warning runtime. Contesti indipendenti richiedono processi, listener, chiavi e credenziali GNS3 distinti. Questo è il confine supportato ora.
- **A1a3 (opzionale, futura):** implementare isolamento effettivo per MCP session nello stesso processo HTTP. FastMCP 2.13.0.2 fornisce `Context.session_id`, ma la separazione deve includere project selection, console, buffer/cursor ed eventi di notifica, risorse, sessioni lato SSH proxy, e cleanup affidabile alla chiusura o inattività. Accettazione: due sessioni HTTP concorrenti possono selezionare progetti diversi senza condividere sessioni/output/notifiche/azioni SSH; nessuna risorsa/tool globale aggira il confine; sessioni inattive vengono ripulite senza interrompere quelle attive. Non iniziare finché il deployment multi-tenant non è requisito.
- **A1c (gia coperta):** `gns3_connection` restituisce `server` (schema/host/porta) in check, retry e reconnect; evitare di duplicare questa identita con un secondo campo.
Permettere di nominare e selezionare controller diversi (locale, GNS3 VM, remoti), mantenendo credenziali fuori dai parametri dei tool. Rendere espliciti gli identificatori di server, progetto e, quando serve, compute nelle operazioni sensibili.

Il risultato e l'anteprima devono riportare sempre destinazione, nome e ID del progetto. Il progetto corrente può restare una scorciatoia compatibile, ma operazioni multi-progetto, export/import, ripristino o cancellazione devono ricevere un target non ambiguo. Impedire che due progetti omonimi su server diversi vengano confusi.

- **A1b (completata, verifica statica):** `project(open)` accetta UUID o nome esatto univoco; `close` accetta un UUID esplicito o il progetto selezionato; `delete` accetta UUID o nome esatto univoco con la conferma esistente. Specificare nome e UUID insieme e fornire nomi duplicati sono errori. All?avvio viene selezionato automaticamente solo l?unico progetto aperto. Al cambio di progetto si chiudono le sessioni console condivise; si preserva lo stream controller e si rimuove solo lo stream del progetto lasciato/invalidato. Compilazione Python e `git diff --check` passano; nessuna prova runtime su controller.


#### A2. Inventario e controllo dei prerequisiti - A2a/A2b/A2c completate

Le risorse correnti permettono di leggere molti oggetti, ma manca un controllo coerente prima di eseguire un piano. Aggiungere una vista unificata di progetto, template, immagini, compute, nodi, link, porte, stato e requisiti hardware. Evidenziare in anticipo template o immagini mancanti sul compute corretto, porte occupate, nodi incompatibili e limiti noti.

Le verifiche devono distinguere tra “dato letto dal controller”, “dato stimato” e “non verificabile”. Non dichiarare che una VM è pronta solo perché il controller ha accettato la creazione.

- **A2a (completata, verifica statica):** `lab_inventory` aggrega progetti/topologia, template, inventario immagini controller-level, definizioni appliance locali (`update=false`) e compute. `project_id` esplicito seleziona un progetto; se omesso si usa il selezionato quando presente. Le liste Docker/VM/interfacce vengono consultate soltanto per un `compute_id` esplicito, con errore/stato indipendente per fonte. Ogni sezione dichiara API, ambito, timestamp/stato; campi sensibili sono esclusi. L'occupazione porte è derivata dai link letti. IOU `path` e QEMU `cdrom2_image` sono inclusi nell'allowlist. Tool registrato in `main.py`, discovery e README/instructions aggiornati; compilazione statica e whitespace passano; nessun test/controller live.
- **A2b1 (completata, verifica statica):** `lab_preflight` accetta 1-32 candidati `{node_name, template_id, compute_id}` con input Pydantic strict, nomi univoci e target espliciti. Risolve template e compute esatti; riporta stato connessione/capability e parametri hardware dichiarati, incluso QEMU `maxcpus`. CPU totale/uso e memoria grezza sono solo contesto: non si inferisce capacita libera o una soglia CPU allocabile. Nessun nodo viene creato.
- **A2b2 (completata, verifica statica):** verifica reference Docker, nome VM VirtualBox, path VMware e mapping Cloud sull'inventario del compute esplicito. Per QEMU/IOS/IOU richiede match esatto path/tipo e `availability=available` nel catalogo controller; `missing`/`unavailable`/`invalid` sono bloccanti, mentre stato availability non noto o match multipli sono `unknown`. Anche un'immagine controller-level disponibile non prova la presenza/leggibilita sul compute; licenza/runtime IOU e peer UDP restano non verificati.
- **A2b (completata, verifica statica):** `lab_preflight` produce per ogni candidato check con evidenza `observed`/`estimated`/`unknown`; le fonti riportano API, scope, timestamp, esito e conteggio senza duplicare gli inventari. `blocked` richiede un requisito sicuramente non soddisfatto; l'incertezza non diventa successo. Le risorse non garantiscono spazio allocabile e la readiness runtime resta `not_proven`. Tool read-only, nessuna mutazione.
- **A2c1 (completata, verifica statica):** `lab_link_preflight(project_id, links=[...])` richiede project ID e 1-64 link candidati. Ogni endpoint usa `node_id` esatto e uno fra `port_name` esatto o coppia `adapter_number`/`port_number`; riusa la risoluzione di `LinkValidator`, non apre il progetto e distingue porta presente/assente da metadata incompleti. Una lista porte esplicitamente vuota è completa; campi assenti, voci malformate o mapping ambiguo sono `unknown`. Nodi e link provengono da GET separati, quindi non costituiscono uno snapshot atomico. Tool registrato in `main.py`/discovery e documentato in README, instructions e appendice baseline; `compileall` e `git diff --check` passano.
- **A2c2 (completata, verifica statica):** costruisce occupazione dai link esistenti e prenota localmente ogni coppia `(node_id, adapter_number, port_number)` dell'intera richiesta. Un endpoint già occupato o richiesto da più link è `blocked`; endpoint/link malformati o occupancy incompleta restano `unknown`. Occupazioni certe restano bloccanti anche se altri link sono incompleti. La simulazione non chiama `create_link` e non promette che una porta resti libera dopo le GET separate. `compileall`, `git diff --check` e controllo whitespace passano.
- **A2c (completata, verifica statica):** `lab_link_preflight` risolve porte, controlla link correnti e simula prenotazioni batch per 1-64 connessioni candidate senza mutare il progetto. `port="auto"` è escluso perché la porta viene scelta al momento della creazione. Nodi e link sono letture separate, non atomiche; il risultato non prenota la porta. Registrazione e documentazione sono incluse.
- **Criteri di accettazione A2:** nessuna mutazione; target di progetto/compute non ambiguo; risultati parziali preservano le fonti leggibili; ogni conclusione distingue `observed`, `estimated` e `unknown`; nessun segreto passa nel riepilogo; i controlli specifici esistenti restano fonte di verità e vengono riusati, non duplicati.

#### A3. Anteprima, applicazione e policy - completata con A3a/A3b1/A3b2a-h/A3c1-A3c5/A3d1-A3d5

Standardizzare tre modalità: ispezione, piano/anteprima e applicazione. Ogni batch restituisce l'esito di ciascuna operazione, gli ID creati, gli errori e le azioni già applicate prima del fallimento. L'anteprima deve indicare cosa cambierà e su quale target.

Aggiungere una modalità sola lettura configurabile e regole per le azioni modificative. Le chiamate console e SSH possono modificare il dispositivo anche se l'API GNS3 è in sola lettura: la policy deve tenerne conto. Le cancellazioni per pattern già protette vanno mantenute; snapshot restore, import, eliminazioni e sostituzioni d'immagine/template necessitano di salvaguardie equivalenti.

- **A3a (completata, revisione read-only):** i tool recenti per immagini, template, Docker e dischi QEMU costruiscono spesso preview SHA-256 e rileggono lo stato. `project(delete)` ha dry-run senza fingerprint; `project(create)`, `node(create/set/delete esatto)`, link, drawing CRUD e scrittura file sono invece mutazioni dirette. Link, drawing, console e SSH eseguono sequenze senza transazione. Il read-first console limita solo il primo accesso del nodo. `TOOL_REGISTRY` e le annotations MCP sono metadata descrittivi e non enforcement runtime.
- **A3b1 (completata, verifica statica):** `project(action="create")` mostra server, nome/path, conteggio progetti visibili, progetto selezionato ed effetti create/open/cambio contesto. Richiede `confirm=True` e l'hash; alla conferma rilegge nomi visibili e selezione, e se lo stato cambia restituisce un nuovo piano senza mutare. Se create riesce e open fallisce, verifica lo stato e conserva l'ID nel risultato parziale. La collisione del nome non puo essere prenotata atomicamente. README, instructions e discovery aggiornati. `compileall` e `git diff --check` passano; nessun test/controller live.
- **A3b2 (completata, verifica statica):** catalogati target, reversibilita, rischio e impatto delle mutazioni legacy. A3b2a-d, A3b2f link, A3b2g drawing e A3b2h README sono implementate; A3b2e ha completato l'audit. File guest-side resta in A3d.
- **A3b2e (completata, audit read-only):** `link(action="batch")` valida preliminarmente connect/disconnect su una sola fotografia iniziale, non simula l'ordine/occupazione risultante e applica REST in sequenza. La route GNS3 `/links/batch` accetta solo create, continua dopo errori per-link e non e una transazione. DELETE link non ha If-Match; GET/PUT con ETag/If-Match e utile al futuro D3. Drawing CRUD/batch e diretto senza ETag; `create_drawing_impl` incapsula errori come JSON, e il batch puo conteggiarli erroneamente come successo (fix A3c). `create_text_svg` escapea il testo ma non tutti gli attributi interpolati; `update_drawing` accetta SVG arbitrario, percio A3b2g include validazione/limiti. `project_docs(update)` sovrascrive con POST e fa readback, ma non ha conferma hashata ne If-Match; il README puo contenere credenziali e va redatto. `node_file(write/configure_network)` modifica il guest e resta in A3d. Nessuna mutazione o test eseguito.
- **A3b2f (completata, verifica statica):** `link(action="batch")` e instradato a `link_batch_plan_impl`; il target puo essere il project_id esplicito o quello selezionato. Preview HMAC process-local lega server, progetto, operazioni normalizzate, snapshot canonico di progetto/nodi/link, ID e porte risolti. Simula occupancy in ordine, rilascia endpoint solo al disconnect corrispondente, riserva entrambi gli endpoint al connect e blocca riuso/conflitti. Lista porte assente/None produce `unknown`, lista vuota e bloccante; inventario progetto/nodi/link incompleto blocca. La conferma ricostruisce il piano e richiede hash esatto. Prima di ogni chiamata rilegge lo snapshot e interrompe se differisce; dopo ogni create/delete rilegge e verifica l'unico delta atteso. Esiti incerti/API error interrompono senza retry cieco e marcano le operazioni successive non tentate. Non usa `/links/batch`: la sequenza puo mescolare create/disconnect e richiede riconciliazione per request. Nessun rollback/If-Match; le GET sono separate e resta TOCTOU. Tool annotations/discovery, README, instructions e nota baseline aggiornati. `python -m compileall -q gns3_mcp/server/tools/link_plan_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live.
- **A3b2g (completata, verifica statica):** il tool `drawing` usa `drawing_plan_impl` per create/update/delete e batch create, con target project UUID esplicito o progetto selezionato. Il piano HMAC-SHA-256 lega URL server, progetto, suo stato/lock, snapshot completo dei drawing (incluso l'SVG osservato) e payload; SVG/testo non appaiono nel preview o nei risultati. Update/delete richiedono l'UUID del drawing e il record deve essere presente nel progetto. La prima GET `/projects/{id}/locked` legge il lock (non presente nella lista progetti), poi il piano controlla progetto aperto e sbloccato. Prima di ogni POST/PUT/DELETE rilegge il progetto, lock e inventory; dopo ogni richiesta verifica il delta e gli ID osservati. Il batch ammette al massimo 64 create sequenziali e si ferma al primo fallimento/incertezza senza retry cieco o rollback. Il client GNS3 v3.1.0a7 non espone ETag/If-Match per drawings, quindi resta la gara tra ultima lettura e mutazione. Verifica: compileall di planner, client, interface, main ed export helper; `git diff --check`; nessun test o controller live. Il percorso MCP riconosce risposte JSON con `error`; il helper legacy non registrato resta da correggere/ritirare in A3c.
- **A3b2h (completata, verifica statica):** `project_docs(action="update")` produce piano redatto con progetto/stato, esistenza e SHA-256/byte/caratteri di README precedente e proposto; HMAC process-local lega il testo completo senza esporlo. Conferma esatta dopo nuova lettura di progetto/file; POST seguito da readback esatto anche se la chiamata segnala errore. Il client distingue file assente (404) da file vuoto; stringa vuota supportata, massimo 1 MiB per contenuto corrente/proposto. Risultati classificano verificato, effetto osservato dopo errore, nessuna modifica o incerto e non eseguono retry ciechi. GNS3 project-file non espone If-Match: resta TOCTOU. Route consente accesso al file senza aprire la topologia; file guest-side esclusi. Planner, client/interface, wrapper/discovery e documentazione aggiornati; `compileall` e `git diff --check` passano, nessun test/controller live.
- **Classificazione A3b2 (evidenza statica):** `project(create)` ha gia piano hashato; `project(delete)` ora ha fingerprint; open/close cambiano contesto. `node(create/set/delete)` hanno i piani A3b2a-d e le relative limitazioni/risultati parziali documentati. Per le restanti mutazioni si applicano le distinte garanzie A3b2f (link batch), A3b2g (drawing), A3b2h (README); node_file/configure_network, TFTP/HTTP e console/SSH sono operazioni guest-side da coprire in A3d.
- **A3b2a (completata, verifica statica):** `node(action="create")` restituisce una preview e richiede `confirm=True` con `expected_plan_sha256` esatto. Risolve progetto corrente, template via ID o nome univoco e compute; blocca progetto non aperto, compute disconnesso e nome duplicato; connessione sconosciuta resta un warning. Il fingerprint process-local HMAC-SHA-256 lega progetto/template/compute, inventario nodi, coordinate e proprieta; prima del POST vengono riletti di nuovo template/progetto/compute e il nome nodo viene ricontrollato. Il template viene poi creato via ID esatto. I valori delle proprieta restano omessi/redatti dalla preview, dall'errore di update e dalla risposta delle proprieta non applicate. La creazione e i successivi update non sono transazionali e un errore puo lasciare il nodo, il cui ID e conservato quando noto. Aggiornati schema/discovery, README, instructions e questa analisi baseline; rimosso `idempotent` dal metadata globale del tool multi-action. Verifica: `python -m compileall -q gns3_mcp/server/tools/node_tools.py gns3_mcp/server/main.py` e `git diff --check` passano; nessun test/controller live. Riavvio server invalida la conferma perche cambia la chiave HMAC.
- **A3b2b (completata, verifica statica):** `project(action="delete")` mostra server, UUID/nome/path/stato/lock, progetto selezionato e effetto sul contesto; conteggio e fingerprint dei nodi solo per progetto aperto, mentre per progetto chiuso il conteggio resta unknown. Conferma con hash SHA-256 esatto e rilettura del target/inventario; piano cambiato blocca la mutazione. Dopo DELETE rilegge progetti: distingue assenza verificata, errore con progetto visibile (potenzialmente parziale), risposta accettata ma ancora visibile e inventory non verificabile. L'outcome incerto invalida la selezione MCP per non conservare sessioni stale. GNS3 non fornisce DELETE condizionale o rollback; restano TOCTOU e cleanup parziale. Aggiornati discovery/schema, README/instructions e baseline; `compileall` e `git diff --check` passano, nessun test/controller live.
- **A3b2c (completata, verifica statica):** `node(action="delete")` crea un piano HMAC-SHA-256 process-local per ogni target esatto/lista/pattern e richiede conferma hashata. Il piano include progetto, ID/stato/lock nodi e link incidenti; lock attivo/ignoto e progetto chiuso bloccano. Nuova lettura prima del DELETE e tra nodi nel batch; post-check di node/link per ciascun DELETE, pulizia SSH solo dopo assenza osservata e stop sui risultati incerti/parziali. Pattern e nomi vengono verificati alla fine per identificare nuovi nodi non inclusi nel piano. Le GET di progetto/nodi/link non sono atomiche. Il controller 3.1 rimuove link incidenti prima di distruggere il nodo e puo lasciare effetti parziali. Rimangono gara TOCTOU e l'assenza di prova durevole dopo timeout. `compileall` e `git diff --check` passano; nessun test/controller live.
- **A3b2d (completata, verifica statica):** `node(action="set")` usa preview e conferma HMAC process-local con target e parametri fingerprintati, output privo di valori arbitrari, preflight dei tipi/stati, collisioni di nome e lock del progetto, ETag/If-Match per PUT e riconciliazione per target. Configurazione e azioni di stato sono due stadi distinti; un PUT con errore o campi non applicati impedisce la transizione. Le azioni lifecycle non supportano precondizioni condizionali. La modifica porte dello switch richiede link assenti, controllati su GET separata e ricontrollati prima del PUT; resta una gara tra lettura link e aggiornamento nodo. Il controller non rende atomica la sequenza, quindi possibili esiti parziali sono restituiti per nodo. Aggiornati client/interface, handler/tool descriptions, README, instructions e baseline. `compileall` e `git diff --check` passano; nessun test/controller live.
- **A3b2e (completata, audit read-only):** link batch valida connect/disconnect contro le GET iniziali e poi muta in sequenza; l'endpoint nativo `/links/batch` e solo per create, riporta esiti per-link e continua dopo errori ma non e transazionale. Drawing CRUD/batch non offre ETag e il batch puo interpretare JSON di errore come successo (A3c); SVG generato escapea il testo ma non tutti gli attributi, mentre update accetta SVG fornito liberamente. README progetto e sovrascritto via POST senza If-Match, puo contenere segreti e ha readback ma non conferma hashata. File nodo/configurazione rete agiscono sul guest e restano in A3d. Task distinti: A3b2f link, A3b2g drawing, A3b2h README.
- **A3c (completata, verifica statica):** uniformati helper drawing legacy, SSH read, batch SSH e polling job; metadata, discovery e istruzioni descrivono risultati sequenziali senza atomicità/rollback. Dettaglio e limiti nelle sotto-attività.
- **A3c1 (completata, verifica statica):** `create_drawings_batch_impl` resta interno/non registrato ma valida l'intero input con il normalizzatore typed del planner pubblico e il limite 64 prima delle POST. Riconosce errori JSON top-level e annidati, estrae `drawing.drawing_id` e riporta outcome per indice/target, ID creati e restanti `not_attempted`; stop su errore, eccezione o risposta non verificabile. L'inventario non è riconciliato da questo helper legacy, quindi in caso di errore l'effetto resta incerto. Esiti sintetici non includono SVG.
- **A3c2 (completata, verifica statica):** `ssh_read_buffer_impl` usa `POST /ssh/read_buffer`, passa tutti i filtri e segue il proxy mappato al nodo quando l'override è omesso; accetta proxy esplicito. Risposte proxy con errore/regex invalido non sono presentate come letture valide. Default `session_timeout` del batch allineato a 14400 secondi.
- **A3c3 (completata, verifica statica):** SSH batch valida tipi e limiti dei parametri di tutte le operazioni prima di inviare richieste. Poi classifica configure, command/job, read, job_status e disconnect secondo la risposta di ciascuna helper; restituisce target e outcome per indice in `completed`, `failed`, `pending`, `uncertain`, `not_attempted`, conserva `job_id` e si ferma a errore/pending/incertezza. Sequenza non transazionale, senza rollback o retry impliciti.
- **A3c4 (completata, verifica statica):** aggiornati wrapper/schema/docstring SSH, `TOOL_REGISTRY`, README e instructions. Rimosse annotations globali fuorvianti da link/drawing a action miste; export SVG/PNG è dichiarato come scrittura locale e non idempotente. Discovery marca mutativi console/SSH/node/node_file/TFTP, e read-only HTTP client.
- **A3c5 (completata, verifica statica):** aggiunta l'operazione SSH `job_status` che richiede node_name e UUID job canonico e usa il proxy associato al nodo. Default include stato, timestamp e byte output, non command/output; `include_output=true` abilita contenuto/error. Job running resta `pending`; 404 job assente, errore proxy incerto e job terminal failed sono distinti. L'endpoint proxy restituisce internamente il modello Job completo, filtrato dal wrapper MCP prima della risposta.
- **A3d (completata, verifica statica):** la policy process-level blocca mutazioni controller, guest e file invocate dai tool MCP. Preview/letture restano disponibili; `project(open/close)` e lifecycle nodi sono cambi di stato GNS3. Comandi guest e HTTP a URL arbitrari sono fail-closed. Configurazione/disconnessione sessioni e subscription locali restano consentite. L'accesso diretto alle route SSH-proxy non ricade nella policy MCP e resta in H1.
- **A3d1 (completata):** `GNS3_MCP_MUTATION_POLICY=allow|read_only`, default `allow` per compatibilità; valori sconosciuti impediscono l'avvio. `mutation_policy.py` fornisce helper e `guard_controller_mutation`; `app_lifespan` valida e logga lo stato.
- **A3d2 (completata):** tutti i 33 metodi GNS3Client con POST/PUT/DELETE mutativi sono guardati (audit AST 33/33). Coperti project create/open/close/delete; nodi/lifecycle; link/drawing; immagini/upload/install, Docker, dischi QEMU; template/base-config; file nodo e README. Authentication e compatibility check sono POST non mutativi e restano consentiti. Le preview non chiamano metodi scriventi.
- **A3d3 (completata):** in read-only console `send`, `keystroke`, `send_and_wait` con comando o auto-paginazione sono bloccati; SSH `command` anche su `node_name="@"` è bloccato senza classificare show/config; HTTP client è interamente bloccato per URL arbitrari. Un batch console/SSH che include una sola operazione bloccata viene rifiutato prima di connessioni/esecuzioni. Letture, wait-only e gestione locale sessioni sono consentiti.
- **A3d4 (completata):** TFTP upload/delete ed export SVG/PNG locale sono bloccati; list/status/download TFTP restano letture. `node_file` e `project_docs` sono protetti dai guard dei metodi GNS3Client. Direct proxy routes non ereditano la policy del processo MCP; usarle richiede H1.
- **A3d5 (completata):** `.env.example`, README, instructions, status `gns3_connection(check)`, tags e `TOOL_REGISTRY` descrivono policy, default e scope. Verifiche: `compileall -q gns3_mcp/server`, `git diff --check`, audit AST 33/33 e ricerca di richieste/file writer diretti; nessun test/controller/proxy live.

### B. Immagini, appliance e template

#### B1. Inventario immagini controller-level — Mancante

L'endpoint pubblico GET /v3/images documenta filtri per tipo, disponibilità e nome esatto. Il relativo schema restituisce nome file, percorso, reference, tipo immagine, dimensione, checksum/algoritmo, stato di disponibilità ed eventuali timestamp/errori. Esporre un tool MCP read-only che supporta tali filtri e non modifica file.

Lo schema Image pubblicato non include compute_id: il tool deve dichiarare che l'inventario è quello esposto dal controller e non presentarlo come mappa di file verificati su ciascun compute. Non dedurre disponibilità fisica dal solo nome o percorso.

#### B1b. Localizzazione delle immagini per compute — Da verificare

Indagare, senza mutazioni, se l'API Compute, le definizioni dei template o altre API GNS3 consentano di provare su quale compute si trovi un'immagine e se sia leggibile dal nodo target. Registrare le evidenze e la versione della specifica/server. Se non esiste un dato verificabile, marcare solo questa specifica capacità come scartata per limite dell'API e mantenere l'inventario globale, che resta utile.

#### B2. Verifica di compatibilità e requisiti — In corso

L'API v3.1.0a7 espone un catalogo delle dimensioni immagini note e un endpoint di compatibilità che riceve da 1 a 1000 checksum MD5 di 32 caratteri esadecimali. Il risultato associa ciascun checksum alle definizioni appliance corrispondenti e può riportare immagini mancanti o scaricabili.

Esporre entrambe le operazioni in un tool read-only: consultare il catalogo dimensioni oppure controllare una lista di checksum. Non calcolare checksum leggendo percorsi arbitrari del filesystem MCP in questa fase; l'utente può fornire checksum già calcolati. La compatibilità con una definizione non dimostra che un'immagine sia installata, raggiungibile dal compute scelto, avviabile o utilizzabile legalmente. Il check non carica né scarica file.

Mostrare i risultati senza trasformare un match parziale in un esito “pronto”: appliance, checksum, immagini richieste e file mancanti restano distinti.

Mostrare limiti e requisiti del template risultante: RAM, vCPU, console, dischi, adapter, piattaforma e impostazioni specifiche dell'emulatore. Non inventare parametri che l'API o l'appliance definition non attestano.

#### B3. Trasferimento, upload e sincronizzazione — In corso

Per il primo incremento, caricare un singolo file locale esplicitamente indicato dall'utente tramite POST /v3/images/upload/{image_path}, con body binario in streaming. Il processo MCP può leggere soltanto file sotto directory autorizzate tramite GNS3_IMAGE_UPLOAD_ALLOWED_DIRS; il limite massimo di byte e il timeout sono configurabili. Target server, nome file, dimensione e possibile collisione vanno mostrati prima dell'upload. L'esecuzione reale richiede confirm=true; sovrascrivere un nome già presente richiede anche overwrite=true. Il nome di destinazione è il basename del file, senza percorsi arbitrari.

Installare automaticamente appliance durante l'upload è una mutazione aggiuntiva: consentirlo solo con install_appliances=true e conferma esplicita. L'API supporta anche subdirectory relative, ma il primo incremento le omette per ridurre errori di percorso. L'API controller v3.1.0a7 riceve application/octet-stream, ha privilege Image.Allocate e restituisce metadati dell'immagine e possibili risultati di installazione template.

La sincronizzazione fra directory/compute usa invece un job asincrono separato, con dry_run e force_checksum; non unirla all'upload nello stesso tool. Gestire job e progressi in un task successivo solo dopo averne definito l'ambito per-compute.

Gestire file grandi con streaming, limiti espliciti, timeout e messaggi d'errore chiari. Non restituire il binario o inserirlo in base64 nelle risposte MCP.

#### B4. Installazione guidata di appliance e immagini — Implementata in working tree (verifica statica)

L'API documenta GET /v3/appliances e GET /v3/appliances/{id}, con update=false predefinito per non aggiornare il registry online. POST /v3/appliances/{id}/install crea un template e accetta una versione facoltativa; richiede Appliance.Allocate. Il primo tool offre ricerca e dettaglio delle definizioni locali, poi preview e conferma per creare il template. Se sono presenti più versioni, chiedere quale versione usare. L'installazione del template non deve scaricare immagini: la risposta deve mostrare i riferimenti ai file richiesti e avvertire che la loro disponibilità sul compute non è provata dall'inventario controller-level.

POST /v3/images/install è un'operazione distinta: tenta di creare template tramite corrispondenza checksum delle immagini già gestite da GNS3 e riporta elementi creati/skippati. Un secondo tool può fare preview usando l'inventario/compatibilità corrente e richiedere conferma per l'installazione. Non confondere “creare template da immagini presenti” con “scaricare immagini”.

Il tool anteprima i checksum compatibili e, dopo la conferma dello stesso insieme atteso, chiama l'endpoint globale senza body: l'API non consente di limitare la mutazione a checksum selezionati. L'esito espone quindi il perimetro globale e i template saltati. Rimane una finestra di gara fra la verifica MCP e la mutazione controller, non eliminabile dal contratto pubblico consultato.

Non presumere l'esistenza di un endpoint per caricare qualsiasi definizione appliance: la specifica consultata documenta elenco/dettaglio appliance, aggiunta versione e installazione. La creazione/importazione di definizioni locali va aggiunta solo se la versione supportata fornisce un percorso documentato.

#### B5a1. Creazione template QEMU custom da disco HDA — Implementata (verifica statica)

Creare un template QEMU con un'immagine disco HDA già presente e `available` nell'inventario controller-level. Verificare che il path indicato corrisponda esattamente a una voce QEMU disponibile, che il nome/versione non collida e che i parametri hardware siano entro i limiti noti. Produrre preview e fingerprint del piano; alla conferma rileggere immagine e template, poi inviare un payload MCP costruito con campi consentiti (nome, tipo, path HDA, RAM, CPU, adapter, console, piattaforma e disco). Non accettare un body REST arbitrario e non caricare né scaricare l'immagine durante la creazione.

#### B5a2. Aggiornamento, duplicazione e rimozione — Implementata (verifica statica)

Aggiornare solo campi consentiti dal tipo di template; duplicare preservando le impostazioni correnti; rimuovere con preview e conferma legate alla versione/dati riletti. Rifiutare update/duplicate/delete dei template `builtin`. Per delete chiamare sempre `prune_images=false`; le immagini devono essere gestite con funzioni dedicate. La OpenAPI non espone un endpoint read-only separato per l'uso, ma il servizio GNS3 branch 3.1 controlla i riferimenti dei progetti e rifiuta la cancellazione se il template è in uso; mostrare il limite nel preview e rispettare il rifiuto del controller.

#### B5a3. Creazione di altri tipi di template — In corso, scomposta per tipo

L'endpoint POST `/v3/templates` accetta un corpo estensibile, ma il servizio GNS3 applica uno schema Pydantic specifico per il tipo. L'MCP deve quindi costruire payload tipizzati e non esporre il body REST libero. Sotto-task:

- **B5a3a Dynamips:** piattaforme `c7200`, `c3725`, `c3745`, `c3600`, `c2691`, `c2600`, `c1700`; IOS esatto e `available` nell'inventario; opzioni di hardware coerenti con la piattaforma; preview/confirm. La route del controller verifica anche il file locale, ma l'inventario non dimostra che il file sia raggiungibile da un compute remoto.
- **B5a3b IOU:** path IOL esatto nell'inventario; campi adapters/RAM/console; avvertire che licenza IOU e runtime non sono provati dalla creazione template.
- **B5a3c Docker (core implementato):** `docker_template_create` accetta un reference esatto, `compute_id` esplicito e opzioni typed comuni; controlla compute, capabilities quando presenti, immagine esatta installata e collisione nome/versione. Preview SHA-256 e conferma rileggono lo stato; nessun pull implicito. Ambiente è incluso nel piano ma redatto nell'output.
- **B5a3c1 Docker avanzato (completato):** esposti `aux_type`, `extra_hosts`, `extra_volumes`, `extra_configs` e `custom_adapters` con limiti e validazione. I volumi sono path assoluti nel container e non consentono `..`; i file iniettati accettano target assoluti sicuri e contenuto cumulativo massimo 1 MiB. Ambiente e contenuti dei file sono fingerprintati ma redatti negli output/errori. Non si espone un body API arbitrario.
- **B5a3d1 VirtualBox (completato):** usare nome VM esatto da inventario compute e schema template VirtualBox typed (RAM, linked clone, adapters, console, headless, chiusura, porte e custom adapters). Confermare target compute e collisione template; il controller non verifica il VM name durante POST. RAM inventario resta grezza senza unità dichiarata e non viene copiata per default.
- **B5a3d2 VMware (completato):** usare `vmx_path` esatto da inventario compute e schema VMware distinto (linked clone, adapters, console, headless, chiusura, porte e custom adapters); confermare target/collisione e non confondere path remoto con filesystem MCP. La route template non verifica il file remoto: MCP ricontrolla l'inventario prima del POST.
- **B5a3e VPCS, Ethernet hub/switch e Cloud:** i tipi builtin coprono l'uso standard dei nodi, non template custom parametrizzati. Le API 3.1 accettano opzioni diverse per tipo: VPCS può selezionare `base_script_file`, `console_type` e `console_auto_start`; hub espone `ports_mapping`; switch espone porte con VLAN 1–4094, tipo access/dot1q/qinq ed EtherType ammessi. Cloud accetta mapping Ethernet, TAP o UDP. Implementare tool typed dedicati e riusare i template builtin per i casi standard. La creazione Cloud richiede un `compute_id` esplicito e un inventario compute per validare Ethernet/bridge; non è possibile attestare la disponibilità di un peer UDP remoto.

- **B5a3e1 VPCS:** creare template custom con nome/metadata, `base_script_file` filename sicuro e opzioni console; il contenuto si gestisce con B5b, senza duplicare l'API file.
- **B5a3e2 Ethernet hub/switch:** creare custom mapping porte; imporre indici/nome univoci, limite dimensione e validare enum, VLAN ed EtherType con le regole dello schema server. Per l'uso standard usare il builtin.
- **F3b Compute network interfaces:** inventory read-only via `/v3/computes/{compute_id}/compute/network/interfaces`, usando il route forward pubblico solo con il percorso fisso `compute/network/interfaces`; esporre campi non sensibili utili a Cloud, evitare un proxy per path libero.
- **B5a3e3 Cloud:** creare template con mapping typed Ethernet/TAP/UDP e target compute esplicito. Preflight tramite F3b per nomi Ethernet/bridge disponibili; validare formato TAP, porte e host/porta UDP. Dichiarare separatamente che la reachability del peer UDP non è dimostrata.
- **B5a3f:** creazione custom di NAT, Frame Relay switch, ATM switch e TraceNG scartata per la mappa schemi di `TemplatesService` nel branch 3.1, che non contiene questi tipi. NAT/Frame Relay/ATM restano utilizzabili tramite i rispettivi template builtin; riaprire se il server supportato espone una schema di creazione.

#### B5a1b. Altri slot e boot QEMU — Implementata (verifica statica)

Supportare riferimenti separati per HDB/HDC/HDD, CD-ROM, kernel, initrd e BIOS/firmware quando esposti dal modello QEMU della versione attiva. Verificare ciascun path contro immagini controller-level disponibili, includere tutti i checksum nel piano di conferma e non affermare che le immagini siano disponibili sul compute di destinazione.

#### B5b. Base configuration — Implementata (verifica statica)

Esporre elenco, lettura e aggiornamento dei file di configurazione base associati a un template: GET `/v3/templates/{template_id}/base-configs`, GET `/base-config/{filename}` e PUT dello stesso percorso con JSON `{"content": "..."}`. Non esiste un endpoint DELETE nella specifica v3.1.0a7; il PUT può creare un file nuovo, quindi non simula una cancellazione o una sostituzione di percorso arbitrario. Validare UUID e basename del file, limitare a 256 KiB UTF-8 sia il testo letto/scritto sia il contenuto remoto usato nel piano, distinguere preview/confirm per la scrittura e segnalare che il testo può contenere credenziali. I template builtin sono protetti; resta una finestra di concorrenza tra ultima lettura e PUT, perché l'API non espone una precondizione condizionale.

#### B6. Creazione e manutenzione dischi QEMU - B6a/B6b completate; B6a1 scartata

- **B6b0 Scope e identita (completata, verifica statica):** `GET /v3/access/users/me` restituisce l'utente autenticato e `is_superadmin`; il server 3.1 applica filtri al `GET /v3/projects` per gli utenti non-superadmin, mentre il superadmin vede tutti i progetti. Il preflight di resize/delete richiede il booleano `is_superadmin=true` verificato; risposta sconosciuta o identita non privilegiata blocca prima di leggere i riferimenti e prima di qualsiasi mutazione. I nodi dei progetti chiusi sono leggibili dal controller. L'endpoint e modellato in client/interface.
- **B6b1 Create locale (completata, verifica statica):** POST `/v3/projects/{project_id}/nodes/{node_id}/qemu/disk_image/{disk_name}` con schema QEMU create e privilegio `Node.Allocate`. Il compute scrive in `node.working_dir`; non valida il basename in modo sicuro, quindi MCP accetta soltanto nomi-file semplici. Elencare i file del nodo prima della POST per rilevare collisioni e dopo per verificare la creazione. Solo formati accettati dal backend; VMDK resta scartato in B6a1.
- **B6b2 Resize locale (completata, verifica statica):** PUT della route QEMU node-local con `extend` positivo in MiB; il compute rifiuta il nodo running e richiede il file esistente. Il preflight richiede superadmin verificato per rendere completo GET `/v3/projects`, legge nodi da tutti i progetti (anche chiusi), confronta riferimenti QEMU per percorso, controlla gli slot e blocca possibili overlay linked-clone. Preview/conferma SHA-256, limiti input e rilettura file implementati. L'API non espone capacita virtuale; risposta positiva e metadati file non provano il nuovo virtual size.
- **B6b3 Delete locale (completata, verifica statica):** DELETE della stessa route, senza body. Il preflight richiede superadmin verificato, scansiona tutti i progetti controller (inclusi quelli chiusi), verifica che il nodo QEMU sia fermo, blocca riferimenti propri/esterni, riferimenti ambigui e possibili overlay linked-clone. L'anteprima include file e `.md5sum`; la conferma e legata al piano SHA-256 e il risultato e verificato rileggendo l'inventario. Il controller non offre ETag/precondizione per DELETE: resta una finestra TOCTOU e non si possono escludere alias filesystem.

B6b0 verifica l'identita superadmin prima delle scansioni globali; B6b1, B6b2 e B6b3 sono implementate nel working tree con verifica statica. Resize non puo attestare la capacita virtuale; delete non puo eliminare la finestra TOCTOU o dimostrare l'assenza di alias filesystem. Nessun controller live.


B6a e l'intero B6b (B6b0-b3) sono implementati nel working tree con verifica statica; B6a1 VMDK resta scartata per il valore enum/backend non supportato.

B6a/B6b1 espongono i formati utilizzabili delle rispettive route: `qcow2`, `qcow`, `vpc`, `vdi` e `raw` (se `allow_raw_images` del controller lo consente). La specifica 3.1 include anche `vdmk`, ma il backend passa il valore a `qemu-img`; QEMU documenta `vmdk`, non questa grafia. La creazione VMDK sia nel catalogo sia nel nodo locale viene quindi scartata in B6a1 invece di proporre un payload che fallisce.

L'API v3.1.0a7 separa la creazione di un'immagine vuota nel catalogo del controller dalle operazioni su un disco nella working directory di uno specifico nodo QEMU. Non duplicare upload immagine (B3a), inventario immagini (B1), riferimenti disco nel template (B5a1/B5a1b) o impostazioni hardware del nodo già presenti.

- **B6a Immagine vuota del catalogo:** POST `/v3/images/qemu/{image_path}` con `QemuDiskImageCreate`, privilegi `Image.Allocate`, nome semplice sotto la directory QEMU predefinita. Accettare solo opzioni typed documentate, verificare collisioni nell'inventario QEMU, preview/confirm legate al piano e rilettura dell'immagine dopo il POST. Nessun path arbitrario, percorso assoluto o eseguibile `qemu-img` scelto dal chiamante. Usare la route dedicata, non l'endpoint compute storico.
- **B6b Disco locale a un nodo:** POST/PUT/DELETE `/v3/projects/{project_id}/nodes/{node_id}/qemu/disk_image/{disk_name}`, privilegio `Node.Allocate`. E circoscritto a nodo QEMU e file di progetto; accetta basename sicuro e stati compatibili. Resize/delete richiedono superadmin verificato, scansione completa di progetti/nodi e preflight di stato/riferimenti; l'API non offre una mutazione condizionale, quindi restano limiti di concorrenza documentati. Il PUT espone opzioni di formato/dimensione/estensione, DELETE non ha body. Non trattare un disco locale come immagine riutilizzabile nel catalogo globale.

I formati e le opzioni vanno derivati dallo schema server; registrare gli enum pubblicati con spelling anomalo senza correggerli in modo incompatibile. Nessuna mutazione deve partire se il controller non consente di verificare collisioni o l'uso del disco a sufficienza.
#### B7. Immagini Docker — In corso; prerequisito di B5a3c

I nodi Docker esistenti possono essere gestiti e configurati; il controller GNS3 branch 3.1 espone endpoint per-compute per inventario, pull, load da archivio e delete. Ogni operazione deve richiedere un compute_id esplicito da F1, non inferire un target. Questa è l'unica voce per le immagini Docker; F3 copre solo le VM VirtualBox/VMware.

- **B7a Inventario:** GET `/v3/computes/{compute_id}/docker/images`; restituire reference, ID, dimensione in byte e timestamp quando presenti, con validazione del compute e senza mutazioni.
- **B7b Pull:** POST `/v3/computes/{compute_id}/docker/images/pull` accetta un reference esplicito e `progress_id`; la richiesta è asincrona sul notification stream (`docker.image.pull`, stati started/downloading/completed/failed). Mai dichiarare completato il pull solo perché la POST ha risposto; attendere l'evento correlato oppure dichiarare pending/timeout, e verificare poi l'immagine nell'inventario. Comunicare che un tag mutabile può risolvere a contenuto diverso; preferire digest se disponibile.
- **B7c1 Manifest e conflitti:** leggere `manifest.json` da un archivio `docker save` tar o gzip senza estrarre file. Limitare la dimensione del manifest e il numero/offset degli header analizzati; rifiutare formati o manifest non validi invece di procedere senza preview tag. Mostrare `RepoTags`, tag già presenti che collidono e riferimenti non taggati; normalizzare confronto Docker come la route GNS3 3.1 (registry Docker Hub implicito, namespace `library/`, tag `latest`). Mai espandere i layer in locale.
- **B7c2 Load:** POST `/v3/computes/{compute_id}/docker/images/load` riceve archivio tar o gzip in streaming, senza bufferizzare il file nel controller. Limitare l'accesso a directory MCP autorizzate, imporre size/time limit configurabili, mostrare compute/nome/dimensione/hash/tag/conflitti in preview e richiedere conferma; confrontare il file durante il flusso con l'hash preview e dopo il load rileggere l'inventario. Se il server ha accettato il file ma la verifica successiva fallisce, dichiarare esito non verificato e non chiedere di ripetere alla cieca.
- **B7d1 Preflight (completato):** DELETE `/v3/computes/{compute_id}/docker/images/{image}`; usare una reference esatta presente nell'inventario del compute. Rilevare template Docker che referenziano la stessa immagine con confronto normalizzato. Preview legata a compute/reference/ID immagine/dipendenze. Senza force il controller rifiuta immagini referenziate da template; `force=true` supera solo questa protezione e può lasciare template non avviabili.
- **B7d2 Delete/reconcile (completato):** inviare DELETE solo dopo hash di conferma; il compute rifiuta immagini usate da container, anche fermi, pure se `force=true`. Dopo 204 rileggere inventario per attestare l'assenza; dopo timeout/errore riconciliare prima di suggerire un nuovo tentativo. L'esito si basa sull'inventario riletto; l'eventuale notifica non è necessaria per dichiarare la rimozione verificata.

L'API sorgente 3.1 dichiara `Compute.Modify` per pull/load/delete e il flusso eventi per pull; l'inventario va testato anche per compute disconnesso e risponde secondo raggiungibilità del target. API e permessi vanno riconfermati per la versione effettiva del server prima dell'uso.

### C. Preparazione e portabilità dei progetti

#### C1. Piano dichiarativo del laboratorio — In corso, C1a/C1b completate, C1c attiva; C1d dipende da E1/E2

Definire uno schema versionato per descrivere progetto, nodi, template, proprietà, coordinate, collegamenti, note, configurazioni e verifiche attese. Il comando “crea da zero” deve essere un workflow che:

1. chiarisce obiettivo, server e progetto;
2. confronta requisiti e risorse con template/immagini/compute realmente disponibili;
3. presenta il piano e gli elementi non risolti;
4. crea o apre il progetto;
5. crea nodi e link, configura e avvia secondo dipendenze;
6. esegue i controlli attesi e produce un riepilogo ripetibile.

Il piano deve essere idempotente: confronta lo stato reale con quello dichiarato e applica solo il delta, evitando duplicati. Gli errori intermedi devono permettere una ripresa consapevole. GNS3 non offre necessariamente transazioni atomiche: non promettere rollback totale.

- **C1a Schema e identita (completata, verifica statica):** `LabPlanV1` strict v1 con target project esistente/da creare, `lab_id`, nodi con key/nome/template UUID/compute ID/proprieta/coordinate, link con node-key e selector porta esplicito, note/README e intent config/verifica. Limiti: 128 nodi, 256 link, 128 elementi per le altre sezioni, canonical JSON massimo 1 MiB. Validazione rifiuta key/nome/link/note duplicati, controlli non ammessi e riferimenti mancanti; gli errori non includono i valori ricevuti. `lab_plan(validate)` non accede a GNS3; riepilogo redige contenuto arbitrario e usa HMAC process-local per fingerprint, invalido al riavvio. Tool/discovery/docs aggiunti; `compileall` e `git diff --check` passano.
- **C1b Diff read-only (completata, verifica statica):** leggere target progetto, nodi, link, drawings, README e lock; riusare `lab_preflight` e `lab_link_preflight`; classificare `already_satisfied`, `create`, `update_candidate`, `conflict`, `blocked`, `unknown`, `dependency_pending` e `not_executable`. L'identita node-key e nome case-insensitive univoco; l'identita link e coppia di node-key/porte normalizzate. Le note richiedono SVG/coordinate esatti; README e proprietà sono confrontati senza esporre contenuti. HMAC process-local protegge fingerprint di note, proprietà, README e parametri. Record incompleti/malformati restano unknown; link batch con porte duplicate o identità esistenti ambigue sono conflitti. Il diff è read-only, non è una reservation e le GET non formano uno snapshot atomico. `python -m compileall -q gns3_mcp/server` e `git diff --check` passano; nessun test/controller live. Il controllo di import del modulo non è disponibile nell'interprete predefinito perché mancano `pydantic` e `fastmcp`.
- **C1c Apply/ripresa strutturale:** richiedere conferma del fingerprint complessivo; prima di ogni mutazione ricostruire diff e passare dai planner project/node/link esistenti, poi riconciliare read-back e salvare outcome per operazione. Un nuovo diff deve poter saltare oggetti gia conformi; `uncertain` blocca retry automatici e richiede ispezione. Non eliminare oggetti extra per default e non promettere transazione/rollback. Copre project create/open, nodi, link e note attraverso i planner drawing/README disponibili.
- **C1d Configurazione e verifica:** integrare intents con workflow strutturati E1 e attese/eventi E2, rispettando la mutation policy e producendo evidenza redatta. Fino a quel momento il diff deve dichiarare gli intents guest come `not_executable`/non verificati; il C1 complessivo non si marca completo.
- **Criteri C1:** plan e target non ambigui; nessuna mutazione durante schema/diff; dry-run spiegabile; solo delta confermato applicato; ripetizione/ripresa senza duplicati; risultati parziali e incerti espliciti; configurazioni/verifiche applicate solo dopo il completamento C1d.

#### C2. Creazione/duplica progetto con manifest — Mancante

Oltre al create già presente, supportare la duplicazione di un progetto e la copia guidata del suo contenuto. Produrre un manifest di nodi, template, immagini, file, versione GNS3 e dipendenze non incluse. Non duplicare implicitamente immagini di grandi dimensioni o con licenza.

#### C3. Export, import e backup/restore — Mancante

Esportare e importare archivi di progetto con validazione di dimensione, nome, integrità, collisioni, dipendenze, percorsi e compatibilità del controller. Riportare cosa l'archivio include e cosa deve essere predisposto sul server. Consentire un backup ripristinabile, distinto dall'export del solo diagramma SVG/PNG già presente.

Usare solo flussi API tipizzati per export/import e accesso ai file di progetto; non esporre un proxy MCP per leggere o scrivere percorsi arbitrari del filesystem GNS3.

#### C4. Statistiche e metadati del progetto — Mancante

Esporre statistiche di progetto, aggiornamento dei metadati e stato locked/unlocked. Aggiungere lock/unlock controllati se utili per evitare modifiche concorrenti, mostrando sempre proprietario/stato e gestendo il rilascio in caso di errore.

#### C5. Snapshot — Parziale

Completare la capacità interna/non registrata di lettura con tool e risorse pubbliche per creare, elencare, leggere, ripristinare ed eliminare snapshot. Il ripristino deve avere anteprima del progetto e checkpoint preventivo quando praticabile.

Dichiarare limiti per tipo di nodo/compute e non presentare snapshot come sostituto di un archivio portabile. Verificare versione, API e comportamento effettivo prima di promettere il restore.

### D. Nodi, link e funzioni topologiche

#### D1. Operazioni mancanti sui nodi — Mancante

Valutare duplicazione di un nodo, isolamento/ripristino della connettività e reset della console. Sono distinte da create/delete/start/stop/suspend/reload già disponibili. Per duplicazione mostrare quali impostazioni, dischi o configurazioni vengono copiati.

Esplorare la creazione batch nativa del controller per ridurre round-trip, mantenendo risultati per singolo nodo e gestione di ID parzialmente creati. La capacità batch generica MCP non equivale alla specifica API batch del controller.

#### D2. Strumenti specifici per emulatore — Opzionale

Integrare funzioni tipizzate solo se utili ai dispositivi gestiti: calcolo/proposte Dynamips Idle-PC, inventario VM VirtualBox/VMware, operazioni QEMU e relative immagini. Non esporre un forwarding arbitrario di endpoint emulator-specific.

#### D3. Aggiornamento, reset e filtri dei link — Mancante

Il link corrente permette lettura, creazione e cancellazione. Aggiungere, dove supportato, lettura/dettaglio, modifica di proprieta/filtri e reset. GNS3 v3.1.0a7 espone GET link con ETag e PUT con If-Match; il DELETE usato dal flusso corrente non ha precondizione condizionale. Mostrare adapter, porte occupate e impatto. A3b2f deve simulare lo stato risultante, mentre la prevalidazione legacy usa la fotografia iniziale.

#### D4. Cattura pacchetti — Mancante

Avviare/fermare una cattura su un link, recuperare il PCAP, eseguire restart del viewer quando supportato e riportare progetto, link, compute, stato, dimensione e percorso risultante. Gestire timeout e limiti dei file; non inserire il PCAP in base64 dentro normali risposte di testo. Analisi automatica o streaming sono estensioni ulteriori, non prerequisiti per catturare.

#### D5. Marcatori e replay — Opzionale/da verificare

La specifica API elenca marcatori su link/progetto, definizioni e replay. Possono essere esposti per annotare eventi o riprodurre intervalli di laboratorio, se queste API sono presenti nella versione supportata e hanno un caso d'uso effettivo. Non duplicano il drawing: i marcatori sono metadati temporali/operativi.

#### D6. Simboli — Opzionale

Il MCP già genera diagrammi e i disegni sono gestiti. Un'estensione separata può elencare/leggere, caricare o eliminare simboli personalizzati GNS3 e controllarne le dimensioni. Non serve per il normale rendering SVG/PNG; va implementata solo se l'utente vuole gestire la libreria di icone del controller.

### E. Configurazione dei dispositivi, file e verifiche

#### E1. Workflow di configurazione e verifica — Parziale

Riutilizzare console, SSH, attesa regex, buffer e prompt correnti per workflow versionati e selezionabili per piattaforma. Una verifica deve indicare requisito, comando/check realmente eseguito, output rilevante, nodo e condizione di successo; un comando generato plausibilmente non costituisce prova.

Esempi: attendere che un nodo sia avviato, controllare indirizzi/interfacce/route, fare ping o test applicativi da un punto di osservazione dichiarato, verificare persistenza della configurazione. L'esecuzione dei comandi deve restare sotto il controllo della policy, perché può cambiare lo stato.

#### E2. Attese strutturate e stato operativo — Parziale

Usare notifiche/eventi e polling con backoff per attendere stati come progetto aperto, nodo avviato, job di installazione completato o cattura pronta. Restituire timeout espliciti e stato finale osservato. Le notifiche live esistenti vanno riusate, non ricreate.

#### E3. File dei nodi oltre Docker — Parziale

Il tool attuale riguarda file di nodi Docker. Esporre in modo tipizzato le API di elenco/lettura/scrittura/eliminazione dei file di un nodo, dove il tipo di nodo e il controller li supportano. Chiarire che non equivale a montare o modificare il disco virtuale di una VM spenta.

#### E4. Trasferimento di configurazioni — Mancante

Aggiungere trasferimento SFTP/SCP o metodi specifici del dispositivo per file di configurazione, con destinazione esplicita, dimensioni massime, timeout e percorsi remoti controllati. TFTP e HTTP esistenti vanno riutilizzati per i casi che già coprono. Non introdurre un trasferimento file generico che possa scrivere in percorsi arbitrari.

#### E5. Report operativo e audit del laboratorio — Parziale

Comporre un report esportabile con configurazione dichiarata, stato osservato, nodi/link, prerequisiti, verifiche, errori e riferimenti a snapshot/backup. La topologia e il report topologico esistenti sono input da riusare. Proteggere credenziali, configurazioni sensibili e output console nei log e negli export.

### F. Compute e capacità dell'infrastruttura

#### F1. Inventario e stato dei compute — Implementato (verifica statica)

`compute_inventory` elenca i compute noti e ne legge il dettaglio tramite GET `/v3/computes` e GET `/v3/computes/{compute_id}`: stato di connessione, percentuali d'uso e capabilities quando riportate dal controller. Username/password e testo grezzo dell'ultimo errore non vengono restituiti. I valori memory/disk non sono convertiti perché l'API non ne specifica qui le unità; capabilities assenti sono `unknown`, non zero.

La selezione del target e il preflight che combina compute, template, immagini e progetto restano in A1/A2/F2 e nelle API specializzate B7/F3; F1 non dichiara raggiungibilità di una specifica immagine sul compute.

#### F2. Posizionamento dei nodi — Mancante

Permettere di selezionare il compute di un nodo solo dopo aver verificato che template, immagini e dipendenze siano accessibili lì. Supportare sincronizzazione immagini se fattibile. Il criterio di scelta deve essere spiegabile; non migrare o spostare nodi automaticamente senza anteprima.

#### F3. Inventari VM VirtualBox e VMware — Parziale/opzionale

Inventariare VM e configurazioni VMware/VirtualBox su uno specifico compute, così i template possono riferire soltanto nomi e percorsi esistenti. Dipende da F1 e dalle API/strumenti installati sul compute. Le immagini Docker sono gestite da B7 per evitare duplicazioni di scope.

#### F4. Pool risorse e GNS3 VM — Opzionale

Se serve gestire infrastrutture multi-compute, aggiungere inventario e gestione dei pool, dei motori/VM GNS3 e dei relativi parametri. Richiede profilo amministrativo, controllo delle conseguenze e un supporto esplicito per versione.

### G. Amministrazione e controller

Queste funzioni non sono necessarie per creare un laboratorio personale e vanno disabilitate nel profilo utente standard.

#### G1. Impostazioni e funzioni controller — Opzionale/amministrativo

Lettura e modifica di impostazioni server, statistiche globali, reload o shutdown controllati e stato/licenza IOU. Azioni che impattano tutti gli utenti devono essere esplicitamente amministrative e confermate.

#### G2. Utenti, gruppi, ruoli, ACL e API key — Opzionale/amministrativo

Gestire identità, gruppi, privilegi, ACL ed API key con privilegi minimi, schermate/anteprime e audit. Le chiavi non vanno restituite integralmente dopo la creazione né scritte nei README/log. Non confondere le credenziali GNS3 con la chiave di accesso al server MCP.

#### G3. Endpoint specializzati futuri — Da verificare

La specifica può esporre endpoint aggiuntivi o sperimentali, per esempio copilot/model configuration o replay/marker. Aggiungerli solo dopo averne verificato disponibilità, stabilità, autorizzazioni e utilità per il flusso di laboratorio. Non è obiettivo inseguire ogni endpoint o esporre intere API automaticamente.

### H. Sicurezza, affidabilità e operabilità del prodotto

Questa area è un prerequisito trasversale: non aggiunge una capacità didattica, ma rende sicuro l'uso delle capacità già presenti e di quelle pianificate.

#### H1. Protezione del proxy SSH — Da affrontare prima di ampliarlo

L'analisi corrente segnala che il proxy espone operazioni potenti e percorsi da verificare, tra cui esecuzione locale, TFTP e richieste HTTP verso URL scelti dal chiamante. Prima di aggiungere nuovi endpoint:

- autenticare e autorizzare ogni richiesta del proxy e collegarla all'identità/target corretto;
- confinare i percorsi TFTP e dei file a directory permesse;
- applicare allowlist o restrizioni di rete alle richieste HTTP per prevenire accessi a destinazioni non previste;
- limitare l'esecuzione shell, le operazioni disponibili e le risorse, oppure disabilitarla nel profilo normale;
- gestire segreti e credenziali senza registrare contenuto sensibile;
- aggiungere audit con target, operazione, esito e identificativo richiesta.

- **H1a (completata, verifica statica):** ogni entrypoint MCP HTTP/SSE deve usare la factory `build_http_app()` e richiedere `MCP_API_KEY`, lasciando pubblico solo `/health`. Anche `mcp-server/start_mcp.py` ora usa la factory; non invoca direttamente i costruttori ASGI FastMCP che aggirano l'autenticazione. La chiave è process-level e non separa utenti/client. H1a riguarda l'accesso al server MCP; l'autenticazione del servizio SSH proxy resta aperta in H1.

#### H2. Validazione, risultati e idempotenza — Parziale

Uniformare gli schemi MCP e la validazione runtime; non affidarsi solo a descrizioni o modelli non applicati. Preferire risultati strutturati con target, status, errori per elemento, warnings e prove osservate. Identificare le azioni ripetibili e quelle che possono duplicare o distruggere dati.

#### H3. Errori parziali, retry e riconciliazione — Parziale

Classificare errori di rete, timeout, autorizzazione, conflitto e controller. Non ripetere alla cieca una POST quando il timeout può essere avvenuto dopo la creazione. Rileggere lo stato prima del retry; usare ID di operazione e compensazioni dove possibile. Documentare che le sequenze GNS3 non sono transazioni.

#### H4. Credenziali e dati sensibili — Da completare

Rivedere parametri di tool, log, cronologia SSH/console, README, report ed export. Usare input credenziali sicuri e riferimenti a segreti configurati; consentire redazione dei risultati e retention configurabile per buffer e audit.

- **H4a (completata, verifica statica):** rimossi `--password` dai tre entrypoint (`gns3_mcp/cli.py`, `gns3_mcp/server/main.py`, `mcp-server/start_mcp.py`). Password solo via environment/.env; il modulo diretto carica il config prima dei tool. Ricerca statica senza flag/password CLI, `compileall` e `git diff --check` passano; nessun test/controller live.
- **H4b (completata, verifica statica):** `tests/test_mcp_server.py` e `tests/list_nodes_helper.py` non accettano password CLI; usano `GNS3_PASSWORD` e inoltrano il segreto al subprocess via `env`, mai in `args`. README di test, guida Alpine e snippet CI aggiornati. Ricerca senza `--password` nei helper/docs, `compileall`, whitespace e `git diff --check` passano. Nessun test aggiunto o eseguito.

#### H5. Compatibilità e capacità dichiarate — Mancante

Rilevare versione controller e capacità endpoint prima dell'uso. Mantenere una matrice di versioni testate per funzione e restituire un messaggio chiaro quando l'endpoint non esiste o ha schema incompatibile. Una specifica v3.x non garantisce che tutti i controller 3.x implementino le stesse funzioni.

### I. Esperienza MCP, risorse e documentazione

#### I1. Strumenti tipizzati e discovery coerente — Parziale

Ampliare la superficie con tool di dominio nominati e parametri validati. Evitare un tool unico che accetta metodo, URL e body REST arbitrari. Aggiornare la ricerca tool con capability precise (per esempio “plan”, “mutating”, “admin”, “requires confirmation”) e assicurarsi che descrizioni e comportamento corrispondano.

#### I2. Risorse di sola lettura per inventari — Parziale

Per dati utili da consultare ripetutamente, aggiungere URI-resource stabili per immagini, appliance, compute, snapshot, statistiche e manifest. Le risorse devono avere target esplicito e chiarire dati mancanti/non disponibili; non eseguire mutazioni durante una query.

#### I3. Prompt e istruzioni dei flussi — Parziale

Aggiornare i prompt di setup/troubleshooting per guidare verso il piano, la verifica prerequisiti, l'anteprima e la verifica finale. I prompt orientano il modello ma non sostituiscono validazioni, autorizzazioni o policy nel codice.

#### I4. Modalità grafica — Opzionale e separata

Il flusso primario resta controller API e GNS3 Desktop usato dall'utente. Controllare mouse/finestra o interpretare schermate è un componente separato, fragile e ridondante per le operazioni già supportate dall'API. Vedi [GUI_EXTENSION_PROPOSAL.md](GUI_EXTENSION_PROPOSAL.md); non includerlo nel nucleo dell'MCP.

## Inventario orientativo delle API non ancora esposte

La tabella serve a evitare omissioni nell'analisi dell'API pubblica. Non è un impegno a implementare ogni endpoint: alcuni sono opzionali, specifici di emulatori o amministrativi.

| Gruppo API GNS3 documentato | Esempi di funzioni non esposte dal MCP corrente |
|---|---|
| Immagini | Catalogo compatibilità, compatibilità, sync e job, creazione QEMU, lista/dettaglio, upload, prune, install e delete |
| Appliance | Catalogo, dettaglio, aggiunta versione e installazione |
| Template | Creazione, aggiornamento, cancellazione, duplicazione e base-config |
| Progetti | Dettaglio/aggiornamento, statistiche, lock/unlock, duplica, export/import, load, file progetto, file .gns3, marker e definizioni marker |
| Snapshot | Creazione, restore e delete; la lettura MCP non è registrata |
| Nodi | Batch API, duplica, isolate/unisolate, link del nodo, idle-pc, disk QEMU, lista/delete file generici e reset console |
| Link | Dettaglio/aggiornamento/reset, filtri disponibili, cattura/stream/file, marcatori e interfaccia |
| Compute | CRUD/connessione, immagini Docker/pull, inventari VirtualBox/VMware, funzioni emulator-specific |
| Compute e risorse | Pool e risorse pool, motori/VM e impostazioni GNS3 VM |
| Controller | Impostazioni/statistiche, reload/shutdown, utenti/gruppi/ruoli/privilegi/ACL/API key e funzioni specialistiche |
| Simboli | Upload/lettura/dimensioni/delete simboli personalizzati |

L'MCP ha già gestione di progetti, nodi, link, drawing, console, README, diagrammi, TFTP/HTTP e template in sola lettura. Le voci della tabella vanno lette come completamento o specializzazione di queste aree, non come invito a clonare i tool esistenti.

## Priorità suggerita

### P0 — Necessario per creare un laboratorio completo da zero

1. Selezione esplicita di server e progetto, con inventario chiaro di template/immagini/compute.
2. Gestione immagini essenziale: elenco, compatibilità, scelta file disponibile, trasferimento controllato e stato dell'installazione.
3. Creazione/manutenzione template sufficiente a usare immagini autorizzate.
4. Piano dichiarativo con diff, anteprima, applicazione idempotente e risultati parziali.
5. Verifica prerequisiti, attese di stato, configurazione console/SSH e controlli di successo.
6. Sicurezza del proxy e policy coerenti per mutazioni e comandi.

### P1 — Portabilità e recupero

1. Snapshot completi, dove compatibili.
2. Duplicazione, export/import e manifest delle dipendenze progetto.
3. Backup e restore ripetibili con controlli di collisione e integrità.

### P2 — Diagnostica e funzionalità operative

1. PCAP e filtri/reset/modifica link.
2. Trasferimento file ai nodi e API generiche dei file supportati dal controller.
3. Inventario/capacità compute e posizionamento assistito.
4. Report operativo e audit verificabile.
5. Funzioni specifiche per emulatori, marcatori e simboli se c'è un caso d'uso.

### P3 — Profilo amministrativo

Impostazioni controller, compute/pool, utenti, ACL, ruoli, chiavi e operazioni globali. Deve essere disattivato per impostazione predefinita e separato dal profilo di laboratorio.

## Architettura d'implementazione proposta

- Estendere **IGns3Client** e **GNS3Client** con metodi specifici per dominio; non introdurre un proxy REST generico.
- Aggiungere moduli e modelli distinti per immagini/appliance/template, snapshot, portabilità, capture e compute. Riutilizzare **AppContext**, dependency injection, error mapping, notifiche e stato progetto dove appropriato.
- Separare pianificazione e applicazione: un planner legge e valida; un executor compie solo le operazioni approvate e registra esiti parziali.
- Per file grandi usare streaming e file temporanei confinati; per job asincroni esporre stato/progresso e timeout.
- Aggiornare la registrazione dei tool, le risorse, i prompt, le istruzioni, README e documentazione di versione insieme a ogni capacità.
- Dichiarare esplicitamente per ogni funzione: versione GNS3 minima testata, compute supportati, permessi richiesti, limiti, comportamento su timeout e possibilità di rollback.

## Criteri di completamento del flusso “parto da zero”

Il flusso è utilizzabile quando l'utente può indicare requisiti e asset disponibili e l'MCP:

1. identifica server, compute e progetto di destinazione senza ambiguità;
2. trova o installa solo immagini di cui l'utente dispone e può usare;
3. crea/valida template appropriati e segnala ogni requisito non soddisfatto;
4. mostra il piano completo prima di modificare il progetto;
5. crea nodi e link, configura e avvia secondo l'ordine necessario;
6. verifica gli esiti con controlli osservabili, non solo con risposte “operazione inviata”;
7. produce un report e consente checkpoint, export e ripresa dopo errori.

Se manca un'immagine, un template, un compute o un'informazione di configurazione, il flusso deve fermarsi su quel prerequisito e spiegare cosa serve, invece di inventarlo o scaricare asset non autorizzati.

## Riferimenti
- [GNS3 Controller API v3.1 - link schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/links.py): endpoint selector numerico, per nome e auto nella LinkCreate API.
- [GNS3 Controller API v3.1 - link routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/links.py): GET link di progetto chiuso e creazione link.
- [GNS3 Controller API v3.1 - node routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/nodes.py): GET lista nodi di progetto chiuso.
- [GNS3 Controller API v3.1 - node delete route](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/nodes.py): DELETE esatto per node_id, privilegio Node.Allocate.
- [GNS3 Controller API v3.1.0a7 - node routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/nodes.py): GET singolo nodo con ETag, PUT NodeUpdate con `If-Match`, lifecycle state in endpoint separati.
- [GNS3 Controller API v3.1.0a7 - NodeUpdate schema](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/nodes.py): campi tipizzati NodeUpdate, `properties` emulator-specific e campi default username/password.
- [GNS3 Controller API v3.1.0a7 - ETag/If-Match concurrency](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/dependencies/concurrency.py): ETag forte sulla rappresentazione, confronto atomico e risposta 412 su mismatch.
- [GNS3 Controller v3.1 - Project.delete_node](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/controller/project.py): richiede progetto aperto, blocca nodi locked e rimuove i link incidenti prima di distruggere il nodo e salvare il progetto.
- [GNS3 Controller v3.1 - Node.destroy/delete](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/controller/node.py): distruzione nodo inoltrata al compute selezionato.
- [GNS3 Controller API v3.1 - image schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/images.py): availability states `unknown`, `available`, `missing`, `unavailable` and `invalid`.
- [GNS3 Controller API v3.1 - QEMU template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/qemu_templates.py): `cpus`, `maxcpus` and RAM declarations.
- [GNS3 Controller API v3.1 - current user](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/users.py) and [user schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/users.py): `GET /v3/access/users/me` returns the authenticated `User`, including `is_superadmin`.
- [GNS3 Controller API v3.1 - project list](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/projects.py) and [node routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/nodes.py): superadmin project listing is controller-wide and node listing can read closed projects.

- [GNS3 Controller API — specifica pubblica](https://apiv3.gns3.net/): endpoint e schemi disponibili nella versione documentata dal sito. La matrice di supporto del progetto dovrà essere verificata sulla versione effettiva del controller.
- [GNS3 — Manage Images](https://docs.gns3.com/docs-3.1-en/web-ui/manage-images): Image Manager, installazione, corrispondenza delle immagini e pruning.
- [GNS3 — QEMU template preferences](https://docs.gns3.com/docs-3.1-en/web-ui/template-preferences-qemu): parametri del template e associazione alle immagini QEMU.
- [GNS3 — New template](https://docs.gns3.com/docs-3.1-en/web-ui/new-template): ruolo di template e appliance nel creare dispositivi.
- [GNS3 Controller API v3.1 — template routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/templates.py): operazioni template, privilegi, delete con prune opzionale e base config per template.
- [GNS3 Controller API v3.1 — QEMU template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/qemu_templates.py): proprietà e limiti del template QEMU.
- [GNS3 Controller API v3.1 — template service](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/services/templates.py): mapping degli schemi create per tipo, validazione immagini e template builtin.
- [GNS3 Controller API v3.1 — Dynamips template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/dynamips_templates.py): piattaforme e campi specifici.
- [GNS3 Controller API v3.1 — IOU template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/iou_templates.py): path immagine e impostazioni IOU.
- [GNS3 Controller API v3.1 — Docker template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/docker_templates.py): campi core e avanzati del template Docker.
- [GNS3 Controller API v3.1 — common schema types](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/common.py): tipi console, adattatori, extra config e validazione host mappings.
- [GNS3 Controller API v3.1 — compute routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/computes.py): route inventari VM per-compute.
- [GNS3 Controller API v3.1 — compute schemas](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/computes.py): record VirtualBox (`vmname`, `ram`) e VMware (`vmname`, `vmx_path`).
- [GNS3 Controller API v3.1 — VirtualBox template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/virtualbox_templates.py): VM name e impostazioni VirtualBox.
- [GNS3 Controller API v3.1 — VMware template schema](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/templates/vmware_templates.py): VMX path e impostazioni VMware.
- [GNS3 Controller API v3.1 — compute routes](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/computes.py): inventario, Docker image list/pull/load/delete e inventari VM per compute.
- [GNS3 Controller API v3.1 — compute schemas](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/schemas/controller/computes.py): capacità compute, VM e Docker image records.
- [GNS3 Controller API v3.1 — compute service](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/services/computes.py): stato runtime e capabilities restituiti per compute.
- [GNS3-MCP-ACTUAL-VERSION.md](GNS3-MCP-ACTUAL-VERSION.md): analisi della codebase di riferimento.
- [GUI_EXTENSION_PROPOSAL.md](GUI_EXTENSION_PROPOSAL.md): proposta separata per eventuale automazione dell'interfaccia desktop.
- [GNS3 Controller API v3.1 - QEMU node disk routes and node file listing](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/controller/nodes.py): POST/PUT/DELETE node-local QEMU disk and GET node files.
- [GNS3 Compute API v3.1 - QEMU disk operations](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/api/routes/compute/qemu_nodes.py): PUT passes positive `extend` to QEMU resize; compute rejects running nodes.
- [GNS3 Compute v3.1 - QEMU VM implementation](https://github.com/GNS3/gns3-server/blob/3.1/gns3server/compute/qemu/qemu_vm.py): `qemu-img resize +extendM`, node working-directory paths and QEMU image properties.
- [FastMCP v2.13.0.2 — Context](https://github.com/PrefectHQ/fastmcp/blob/v2.13.0.2/src/fastmcp/server/context.py): `Context.session_id` implementation for MCP session-scoped storage.
- [FastMCP v2.13.0.2 — Server](https://github.com/PrefectHQ/fastmcp/blob/v2.13.0.2/src/fastmcp/server/server.py): lifespan result is initialized at server lifecycle and reused by request handlers.
- [GNS3 Controller API v3.1.0a7 - link routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/links.py): batch create con esiti per-link/non transazionale; GET link con ETag e PUT con `If-Match`; DELETE link senza precondizione condizionale.
- [GNS3 Controller API v3.1.0a7 - drawing routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/drawings.py) e [drawing schema](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/schemas/controller/drawings.py): CRUD drawing e schema dei campi; nessun ETag/If-Match nel contratto osservato.
- [GNS3 Controller API v3.1.0a7 - project file routes](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py): GET file Project.Audit (404 se assente); POST file Project.Modify con body binario e 204; nessuna precondizione If-Match nel contratto osservato.
- [GNS3 Controller API v3.1.0a7 - project lock route and schema](https://github.com/GNS3/gns3-server/blob/v3.1.0a7/gns3server/api/routes/controller/projects.py): GET `/{project_id}/locked` restituisce un booleano con privilege Project.Audit; il lock non fa parte dello schema project list.
