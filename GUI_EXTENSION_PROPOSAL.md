# Proposta di estensione: controllo della GUI GNS3

## Esito dell'analisi

**È possibile controllare direttamente la finestra di GNS3 da Codex/MCP su Windows, ma non conviene affidare tutta la manipolazione del laboratorio alla GUI.** La soluzione realistica è ibrida:

- usare le API GNS3, già usate dal server MCP, per creare e modificare progetti, nodi, collegamenti, proprietà e stato;
- usare l'automazione desktop per osservare la finestra, aprire menu e dialoghi, cambiare pannelli, mettere GNS3 in primo piano e acquisire schermate;
- ricorrere a mouse e coordinate sul canvas solo per le azioni che non hanno una via API affidabile e dopo aver verificato la scena.

Non è quindi un limite assoluto di GNS3 o di Codex. È un limite pratico di affidabilità: la finestra si può comandare, ma i controlli visibili non sempre espongono la stessa struttura che il controller GNS3 conosce.

## Perché la soluzione ibrida è la più solida

La documentazione GNS3 separa GUI, controller, compute ed emulatori. Il controller conserva lo stato del progetto; la GUI mostra il canvas e invia richieste API al controller. Per modificare il laboratorio, l'API è quindi l'interfaccia più diretta e verificabile. L'automazione della finestra aggiunge accesso a ciò che l'utente vede e ai comandi che esistono solo nella UI.

La GUI GNS3 è un'applicazione Qt/PyQt. Nel sorgente attuale il canvas è una QGraphicsView che disegna una QGraphicsScene; un nodo è un QGraphicsSvgItem sulla scena. Questo significa che una libreria di automazione può trovare la finestra e probabilmente alcuni menu, campi e dialoghi standard, ma non bisogna presumere che ogni nodo sul canvas compaia come un pulsante accessibile con nome e ID. Per selezionare o trascinare gli oggetti grafici potrebbe servire automazione visiva basata su screenshot e coordinate.

Su Windows, UI Automation è il meccanismo nativo per leggere e attivare molti controlli di un'applicazione desktop. pywinauto fornisce un backend UIA che dichiara supporto per Qt5; la codebase GNS3 corrente usa PyQt6. La compatibilità reale dei controlli della versione installata va quindi verificata con una prova tecnica, non data per scontata. Se un controllo non viene esposto a UIA, rimane possibile inviare input mouse/tastiera, con minore robustezza. Microsoft specifica inoltre che l'input iniettato richiede una sessione desktop interattiva e una finestra in primo piano.

## Cosa potrebbe fare l'estensione GUI

Una nuova area opzionale del server, attiva solo su Windows e sulla stessa macchina della GUI, potrebbe esporre strumenti MCP con ambito ristretto:

- **Rilevare GNS3 Desktop:** trovare il processo e la finestra giusti, leggere titolo, visibilità e stato foreground; non collegarsi a finestre arbitrarie.
- **Ispezionare la UI:** restituire l'albero UI Automation accessibile, i controlli rilevanti e le finestre/dialoghi aperti.
- **Acquisire una schermata:** restituire l'immagine della finestra GNS3 alla chat per ispezione visiva; includere ritaglio e dimensioni per ridurre dati inutili.
- **Navigare nell'interfaccia:** portare GNS3 in primo piano, aprire menu e pannelli, selezionare schede, usare dialoghi standard e attendere che appaia un controllo o un dialogo.
- **Interagire con il canvas quando serve:** cliccare, trascinare o usare scorciatoie, preferendo azioni con target riconosciuto e coordinate calcolate dalla schermata corrente. Verificare poi il risultato leggendo lo stato via API e acquisendo una nuova schermata.
- **Coordinare GUI e API:** prima di un'azione, dichiarare se è osservazione UI o modifica del progetto; dopo ogni modifica, confrontare la vista e lo stato del controller per rilevare discrepanze.

Le azioni MCP dovrebbero essere semantiche e limitate: per esempio “porta in primo piano GNS3”, “mostra la schermata”, “apri il menu Progetto”, “seleziona il dialogo di proprietà del nodo X”. Evitare un tool libero che possa cliccare qualsiasi coordinata o inviare tasti a qualunque finestra senza identificare il target.

## Cosa non diventa affidabile automaticamente

- **Drag-and-drop di nodi:** dipende dalla posizione dei pannelli, dalla scala DPI, dallo zoom, dal layout e dalla visibilità della finestra. Per aggiungere, rinominare, spostare o collegare oggetti, l'API è generalmente preferibile; il canvas può essere aggiornato dalla GUI dopo la modifica.
- **Riconoscimento di ogni nodo sul canvas:** i nodi sono elementi grafici di una scena Qt. Se la versione installata non li espone singolarmente a UIA, il riconoscimento visivo può confondere simboli, etichette sovrapposte o elementi fuori schermo.
- **Automazione cieca dei dialoghi:** finestre modali, messaggi di errore e aggiornamenti tra versioni possono cambiare la sequenza attesa. L'automazione deve rileggere lo stato dopo ogni passaggio e fermarsi se non trova ciò che si aspettava.
- **Esecuzione senza una sessione desktop:** click, trascinamenti e digitazione richiedono una sessione Windows dell'utente attiva e interattiva. Un servizio Windows, un container o un server MCP remoto non può pilotare la finestra locale senza un componente locale nella sessione grafica.
- **Concorrenza con l'utente:** il mouse, il focus e la tastiera sono condivisi. Durante un flusso di input l'estensione deve serializzare le azioni, mostrare chiaramente che sta operando e cedere il controllo al termine.
- **Varianti di sistema:** lingua, tema, risoluzione, più monitor, zoom, versione GNS3 e privilegi del processo possono cambiare l'albero accessibile o i punti di input. Le azioni visive vanno trattate come dipendenti dall'ambiente.

## Architettura proposta

### Componente locale opzionale

Aggiungere una dipendenza desktop opzionale, non richiesta a chi usa solo l'API. Il server MCP locale avvia o contatta un piccolo bridge Windows nella stessa sessione utente. Il bridge individua GNS3 tramite eseguibile/processo e titolo della finestra, e usa prima UI Automation. Per l'input sul canvas usa un livello separato di mouse/tastiera e screenshot.

Per il fork attuale, il percorso naturale è il server locale STDIO usato da Codex Desktop. La modalità HTTP/Docker o un server ospitato su un'altra macchina non dovrebbe tentare di controllare la GUI del PC dell'utente. In quel caso serve esplicitamente installare il bridge sul computer con GNS3 Desktop.

Il bridge non deve iniettare codice nel processo GNS3 né dipendere da API interne private della GUI. Deve usare interfacce di accessibilità e input del sistema operativo. Ciò riduce l'accoppiamento con il codice interno e con le versioni Qt, pur lasciando da verificare il comportamento reale.

### Strumenti MCP suggeriti

Un primo set ridotto potrebbe includere:

- **desktop_status**: verifica se GNS3 Desktop è avviato e identifica la finestra.
- **desktop_inspect**: legge titolo, finestre possedute e controlli UIA accessibili.
- **desktop_screenshot**: cattura la finestra GNS3 e la restituisce come immagine.
- **desktop_action**: esegue solo azioni consentite, con target esplicito, timeout e verifica.
- **desktop_yield**: termina il flusso e restituisce focus/controllo all'utente.

Non esporre per default shell arbitraria, input globale illimitato, accesso a tutti gli schermi o registrazione continua. Le azioni distruttive devono restare confermate e preferibilmente passare attraverso i tool progetto/nodo già esistenti, con le relative salvaguardie.

## Piano di realizzazione

### Fase 0 — Prova di fattibilità sulla macchina dell'utente

1. Rilevare versione e percorso dell'eseguibile GNS3 Desktop.
2. Ispezionare la finestra con strumenti UIA e verificare cosa espongono menu, toolbar, pannelli, dialoghi e canvas.
3. Verificare se i nodi del canvas hanno elementi accessibili individuali; non presupporlo.
4. Fare una prova non distruttiva: leggere titolo/stato, attivare un menu noto, acquisire screenshot e chiudere il menu.
5. Misurare cosa cambia con scala DPI, finestra massimizzata e localizzazione.

**Criterio di uscita:** abbiamo una tabella per ogni azione: UIA affidabile, input visivo necessario, oppure da lasciare alle API GNS3.

### Fase 1 — Osservazione e navigazione sicura

Implementare rilevamento finestra, ispezione, screenshot, focus e navigazione di controlli accessibili. In questa fase nessun click su nodi o collegamenti e nessuna modifica al progetto.

**Criterio di uscita:** Codex può mostrare la schermata GNS3 corretta, leggere il contesto UI utile e fermarsi senza spostare o configurare dispositivi.

### Fase 2 — Dialoghi e azioni visuali limitate

Aggiungere azioni allowlist per aprire pannelli e dialoghi standard, attendere i controlli attesi e interagire con essi. Gestire dialoghi modali ed errori con arresto sicuro. Per azioni che cambiano il progetto, usare gli strumenti API quando possibile.

**Criterio di uscita:** ogni azione verifica il target prima dell'input e controlla sia il risultato UI sia lo stato del controller.

### Fase 3 — Canvas opzionale

Solo se la prova dimostra un valore reale, aggiungere selezione/drag/drop con screenshot corrente, coordinate normalizzate al rettangolo della finestra e controllo della scala. Ogni gesto deve essere seguito da lettura del progetto via API. Se l'elemento visivo è ambiguo, chiedere all'utente o fermarsi.

**Criterio di uscita:** nessun gesto viene eseguito quando l'identificazione dell'oggetto o del punto di rilascio è incerta.

## Sicurezza e modalità d'uso

- Registrare l'azione prevista e il nome del target prima di interagire.
- Richiedere conferma esplicita per chiusura con modifiche non salvate, cancellazioni, stop globale, import o dialoghi di sovrascrittura.
- Inviare tasti solo alla finestra GNS3 identificata; interrompere se cambia il foreground o appare una finestra sconosciuta.
- Non leggere o restituire informazioni provenienti da altre finestre. Limitare le schermate alla finestra GNS3 e non salvare screenshot senza richiesta.
- Non inviare password, token o comandi a campi se non richiesto esplicitamente; non acquisire segreti nei log.
- Non eseguire contemporaneamente azioni GUI e modifiche API sullo stesso oggetto. Usare il controller come fonte di verità e ricontrollare dopo ogni azione.
- Rendere la funzione disattivabile da configurazione e non installare la dipendenza desktop nelle modalità server/container.

## Decisione consigliata

Procedere: l'estensione è tecnicamente fattibile e può dare alla chat una percezione reale della GUI GNS3. La prima implementazione dovrebbe però essere **osservazione e navigazione**, non una replica automatizzata del mouse. Per costruire e configurare i laboratori, mantenere l'API GNS3 come percorso principale; aggiungere gesti sul canvas solo dopo aver misurato la UI Automation sulla versione installata.

Questa scelta offre il vantaggio concreto del controllo della finestra e delle schermate senza rendere la creazione del laboratorio dipendente da coordinate fragili.

## Riferimenti

- [Architettura GNS3](https://docs.gns3.com/docs/using-gns3/design/architecture): separa GUI e controller e spiega che la GUI invia richieste API al controller.
- [Repository ufficiale GNS3 GUI](https://github.com/GNS3/gns3-gui): dipendenze Qt/PyQt del client Desktop.
- [GraphicsView del canvas GNS3](https://github.com/GNS3/gns3-gui/blob/master/gns3/graphics_view.py): implementa il canvas tramite QGraphicsView/QGraphicsScene.
- [NodeItem GNS3](https://github.com/GNS3/gns3-gui/blob/master/gns3/items/node_item.py): rappresenta un nodo come elemento grafico QGraphicsSvgItem.
- [Microsoft UI Automation](https://learn.microsoft.com/en-us/windows/win32/winauto/entry-uiauto-win32): framework Windows per leggere e manipolare controlli desktop accessibili.
- [pywinauto: Getting Started](https://pywinauto.readthedocs.io/en/latest/getting_started.html): backend UIA, supporto documentato per Qt5 e fallback mouse/tastiera per controlli non accessibili.
- [Microsoft UI Automation per Windows](https://learn.microsoft.com/windows/apps/dev-tools/winapp-cli/ui-automation): descrive i requisiti della sessione desktop per input mouse/tastiera e le problematiche di concorrenza sul focus.
