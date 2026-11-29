# Flussi di node-cryptoki

Questo documento descrive i flussi implementati in node-cryptoki, dal caricamento
del provider fino alla chiusura delle risorse. I diagrammi Mermaid rappresentano
il comportamento del codice, non una proposta architetturale.

Il binding low-level modella PKCS #11 fino alla versione 3.2; il livello high-level
offre operazioni di uso comune, senza avvolgere ogni funzione della specifica.
La disponibilita effettiva dipende sempre dal provider e dal token.

Verifica sul codice: **30 ottobre 2026**. I riferimenti finali indicano anche
le funzioni responsabili dei flussi. Questo documento descrive l'implementazione
corrente, non garantisce conformita del provider alla specifica.

## Indice

1. [Architettura a livelli](#1-architettura-a-livelli)
2. [Caricamento e inizializzazione](#2-caricamento-e-inizializzazione)
3. [Discovery delle interfacce PKCS #11](#3-discovery-delle-interfacce-pkcs-11)
4. [Selezione del token e apertura della sessione](#4-selezione-del-token-e-apertura-della-sessione)
5. [Coda delle operazioni high-level](#5-coda-delle-operazioni-high-level)
6. [Dispatch low-level ed errori](#6-dispatch-low-level-ed-errori)
7. [Oggetti e chiavi](#7-oggetti-e-chiavi)
8. [Operazioni crittografiche e buffer di output](#8-operazioni-crittografiche-e-buffer-di-output)
9. [Operazioni multipart](#9-operazioni-multipart)
10. [Risoluzione degli URI PKCS #11](#10-risoluzione-degli-uri-pkcs-11)
11. [Eventi di inserimento e rimozione](#11-eventi-di-inserimento-e-rimozione)
12. [Chiusura, sospensione e reload](#12-chiusura-sospensione-e-reload)
13. [Buffer diretti e mirrored](#13-buffer-diretti-e-mirrored)
14. [Sviluppo e verifica](#14-sviluppo-e-verifica)

## 1. Architettura a livelli

```mermaid
flowchart TD
    APP["Applicazione Node.js"]
    HIGH["API high-level: Module, Slot, Session, Object, chiavi, Hash"]
    URI["URI: parsing e risoluzione"]
    RUNTIME["Runtime condiviso: coda, sessioni e ciclo di vita"]
    HELPERS["Conversione attributi, meccanismi e buffer"]
    LOW["API low-level: ck.Cryptoki e funzioni C_*"]
    CTYPES["node-ctypes: tipi, strutture, puntatori e chiamate FFI"]
    PROVIDER["Libreria PKCS #11: DLL, SO o dylib"]
    TOKEN["Token software o hardware"]
    APP --> HIGH
    APP --> URI
    APP -->|"Accesso diretto opzionale"| LOW
    URI --> HIGH
    HIGH --> RUNTIME
    RUNTIME --> HELPERS
    HELPERS --> LOW
    LOW --> CTYPES
    CTYPES --> PROVIDER
    PROVIDER --> TOKEN
```

- Il livello high-level usa chiamate native asincrone e gestisce risorse,
  conversioni e controlli sugli errori.
- Il livello low-level espone chiamate sincrone e `.callAsync()`. Il chiamante
  gestisce inizializzazione, sessioni, stato delle operazioni e ownership della memoria.
- Non mescolare inizializzazione e finalizzazione low-level indipendenti con un
  `Module` high-level che usa lo stesso provider.

Il low-level e suddiviso secondo le responsabilita degli header PKCS #11:
`cryptoki_constants.ts` definisce le costanti, mentre `cryptoki_ctypes.ts` costruisce
i tipi ctypes, inclusi callback e dichiarazioni delle function list.
`cryptoki_functions.ts` costruisce i prototipi `CK_C_*` e completa
i campi delle function list. `cryptoki.ts` conserva la facciata pubblica e il
runtime. Ogni `createTypes({ packing })` crea prima i tipi dati, li passa alla
costruzione delle firme e congela l'insieme completo. Puntatori, firme e tabelle
usano quindi gli stessi costruttori della singola configurazione ABI.
`cryptoki_typing.ts` raccoglie interfacce e utility type TypeScript, senza codice
eseguibile. I suoi import sono `import type` ed e usato dagli altri moduli solo
come dipendenza di tipo, eliminata dalla compilazione: non introduce dipendenze
circolari a runtime.

## 2. Caricamento e inizializzazione

```mermaid
flowchart TD
    LOAD["Module.load: percorso esplicito, versione e tipi ABI"]
    VALIDATE["Valida opzioni e attende la coda globale di caricamento"]
    PROBE["Apre una CDLL di probe e legge l'indirizzo di C_GetFunctionList"]
    EXISTS{"Runtime con lo stesso indirizzo gia presente?"}
    COMPAT["Verifica compatibilita ABI, versione richiesta e stato del runtime"]
    NATIVE["Crea ck.Cryptoki e configura errcheck"]
    INIT["C_Initialize con CKF_OS_LOCKING_OK"]
    RESULT{"Esito inizializzazione"}
    OWN["Registra ownership dell'inizializzazione"]
    BORROW["Registra inizializzazione borrowed"]
    SNAPSHOT["Legge lo stato iniziale degli slot e registra il runtime"]
    REF["Incrementa riferimenti e crea il wrapper Module"]
    DONE["Restituisce Module e chiude la CDLL di probe"]
    ERROR["Propaga errore; tenta cleanup delle risorse acquisite"]
    LOAD --> VALIDATE --> PROBE --> EXISTS
    EXISTS -->|"Si"| COMPAT --> REF
    EXISTS -->|"No"| NATIVE --> INIT --> RESULT
    RESULT -->|"CKR_OK"| OWN --> SNAPSHOT
    RESULT -->|"CKR_CRYPTOKI_ALREADY_INITIALIZED"| BORROW --> SNAPSHOT
    RESULT -->|"Altro errore"| ERROR
    SNAPSHOT --> REF --> DONE
```

L'identita del runtime dipende dall'indirizzo dell'export, non soltanto dalla
stringa del percorso: alias dello stesso provider condividono runtime, coda e
contatore dei riferimenti.

Un'inizializzazione borrowed non viene finalizzata dalla libreria. Le operazioni
high-level restano serializzate anche con l'opzione
`borrowedInitialization: "concurrent"`.

Gli errori di caricamento, ABI e discovery interrompono il flusso. Se anche il
cleanup fallisce, viene restituito un `AggregateError`.

Precisazioni di `Module.load()`:

- Le opzioni sono controllate prima dell'accesso alla libreria. La coda globale
  `loading` serializza i caricamenti; le chiamate operative usano invece la
  coda del singolo runtime.
- Il controllo ABI di un runtime gia caricato confronta le dimensioni di
  `CK_FUNCTION_LIST` e `CK_TOKEN_INFO`: non e una verifica completa di ogni
  campo o della convenzione ABI del vendor.
- Una versione esplicita deve coincidere con quella gia selezionata dal runtime;
  `"auto"` lo riusa senza ripetere la discovery.
- Il caricamento legge sempre lo snapshot degli slot, anche se il provider
  supporta eventi nativi. `C_GetSlotList`/`C_GetSlotInfo` devono quindi funzionare.
- `getInitialization()` espone `{ borrowed, serialized: true }`.
  La CDLL di probe viene chiusa nel `finally`, anche su errore.

## 3. Discovery delle interfacce PKCS #11

```mermaid
flowchart TD
    START["ck.Cryptoki apre il provider"]
    SYMBOLS["Risolve C_GetFunctionList e cerca gli export di discovery 3.x"]
    LIST{"C_GetInterfaceList disponibile?"}
    ENUM["Enumera interfacce, versioni e flag"]
    SELECT{"Richiesta non legacy e C_GetInterface disponibile?"}
    CANDIDATE["Versione esplicita oppure migliore interfaccia PKCS 11 supportata"]
    GET{"Candidato selezionato o lista interfacce non disponibile?"}
    INTERFACE["C_GetInterface e verifica nome, versione e puntatore"]
    FALLBACK{"Versione richiesta auto, 2.20 o 2.40?"}
    LEGACY["C_GetFunctionList e verifica versione"]
    TABLE["Associa il layout corretto e i puntatori delle funzioni"]
    ERROR["Errore: interfaccia assente, non valida o non supportata"]
    START --> SYMBOLS --> LIST
    LIST -->|"Si"| ENUM --> SELECT
    LIST -->|"No"| SELECT
    SELECT -->|"Si"| CANDIDATE --> GET
    GET -->|"Si"| INTERFACE --> TABLE
    INTERFACE -->|"Errore o risposta non valida"| ERROR
    ENUM -->|"Errore o risposta non valida"| ERROR
    GET -->|"No"| FALLBACK
    SELECT -->|"No"| FALLBACK
    FALLBACK -->|"Si"| LEGACY --> TABLE
    FALLBACK -->|"No"| ERROR
```

Le versioni selezionabili sono `2.20`, `2.40`, `3.0`, `3.1` e `3.2`, oltre ad
`auto`. Le richieste esplicite `2.20` e `2.40` usano la tabella legacy.

Il risultato di `C_GetFunctionList` viene sempre letto con il layout legacy:
un header che dichiara una versione recente non autorizza a leggere una coda 3.x.
Una richiesta esplicita 3.x non viene degradata silenziosamente a 2.x.

Il packing e i tipi nativi devono corrispondere all'ABI del provider.
`ck.createTypes()` usa packing 1 come default, non il packing naturale di ogni OS.

Dettagli della selezione implementata da `discover()`:

1. `C_GetFunctionList` deve essere esportata anche per la discovery 3.x.
   Gli export opzionali mancanti sono ammessi; un errore diverso da simbolo
   assente non viene ignorato.
2. Se esiste `C_GetInterfaceList`, viene enumerata anche per richieste legacy:
   query iniziale della dimensione, fino a quattro chiamate con buffer,
   massimo 4096 interfacce e controllo della capacita restituita.
3. Per `"auto"`, se la lista esiste, viene scelta la versione piu alta
   riconosciuta dell'interfaccia chiamata esattamente `"PKCS 11"`.
   Senza export della lista, `C_GetInterface` viene chiamata con versione NULL.
   I flag richiesti sono `0n`; nome, versione e puntatore restituiti sono verificati.
4. Il fallback legacy avviene solo nei rami di selezione previsti dal diagramma,
   **non** quando una chiamata di discovery presente restituisce un errore.
   Senza un'interfaccia adatta, una richiesta esplicita 3.x fallisce.
5. Nel ramo legacy `"auto"` espone `2.20` per un header `2.20`, altrimenti `2.40`
   per gli header riconosciuti piu recenti. Una richiesta `2.40` rifiuta un
   provider `2.20`; una richiesta `2.20` puo usare il prefisso legacy di uno recente.
   `3.0` e `3.1` condividono il layout `CK_FUNCTION_LIST_3_0`;
   `3.2` usa `CK_FUNCTION_LIST_3_2`.

Le chiamate di discovery usano `ck.checkRV()` prima dell'errcheck high-level:
anche `Module.load()` puo quindi propagare un `CryptokiError` nel formato
low-level, senza il campo `code` aggiunto da `nativeError()`.

## 4. Selezione del token e apertura della sessione

```mermaid
sequenceDiagram
    participant App as Applicazione
    participant Mod as Module
    participant Slot as Slot selezionato
    participant Ses as Session
    participant P as Provider PKCS #11
    App->>Mod: getSlots(true)
    Mod->>P: C_GetSlotList: dimensione e contenuto
    P-->>Mod: Identificatori degli slot con token
    Mod-->>App: Slot[]
    loop Per ogni candidato
        App->>Slot: getTokenInfo()
        Slot->>P: C_GetTokenInfo
        P-->>App: Label, seriale, flag e altre informazioni
    end
    Note over App: Selezionare il token atteso prima di inviare il PIN
    App->>Ses: Session.open(slot, readOnly)
    Ses->>P: C_OpenSession con CKF_SERIAL_SESSION
    P-->>Ses: Handle nativo
    Ses-->>App: Session registrata nel runtime
    opt Login richiesto dall'applicazione
        App->>Ses: login(userType, pin)
        Ses->>P: C_Login con una copia del PIN
        P-->>Ses: CKR_OK o errore
        Note over Ses: Azzera la copia del PIN anche in caso di errore
        Ses-->>App: Completamento o eccezione
    end
```

`Session.open(slot, true)` apre in sola lettura; `false` richiede lettura/scrittura.
La selezione univoca per label e seriale nel quick start del README appartiene
all'applicazione: `getSlots()` da solo non seleziona un token sicuro.

`login()` accetta anche `CKR_USER_ALREADY_LOGGED_IN`. Il login del token non va
considerato una credenziale isolata di ciascun wrapper di sessione.
L'azzeramento riguarda la copia interna, non la stringa o il Buffer del chiamante.

Il binding non conserva il PIN del login per firme successive.
`Slot.openSession()` usa `readOnly: true` come default; `Session.open(slot, readOnly)`
richiede invece il booleano esplicito. `Session.adopt(slot, handle)` non apre una
nuova sessione nativa: valida `C_GetSessionInfo`, verifica lo slot e registra un
alias dello stesso handle nel runtime.

`logout()` chiama `C_Logout` e poi marca distrutti i wrapper noti come privati
nel registro delle sessioni del runtime. E un'invalidazione locale, non una serie
di `C_DestroyObject` sugli oggetti persistenti. Login/logout del provider possono
interessare altre sessioni dello stesso token; non sono isolati per wrapper.

## 5. Coda delle operazioni high-level

```mermaid
flowchart TD
    REQUEST["Richiesta high-level"]
    MODULE{"Modulo utilizzabile?"}
    QUEUE["Accoda alla Promise tail del runtime condiviso"]
    SESSION{"Operazione su sessione?"}
    CHECK["Verifica sessione aperta e recupera eventuale operazione abbandonata"]
    BUSY{"Lease multipart incompatibile o stato failed?"}
    CALL["Esegue il lavoro e attende le chiamate native"]
    RESULT["Risolve o rigetta la Promise del chiamante"]
    NEXT["Aggiorna tail per consentire anche le richieste successive"]
    ERROR["Errore esplicito"]
    REQUEST --> MODULE
    MODULE -->|"No"| ERROR
    MODULE -->|"Si"| QUEUE --> SESSION
    SESSION -->|"No"| CALL
    SESSION -->|"Si"| CHECK --> BUSY
    BUSY -->|"Si"| ERROR
    BUSY -->|"No"| CALL
    CALL --> RESULT --> NEXT
    ERROR -->|"Se la richiesta era accodata"| NEXT
```

La coda appartiene al runtime del provider, non alla singola sessione:
due `Module` high-level riferiti allo stesso runtime non eseguono lavoro nativo
in parallelo tramite questa API. La coda non coordina chiamanti esterni al runtime.

Un errore non avvelena la coda: la richiesta mantiene il proprio errore, mentre
le richieste successive possono proseguire se lo stato delle risorse lo consente.
Il lease multipart resta attivo tra un `update()` e il successivo.
Alcune letture, come `getAttribute()`, consentono esplicitamente un lease attivo.

Il diagramma rappresenta le operazioni che passano da `sessionRun()`:
multipart usa direttamente `run()` con controlli propri. `Session.close()` passa
direttamente dalla coda per poter chiudere anche una sessione con lease attivo
o failed. `getHandle()` e i getter gia in cache non eseguono chiamate native.
`getAttribute()` ammette un lease attivo anche failed, ma prima tenta comunque
il recupero di un'operazione abbandonata.

La `tail` di continuazione viene registrata quando la richiesta e accodata,
non dopo che il chiamante ne consuma il risultato. Non c'e un thread o una
connessione dedicata per sessione; la serializzazione non coordina altre istanze
low-level, processi o applicazioni che usano lo stesso token.

## 6. Dispatch low-level ed errori

```mermaid
flowchart TD
    CALL["provider.C_Function oppure provider.C_Function.callAsync"]
    GUARD["Verifica libreria aperta e puntatore disponibile"]
    ACTIVE["Incrementa chiamate attive e acquisisce errcheck corrente"]
    MODE{"Tipo di chiamata"}
    SYNC["Invocazione sincrona node-ctypes"]
    ASYNC["Invocazione callAsync node-ctypes"]
    RV["Riceve CK_RV"]
    OBSERVE["Observer interno: lifecycle e ownership pending"]
    CHECK{"errcheck configurato?"}
    RAW["Restituisce CK_RV grezzo"]
    CHECKED["Esegue errcheck: valore oppure eccezione"]
    FINALLY["Decrementa chiamate attive anche su errore"]
    CALL --> GUARD --> ACTIVE --> MODE
    MODE -->|"Sync"| SYNC --> RV
    MODE -->|"Async"| ASYNC --> RV
    RV --> OBSERVE --> CHECK
    CHECK -->|"No"| RAW --> FINALLY
    CHECK -->|"Si"| CHECKED --> FINALLY
    SYNC -->|"Errore di invocazione"| FINALLY
    ASYNC -->|"Errore di invocazione"| FINALLY
```

Di default il low-level restituisce `CK_RV`: il chiamante deve usare
`ck.checkRV()` oppure configurare `errcheck`. Il livello high-level configura un
controllo che genera `CryptokiError`, con codice simbolico per gli errori PKCS #11.
Le funzioni senza puntatore disponibile generano `UnavailableFunctionError`.
Il messaggio high-level segue il formato del riferimento, per esempio
`C_GetAttributeValue:ObjectHandleInvalid:0x00000082`, conservando `rv`, `code`
e `functionName`. Il formato degli errori low-level non cambia.

L'observer vede il risultato nativo **prima** dell'errcheck applicativo.
Tiene traccia di inizializzazione, sessioni e riferimenti trattenuti per le
operazioni `CKR_PENDING`. Questo non costituisce un ciclo automatico di polling.

`provider.errcheck` e il default; ogni funzione puo sovrascriverlo:
`undefined` eredita il default, `null` restituisce il risultato grezzo,
una funzione riceve `(rv, func, args)`. Il controllo viene acquisito all'avvio
di ogni chiamata, quindi una modifica successiva non cambia una chiamata in volo.
`supports(name)` controlla la presenza del puntatore nella tabella selezionata,
non se una determinata combinazione di meccanismo, chiave e attributi e supportata.

L'observer conserva gli argomenti di inizializzazione e apertura sessione
riuscite. Per `CKR_PENDING` conserva gli argomenti per coppia sessione/funzione;
`C_AsyncJoin` riuscita li registra, `C_AsyncGetID` riuscita e
`C_AsyncComplete` non pending li rimuovono. Chiusura sessione e finalizzazione
aggiornano i registri corrispondenti. `retain(...owners)` e `release(...owners)`
permettono inoltre al chiamante low-level di gestire riferimenti espliciti.

`checkResult()` high-level accetta solo `CKR_OK`: non gestisce automaticamente
`CKR_PENDING` con `C_Async*`. Il supporto alle firme native 3.2 non equivale
quindi a un adattatore high-level per quel protocollo.

**Due forme diverse di asincronia:** `.callAsync()` rende asincrona la chiamata
FFI; il protocollo PKCS #11 con `CKR_PENDING` e funzioni `C_Async*` riguarda invece
operazioni asincrone del provider. Non sono sinonimi.

## 7. Oggetti e chiavi

```mermaid
flowchart TD
    INPUT["ObjectProperties e parametri dell'operazione"]
    TEMPLATE["Valida e converte attributi in CK_ATTRIBUTE"]
    KIND{"Richiesta"}
    SEARCH["C_FindObjectsInit"]
    BATCH["C_FindObjects a blocchi fino a zero risultati"]
    FINAL["C_FindObjectsFinal anche dopo un errore nella ricerca"]
    CREATE["C_CreateObject, C_GenerateKey, C_GenerateKeyPair, C_UnwrapKey o C_DeriveKey"]
    HANDLES["Handle nativi"]
    CLASSIFY["Classifica il wrapper; warning e Object per errori recuperabili"]
    EXPECT{"Classificazione e consegna completate?"}
    RETURN["Restituisce oggetti o coppia di chiavi tipizzati"]
    ORIGIN{"Handle appena creati?"}
    ROLLBACK["Tenta C_DestroyObject su ogni handle creato"]
    ERROR["Propaga errore, dettagli creation ed eventuali errori di rollback"]
    INPUT --> TEMPLATE --> KIND
    KIND -->|"Ricerca"| SEARCH --> BATCH --> FINAL --> HANDLES
    KIND -->|"Creazione o generazione"| CREATE --> HANDLES
    HANDLES --> CLASSIFY --> EXPECT
    EXPECT -->|"Si"| RETURN
    EXPECT -->|"No"| ORIGIN
    ORIGIN -->|"Si"| ROLLBACK --> ERROR
    ORIGIN -->|"No"| ERROR
```

Il diagramma segue il ramo di ricerca riuscito; un errore di ricerca viene
propagato dopo il tentativo di `C_FindObjectsFinal`, senza classificare risultati
parziali. Se falliscono ricerca e finalizzazione, viene generato un `AggregateError`.

- `Object.fromHandle(session, handle)` e `object.classify()` classificano un
  handle esistente senza crearne uno e senza una classe attesa.
- `Object.search(session, properties)` determina la classe concreta di ogni
  risultato da `CKA_CLASS` e `CKA_KEY_TYPE`, senza una classe attesa. Restituisce
  `Pkcs11Object[]`, anche eterogenei; `instanceof` restringe il tipo in TypeScript.
- `Object.create(session, properties)` applica la stessa classificazione
  automatica e restituisce `Pkcs11Object`. Gli errori nativi recuperabili e gli
  attributi di classificazione malformati emettono un warning
  `CRYPTOKI_CLASSIFICATION_FALLBACK` e restituiscono un `Object` generico.
  `SessionHandleInvalid`, `SessionClosed`, `DeviceRemoved`, `TokenNotPresent`,
  `CryptokiNotInitialized` ed eccezioni inattese restano errori.
  Se fallisce irreversibilmente la classificazione o la consegna dopo la
  creazione, tenta il rollback e include i dettagli `creation` nell'errore.
- `getAttribute(attributeType)` decodifica il valore dal tipo PKCS #11
  dell'attributo, senza un descrittore runtime aggiuntivo.
- Come nel riferimento node-cryptoki, i generici TypeScript delle API oggetto
  e di `Object.getAttribute` sono dichiarazioni del chiamante, non controlli
  runtime. I wrapper specializzati espongono invece `Promise<AttributeValue>`.
- Chiavi e certificati specializzati hanno costruzione interna. Solo `Object`
  espone `classify` e `setAttribute`; le chiavi pubbliche non espongono `unwrapKey`.
- Wrap restituisce byte cifrati; unwrap e derivazione producono nuovi oggetti.
- `unwrapKey(wrappedKey, keyProperties, mechanism?)` e
  `deriveKey(baseKey, publicKeyPoint, keyProperties, kdfName?, useCofactor?, publicPointEncoding?)`
  restituiscono la classe concreta senza un argomento `expected`.
- ECDH valida punto pubblico, encoding e parametri prima di `C_DeriveKey`.
- `Token: false` richiede oggetti di sessione; `Token: true` richiede oggetti
  persistenti. La chiusura di una sessione non distrugge gli oggetti persistenti.
- `destroy()` chiama `C_DestroyObject` e invalida lo stato condiviso dei wrapper
  dello stesso handle nella sessione.

### Template, lettura e cache

`ObjectProperties` copia e valida gli attributi, rifiuta cicli nei template
annidati e preserva i buffer necessari per la chiamata. Il costruttore conserva
gli eventuali duplicati; i metodi `add*` sostituiscono la prima voce dello stesso
tipo oppure la aggiungono. Gli interi sono
`bigint` nel range unsigned nativo; per attributi booleani riconosciuti
`0n`/`1n` vengono normalizzati. `null` e ammesso nei template solo per date vuote.

`readAttribute()` esegue la query di dimensione e fino a quattro letture con
buffer. Su `CKR_BUFFER_TOO_SMALL` ripete la query di dimensione prima del
tentativo successivo; rifiuta lunghezze non rappresentabili e dati oltre la
capacita. Gli attributi template annidati non sono leggibili via questa API:
richiedono il low-level.

La decodifica usa il tipo PKCS #11 noto e la lunghezza effettiva:

| Tipo di attributo                                                  | Risultato              |
| ------------------------------------------------------------------ | ---------------------- |
| Booleano di un byte                                                | `boolean`              |
| Intero di dimensione `CK_ULONG`                                    | `bigint`               |
| Testo UTF-8                                                        | `string`               |
| Data vuota / di otto byte                                          | `null` / stringa ASCII |
| Array riconosciuto di interi nativi                                | `bigint[]`             |
| Binario, sconosciuto o lunghezza non adatta alle regole precedenti | `Buffer`               |

Durante la classificazione, booleani/interi/testi non conformi provocano
`ClassificationError` e fallback con warning. Non ogni `TypeError` e recuperabile:
eccezioni inattese e gli altri errori non PKCS #11 sono propagati.

La cache dei getter specializzati viene caricata prima della consegna:

| Wrapper              | Attributi in cache                              |
| -------------------- | ----------------------------------------------- |
| `Certificate`        | Value, Id, Label                                |
| RSA pubblico/privato | KeyType, Id, Label, Modulus, PublicExponent     |
| EC pubblico          | KeyType, Id, Label, EcParams, EcPoint           |
| EC privato           | KeyType, Id, Label, EcParams; EcPoint opzionale |
| RSA/EC privato       | Anche AlwaysAuthenticate opzionale              |
| AES                  | Nessun getter di attributo in cache             |

Per EC privato, `EcPoint` sensibile o non supportato diventa un `Buffer` vuoto;
`AlwaysAuthenticate` sensibile o non supportato diventa `null`. Il controllo
prima dell'uso della chiave rilegge l'attributo, non usa quel valore in cache.
`CKA_PRIVATE` viene registrato separatamente nello stato condiviso, quando
disponibile. I getter in cache non sono una lettura aggiornata del token;
`getAttribute()` esegue invece una nuova chiamata e i buffer in cache vengono
restituiti come copie.

`new Object(session, handle)` registra un wrapper generico senza classificare
o verificare l'esistenza nativa dell'oggetto. Anche un fallback per
`CKR_OBJECT_HANDLE_INVALID` puo quindi restituire un wrapper: non e una prova
che l'handle sia utilizzabile. `setAttribute(type, buffer)` richiede byte gia
codificati nel formato nativo, non un valore JS automaticamente convertito.

`created()` avvia il rollback solo **dopo il successo della creazione nativa**.
Un fallback consentito puo soddisfare `Object.create`, unwrap e derive;
`AES.generateKey` e i generatori di coppie controllano invece la classe attesa
prima della consegna, e possono avviare il rollback anche dopo un fallback.
I dettagli `creation` indicano ruolo, handle, tentativo/esito del cleanup e
`cleanupRvHex`; se anche il cleanup fallisce viene generato un `AggregateError`.

## 8. Operazioni crittografiche e buffer di output

```mermaid
sequenceDiagram
    participant App as Applicazione
    participant Key as Wrapper della chiave
    participant P as Provider PKCS #11
    App->>Key: sign, encrypt oppure decrypt
    Note over Key: Valida e copia input e costruisce CK_MECHANISM
    opt Firma o decifratura asimmetrica senza opzioni di autenticazione
        Key->>P: Legge CKA_ALWAYS_AUTHENTICATE prima di Init
        Note over Key: Se richiesto, errore prima di iniziare
    end
    Key->>P: C_SignInit, C_EncryptInit oppure C_DecryptInit
    opt Autenticazione contestuale fornita e richiesta dalla chiave
        Key->>P: Legge CKA_ALWAYS_AUTHENTICATE e chiama C_Login con CKU_CONTEXT_SPECIFIC
        Note over Key: Azzera la copia interna del PIN
    end
    Key->>P: C_Sign, C_Encrypt o C_Decrypt con output NULL
    P-->>Key: Dimensione necessaria
    loop Massimo quattro tentativi con buffer
        Key->>P: Stessa funzione con buffer allocato
        P-->>Key: Output oppure CKR_BUFFER_TOO_SMALL
        Note over Key: Ripete soltanto se troppo piccolo e restano tentativi
    end
    Key-->>App: Buffer con lunghezza effettiva oppure errore
```

Il loop termina al primo successo. `output()` verifica che la dimensione sia
rappresentabile in JavaScript e non superi la capacita allocata.
Anche per output vuoti passa un buffer non NULL per distinguere l'esecuzione dalla
richiesta della dimensione.

Gli altri percorsi principali sono:

| Operazione        | Sequenza nativa                                               |
| ----------------- | ------------------------------------------------------------- |
| Hash one-shot     | `C_DigestInit` e `C_Digest`, tramite il helper di output      |
| Verifica one-shot | `C_VerifyInit` e `C_Verify`, senza query di output            |
| Wrap              | `C_WrapKey`, tramite il helper di output                      |
| Random            | `C_GenerateRandom` in un buffer della lunghezza richiesta     |
| Seed              | `C_SeedRandom`, seguito dall'azzeramento della copia del seed |

Una verifica one-shot riuscita risolve senza valore; una firma non valida
genera un errore, non un risultato `false`.

Se firma, cifratura o decifratura falliscono dopo Init, il wrapper tenta di
terminare l'operazione. Usa `C_SessionCancel` quando disponibile e supportato,
altrimenti un percorso di finalizzazione. Se anche il recupero fallisce,
marca la sessione con un'operazione failed e genera un `AggregateError`:
la sessione va chiusa.

Il recupero descritto e quello di `crypt()` per Sign/Encrypt/Decrypt.
`verify()` one-shot chiama `C_VerifyInit` e `C_Verify` senza lo stesso
blocco di cancellazione: non va descritto come un percorso identico.
La sola inizializzazione fallita non entra nel recupero post-Init di `crypt()`.

`cancelNative()` prova `C_SessionCancel` con il flag dell'operazione.
Solo assenza della funzione, `CKR_FUNCTION_NOT_SUPPORTED` o
`CKR_OPERATION_CANCEL_FAILED` conducono al percorso alternativo:
`C_VerifyFinal` con firma fittizia oppure il helper `output()` per
`C_*Final`. Alcuni esiti terminali attesi, tra cui operazione non inizializzata,
firma/dati non validi o utente non autenticato, sono accettati come terminazione;
gli altri errori vengono propagati.

### Meccanismi e autenticazione contestuale

I nomi high-level vengono tradotti in `mechanisms.ts`, senza convertire
automaticamente un meccanismo assente in un altro:

| Input high-level                         | Meccanismo e input richiesto                                           |
| ---------------------------------------- | ---------------------------------------------------------------------- |
| RSA firma/verifica `"PKCS1v15(SHA-256)"` | `CKM_SHA256_RSA_PKCS`, messaggio originale                             |
| RSA firma/verifica `"PKCS1v15(Raw)"`     | `CKM_RSA_PKCS`, byte gia preparati, ad esempio DigestInfo              |
| RSA `"Raw"`                              | `CKM_RSA_X_509`, nessun hash o padding automatico                      |
| RSA cifratura/decifratura `"PKCS1v15"`   | `CKM_RSA_PKCS`                                                         |
| RSA `"PSS(SHA-256)"`                     | Hash SHA-256, MGF corrispondente, salt della lunghezza del digest      |
| RSA `"PSS(Raw)"`                         | `CKM_RSA_PKCS_PSS`, parametri SHA-1/MGF1-SHA1 e salt di lunghezza zero |
| RSA `"OAEP(SHA-256)"`                    | `CKM_RSA_PKCS_OAEP`, hash/MGF selezionati, label vuota                 |
| ECDSA `"Raw"`                            | `CKM_ECDSA`, digest gia calcolato                                      |
| ECDSA `"SHA-256"`                        | `CKM_ECDSA_SHA256`, messaggio originale                                |

Il nome esportato `RsaSignMechanism.RsaPkcs` vale attualmente `"Raw"`:
non dedurre `CKM_RSA_PKCS` dal nome della costante, ma usare il valore e la
traduzione riportati sopra. Firma e verifica raw devono ricevere gli stessi
byte preparati; il binding non costruisce un DigestInfo.

AES valida mode, buffer e dimensioni in `aesMechanism()`: ECB, CBC, CBC-PAD,
OFB, CTR, GCM e CCM. Solo ECB ammette una stringa senza parametri. GCM/CCM
sono esclusi dal multipart sia staticamente sia a runtime; l'output one-shot
include il tag dopo il ciphertext. Supporto del token e politica sugli IV
restano responsabilita del provider e del chiamante.

Il terzo argomento delle operazioni private non ripete il normale login:
serve solo per `CKA_ALWAYS_AUTHENTICATE`. `authenticate()` rilegge l'attributo;
`CKR_ATTRIBUTE_TYPE_INVALID` viene trattato come non richiesto, mentre altri
errori e valori malformati propagano. Se richiesto:

- senza opzioni, il controllo prima di Init rigetta con `CKR_USER_NOT_LOGGED_IN`;
- con `{ pin }` o `{ protectedAuthenticationPath: true }`, dopo Init viene
  eseguito `C_Login(CKU_CONTEXT_SPECIFIC, ...)`;
- la copia del PIN viene azzerata dopo il tentativo; le opzioni del chiamante
  non vengono cancellate e il login iniziale della sessione non fornisce un PIN
  memorizzato da riutilizzare.

## 9. Operazioni multipart

```mermaid
flowchart TD
    NEW["Hash oppure createSign, createVerify, createEncrypt, createDecrypt"]
    FIRST["Accoda la chiamata: controlla busy, sessione e lease"]
    MODE{"Meccanismo gestito come single-part?"}
    INIT["Al primo lavoro: Init e autenticazione, registra il lease"]
    UPDATE["update: esegue C_OperationUpdate"]
    MORE{"Altri blocchi?"}
    NATIVEFINAL["finish: esegue C_OperationFinal"]
    BUFFER["Al primo lavoro registra il lease; update conserva copie dei blocchi"]
    BUFFERMORE{"Altri blocchi?"}
    SINGLE["finish: Init e singola C_Operation sui blocchi concatenati"]
    DONE["Restituisce risultato, azzera i buffer intermedi e libera il lease"]
    CANCEL["cancel o asyncDispose: tenta terminazione e libera il lease"]
    FAIL["Errore: tenta recupero; se fallisce richiede chiusura sessione"]
    NEW --> FIRST --> MODE
    MODE -->|"No"| INIT --> UPDATE --> MORE
    MORE -->|"Si"| UPDATE
    MORE -->|"No"| NATIVEFINAL --> DONE
    MODE -->|"Si"| BUFFER --> BUFFERMORE
    BUFFERMORE -->|"Si"| BUFFER
    BUFFERMORE -->|"No"| SINGLE --> DONE
    FIRST -->|"Annullamento dopo avvio"| CANCEL
    UPDATE -->|"Errore"| FAIL
    NATIVEFINAL -->|"Errore"| FAIL
    SINGLE -->|"Errore"| FAIL
```

Il diagramma mostra il caso con blocchi; `finish` indica i metodi pubblici
`final`, `sign`, `verify`, `encrypt` o `decrypt`, non un metodo pubblico chiamato
`finish`. Consentono anche il caso senza `update`.
L'inizializzazione nativa avviene al primo lavoro nel ramo nativo,
alla finalizzazione nel ramo buffered, mai alla costruzione del wrapper.
Nel ramo nativo il lease viene registrato dopo Init e prima dell'eventuale login
contestuale. Nel ramo buffered viene registrato senza chiamare Init.

Alcuni meccanismi RSA ed ECDSA raw sono gestiti come single-part: una API
multipart non implica sempre chiamate native `Update`. In quel ramo i dati di
input vengono accumulati in memoria fino al completamento.

L'elenco effettivo gestito come single-part comprende `CKM_RSA_PKCS`,
`CKM_RSA_X_509`, `CKM_RSA_PKCS_PSS`, `CKM_RSA_PKCS_OAEP`, `CKM_RSA_9796`,
`CKM_RSA_X9_31` e `CKM_ECDSA`. Il buffering non trasforma una firma con hash
in una firma raw e non calcola un hash aggiuntivo.

Nel ramo nativo, Encrypt/Decrypt accumulano gli output intermedi; Digest/Sign
producono il risultato finale, mentre Verify richiede la firma al completamento.
Una chiamata concorrente sullo stesso wrapper genera `operation_busy`.
Una lease abbandonata viene recuperata alla successiva operazione high-level
sulla sessione, senza affidarsi a una temporizzazione garantita del garbage collector.

Il motore multipart e gli helper di completamento sono interni; i wrapper
pubblici espongono solo l'API dell'operazione. `update` restituisce `undefined`
per Hash, RsaSign, RsaDecrypt ed EcdsaSign, e `true` per AES Encrypt/Decrypt,
RsaEncrypt, RsaVerify ed EcdsaVerify. Le firme TypeScript sono rispettivamente
`Promise<void>` e `Promise<boolean>`. I parametri multipart AES escludono
GCM e CCM anche staticamente; le stringhe restano accettate nella firma,
ma solo ECB non richiede un oggetto con parametri.

`Hash.digest(data)` usa lo stesso motore ma chiama `C_DigestInit`/`C_Digest`;
rigetta se quel wrapper ha gia un messaggio multipart avviato.
Dopo completamento o `cancel()` riuscito, il wrapper puo iniziare un nuovo
messaggio. `cancel()` inattivo e un no-op; nel ramo buffered non ancora
inizializzato cancella e azzera solo i buffer JS.

Il wrapper pubblico mantiene vivo il motore tramite una WeakMap; la sessione
conserva solo un WeakRef al motore nel lease. Il recupero di un lease abbandonato
avviene in `finishAbandonedOperation()`, non in un timer GC. Nel ramo buffered
non avviato nativamente il recupero non necessita di una chiamata di cancellazione.
Gli errori del lavoro multipart tentano cleanup e azzeramento; se la cancellazione
fallisce il percorso generale marca la sessione failed. Non tutti i percorsi
di errore hanno lo stesso stato: se falliscono autenticazione post-Init e
cancellazione nel ramo nativo iniziale, il codice genera un `AggregateError`
senza azzerare il lease gia registrato. Anche in quel caso chiudere la sessione,
non assumere che sia libera per nuovo lavoro.

## 10. Risoluzione degli URI PKCS #11

```mermaid
flowchart TD
    URI["URI.resolve"]
    POLICY["Valida attributi, policy di login e sorgenti PIN consentite"]
    MODULE{"Module fornito dal chiamante?"}
    REUSE["Riusa Module senza acquisirne ownership"]
    LOAD["Risolve percorso del provider e chiama Module.load"]
    MATCH["Filtra libreria, slot e token inizializzati"]
    FOUND{"Token corrispondenti?"}
    LOGIN{"Policy richiede login?"}
    UNIQUE{"Un solo token corrispondente?"}
    OPEN["Apre sessioni; esegue login se richiesto"]
    SEARCH["Cerca oggetti per label, id e classe"]
    RESULT["Restituisce module, matches e asyncDispose"]
    ERROR["Errore: chiude sessioni aperte e rilascia solo il modulo posseduto"]
    URI --> POLICY --> MODULE
    MODULE -->|"Si"| REUSE --> MATCH
    MODULE -->|"No"| LOAD --> MATCH
    MATCH --> FOUND
    FOUND -->|"No"| ERROR
    FOUND -->|"Si"| LOGIN
    LOGIN -->|"No"| OPEN
    LOGIN -->|"Si"| UNIQUE
    UNIQUE -->|"No"| ERROR
    UNIQUE -->|"Si"| OPEN
    OPEN --> SEARCH --> RESULT
    OPEN -->|"Errore"| ERROR
    SEARCH -->|"Errore"| ERROR
```

Il resolver non invia il PIN a piu token candidati: il login ambiguo viene
rifiutato. Le sorgenti `env` e `file` devono essere ammesse dalla configurazione;
i componenti vendor richiedono un resolver specifico.
La copia interna del PIN viene azzerata in `finally`.

Le policy effettive di `URI.resolve(options)` sono:

- Default `LoginPolicy.Auto`, `readOnly: true`, sorgenti PIN `["file", "env"]`;
  gli attributi di caricamento modulo sono ammessi salvo disabilitazione.
- Un `options.module` esplicito prevale sul modulo indicato nell'URI.
  Senza di esso, `module-path` deve essere assoluto; se indica una directory
  deve essere accompagnato da `module-name`. La ricerca per nome usa solo
  `moduleSearchPaths` assoluti e le varianti di nome previste dal resolver.
  Il modulo così caricato riceve `options.moduleOptions` (le opzioni di
  `Module.load`, compresi i `types` con il packing del provider).
- `Never` non legge il PIN; le altre policy danno precedenza a `options.pin`,
  poi `pin-value`, poi `pin-source`. `allowedPinSources: []` disabilita
  le sorgenti, non un PIN esplicito o `pin-value`.
- `Auto` autentica solo se un PIN e disponibile (anche `null` esplicito per
  percorso protetto). `Always` richiede login; senza PIN accetta solo un token
  con `CKF_PROTECTED_AUTHENTICATION_PATH`.
- L'ambiguita viene controllata prima di aprire sessioni per il login.
  Senza login possono corrispondere piu token; `matches` contiene una voce
  per token anche se la ricerca non trova oggetti.
- Il file PIN viene letto sincronicamente e vengono rimossi CR/LF finali;
  non c'e un resolver vendor di default. I componenti vendor sono conservati
  nel parsing ma rendono la risoluzione non supportata.

Il risultato mantiene le sessioni aperte fino a `asyncDispose`. Se il resolver ha
caricato il modulo, ne gestisce anche il rilascio; un modulo ricevuto dal chiamante
rimane di proprieta di quest'ultimo.

La pulizia chiude le sessioni in ordine inverso e rilascia il modulo posseduto
con `release(true)`. Errori di cleanup producono `AggregateError`; la disposal
fallita puo essere ritentata. **Non viene chiamato `logout()` esplicito**:
il login puo restare attivo se altre sessioni del token sopravvivono.
`Never` significa non eseguire login, non garantisce uno stato pubblico se il
token e gia autenticato altrove. Vietare caricamento e sorgenti PIN evita quei
due effetti, ma un URI non fidato va comunque validato prima della ricerca.

## 11. Eventi di inserimento e rimozione

```mermaid
flowchart TD
    WAIT["Module.waitForSlotEvent"]
    GUARD["Verifica modulo attivo e assenza di un altro waiter sul runtime"]
    NATIVE["C_WaitForSlotEvent con CKF_DONT_BLOCK"]
    STATUS{"Esito"}
    SCAN["Fallback software: confronta snapshot degli slot e presenza token"]
    EVENT{"Evento rilevato?"}
    RETURN["Restituisce Slot"]
    MODE{"Richiesta non bloccante?"}
    NOEVENT["Propaga CKR_NO_EVENT"]
    PAUSE["Attende 100 ms fuori dalla coda e riprova"]
    ERROR["Propaga errore"]
    WAIT --> GUARD --> NATIVE --> STATUS
    STATUS -->|"Evento"| RETURN
    STATUS -->|"Funzione assente o non supportata"| SCAN --> EVENT
    STATUS -->|"CKR_NO_EVENT"| MODE
    STATUS -->|"Altro errore"| ERROR
    EVENT -->|"Si"| RETURN
    EVENT -->|"No"| MODE
    MODE -->|"Si"| NOEVENT
    MODE -->|"No"| PAUSE
    PAUSE -->|"Modalita nativa"| NATIVE
    PAUSE -->|"Fallback gia attivo"| SCAN
```

Il comportamento bloccante high-level usa polling non bloccante: non trattiene
la coda del provider durante l'attesa di 100 ms. Release e reload interrompono
l'attesa tramite il segnale di abort e i controlli sullo stato del modulo.
Il fallback software rileva differenze tra snapshot, non garantisce di osservare
transizioni avvenute interamente tra due scansioni.

`waitForSlotEvent` accetta solo `0n` oppure `Flag.DontBlock`. Il singolo waiter
e condiviso dal runtime, non per wrapper: un secondo waiter rigetta con
`CKR_FUNCTION_FAILED`. Release, inclusa `release(false)`, e reload interrompono
il waiter del modulo interessato con `CKR_CRYPTOKI_NOT_INITIALIZED`, senza
rilasciare gli altri proprietari del runtime.

`pollSlotEvent()` passa sempre `CKF_DONT_BLOCK` al provider. Solo funzione assente
o `CKR_FUNCTION_NOT_SUPPORTED` abilita stabilmente la modalita software per
quel runtime; un semplice `CKR_NO_EVENT` non lo fa.
Il software confronta l'insieme degli slot e il bit `CKF_TOKEN_PRESENT`,
non seriali, etichette o contenuto dei token. Accoda gli ID cambiati in ordine
numerico e li consegna uno per chiamata prima di effettuare un nuovo scan.

`scanSlots()` ripete fino a tre scansioni se uno slot sparisce con
`CKR_SLOT_ID_INVALID`/`CKR_DEVICE_REMOVED`; nell'ultimo tentativo accetta lo
snapshot parziale senza quegli slot. Altri errori generano `CKR_FUNCTION_FAILED`
con `cause`, mantenendo l'ultimo snapshot valido. Lo snapshot iniziale e
richiesto da `Module.load()` indipendentemente dal fallback.

La sostituzione di un token senza una variazione di presenza osservata non
e rilevabile dal fallback. Un evento di rimozione restituisce comunque un
`Slot`, ma le successive query di informazioni possono fallire. Il low-level
espone il provider direttamente, senza questo polling software.

## 12. Chiusura, sospensione e reload

```mermaid
flowchart TD
    RELEASE["Module.release(finalize)"]
    WAIT["Interrompe attesa eventi, blocca nuovo lavoro e attende la coda"]
    FINALIZE{"finalize = true?"}
    SUSPEND["Sospende il wrapper senza chiudere sessioni o scaricare il provider"]
    SESSIONS["Tenta la chiusura delle sessioni registrate nel Module"]
    ERRORS{"Errori di chiusura?"}
    RETRY["AggregateError; rilascio ritentabile, senza finalizzare il provider"]
    LAST{"Ultimo riferimento al runtime?"}
    OWN{"Inizializzazione posseduta dal runtime?"}
    FINAL["C_Finalize"]
    CLOSE["Chiude il binding low-level e rimuove il runtime"]
    DONE["Decrementa riferimenti e marca il Module chiuso"]
    RELEASE --> WAIT --> FINALIZE
    FINALIZE -->|"No: default"| SUSPEND
    FINALIZE -->|"Si"| SESSIONS --> ERRORS
    ERRORS -->|"Si"| RETRY
    ERRORS -->|"No"| LAST
    LAST -->|"No"| DONE
    LAST -->|"Si"| OWN
    OWN -->|"Si"| FINAL --> CLOSE
    OWN -->|"No: borrowed"| CLOSE
    CLOSE --> DONE
```

- `Session.close()` chiude la sessione nativa e invalida i suoi alias.
  `Session.release()` chiude anch'essa la sessione, restituendone l'handle.
- `Session.detach()` restituisce invece l'handle senza `C_CloseSession`:
  da quel momento la gestione della sessione nativa spetta al chiamante.
- `Module.release()` senza argomento **sospende**, non finalizza.
  `Module.release(true)` esegue il rilascio completo del wrapper.
- `await using module = ...` chiama `release(true)` tramite `Symbol.asyncDispose`;
  `await using session = ...` chiama `close()`.
- `Module.reload()` rilascia completamente il wrapper e lo ricarica con le opzioni
  salvate. Se esistono altri riferimenti, il runtime resta condiviso: reload non
  implica necessariamente lo scaricamento fisico della libreria.
  Slot e sessioni del vecchio stato non vanno riutilizzati.

Il low-level rifiuta `close()` finche esistono chiamate attive, inizializzazione
posseduta, sessioni registrate, operazioni pending o owner esplicitamente
trattenuti. I finalizer di sessione sono una rete di sicurezza, non un sostituto
della chiusura esplicita.

`release(false)` mantiene riferimenti, sessioni e provider; il wrapper sospeso
rigetta nuovo lavoro operativo. `reload()` puo riattivarlo, ma non un wrapper
gia rilasciato completamente. Le richieste release/reload usano `lifecycle`
per rispettare l'ordine d'invocazione oltre alla coda del provider.

La chiusura di uno stato sessione chiude l'handle e invalida **tutti** gli alias,
anche se associati a piu wrapper Module dello stesso runtime. `detach()` invalida
anch'esso gli alias locali e rimuove il registro high-level, ma lascia aperta
la sessione nativa; il low-level la considera ancora aperta e puo bloccare
lo scaricamento fino a una chiusura/finalizzazione appropriata.

Quando scompare l'ultimo alias vivo, il finalizer tenta `C_CloseSession`
attraverso la coda, se il Module non e chiuso, in chiusura o sospeso; gli errori
sono segnalati con `process.emitWarning`. Non esegue logout esplicito.
`Random` trattiene un proprio alias di sessione, mentre gli oggetti e il motore
multipart mantengono il riferimento di sessione usato alla costruzione.
La chiusura esplicita invalida anche questi riferimenti.

## 13. Buffer diretti e mirrored

```mermaid
flowchart TD
    NATIVE["Istanza ctypes su memoria nativa"]
    MODE{"External buffer consentiti?"}
    DIRECT["Buffer come vista diretta della memoria nativa"]
    MIRROR["Buffer copia: modalita mirrored"]
    READ["Lettura di un campo: rilegge i byte dalla memoria nativa"]
    WRITE["Assegnazione di un campo: riscrive i byte nella memoria nativa"]
    ADDRESS["Passaggio a C: mantiene l'indirizzo nativo originale"]
    NATIVE --> MODE
    MODE -->|"Si"| DIRECT
    MODE -->|"No"| MIRROR
    MIRROR --> READ
    MIRROR --> WRITE
    MIRROR --> ADDRESS
```

Questo comportamento appartiene a node-ctypes. La modalita mirrored consente
l'uso in ambienti come Electron che vietano Buffer su memoria non allocata da V8.
Gli accessi tramite l'istanza ctypes vengono sincronizzati; modificare direttamente
il suo `_buffer` copia non equivale a scrivere la memoria nativa.

Lo script `test-mirrored.ts` esegue lo stesso runner SoftHSM dei test normali
impostando `NODE_CTYPES_NO_EXTERNAL_BUFFERS=1`. Non confronta implementazioni
diverse: verifica gli stessi flussi con questa gestione alternativa della memoria.

La sincronizzazione e implementata da `lib/memory/mirror.js` e dagli accessor
di strutture, array e scalari, non dal binding Cryptoki. `addressof()`, puntatori
e argomenti FFI di una vista mirrored usano l'indirizzo nativo originale.
Questo non certifica la compatibilita con qualunque versione di Electron:
usare il package ESM nel main/preload privilegiato e verificare separatamente
la dipendenza nativa con OS, architettura e versione Electron scelti.

## 14. Sviluppo e verifica

Eseguire i comandi dalla directory del package:

| Comando                             | Comportamento                                                                        |
| ----------------------------------- | ------------------------------------------------------------------------------------ |
| `npm run build`                     | Esegue `scripts/clean.ts`, compila `src` in JS ESM e dichiarazioni, senza source map |
| `npm run typecheck`                 | Controlla solo le sorgenti della libreria senza emissione                            |
| `npm run test:types`                | Controlla test, runner, script, esempi e contratto consumer; richiede prima il build |
| `npm test`                          | Build, type-check e suite completa con SoftHSM isolato                               |
| `npm run test:unit`                 | Build e unit test, senza token configurato                                           |
| `npm run test:integration`          | Build e test `token.*` / `process.*` con SoftHSM isolato                             |
| `npm run test:mirrored`             | Build, type-check e suite completa con buffer mirrored                               |
| `npm run test:integration:mirrored` | Build e integrazione isolata in modalita mirrored                                    |
| `npm run test:provider`             | Build e suite contro provider/token configurati, non inizializza SoftHSM             |
| `npm pack`                          | Build tramite prepack e creazione del tarball npm                                    |

`tests/scripts/softhsm-run.ts` crea con `mkdtempSync` una directory propria,
scrive configurazione e token store temporanei, inizializza un token SoftHSM
tramite `softhsm2-util`, quindi avvia Node con `--expose-gc`, `--test` e
`--test-concurrency=1`. Gli argomenti aggiuntivi selezionano i file di test.
Il `finally` rimuove soltanto la directory temporanea posseduta.
`PKCS11_SO_PIN` e fornito dal runner per i test credenziali del token temporaneo.
Il runner rifiuta profili diversi da `softhsm`, non inizializza token hardware.

Le fixture binarie del repository coprono Windows x64 e macOS ARM64;
altre configurazioni possono usare SoftHSM di sistema. `PKCS11_MODULE` e
`SOFTHSM2_UTIL` permettono di selezionare libreria e utility.
I test SoftHSM scelgono esplicitamente la tabella legacy `2.20` e i tipi con
packing 1 su Windows, naturale altrove: non sono la regola ABI di ogni provider.

Per un provider preconfigurato usare `npm run test:provider`:

| Variabile                    | Significato                                                  |
| ---------------------------- | ------------------------------------------------------------ |
| `PKCS11_PROVIDER=generic`    | Seleziona un provider diverso dal profilo SoftHSM            |
| `PKCS11_MODULE`              | Percorso assoluto della libreria                             |
| `PKCS11_TOKEN_LABEL`         | Label esatta del token di test                               |
| `PKCS11_TOKEN_SERIAL`        | Seriale opzionale per disambiguare                           |
| `PKCS11_PIN`                 | PIN utente ottenuto da configurazione sicura                 |
| `PKCS11_ALLOW_DESTRUCTIVE=1` | Abilita esplicitamente test persistenti sul provider generic |

Anche i test con soli oggetti di sessione generano chiavi, usano risorse e possono
produrre audit sul dispositivo: usare solo token autorizzati di test.
La selezione richiede un solo token inizializzato corrispondente prima del login.

Le prove confrontano risultati crittografici con `node:crypto` e controllano
lifecycle, import da worker, isolamento package, GC e load/unload ripetuti.
I meccanismi non disponibili vengono saltati dove previsto; i limiti noti
restano TODO espliciti. `unit.observer.test.ts` usa callback sintetici via ABI
per observer, reentrancy e ownership pending: non dimostra l'implementazione
delle operazioni 3.2 da parte di SoftHSM. Nessuna di queste prove certifica
conformita completa del provider alla specifica.

Il tarball pubblica `dist`, licenza e NOTICE (oltre ai file npm standard),
non test, fixture o esempi. `examples/bit4xpki.ts` richiede `BIT4XPKI_PIN` e
carica `bit4xpki.dll`: crea/distrugge oggetti persistenti e una coppia RSA.
La sua pulizia e tentata con `AsyncDisposableStack`, ma rimozione del dispositivo
o terminazione del processo puo lasciare oggetti: non usarlo su una carta di produzione.

## Riferimenti al codice

| Area                                                              | Implementazione                                                |
| ----------------------------------------------------------------- | -------------------------------------------------------------- |
| Caricamento, runtime condiviso, slot, sessioni, eventi e rilascio | [runtime.ts](./src/runtime.ts)                                 |
| Discovery, dispatch, observer, pending e guardie low-level        | [cryptoki.ts](./src/low-level/cryptoki.ts)                     |
| Costanti e namespace immutabile PKCS #11                          | [cryptoki_constants.ts](./src/low-level/cryptoki_constants.ts) |
| Contratti e utility type TypeScript, senza runtime                | [cryptoki_typing.ts](./src/low-level/cryptoki_typing.ts)       |
| Tipi ctypes, strutture, puntatori e callback PKCS #11             | [cryptoki_ctypes.ts](./src/low-level/cryptoki_ctypes.ts)       |
| Firme native e layout delle function list per versione            | [cryptoki_functions.ts](./src/low-level/cryptoki_functions.ts) |
| Conversione informazioni, enumerazioni, PIN e output variabile    | [native.ts](./src/native.ts)                                   |
| Oggetti, chiavi, rollback, autenticazione e multipart             | [objects.ts](./src/objects.ts)                                 |
| Costruzione e validazione dei meccanismi                          | [mechanisms.ts](./src/mechanisms.ts)                           |
| Parsing e risoluzione URI                                         | [uri.ts](./src/uri.ts)                                         |
| Runner in modalita mirrored                                       | [test-mirrored.ts](./scripts/test-mirrored.ts)                 |
| Installazione ed esempi di utilizzo                               | [README.md](./README.md)                                       |

### Punti di ingresso verificati

| Flusso                          | Simboli da seguire                                                                                                                            |
| ------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Caricamento e coda              | `Module.load`, `run`, `sessionRun` in [runtime.ts](./src/runtime.ts)                                                                          |
| Sessioni e GC                   | `Session`, `closeSessionState`, `retainSession`, `sessionFinalizers` in [runtime.ts](./src/runtime.ts)                                        |
| Eventi e lifecycle              | `scanSlots`, `pollSlotEvent`, `Module.waitForSlotEvent`, `Module.#release`, `reload` in [runtime.ts](./src/runtime.ts)                        |
| Discovery e lifecycle low-level | `discover`, `tableType`, `Cryptoki.#invoke`, `#observe`, `close` in [cryptoki.ts](./src/low-level/cryptoki.ts)                                |
| Attributi e consegna            | `readAttribute`, `classificationAttribute`, `classify`, `classifyObject`, `created` in [objects.ts](./src/objects.ts)                         |
| Crittografia e multipart        | `authenticate`, `crypt`, `verify`, `cancelNative`, `Multipart`, `MultipartOperation` in [objects.ts](./src/objects.ts)                        |
| Meccanismi                      | `rsaMechanism`, `ecMechanism`, `aesMechanism`, `wrapMechanism` in [mechanisms.ts](./src/mechanisms.ts)                                        |
| Risultati e buffer              | `nativeError`, `enumerate`, `output` in [native.ts](./src/native.ts)                                                                          |
| URI                             | `URI.resolve`, `URI.#resolve` in [uri.ts](./src/uri.ts)                                                                                       |
| Memoria mirrored                | [mirror.js](../../lib/memory/mirror.js), [Structure.js](../../lib/structures/Structure.js), [array.js](../../lib/structures/helpers/array.js) |
| Esecuzione suite                | [softhsm-run.ts](./tests/scripts/softhsm-run.ts), [config.ts](./tests/src/support/config.ts), [package.json](./package.json)                  |
