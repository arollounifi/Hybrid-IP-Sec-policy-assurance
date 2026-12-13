# Hybrid IPsec Policy Assurance

Il progetto verifica tramite VICI se le associazioni IKE e CHILD negoziate da
strongSwan rispettano la policy dichiarata. L’utility Python produce un report
leggibile e uno JSON con verdetto PASS, FAIL o INSUFFICIENT_EVIDENCE.

## Versione e contenuto della consegna

- strongSwan 6.0.4, commit `f79504994ae210904f5517abe195cccfa44843ba`.
- Ambiente sperimentale KVM su `ubu1`, kernel guest `6.18.0`, Python `3.13.5`
  e client Python VICI `6.0.4` verificati su `carol`.
- `pqc-audit/` contiene l’utility, le policy JSON, i test e `requirements.txt`
  (vedi «Usare pqc-audit»).
- `strongswan-6.0.4-pqc-tests.patch` aggiunge 19 scenari al framework upstream.
- `scripts/` contiene gli script dell'host KVM: preparazione del banco,
  campagne di misura e ricostruzione dei dataset (vedi «Script dell'host e
  rigenerazione dei dataset»).
- `results/` contiene matrice dei verdetti, evidenze di negoziazione e misure.
- Il rapporto `Hybrid_IPsec_Policy_Assurance.pdf` e il relativo addendum
  `Hybrid_IPsec_Policy_Assurance_Addendum.pdf` sono nella consegna separata,
  non in questo repository. Descrivono la versione del 6 dicembre; per la
  versione corrente fa fede questo README (vedi «Rapporto PDF e addendum»).

## Modifiche rispetto alla consegna del 6 dicembre

| Area | Modifica | Sezione |
|---|---|---|
| Scenari | 19 scenari invece di 14: `rw-pqc-audit-ike-mismatch` (rifiuto in IKE_SA_INIT dal vivo), `-child-rekey-nopfs`, `-negative-policy`, `-strict-exit`, `-lifecycle-ike-rekey` | «Demo breve sul banco KVM già predisposto», «Correttezza: verdetti attesi e osservati», «Codici di uscita e stato delle IKE SA» |
| Scenari | descrizioni proprie per ogni scenario, nessun host `dave` inutilizzato, 0 avvisi di `git apply`; `rw-mlkem-child-rekey` attende la CHILD rinnovata invece di controllarla subito | «Script dell'host e rigenerazione dei dataset» (`update-scenario-patch.sh`) |
| Scenari | i benchmark misurano l'RTT nel tunnel: uno scenario «delay» eseguito senza netem fallisce | «Host KVM usato negli esperimenti» |
| Strumento | contesto di autenticazione dei peer, separato dal verdetto | «Contesto di autenticazione» |
| Strumento | fase della CHILD: una CHILD rinnovata senza lo scambio richiesto è `FAIL` | «Fase del ciclo di vita della CHILD SA» |
| Strumento | valuta la SA in uso, non la prima elencata; `--connection` | «Selezione delle SA durante i rekey» |
| Strumento | policy validate (codice 5), controllo PRF facoltativo | «Formato delle policy» |
| Strumento | `--strict-exit`, stato delle IKE SA, JSON anche senza SA | «Codici di uscita e stato delle IKE SA» |
| Strumento | provenienza nei report (versione, hash del codice e della policy), 79 test offline, `requirements.txt`, codice inutilizzato rimosso | «Usare pqc-audit», «Correttezza: verdetti attesi e osservati» |
| Risultati | matrice di correttezza a 40 righe con TP/TN/FP/FN; verdetto dell'auditor nei 600 + 20 run; 10 rekey CHILD con la nuova selezione; costo dell'audit misurato con attesa bloccante | «Lettura dei risultati», «Correttezza: verdetti attesi e osservati» |
| Riproducibilità | `scripts/`: preparazione del banco, campagne, ricostruzione byte per byte dei CSV, aggiornamento della patch | «Script dell'host e rigenerazione dei dataset» |

## Rapporto PDF e addendum

I due PDF non sono stati modificati. Rispetto allo stato attuale:

- **Scenari.** Il rapporto parla di 14 scenari (pp. 1–2); ora sono 19. Il
  percorso di dimostrazione (p. 6) mostra il rifiuto all'apertura con il log
  archiviato `ike-mismatch-vm1.log`; ora lo mostra dal vivo
  `rw-pqc-audit-ike-mismatch`.
- **Correttezza.** La tabella a 4 casi (p. 3) e quella dell'addendum sono
  sostituite dalla matrice a 40 righe di `results/policy-verdicts.csv`
  (vedi «Correttezza: verdetti attesi e osservati»).
- **Costo dell'audit.** I 67,427 ms (pp. 1 e 5) vengono da un metodo con
  risoluzione di circa 50 ms e riguardano la versione consegnata. La versione
  attuale costa da 13 a 20 ms in più per audit (vedi «Lettura dei risultati»).
- **Rekey CHILD.** I 5.268 ms (p. 5) restano corretti come attesa della
  cancellazione della SA vecchia. La versione attuale convalida la nuova CHILD
  alla prima osservazione (mediana 180 ms). I tempi di osservazione sono limiti
  superiori con risoluzione di circa 50 ms.
- **Funzioni non descritte.** Contesto di autenticazione, fase della CHILD,
  selezione delle SA, validazione delle policy e codici di uscita sono
  descritti solo in questo README.

## Usare pqc-audit

Requisiti: Python 3.9 o successivo e il client VICI di strongSwan; nessun'altra
dipendenza. I 79 test passano con Python 3.9, 3.13 e 3.14.

- Da PyPI: `pip install -r pqc-audit/requirements.txt` installa `vici==6.0.3`,
  l'ultima versione pubblicata. Il suo pacchetto `vici/` è identico a quello
  del checkout 6.0.4; cambia solo il numero di versione.
- Senza rete: `export PYTHONPATH=<checkout>/src/libcharon/plugins/vici/python`.
- Nei guest KVM il client 6.0.4 è installato dalla build di strongSwan
  (su carol: `vici-6.0.4`, Python 3.13.5).

Lo strumento interroga il demone locale tramite il socket VICI
(`/var/run/charon.vici`), accessibile solo a root:

```bash
cd pqc-audit
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
sudo .venv/bin/python -m pqc_audit.cli --policy policies/hybrid-required.json --json report.json
sudo .venv/bin/python -m pqc_audit.cli --policy policies/hybrid-required.json \
    --connection home --strict-exit; echo $?
.venv/bin/python -m pqc_audit.lifecycle_cli --before before.json --after after.json
.venv/bin/python -m unittest discover -s tests     # 79 test, senza demone
```

L'audit stampa un report testuale per ogni IKE SA e, con `--json`, scrive il
report JSON. Il verdetto è `PASS`, `FAIL` o `INSUFFICIENT_EVIDENCE` per ogni
IKE SA, con un risultato complessivo sulle IKE SA in uso. `pqc-audit-lifecycle`
confronta due report presi prima e dopo un rekey. Le policy consegnate sono:
- `hybrid-required.json`: IKE con `CURVE_25519` + `ML_KEM_768`, `AES_GCM_16` a 256 bit per IKE ed ESP;
- `hybrid-child-required.json`: in più, lo stesso scambio ibrido per la CHILD;
- `child-negative-test.json`: richiede `ML_KEM_1024` per la CHILD, volutamente incompatibile.

Approfondimenti nelle sezioni seguenti:
- «Formato delle policy»;
- «Codici di uscita e stato delle IKE SA»;
- «Fase del ciclo di vita della CHILD SA»;
- «Selezione delle SA durante i rekey»;
- «Contesto di autenticazione».

Senza demone la CLI termina con il codice 6
(`cannot query charon over VICI`): così si comporta l'installazione da PyPI su
un host senza strongSwan. Su carol, come root e con il client di sistema, gli
stessi comandi danno, con la SA ibrida attiva e un rekey CHILD tra i due
report, 3 audit `PASS` con codice 0 e un confronto `CHILD_REKEY` con policy
preservata (`results/evidence/20261212-1812-28-readme-commands/console.log`).

## Applicazione della patch a un checkout pulito

Dalla directory della consegna, eseguire i comandi seguenti. Git crea un
checkout separato in una nuova directory `strongswan-repro`.
`scripts/setup-testbed.sh` usa invece per default `../strongswan-repro`,
accanto alla cartella della consegna: per riusare questo checkout, passarne
il percorso (`sh scripts/setup-testbed.sh strongswan-repro`).

```bash
git clone --branch 6.0.4 --depth 1 https://github.com/strongswan/strongswan.git strongswan-repro
(
  set -eu
  cd strongswan-repro
  test "$(git rev-parse HEAD)" = f79504994ae210904f5517abe195cccfa44843ba
  git apply --check ../strongswan-6.0.4-pqc-tests.patch
  git apply ../strongswan-6.0.4-pqc-tests.patch
)
```

## Host KVM usato negli esperimenti

Il framework è stato eseguito su `ubu1`. Le versioni rilevate il
6 dicembre 2026 sono Ubuntu 26.04.1 LTS (`amd64`) e kernel host
`7.0.0-43-generic`. I guest del framework usavano il kernel `6.18.0`.

Il file `config/host-environment.txt` riporta le versioni installate di
`qemu-system-x86`, `qemu-utils`, `libvirt-daemon-system`, `libvirt-clients`,
`debootstrap`, `bindfs` e `iproute2`. Sul banco era disponibile `/dev/kvm`
e i domini del framework erano visibili tramite `virsh -c qemu:///system`.

Per le condizioni di rete degradate è stato usato `tc netem` sull'host
`ubu1`, in uscita sull'interfaccia virtuale `moon-eth0` verso Moon.
Il kernel guest aveva `CONFIG_NET_SCHED` disabilitato. Le condizioni
sperimentali erano baseline, 50 ms di ritardo verso Moon e 50 ms di
ritardo con perdita configurata all'1% nella stessa direzione.

Il ritardo non fa parte degli scenari `rw-pqc-bench-*-delay50*`: lo applica
`scripts/run-establishment-block.py` sull'host. Dal 12 dicembre ogni scenario
di benchmark misura, subito dopo l'apertura, l'RTT minimo da carol ad alice
attraverso il tunnel (`check_rtt.py`, 5 ping), che richiede di passare da
`moon-eth0`; il valore entra nel record `PQC_BENCH` come `rtt_ms` e
`rtt_consistent`. Gli indirizzi di moon non rispondono al ping, perché le regole
iptables di carol li scartano. Senza netem il minimo è di circa 1 ms; con il
ritardo ogni richiesta verso moon attende 50 ms in più. Gli scenari baseline richiedono
quindi meno di 25 ms e quelli con ritardo almeno 25 ms. Eseguito da solo, uno
scenario con ritardo fallisce invece di registrare una misura senza ritardo
con l'etichetta sbagliata, e il driver si ferma alla prima misura incoerente.
Sul banco, senza netem, i due scenari baseline passano (minimo 1,05–1,23 ms)
e i quattro con ritardo falliscono solo sulla riga `check_rtt.py`
(`results/evidence/20261212-1831-12-patch-hygiene/`). Il caso con netem attivo
non è stato rieseguito: l'utente del banco non può usare `tc`. Le misure
pubblicate precedono questo controllo e non hanno `rtt_ms`.

## Costruzione delle immagini KVM

### Preparazione di un nuovo host Ubuntu amd64

Predisporre un host con accesso a `/dev/kvm`. Se l'host è a sua volta
una VM, abilitare la virtualizzazione annidata sull'hypervisor esterno.

Su Ubuntu, la seguente riga raccoglie i principali strumenti host per
virtualizzazione, creazione delle immagini, compilazione e benchmark:

```bash
sudo apt-get update
sudo apt-get install git python3 build-essential flex bison bc wget   debootstrap e2fsprogs parted bindfs qemu-system-x86 qemu-utils   libvirt-daemon-system libvirt-clients iproute2
```

In alternativa, `scripts/setup-testbed.sh` esegue questi passi e quelli delle
sezioni seguenti (vedi «Script dell'host e rigenerazione dei dataset»).

Prima di lanciare la build, verificare che KVM sia disponibile e che
libvirt risponda sulla connessione di sistema:

```bash
ls -l /dev/kvm
sudo virsh -c qemu:///system list --all
```

Prima della creazione dei guest, l'elenco dei domini può essere vuoto.
Le versioni rilevate sul banco degli esperimenti sono riportate in
`config/host-environment.txt`. La patch è stata applicata con successo
a un checkout pulito di strongSwan 6.0.4. L'installazione dei pacchetti, il
checkout e la patch sono stati verificati in un container Ubuntu 26.04.1 nuovo
(`scripts/setup-testbed.sh --prepare-only`). La costruzione delle immagini su
un nuovo host resta da validare end-to-end.

Riferimento: [strongSwan 6.0 — Integration and Regression Testing Environment](https://docs.strongswan.org/docs/6.0/devs/testingEnvironment.html).

### Prima build su un host predisposto

Dopo aver applicato la patch, entrare in `strongswan-repro/testing`.
Per la prima build usare i valori predefiniti della release, con le tre
variabili `ENABLE_BUILD_BASEIMAGE`, `ENABLE_BUILD_ROOTIMAGE` e
`ENABLE_BUILD_GUESTKERNEL` non impostate nell’ambiente e senza override locali.

```bash
sudo ./make-testing
```

La release 6.0.4 imposta ciascuna delle tre variabili a `yes` se è assente.
Sul banco usato per gli esperimenti, la build ha prodotto anche i certificati
e le immagini dei guest, tra cui `carol`, `moon` e `alice`.

### Riutilizzo delle immagini già costruite

`config/testing.conf.local.reuse` conserva le tre impostazioni rilevate su
`ubu1` dopo la costruzione delle immagini. Quando sono presenti in
`testing/testing.conf.local`, `make-testing` salta la costruzione
dell’immagine base, dell’immagine root e del kernel guest. Il framework
carica il file locale prima di assegnare i valori predefiniti.

Per avviare i test con le immagini esistenti, seguire la procedura demo.

## Demo breve sul banco KVM già predisposto

Su `ubu1` entrare in `~/strongswan-6.0.4/testing`. Se il banco è spento,
avviarlo con `sudo ./start-testing` e attendere circa un minuto prima del primo
test: subito dopo l'avvio un guest può non avere ancora il demone pronto (in una
prova Moon non ha risposto e Carol ha registrato `peer not responding`).
Eseguire uno scenario alla volta.
Il runner stampa l’esito e il percorso dei risultati. Le verifiche dettagliate
sono nel `console.log` dello scenario.

| Comando da `testing/` | Evidenza da mostrare |
|---|---|
| `sudo ./do-tests ikev2/rw-pqc-audit-hybrid` | IKE `ESTABLISHED`, `dh-group=CURVE_25519`, `ake1=ML_KEM_768`, CHILD `INSTALLED`, marker `PQC_AUDIT_HOME_PASS` e ping riuscito. Il marker `PQC_AUDIT_AUTH_CLASSICAL local=RSA-3072 remote=RSA-3072` mostra che l'autenticazione dei peer resta classica. Il marker `PQC_AUDIT_POLICY_VALIDATION_PASS` mostra che una policy con una chiave errata viene rifiutata (vedi «Formato delle policy»). |
| `sudo ./do-tests ikev2/rw-pqc-audit-ike-mismatch` | Carol richiede l'ibrido, Moon offre solo il classico: Moon registra `received proposals unacceptable` e risponde a IKE_SA_INIT con `N(NO_PROP)`, Carol registra `received NO_PROPOSAL_CHOSEN notify error`. Nessuna SA stabilita, marker `PQC_AUDIT_NO_SA`, ping assente e nessun pacchetto ESP. |
| `sudo ./do-tests ikev2/rw-pqc-audit-fallback` | Il tunnel classico trasporta il ping. Il marker `PQC_AUDIT_FALLBACK_PASS` indica che il test ha osservato il comportamento atteso. In `results/evidence/optional-pq-fallback.json` il verdetto globale della policy ibrida è `FAIL`. |
| `sudo ./do-tests ikev2/rw-pqc-audit-child-mismatch` | L’audit iniziale e il ping passano. Al rekey il marker `PQC_CHILD_REKEY_MISMATCH_PASS` conferma che il test ha rilevato il mismatch previsto. |

Il **rifiuto all’apertura** si mostra eseguendo `rw-pqc-audit-ike-mismatch`.
La stessa causa, osservata su entrambi i peer, è archiviata in
`results/evidence/20261211-1634-35-ike-mismatch-carol-moon/`; la prova manuale
`vm1/vm2` resta in `results/evidence/mismatch-vm1-vm2/ike-mismatch-vm1.log`:

```bash
grep -h -E 'proposals|unacceptable|NO_PROP' \
  results/evidence/20261211-1634-35-ike-mismatch-carol-moon/moon.daemon.log \
  results/evidence/20261211-1634-35-ike-mismatch-carol-moon/carol.daemon.log
```

Come controllo negativo, con Moon configurato temporaneamente sulla proposta
ibrida lo scenario fallisce in tutte e nove le verifiche
(`results/evidence/20261211-1634-57-ike-mismatch-negative-control/console.log`).

Per mostrare **in quale fase fallisce il rinnovo CHILD**, aprire il log di
Carol della prova KVM archiviata:

```bash
grep -E 'CREATE_CHILD_SA (request|response) 3|no CHILD_SA built|keeping IKE_SA' \
  results/evidence/20261201-1627-21-carol-moon/carol.daemon.log
```

La richiesta 3 contiene `N(REKEY_SA)`. Moon risponde con `N(NO_PROP)` e
Carol registra che la nuova CHILD non è stata creata e che la IKE SA è mantenuta.

## Lettura dei risultati

- `results/policy-verdicts.csv` confronta atteso e osservato per ogni scenario
  (40 righe) e classifica ogni esito come TP, TN, FP, FN o astensione;
  `results/verdict-summary.csv` contiene i conteggi. Entrambi sono generati da
  `results/verdicts.py` (vedi «Correttezza: verdetti attesi e osservati»).
- `results/negotiation-outcomes.csv` collega i rifiuti alla fase e al log
  originale, distinguendo la prova manuale `vm1/vm2` dalla prova KVM `carol/moon`.
- `results/performance/benchmark-establishment-600.csv` raccoglie 100 tentativi
  per ciascuna delle sei combinazioni di profilo e condizione di rete.
  `benchmark-establishment-summary.csv` contiene il riepilogo. Le ultime
  cinque colonne (`ke_swanctl`, `expected_verdict`, `audit_verdict`,
  `audit_as_expected`, `failed_assertions`) riportano il verdetto dell'auditor
  in ciascun tentativo, ricavato dal `console.log` del run.
- `results/performance/benchmark-rekey-20.jsonl` contiene 10 rekey IKE e
  10 rekey CHILD. Per la CHILD sono distinti il tempo alla prima osservazione
  della nuova SA installata e il tempo alla convalida con una sola CHILD presente.
- `results/performance/benchmark-child-rekey-i07-10.jsonl` contiene 10 rekey
  CHILD misurati il 12 dicembre con la selezione della CHILD corretta (vedi
  «Selezione delle SA durante i rekey»).
- `results/performance/audit-overhead.json` contiene 10 tempi di esecuzione
  della CLI su una SA ibrida stabile (3 dicembre, versione consegnata). La
  mediana è 67,427 ms, ma il metodo di allora ha una risoluzione di circa
  50 ms: `subprocess.run(..., stdout=DEVNULL, timeout=10)` fa attendere a
  CPython la fine del processo con pause di 1, 2, 4… ms, al massimo 50 ms,
  e la fine viene vista solo a circa 31, 63, 113, 163 ms dall'avvio. I 10
  campioni (64,4–67,8 ms) cadono tutti subito dopo il controllo dei 63 ms;
  la stessa misura ripetuta il 13 dicembre con la versione attuale ha
  dato mediane di 67,4 o 116,4 ms secondo il run. Dal 13 dicembre `measure_overhead.py` attende
  la CLI con `wait()` bloccante e lo dichiara nel record
  (`"timing": "blocking_wait"`).
- Confronto con la versione consegnata, alternando le due versioni sulla
  stessa SA (13 dicembre, carico dell'host 0,2–1,0; in ogni run 20
  esecuzioni per versione e modalità, 6 run con `-B` e 3 con la cache):

  | Modalità | Differenza attuale − consegnata |
  |---|---|
  | `python3 -B`, come negli scenari (ogni avvio ricompila i moduli) | +17,6 … +19,8 ms (+24 … +29 %) |
  | bytecode in cache | +13,1 … +13,9 ms (circa +20 %) |

  Le due chiamate VICI aggiunte (`list-conns`, `list-certs`) costano circa
  2 ms; il resto viene dai moduli aggiunti dopo la consegna (contesto di
  autenticazione, provenienza, validazione della policy, codici di uscita)
  e dalla costruzione del report. Il solo avvio dell'interprete richiede
  14,3 ms. Il confronto va fatto nello stesso run, perché i valori assoluti
  dipendono dallo stato dell'host: con lo scenario corretto la versione
  attuale ha dato mediane di 89,7, 86,1 e 86,3 ms (13:51), mentre alle
  13:42–13:44 la maggior parte delle sue esecuzioni terminava prima del
  controllo dei 63 ms. Il valore del 3 dicembre non è quindi confrontabile
  con questi. Evidenze, sonde e riepilogo in
  `results/evidence/20261213-1351-18-audit-overhead-timing/` (`summary.txt`).
- Gli script dei rekey (`measure_ike_rekey.py`, `measure_child_rekey.py`)
  eseguono la CLI allo stesso modo a ogni osservazione. Sono rimasti
  invariati, perché riproducono i dataset pubblicati, ma i tempi di
  osservazione (`observed_ms`, `first_installed_observed_ms`,
  `tool_validated_new_child_ms`, `single_child_validated_ms`) vanno letti
  come limiti superiori con una risoluzione di circa 50 ms, non come
  misure al millisecondo. `command_ms` usa `capture_output=True` e non ne è
  affetto, come i tempi di establishment.

Durante la presentazione si possono eseguire i quattro scenari brevi e consultare
i dataset archiviati per discutere mediane, P95 e ritrasmissioni.

## Script dell'host e rigenerazione dei dataset

Gli script in `scripts/` girano sull'host KVM (`ubu1`). I percorsi predefiniti
sono quelli usati per le misure (`~/strongswan-6.0.4/testing`,
`~/pqc-audit/results`) e si possono cambiare con le opzioni indicate.

| Script | Uso |
|---|---|
| `setup-testbed.sh [--prepare-only] [CHECKOUT]` | Pacchetti, checkout 6.0.4 con verifica del commit, patch, immagini, avvio dei guest e uno scenario. Ogni passo già fatto viene saltato; lo script si ferma al primo errore. |
| `run-establishment-block.py FIRST LAST [--testing-dir DIR] [--out DIR]` | Tentativi di establishment FIRST..LAST (1–100): sei scenari per tentativo, `tc netem` su `moon-eth0`, risultati in `measurements.jsonl`. |
| `aggregate-establishment.py [--results DIR] [--out DIR]` | Ricostruisce `benchmark-establishment-600.csv` e `benchmark-establishment-summary.csv` dai JSONL delle campagne e dai `console.log`. |
| `run-rekey-campaign.py [--reps N] [--out DIR]`, `--summarize FILE` | Campagna di rekey IKE e CHILD (`benchmark-rekey-20.jsonl`); mediane di un dataset. |
| `archive-audit-overhead.py RUN [--out DIR]` | Archivia i 10 campioni di `rw-pqc-bench-audit-overhead` (`audit-overhead.json`). |
| `update-scenario-patch.sh CHECKOUT [PACKAGE]` | Richiede `rsync`. Copia `pqc-audit/pqc_audit` (unica fonte) negli scenari che lo contengono, controlla che nessuna copia diverga e rigenera `strongswan-6.0.4-pqc-tests.patch` dal checkout, in ordine fisso. Le copie del pacchetto negli scenari non vanno mai modificate direttamente. |

Il criterio di `aggregate-establishment.py` è il seguente. Per ogni tentativo
riuscito si legge il log dell'initiator, nel tratto tra `[IKE] initiating
IKE_SA` e `initiate completed successfully`:
- `ike_bytes` è la somma delle dimensioni delle righe `[NET] sending packet` e
  `received packet`;
- `ike_request_retransmits` è il numero di righe `retransmit N of request`.

Il P95 è il tempo di posto ⌈0,95·n⌉ in ordine crescente.

Sul banco, dai dati grezzi (quattro campagne, 600 `console.log`), lo script
riproduce byte per byte i tre CSV originali. Dopo
`python3 results/verdicts.py harvest /`, anche `benchmark-establishment-600.csv`
e `benchmark-rekey-20.jsonl` coincidono con i file di questo pacchetto.

`archive-audit-overhead.py 20261203-1611-15` riproduce `audit-overhead.json` e
il log archiviato. `run-rekey-campaign.py --summarize` ridà le mediane citate:
108,9 ms e 5268,4 ms per la CHILD del 3 dicembre; 180,0 ms e 5266,8 ms per
`benchmark-child-rekey-i07-10.jsonl`.

I passi a valle e il codice per i tentativi 11–100 sono quelli usati per le
misure, recuperati dalla cronologia della shell dell'host con i percorsi resi
parametri. Per i tentativi 1–10, raccolti in tre campagne separate (una per
condizione di rete, l'1 e il 3 dicembre), lo script di esecuzione non è stato
conservato. Anche il passo che scriveva il CSV intermedio di quei 60 tentativi
è andato perso: è stato riscritto con lo stesso criterio e produce un file
identico all'originale.

`run-establishment-block.py` accetta ora anche i tentativi 1–10. Su `ubu1`
l'utente del banco non può usare `tc` con sudo: lo script è stato provato con
un tentativo completo (sei scenari) tramite un sostituto di `sudo` che eseguiva
`do-tests` e registrava i comandi `tc` senza eseguirli. Anche
`run-rekey-campaign.py --reps 1` è stato provato in questo modo.

`setup-testbed.sh` è stato verificato in due modi:
- in un container Ubuntu 26.04.1 nuovo, con `--prepare-only` (installazione,
  checkout, patch), eseguito due volte: la seconda salta ogni passo;
- per intero su `ubu1`, dove tutto era già pronto: ogni passo saltato e
  `rw-pqc-audit-hybrid` superato.

La costruzione delle immagini (`make-testing`) su un host nuovo non è stata
eseguita.

## Formato delle policy

Una policy è un oggetto JSON. I valori sono i nomi che VICI stampa in
strongSwan 6.0.4 (`pqc_audit/names.py`, copiati dalle tabelle di
`libstrongswan`).

| Chiave | Obbligatoria | Valore | Esempio |
|---|---|---|---|
| `initial_key_exchange` | sì | metodo di scambio di chiavi | `CURVE_25519` |
| `additional_key_exchange` | sì | metodo di scambio di chiavi | `ML_KEM_768` |
| `ike_encryption` | sì | algoritmo di cifratura | `AES_GCM_16` |
| `ike_key_size` | sì | intero positivo, bit | `256` |
| `esp_encryption` | sì | algoritmo di cifratura | `AES_GCM_16` |
| `esp_key_size` | sì | intero positivo, bit | `256` |
| `prf_algorithm` | no | PRF della IKE SA; aggiunge il controllo «IKE PRF» | `PRF_HMAC_SHA2_384` |
| `child_initial_key_exchange` | no | scambio di chiavi della CHILD | `CURVE_25519` |
| `child_additional_key_exchange` | no | scambio aggiuntivo della CHILD | `ML_KEM_768` |

Una chiave facoltativa assente o `null` non impone requisiti. La versione
consegnata il 6 dicembre ignorava le chiavi sconosciute e non controllava i
tipi: con `"child_additional_ke"` (errore di battitura) il requisito della
CHILD spariva e l'audit dava `PASS` su 6 controlli; con `"ike_key_size": "256"`
una SA conforme risultava `FAIL`. Ora la policy viene rifiutata se il file non
si legge o non è JSON valido, se non è un oggetto, se contiene chiavi
sconosciute o duplicate, se manca una chiave obbligatoria, se una dimensione
non è un intero positivo o se un nome non è tra quelli che VICI può stampare
per quel campo (per esempio `ML-KEM-768` o un algoritmo di cifratura al posto
di uno scambio di chiavi). La CLI non esegue l'audit, non scrive il JSON,
stampa una riga su stderr e termina con codice 5:

```text
pqc-audit: invalid policy, no audit run: …/invalid-typo-key.json: unknown keys
'child_additional_ke' (did you mean 'child_additional_key_exchange'?); an unknown
key would be ignored and its requirement silently dropped
```

Le tre policy consegnate si caricano senza modifiche e producono gli stessi
report di prima su tutte le catture del banco e i casi di test offline
(87 esecuzioni, a parte data e hash del codice). Lo scenario
`rw-pqc-audit-hybrid` verifica sul banco il rifiuto della chiave errata e il
controllo PRF (7 controlli, `PASS`): evidenze in
`results/evidence/20261212-1723-49-policy-validation/`. Con la versione
precedente dello strumento la stessa verifica fallisce, perché la policy
errata viene accettata (`results/evidence/20261212-1723-31-policy-validation-negative-control/`).

## Fase del ciclo di vita della CHILD SA

Il report JSON indica quale CHILD SA è stata valutata
(`policy_evaluation.evaluated_child_id`) e come è nata (`child_stage`), con la
motivazione in `child_stage_basis`. La fase si ricava dai timer di VICI:
`established` della IKE SA e `install-time` della CHILD. In strongSwan 6.0.4
`install-time` conta dalla creazione dell'oggetto CHILD_SA (`child_sa_create()`),
non dall'installazione nel kernel.

| `child_stage` | Condizione sui timer | Scambio della CHILD richiesto dalla policy ma assente |
|---|---|---|
| `initial` | differenza ≤ 2 s | `INSUFFICIENT_EVIDENCE`: le chiavi derivano dalla IKE SA |
| `created_later` | CHILD creata più di 2 s dopo la IKE SA (CREATE_CHILD_SA) | `FAIL`: la CHILD è nata senza lo scambio richiesto |
| `older_than_ike` | CHILD creata più di 2 s prima della IKE SA attuale | `INSUFFICIENT_EVIDENCE` |
| `unknown` | timer assenti | `INSUFFICIENT_EVIDENCE` |

Solo `created_later` produce `FAIL`, quindi un errore sulla fase può al più
nascondere una violazione, non generare un falso FAIL. Due casi limite noti:
una CREATE_CHILD_SA entro 2 s dall'apertura risulta `initial`; sull'initiator,
un IKE_AUTH ritrasmesso può far risultare `older_than_ike` la prima CHILD,
perché l'oggetto CHILD_SA viene creato quando si costruisce la richiesta IKE_AUTH.
In entrambi i casi il verdetto resta `INSUFFICIENT_EVIDENCE`. VICI non dice
quale scambio ha creato la CHILD: la fase è un'inferenza dai timer e il report
lo dichiara.

Lo scenario `rw-pqc-audit-child-rekey-nopfs` verifica il caso che la versione
consegnata il 6 dicembre non rilevava: IKE ibrida, ESP senza scambio di chiavi,
policy `hybrid-child-required`. La prima CHILD è `initial` e
`INSUFFICIENT_EVIDENCE`; dopo il rekey la nuova CHILD è `created_later` e `FAIL`
(marker `PQC_CHILD_REKEY_NOPFS_FAIL`). Sugli stessi stati VICI catturati sul
banco, la versione consegnata risponde `INSUFFICIENT_EVIDENCE` in entrambi i
casi (`pqc-audit/tests/fixtures/kvm-nopfs-*-rekey.json`). Evidenze:
`results/evidence/20261212-1121-44-child-rekey-nopfs/` (report JSON prima e dopo
il rekey e log di charon) e il controllo negativo
`results/evidence/20261212-1120-46-child-rekey-nopfs-negative-control/`: con ESP
`aes256gcm16-x25519-ke1_mlkem768` la nuova CHILD passa la policy e lo scenario
fallisce, come atteso.

## Correttezza: verdetti attesi e osservati

Classe positiva: «la SA in uso viola la policy». `FAIL` è una predizione
positiva, `PASS` negativa, `INSUFFICIENT_EVIDENCE` un'astensione. Il verdetto
atteso e la presenza della violazione derivano dalla configurazione dello
scenario (proposte offerte dai due peer) e dalla policy, non dallo strumento;
per le righe a livello IKE coincidono con lo scambio riportato da
`swanctl --list-sas`.

`results/policy-verdicts.csv` ha una riga per ogni valutazione:

- una esecuzione di **tutti i 17 scenari** sul banco KVM con la versione
  corrente dello strumento (12 dicembre, run da `20261212-1704-52`, 17/17
  superati). I report JSON prodotti su carol, i `console.log` e i log di charon
  sono in `results/evidence/20261212-1704-52-verdict-matrix/<scenario>/`;
- i 600 tentativi di establishment e i 20 rekey dei benchmark, eseguiti con la
  versione consegnata il 6 dicembre: il verdetto dell'auditor di ogni run è
  stato ricavato dal `console.log` conservato sul banco;
- la serie di 10 rekey CHILD misurata durante la sovrapposizione (12 dicembre);
- i report archiviati prima del 6 dicembre (`vm1/vm2` e primo test KVM della
  CHILD iniziale);
- tre casi in cui la versione consegnata, rieseguita sulle catture VICI del
  banco, sbagliava (vedi sotto).

| Insieme | TP | TN | FP | FN | Astensioni corrette | Nessuna SA | Non applicabile |
|---|---:|---:|---:|---:|---:|---:|---:|
| 17 scenari KVM, versione corrente (una valutazione per riga) | 6 | 12 | 0 | 0 | 3 | 1 | 1 |
| benchmark, versione consegnata (600 + 20 run) | 300 | 320 | 0 | 0 | 0 | 0 | 0 |
| serie rekey CHILD durante la sovrapposizione | 0 | 10 | 0 | 0 | 0 | 0 | 0 |
| report archiviati prima del 6 dicembre | 2 | 1 | 0 | 0 | 1 | 0 | 0 |

$$DR = \frac{TP}{TP+FN} \qquad FAR = \frac{FP}{FP+TN} \qquad ACC = \frac{TP+TN}{\text{casi decidibili}}$$

In tutti e quattro gli insiemi FAR = 0 e ACC = 1 sui casi decidibili; DR = 1
nei tre insiemi che contengono violazioni (la serie durante la sovrapposizione
non ne contiene).
Le tre astensioni riguardano la prima CHILD con una policy che chiede uno
scambio di chiavi della CHILD: non è decidibile e lo strumento lo dichiara.
La riga «nessuna SA» è il rifiuto in IKE_SA_INIT (`rw-pqc-audit-ike-mismatch`),
la riga «non applicabile» è `rw-mlkem-child-rekey`, che non esegue l'auditor.

Questi numeri descrivono **scenari funzionali scelti**, non un tasso di errore
su traffico reale: i 600 run ripetono sei configurazioni, quindi non sono 600
casi indipendenti.

La versione consegnata, rieseguita offline sulle catture VICI del banco, dà
2 FN e 1 astensione non necessaria: rinnovo della CHILD senza scambio di
chiavi giudicato `INSUFFICIENT_EVIDENCE` invece di `FAIL` (corretto in I06);
durante i circa 5 s di sovrapposizione dopo un rekey CHILD, valutazione della
CHILD vecchia già cancellata, quindi `INSUFFICIENT_EVIDENCE` sia con la policy
positiva sia con quella negativa (corretto in I07).

In 3 dei 200 run con perdita dell'1 % il verdetto dell'auditor è quello
atteso, ma due verifiche del piano dati falliscono: il singolo ping di alice
e la cattura ESP in risposta (`failed_assertions = 2`; delay50_loss1 classical
rep 97, hybrid rep 52 e 86). Il dataset li registra come establishment riusciti
perché misura l'apertura della SA, non il traffico.

**Policy negativa.** Lo scenario `rw-pqc-audit-negative-policy` sostituisce la
prova manuale del report 4 (§79.2), di cui non era stato archiviato il JSON.
Sulla stessa CHILD rinnovata con X25519 + ML-KEM-768 la policy
`hybrid-child-required` dà `PASS` 8/8 e `child-negative-test` (ML-KEM-1024
richiesto) dà `FAIL` su un solo controllo; sulla prima CHILD la policy negativa
dà `INSUFFICIENT_EVIDENCE`. Controllo negativo: con la policy negativa resa
uguale a quella positiva lo scenario fallisce (run `20261212-1700-24`).

**Provenienza.** Ogni report JSON riporta ora `tool_version`,
`tool_source_sha256` (hash dei file `.py` del pacchetto), `generated_at` (UTC)
e `policy` con percorso e SHA-256 del file. Tutti i 27 report del run
`20261212-1704-52` portano lo stesso hash del codice versionato e gli hash delle
policy del pacchetto; i loro SPI CHILD compaiono nel log di charon dello stesso
scenario. I report precedenti non hanno questi campi: la colonna `tool` di
`policy-verdicts.csv` ne indica la versione. `classical.json` è stato prodotto
su `vm1` da una versione precedente al 6 dicembre: lo stesso caso, eseguito con
la versione corrente, è la riga `bench_classical_baseline`.

Per rigenerare le tabelle:

```bash
python3 results/verdicts.py build                    # dalle evidenze archiviate
python3 results/verdicts.py harvest /                # sul banco: rilegge i console.log
```

## Selezione delle SA durante i rekey

Durante un rekey strongSwan elenca per qualche istante sia la SA vecchia sia
quella nuova. Catture VICI ogni 20 ms sul banco
(`pqc-audit/tests/fixtures/kvm-rekey-overlap.json`, run `20261212-1633-22`;
script e log in `results/evidence/20261212-1633-22-rekey-overlap-probe/`):

| Evento | Cosa elenca VICI | Durata osservata |
|---|---|---|
| rekey CHILD | solo la CHILD vecchia, `REKEYING` | circa 30 ms |
| rekey CHILD | CHILD vecchia `DELETING`/`DELETED` **per prima**, poi la nuova `INSTALLED` | circa 5 s (`delete_rekeyed_delay`) |
| rekey IKE, carol (initiator) | solo la IKE vecchia, `REKEYING` | circa 50 ms |
| rekey IKE, carol (initiator) | IKE nuova `ESTABLISHED` e IKE vecchia `DELETING` | circa 20 ms |
| rekey IKE, moon (responder) | solo la IKE vecchia, `REKEYED`, senza CHILD | circa 30 ms |

La versione consegnata il 6 dicembre valutava `children[0]`, cioè per circa 5 s
la CHILD vecchia già cancellata, e `pqc-audit-lifecycle` usava il primo report
del file. Ora:

- lo strumento valuta la CHILD più recente ancora in uso (stato `INSTALLED`,
  `REKEYING` o `UPDATING`, `uniqueid` più alto). `policy_evaluation.child_selection`
  elenca le CHILD presenti e la scelta fatta. Se nessuna CHILD è in uso il
  verdetto è `INSUFFICIENT_EVIDENCE`, anche con una policy che non chiede
  scambi di chiavi sulla CHILD;
- `--connection NOME` limita l'audit a una connessione di `swanctl.conf`. Senza
  l'opzione ogni IKE SA viene valutata e riportata; nel risultato complessivo
  entrano solo quelle in uso (vedi «Codici di uscita e stato delle IKE SA»);
- `pqc-audit-lifecycle` confronta, in ciascun report, la IKE SA in uso
  (`ESTABLISHED` o `REKEYING`, come nel risultato di `pqc-audit`), con
  `--connection` se le connessioni sono più di una. Se per lo stesso peer ce
  ne sono due (riautenticazione make-before-break) usa la più recente; se non
  ce n'è nessuna, o la connessione ha SA in uso verso peer diversi, termina con
  un errore esplicito. L'output riporta anche lo stato delle due IKE SA.

Nella prima correzione di I10 `pqc-audit-lifecycle` richiedeva ancora una sola
IKE SA `ESTABLISHED` e si fermava nei circa 50 ms in cui carol elenca solo la IKE
vecchia in `REKEYING`. Lo scenario `rw-pqc-audit-lifecycle-ike-rekey` allunga
quella finestra scartando su carol le risposte di moon durante
`swanctl --rekey --ike home`. Il report preso in quel momento conta la SA
`REKEYING` come in uso (`--strict-exit` esce con 0). Il confronto con il report
precedente dà `NO_CHANGE`, con la policy preservata e lo stato
`ESTABLISHED -> REKEYING`. Tolta la regola, il rekey si completa, e i due
report confrontati con quello successivo danno `IKE_REKEY` (`1 -> 2`), sempre
con la policy preservata. Evidenze in
`results/evidence/20261212-1755-52-lifecycle-ike-rekey/`. Con la versione
precedente lo scenario fallisce con «expected one ESTABLISHED IKE SA, found 0
(listed: home#1 REKEYING)»
(`results/evidence/20261212-1755-41-lifecycle-ike-rekey-negative-control/`).
Su moon (responder) la sola IKE vecchia `REKEYED` dei circa 30 ms resta un
errore: in quel momento nessuna SA è in uso e il report va ripreso.

Gli script di controllo degli scenari filtravano già per nome e stato: con la
nuova selezione passavano tutti i 16 scenari di allora (run `20261212-1642-21` e
`20261212-1643-07`).

`rw-pqc-bench-child-rekey` registra ora anche `tool_validated_new_child_ms`,
il momento in cui lo strumento valuta conforme la nuova CHILD, e il numero di
CHILD elencate in quel momento; lo scenario fallisce se la convalida non
avviene mentre la CHILD vecchia è ancora elencata. Su 10 rekey CHILD
(`results/performance/benchmark-child-rekey-i07-10.jsonl`) la convalida
coincide in tutti i casi con la prima osservazione della nuova CHILD (mediana
180,0 ms), mentre la convalida con una sola CHILD resta a 5266,8 ms. I 5,27 s
del dataset consegnato misurano quindi l'attesa della cancellazione della SA
vecchia, non il costo del rekey ibrido. La prima osservazione (180 ms contro
109 ms nel dataset del 3 dicembre) comprende a ogni campione un'esecuzione
completa della CLI, che dopo l'aggiunta del contesto di autenticazione
interroga anche `list-conns` e `list-certs`: i due valori non sono
direttamente confrontabili.

Controllo negativo: con la selezione precedente (`children[0]`) la convalida
avviene solo a 5153,6 ms, con una sola CHILD elencata, e lo scenario fallisce
(`results/evidence/20261212-1646-16-child-rekey-overlap-negative-control/`).
Il run positivo, con il report JSON prodotto su carol durante la
sovrapposizione, è in `results/evidence/20261212-1646-44-child-rekey-overlap/`.

## Codici di uscita e stato delle IKE SA

Senza opzioni la CLI termina con 0 qualunque sia il verdetto, come nella
versione consegnata: gli script degli scenari la eseguono con `check=True`
anche quando `INSUFFICIENT_EVIDENCE` è il risultato corretto (prima CHILD,
rekey in corso). Con `--strict-exit` il codice riassume il risultato:

| Codice | Significato | Quando |
|---|---|---|
| 0 | `PASS`; senza `--strict-exit`, qualunque verdetto | |
| 1 | `FAIL` | solo con `--strict-exit` |
| 2 | riga di comando errata (argparse) | sempre |
| 3 | `INSUFFICIENT_EVIDENCE` | solo con `--strict-exit` |
| 4 | nessuna IKE SA in uso: nessuna SA, nessuna della connessione indicata, o solo SA in apertura o in chiusura | solo con `--strict-exit` |
| 5 | policy non valida (vedi «Formato delle policy») | sempre |
| 6 | audit non completato: VICI non interrogabile (socket assente, permesso negato, modulo `vici` mancante) o errore interno | sempre |

Il risultato è il verdetto peggiore tra le IKE SA in uso: `FAIL` prevale su
`INSUFFICIENT_EVIDENCE`, che prevale su `PASS`. Prendere il codice numerico
più alto, come faceva la bozza di correzione dell'11 dicembre, darebbe 3 per
un `FAIL` insieme a un `INSUFFICIENT_EVIDENCE` e nasconderebbe la violazione.
Il codice 6 esiste perché un'eccezione Python non gestita termina con 1, che
con `--strict-exit` si leggerebbe come `FAIL`.

Una IKE SA è in uso negli stati `ESTABLISHED` e `REKEYING` (la SA attiva mentre
si negozia quella che la sostituisce). Le SA `CREATED` e `CONNECTING` (non
ancora stabilite), `PASSIVE` (copia HA in attesa, non elabora messaggi),
`REKEYED`, `DELETING` e `DESTROYING` (sostituite o in chiusura) restano nel
report, con `ike_sa.in_use: false` e il loro verdetto, ma non entrano nel
risultato. Nelle catture del rekey IKE (sezione precedente) questo cambia due
casi: su carol la IKE vecchia `DELETING`, già senza CHILD, accanto alla nuova
portava il risultato a `INSUFFICIENT_EVIDENCE`; su moon la sola IKE vecchia
`REKEYED` dava `INSUFFICIENT_EVIDENCE` invece di «nessuna SA in uso».

Con `--json` il file viene scritto anche senza SA (`"reports": []`). In testa
al report ci sono `overall_verdict` (il risultato, `null` se nessuna IKE SA è
in uso) e `ike_sas_in_use`. L'output testuale termina con
`OVERALL RESULT (n IKE SA in use): …` e con l'elenco delle SA non contate.
Verdetti e controlli delle singole SA non cambiano: su tutte le catture del
banco e i casi offline, con le tre policy consegnate, i report coincidono con
quelli della versione precedente a parte i nuovi campi (87 esecuzioni).

Lo scenario `rw-pqc-audit-strict-exit` ottiene ogni codice dal demone reale
(marker `PQC_AUDIT_STRICT_EXIT_PASS pass=0 fail=1 insufficient=3 default=0
no_match=4 invalid=5 vici=6 deleting=4 deleting_sa_verdict=PASS`). Il `FAIL` viene da una policy che
richiede `ML_KEM_1024`, l'`INSUFFICIENT_EVIDENCE` dalla prima CHILD con
`hybrid-child-required`, il codice 6 dall'esecuzione come utente `nobody`, a cui
il socket VICI è negato. Nell'ultimo caso carol scarta le risposte di moon e
avvia la chiusura della IKE SA, che resta `DELETING` fino alla ritrasmissione:
la SA, con la sua CHILD ancora `INSTALLED`, ha verdetto `PASS`, ma non è in uso
e il codice è 4. Lo scenario termina poi la SA con `--force`, rimuove la regola
e verifica che su carol e moon non resti alcuna SA. Evidenze in
`results/evidence/20261212-1741-32-strict-exit/` (console, log dei due demoni,
report e output di ogni caso). Con `DELETING` tra gli stati in uso lo stesso
scenario fallisce, perché la CLI esce con 0 su una SA in chiusura
(`results/evidence/20261212-1741-19-strict-exit-negative-control/`).

Questo scenario e `rw-pqc-audit-lifecycle-ike-rekey` verificano codici di
uscita e selezione delle SA, non nuovi verdetti: la matrice di correttezza
resta quella dei 17 scenari del run `20261212-1704-52`.

## Contesto di autenticazione

Per ogni IKE SA il report JSON contiene un blocco `authentication`, separato
dal verdetto della policy e senza effetto su di esso:

- identità negoziate (`list-sas`);
- classe di autenticazione configurata, per esempio `public key` (`list-conns`);
- certificato locale e certificato del peer, con tipo e dimensione della chiave
  pubblica e algoritmo di firma (`list-certs`, letti dal DER senza dipendenze
  esterne);
- `post_quantum`: `true` solo se entrambi i certificati hanno chiave
  post-quantum (ML-DSA), `false` se almeno uno è classico, `null` se mancano
  evidenze;
- `limitations`: ciò che VICI non permette di osservare.

Due limiti dipendono da strongSwan 6.0.4 e sono scritti nel report:
`list-sas` non riporta lo schema di firma usato in IKE_AUTH, che compare solo
nel log di charon (`authentication of ... with RSA_EMSA_PSS_SHA2_256_SALT_32
successful`); inoltre VICI non collega i certificati alle SA, quindi il
certificato del peer è quello di `list-certs` che corrisponde all'identità
negoziata.

Nello scenario `rw-pqc-audit-hybrid` lo scambio di chiavi è ibrido ma
l'autenticazione è RSA 3072 su entrambi i lati. Report di Carol e Moon e log
di charon della stessa esecuzione:
`results/evidence/20261211-1700-51-authentication-context/`.

I test offline (contesto di autenticazione, fase della CHILD e selezione delle
SA) usano dati VICI reali catturati sul banco KVM e certificati ML-DSA, ECDSA
ed Ed25519 generati con OpenSSL 3.5:

```bash
cd pqc-audit && python3 -m unittest discover -s tests
```

## Backend e plugin dello scenario ibrido

Il 6 dicembre 2026, su `carol`, è stata caricata la configurazione
`ikev2/rw-pqc-audit-hybrid`. Dopo il riavvio di `strongswan`,
`swanctl --stats` ha mostrato la stessa lista di plugin registrata su
`carol` e `moon` nel test archiviato del 1 dicembre
(`config/guest-runtime.txt`).

| Algoritmo | Provider riportato da `swanctl --list-algs` su Carol |
|---|---|
| `CURVE_25519` | `openssl` |
| `ML_KEM_768` | `ml` |
| `PRF_HMAC_SHA2_384` | `openssl` |
| `AES_GCM_16` | `openssl` |

La lettura dei provider è avvenuta con zero IKE SA attive. Nella prova
con tunnel stabilito, il controllo VICI dello scenario verifica invece
`dh-group=CURVE_25519`, `ake1=ML_KEM_768`, `prf-alg=PRF_HMAC_SHA2_384`
e `AES_GCM_16` con chiave da 256 bit per IKE ed ESP. Il provider
`AES_GCM_16[openssl]` è quello registrato nel demone; questa lettura
non identifica l'implementazione che elabora i pacchetti ESP nel kernel.
