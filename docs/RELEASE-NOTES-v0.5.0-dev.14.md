# Streams AIO Recovery 0.5.0-dev.14

## Cosa cambia

- **Panoramica** mostra il tipo di recupero, la destinazione dei domini, le due VM e il backup selezionato. Segui i sei controlli e apri Dettagli per l’esito di ogni operazione.
- **Accessi e backup** distingue le credenziali delle due macchine dalla chiave privata age e dal token GitHub.
- **Aggiungi servizio** mantiene quattro passaggi. L’opzione per aggiornare i file pubblici di un servizio esistente è nella testata. In collaudo locale la GUI indica che GitHub e backup restano esclusi.
- La [guida illustrata](https://github.com/dav1dera/streams-aio-recovery-gui/blob/v0.5.0-dev.14/README.md) include nove schermate con dati dimostrativi.

## Prima di partire

Scarica **StreamsAIO-Recovery.exe** e **SHA256SUMS**. Verifica l’impronta indicata in **PRIMA-DI-INIZIARE.md**. La versione per Windows usa Edge WebView2.

È un’anteprima. Le modifiche riguardano il frontend WebView2 e la documentazione. Il motore di ripristino, i formati di backup, le autorizzazioni e le verifiche SSH restano quelli della dev.13. Non devi rigenerare un backup per cambiare interfaccia.

Gestisci separatamente DNS, AdGuard e inoltri del router. Dopo un recupero in produzione reinstalla i servizi di sincronizzazione e di backup. Il collaudo completo su due VM pulite resta da eseguire.
