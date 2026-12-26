# Streams AIO Recovery 0.5.0-dev.13

## Cosa cambia per il recupero

- La GUI accetta Nginx Proxy Manager 2.16.0 e 2.17.1. Riconosce gli script originali dei backup precedenti e quelli aggiornati attraverso impronte esplicite. I file del backup rimangono invariati.
- Se NPM ha una versione non supportata, la GUI mostra `TLS_NPM_VERSION_UNSUPPORTED` prima di richiedere un certificato. Conserva il punto di recupero e aggiorna la GUI prima di riprovare.
- Nei nuovi recuperi, per la configurazione standard di Homepage, la GUI adatta gli host consentiti e i link della vecchia VM stack. Conserva gli indirizzi esterni e i file pubblici originali. Una ripresa di un profilo operativo già attivato mantiene il profilo esistente.

## Quali verifiche sono coperte

La matrice di test usa richieste simulate per certificati, proxy, domini e route. Il controllo dei riferimenti Docker e degli script del backup individua incompatibilità prima del collaudo. Non esegue richieste reali a Cloudflare o ai profili privati di Stremio.

Al cambio di indirizzo prepara DNS locale, eventuali record pubblici e inoltri del router. Dopo il recupero verifica gli addon, il riavvio e la pubblicazione del prossimo backup. La reinstallazione dei worker di sincronizzazione e backup resta separata. Il collaudo completo di questa versione su due VM pulite resta da eseguire.
