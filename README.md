# sendfiles – Verschlüsselte Dateiübertragung mit POET und Libsodium

Dieses Projekt überträgt Dateien über TCP. Die Dateiinhalte werden mit **POET** authentifiziert verschlüsselt. Client und Server vereinbaren für jede Verbindung einen neuen Sitzungsschlüssel über **Libsodium (`crypto_kx`)**. Der Server authentifiziert seinen temporären Schlüsselaustauschschlüssel mit einer **Ed25519-Signatur**.

Die Erweiterungen entsprechen den Aufgaben **10–12**:

- **Aufgabe 10:** Ephemerer Schlüsselaustausch und Ableitung eines POET-Schlüssels.
- **Aufgabe 11:** Erzeugung eines langfristigen Ed25519-Signaturschlüsselpaars mit `gen_signkey`.
- **Aufgabe 12:** Signatur des öffentlichen Server-Schlüsselaustauschschlüssels und Überprüfung durch den Client vor Beginn der Dateiübertragung.

## Voraussetzungen

Linux mit GCC, `make`, POSIX-Threads und den Libsodium-Entwicklungsdateien:

```bash
sudo apt install build-essential libsodium-dev
```

## Bauen

Im Projektverzeichnis:

```bash
make clean
make
```

Das Makefile erstellt `client`, `server` und, sofern in `all` aufgenommen, `gen_signkey`. Andernfalls kann der Schlüsselgenerator einzeln erstellt werden:

```bash
make gen_signkey
```

## Signaturschlüssel erzeugen (einmalig)

```bash
./gen_signkey
```

Das Programm erzeugt zwei Binärdateien im **aktuellen Arbeitsverzeichnis**:

- `server.pk`: öffentlicher Ed25519-Signaturschlüssel (32 Byte), für den Client.
- `server.sk`: privater Ed25519-Signaturschlüssel (64 Byte), **nur für den Server**.

`server.sk` geheim halten und niemals mit übertragen oder in ein öffentliches Repository einchecken. Der Client muss `server.pk` auf einem **vertrauenswürdigen Weg** erhalten. Die beiden Dateien müssen aus demselben Schlüsselpaar stammen.

**Hinweis:** Der Generator verwendet `O_EXCL` und überschreibt vorhandene Schlüsseldateien nicht. Ein bereits verwendetes Schlüsselpaar sollte nicht versehentlich ersetzt werden.

## Protokollablauf

1. Der Client verbindet sich per TCP mit dem Server.
2. Beide Seiten erzeugen temporäre `crypto_kx`-Schlüsselpaare.
3. Der Client sendet seinen öffentlichen Schlüsselaustauschschlüssel.
4. Der Server sendet seinen öffentlichen Schlüsselaustauschschlüssel und eine Ed25519-Signatur darüber.
5. Der Client prüft die Signatur mit seiner vertrauenswürdig hinterlegten `server.pk`. Bei einem Fehler bricht er ab.
6. Client und Server leiten denselben Schlüssel für die Richtung **Client → Server** ab (`client_tx` bzw. `server_rx`) und leiten daraus den POET-Schlüssel ab.
7. Der Client sendet den POET-Header, die verschlüsselte Datei und den Authentifizierungstag. Der Server prüft den Tag, bevor die Datei endgültig bereitgestellt wird.

**Wichtig:** Ohne vertrauenswürdige Verteilung von `server.pk` ist keine verlässliche Serverauthentifizierung möglich. Der Client selbst wird in dieser Version nicht authentifiziert.

## Client und Server starten

Die Funktionen in `kx.h` lesen `server.pk` und `server.sk` über die dort eingetragenen Dateipfade. **Relative Pfade beziehen sich auf das aktuelle Arbeitsverzeichnis**, nicht auf die Position der ausführbaren Datei.

Bei unveränderten Pfaden `"server.pk"` und `"server.sk"` sollte der Server aus einem Verzeichnis mit `server.sk` gestartet werden, der Client aus einem Verzeichnis mit `server.pk`.

```bash
# Terminal 1: Server-Verzeichnis
./server

# Terminal 2: Client-Verzeichnis
./client test.txt
```

Die IP-Adresse und der Port werden über `SERVER_IP` und `SERVER_PORT` in `helper.h` festgelegt.

## Lokaler Funktionstest mit /tmp

Das folgende Beispiel trennt Eingabe- und Ausgabedateien, damit sich die Datei auf dem Server nicht mit der Originaldatei überschneidet. **Die Befehle zunächst aus dem Projektverzeichnis ausführen.** Hier wird angenommen, dass `server.pk` und `server.sk` dort vorliegen; bei anderer Ablage die Kopierpfade entsprechend anpassen.

```bash
make
mkdir -p /tmp/poet-client /tmp/poet-server
cp ./client /tmp/poet-client/
cp ./server /tmp/poet-server/
cp ./server.pk /tmp/poet-client/server.pk
cp ./server.sk /tmp/poet-server/server.sk
printf 'Hallo POET Test\n' > /tmp/poet-client/test.txt
```

Falls deine `kx.h` andere feste Pfade wie `client_keys/server.pk` oder `server_keys/server.sk` enthält, ändere diese für den Test auf `"server.pk"` und `"server.sk"`, kompiliere mit `make` neu und kopiere die Programme erneut.

**Terminal 1:**

```bash
cd /tmp/poet-server
./server
```

**Terminal 2:**

```bash
cd /tmp/poet-client
./client test.txt
```

Bei erfolgreicher Authentifizierung gibt der Client `Server signature verified.` aus; anschließend sollte der Upload bestätigt werden.

**Integrität prüfen:**

```bash
cmp /tmp/poet-client/test.txt /tmp/poet-server/test.txt
```

`cmp` gibt bei identischen Dateien nichts aus. Zusätzlich kann man den Rückgabewert prüfen: `echo $?` (bei Identität `0`).

**Vor einem erneuten Test** die vom Server erzeugten Testdateien löschen:

```bash
rm -f /tmp/poet-server/test.txt /tmp/poet-server/test.txt.enc
```

Der Server legt Dateien absichtlich nicht über bestehenden Dateien an (`O_EXCL` / `link`). Wenn die Zieldatei bereits existiert, wird der Upload abgelehnt.

## Negative Tests

- **Signaturprüfung:** Zum Testen die vertrauenswürdige `server.pk` auf Clientseite durch einen *anderen gültigen* Ed25519-Public-Key ersetzen. Der Client muss die Verbindung vor dem Datei-Upload abbrechen. Danach die ursprüngliche Datei wiederherstellen.
- **Manipulation:** Wird der Ciphertext oder der Tag verändert, muss die POET-Verifikation scheitern und die Datei darf nicht als gültiger Upload übernommen werden.
- **Doppelte Dateinamen:** Ein erneuter Upload mit demselben Namen wird abgewiesen, solange die Zieldatei existiert.

## Fehlerbehebung

- `Cannot load server.pk` / `Cannot load server.sk`: Pfad, Arbeitsverzeichnis und Dateiberechtigungen prüfen.
- `Invalid server signature`: Prüfen, ob Client-`server.pk` zum Server-`server.sk` gehört und die Dateien nicht vertauscht wurden.
- `Upload failed (or tag/file rejected by server)`: Serverausgabe prüfen; häufig existiert die Zieldatei bereits oder die Tag-Verifikation ist fehlgeschlagen.
- Bei Änderungen an `kx.h`: `make clean && make` ausführen.

## Sicherheitshinweise

- `server.sk` darf ausschließlich auf dem Server liegen; die Datei hat idealerweise Berechtigungen `0600`.
- `server.pk` muss authentisch verteilt werden. Ein Austausch des öffentlichen Schlüssels durch einen Angreifer hebt die Serverauthentifizierung auf.
- Die Signatur betrifft den öffentlichen Server-Schlüsselaustauschschlüssel. Die Integrität der übertragenen Datei wird zusätzlich durch POET geprüft.
- `make clean` sollte **keine Schlüsseldateien** löschen.
