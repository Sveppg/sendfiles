# Secure File Transfer (POET)

Ein einfacher TCP-Dateitransfer in C mit authentifizierter Verschlüsselung durch POET (AES-128).

## Kompilieren

```bash
make
```

Dadurch werden die Programme `client` und `server` erstellt.

## Verwendung

**1. Server starten:**

```bash
mkdir -p /tmp/poet-server
cd /tmp/poet-server
/pfad/zum/projekt/server
```

**2. Datei mit dem Client senden:**

```bash
./client datei.pdf
```

Der Client verbindet sich mit `127.0.0.1` auf Port `12345`.

## Funktionsweise

- Der Client erzeugt einen zufälligen 128-Bit-IV.
- Der Header enthält IV, Dateinamenlänge und Dateiname.
- Der Dateiinhalt wird mit POET verschlüsselt und authentifiziert.
- Der Server speichert die verschlüsselten Daten temporär als `.enc`-Datei.
- Anschließend wird die Datei entschlüsselt und der Authentifizierungs-Tag überprüft.
- Nur bei erfolgreicher Prüfung wird die Klartextdatei gespeichert.
- Die temporäre `.enc`-Datei wird anschließend gelöscht.

## Testen

Original und empfangene Datei vergleichen:

```bash
cmp original.pdf /tmp/poet-server/original.pdf
```

Keine Ausgabe bedeutet, dass beide Dateien identisch sind.

## Hinweis

Der AES-Schlüssel ist für die Übungsaufgabe fest vorgegeben. Das Projekt ist daher nicht für den produktiven Einsatz vorgesehen.
