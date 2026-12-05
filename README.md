# MoCuSysDataCollector

Die optionale Flottenüberwachung verbindet native v3-Messwerte mit zustandsbasierten Vorfällen im Empfänger. [Audit, Sandbox-Installation und Abnahme](docs/fleet-systemueberwachung.md)

Der [v3-Pilot für Debian-Hosts mit Docker](docs/fleet-pilot-v3.md) beschreibt Datenfreigabe, tägliche Betriebsberichte, Inventarversand und Abnahme.

Der Collector sammelt lokal freigegebene Debian-Betriebsdaten und liefert sie als JSON-Anhang einer Statusmail. Der Anhang enthält beobachtete Werte, UTC-Zeitstempel und technische Erfassungszustände. Die Bewertung übernimmt der weiterverarbeitende Agent.

Der optional zuschaltbare [Flottenmodus v2](docs/fleet-v2.md) ergänzt Messfenster, sichere Betriebsexporte sowie einen getrennten signierenden Transport und einen Empfänger mit Historie. Der [Umsetzungsstand von Issue #1](docs/issue-1-status.md) dokumentiert implementierte Schnittstellen und offene Pilotprüfungen.

## Voraussetzungen und lokaler Test

Zielplattformen sind Debian 12 und 13 mit dem System-Python `/usr/bin/python3`, dem Debian-Paket `python3-apt`, `apt`, `dpkg`, `gpgv` und `debian-archive-keyring`. Zum Zeitplan kommt systemd hinzu. Die aktuelle Laufzeitprüfung steht in [SANDBOX-TEST.md](SANDBOX-TEST.md).

```bash
/usr/bin/python3 -B -m unittest discover -s tests -v
/usr/bin/python3 -B -m mocu_sysdata --config examples/config.sandbox.json collect
/usr/bin/python3 -B -m mocu_sysdata --config examples/config.sandbox.json render-mail examples/report.sandbox.json
state_dir=$(mktemp -d)
/usr/bin/python3 -B -m mocu_sysdata --config examples/config.sandbox.json run --send --state-dir "$state_dir"
```

Der Sandbox-Transport legt die MIME-Nachricht in `test-inbox/` unter dem angegebenen Statusverzeichnis ab. Die Sandbox-Beispielkonfiguration verwendet Platzhalter und deaktiviert die APT-Archivprüfung. `collect` schreibt JSON auf stdout. `render-mail` schreibt eine MIME-Nachricht auf stdout und akzeptiert mit `-` JSON auf stdin. Der Versandbefehl des Collectors ist `run --send`. Produktion verwendet die feste lokale Schnittstelle `/usr/sbin/sendmail` mit einem expliziten Envelope-Sender und genau einem Empfänger.

### SMTP-Test mit Mailpit

Auf diesem Host lässt sich der synthetische Bericht separat über `msmtp` an Mailpit übergeben. Das [Testkonto](examples/msmtp.mailpit.conf) verbindet sich ausschließlich mit `127.0.0.1:25` und wird beim Aufruf explizit ausgewählt.

```bash
set -o pipefail
/usr/bin/python3 -B -m mocu_sysdata --config examples/config.sandbox.json \
  render-mail examples/report.sandbox.json |
  /usr/bin/msmtp --file=examples/msmtp.mailpit.conf --account=mailpit -- maintenance@example.invalid
```

In Mailpit unter `http://127.0.0.1:8025/mail/` erscheint die Testmail mit dem Betreff `[MoCuSysDataCollector] pilot-01` und dem Anhang `linux-status-v1.json`.

## Datenquellen konfigurieren

Ausgangspunkt ist [config.production.json](examples/config.production.json). Host-, Dateisystem-, Backup- und Dienst-Aliase sind neutrale ASCII-Bezeichner mit bis zu 32 Zeichen. Die Produktionskonfiguration gehört root und liegt unter `/etc/mocu-sysdata-collector/config.json`. Sie muss für das Dienstkonto lesbar sein. Datei und Verzeichnisse darüber sind ohne Schreibrechte für Gruppe und andere anzulegen. Versand-Zugangsdaten bleiben im bestehenden Mailtransport.

| Schlüssel | Inhalt |
| --- | --- |
| `apt_codenames` | Freigegebene Debian-Release-Codenames, z. B. `trixie`, `trixie-security`, `trixie-updates`. Für Debian 12 entsprechend `bookworm`. Der Collector prüft lokale `InRelease`-Signaturen mit dem Debian-Archivschlüsselbund und den SHA-256-Hash des entpackten Paketindexes. Nur so belegte Paketdaten kommen in den Bericht. |
| `apt_success` | Optionaler Dateiverweis mit `path` und `uid`. Das vorhandene Index-Update-Verfahren kann nach belegbarem Erfolg `{"schema_version":1,"updated_at":"2026-12-01T05:00:00Z"}` bereitstellen. Ohne Export bleibt der Zeitwert leer. |
| `reboot_marker` | Optionaler Dateiverweis auf einen vertrauenswürdigen Marker, beispielsweise `/run/reboot-required`. Der Collector erfasst nur, ob die Datei vorhanden ist. |
| `filesystems` | Abbildung von Alias auf den exakten Mountpunkt eines freigegebenen lokalen Dateisystems. Dessen Dateisystemtyp muss in der lokalen Liste im Collector enthalten sein. Der Collector gibt Bytes und Inodes aus Sicht eines unprivilegierten Prozesses aus. |
| `backup` | Abbildung von Job-Alias auf einen Dateiverweis. Der vorhandene Hersteller des Exports liefert `{"schema_version":1,"observed_at":"2026-12-01T05:00:00Z","outcome":"success","last_success_at":"2026-12-01T05:00:00Z"}`. Erlaubte Laufresultate sind `success`, `failure` und `running`. `last_success_at` darf `null` sein. |
| `docker` | Abbildung von Dienst-Alias auf `image`, `platform` und `export`. `export` darf `null` sein. Ein Laufzeitexport enthält `schema_version` (1), `image`, `platform`, `observed_at` und `runtime` (`running` oder `stopped`). Image und Plattform dienen nur der lokalen Zuordnung. |

Optionale Quellen ohne Konfiguration verwenden `null` oder leere Zuordnungen. Die freigegebenen Zustandsdateien sind reguläre Dateien von maximal 16 KiB, gehören der erwarteten UID und sind weder über Symlinks erreichbar noch für Gruppe oder andere schreibbar. Exporte sollten atomar ersetzt werden. Das Dienstkonto braucht ausschließlich Lesezugriff auf sie. Zeitstempel im Format `YYYY-MM-DDTHH:MM:SSZ` werden aus den Exporten übernommen. Das Alter beurteilt der Empfänger.

## Installation auf einem Pilotrechner

1. Einen wenig kritischen Debian-Rechner auswählen. Das Paketverzeichnis `mocu_sysdata/` einschließlich Schema root-verwaltet unter `/opt/mocu-sysdata-collector/` ablegen. Ein unprivilegiertes Systemkonto und die Gruppe `mocu-sysdata` bereitstellen. Die [systemd-Vorlagen](systemd/) unter `/etc/systemd/system/` installieren. Der Timer bleibt zunächst deaktiviert.
2. Produktionskonfiguration, Alias und eine dedizierte, authentifizierte Mailroute einrichten. Die Route bindet Absenderidentität und Zieladresse fest. Das Dienstkonto erhält weder sudo noch Zugriff auf das Docker-Socket. Den Startbefehl als dasselbe Konto und mit derselben Konfiguration zunächst mit `collect` prüfen.
3. Nach Freigabe den Dienst einmal bewusst starten. Die Rückgabe `handoff_accepted` bestätigt die Mailübergabe. Den tatsächlichen Eingang, den MIME-Anhang und alle Transportheader im Zielpostfach prüfen. Vor der Übernahme in die Routine müssen auch diese Header frei von internen Hostnamen und Rechner-IP-Adressen sein.
4. Danach den Timer aktivieren und zwei geplante Läufe verifizieren. Standard ist 06:00 Uhr Ortszeit mit bis zu 30 Minuten Streuung und Nachholen bei inaktivem Rechner. Einen Fehler der Mailübergabe im lokalen Testpfad simulieren. Vor Freigabe weiterer Rechner deren Debian-Releases, Architekturen und Mailrouten prüfen.

Der Collector speichert nur seine eigene Queue im von systemd bereitgestellten Verzeichnis `/var/lib/mocu-sysdata-collector` mit Modus 0700. Ein gesperrter paralleler Aufruf sammelt und verschickt nichts. Nach einer fehlgeschlagenen Übergabe versucht der nächste Lauf erneut zuzustellen. Die Queue begrenzt sich auf drei Berichte und drei Übergabeversuche pro Bericht. Berichte ab 72 Stunden Alter werden beim folgenden Lauf verworfen. Ein Timeout kann nach einer bereits erfolgten Übergabe eintreten und dadurch eine doppelte Mail verursachen. Die technische Diagnose gibt feste Codes aus.

Für die Rücknahme Timer deaktivieren und stoppen, den Dienst stoppen und die Versandfreigabe entziehen. Eigene Statusdateien bleiben bis zur Entfernung nach der lokalen Aufbewahrungsregel bestehen.

## Datenvertrag für den Empfänger

Der Betreff beginnt für jeden Rechner und jede Schemaversion mit dem festen Filtertag `[MoCuSysDataCollector]`. Danach folgt der Host-Alias. Der Plain-Text-Body enthält Alias und Erfassungszeit. Die Mail hat genau einen UTF-8-JSON-Anhang `linux-status-v1.json`. Das [Schema](mocu_sysdata/linux-status-v1.schema.json) definiert die Felder und Obergrenzen. Die JSON-Nutzlast bleibt bei höchstens 64 KiB. Betroffene Module markieren ausgelassene Listeneinträge mit `truncated`.

`status` beschreibt die technische Erfassung. Ein leeres Array kann bei fehlender Quelle oder bei einem unvollständigen Bericht auftreten. `marker_present: false` bedeutet, dass der konfigurierte Marker fehlte. Ein fehlender Versionswert wird als `null` übertragen. Eine installierte Version erscheint nur, wenn der exakte Paket- und Versionswert auch in einem freigegebenen signierten Index vorkommt. Der Wert belegt keine historische Installationsquelle. Der APT-Kandidat bildet die lokale Paketpolitik ab. `security_versions` enthält abweichende Versionen aus den freigegebenen Debian-Sicherheitsarchiven. `hold` spiegelt den lokalen Auswahlstatus.

Dein Agent kann mit `host_id` und `report_id` deduplizieren und `collected_at` zum Einordnen verwenden. Für eine automatische Verarbeitung gehören erwartete Aliase, geprüfte Mailroute sowie Schema und Version zur Validierung. Die Nachricht wird als Datenquelle gelesen. Der Collector enthält keinen Postfachclient.

## Lizenz

[MIT](LICENSE)
