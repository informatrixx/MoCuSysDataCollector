# Flottenüberwachung

Für einen neuen produktionsnahen Sandbox-Aufbau mit getrennten Inventar-Snapshots gilt das [v3-Pilotprofil](fleet-pilot-v3.md).

## Checkout-Audit vor der Erweiterung

| Bereich | Schema | Produzent und Host-Konfiguration | Bestehende Prüfung | Auswertung und Soll für P0/P1 |
| --- | --- | --- | --- | --- |
| Mail, Bix, Historie | v2/v3, verschlüsselte MIME bzw. binärer v3-Anhang | Getrennter Transport und Bix-Empfänger, Host und Signer gebunden | OpenPGP, falscher Signer, Deduplizierung | Getrennte Umgebung und Empfangszeit, Zustellfehler und pro Modul beobachtete Frische, zustandsbasierte Vorfälle |
| Betriebssystem und Neustart | v1-Block für Kernel und Reboot-Marker | Paketstand, freigegebener boolescher Marker | Schutz der Exportquelle | Gleiche Kernelvariante, fehlender Marker und Dienstergebnis mit eigenem Beleg |
| APT und Paketliste | APT-Indizes, v3-Pakete und Quellpaketdaten | Signierte Hashprüfung, isolierte Debian-Sicht oder freigegebene lokale APT-Sicht, optionaler Erfolgsmarker | Archivablauf, falsche Herkunft, Tracker-Versionen | Belegter Host-Kandidat mit Architektur und Quellversion, Hold und Zulässigkeit des simulierten APT-Plans, gruppierte Fixes |
| CPU, RAM und Swap | `system` mit begrenzten CPU-Fenstern | Native Kernelwerte und lokaler 96-Punkte-Ringpuffer | PSI und Stichprobenabdeckung | Boot lokal erkennen, Fenster und Zählerdifferenzen explizit übertragen |
| Dienste und Timer | Gemeinsames `services`-Modul mit Aktivstatus und Triggern | Einzelne D-Bus-Abfragen, Alias und erwarteter Aktivstatus | Fehlende Eigenschaften und Sollwert | Freigegebene Unit-Properties, Betriebsarten, Timerjob und letzter belegter Erfolg |
| Cron | Optionales `monitoring.cron` im v3-Bericht | Freigegebene Systemdateien und Projektionen einzelner Benutzerkonten | Zeitpläne, Zugriffsschutz, Grenzen und Ausschluss von Rohinhalten | Deklarierte Zeitpläne je Quellenalias für die Auswertung |
| Dateisysteme | `disk`, verfügbare Bytes und Inodes | Exakte freigegebene lokale Mountpunkte, `statvfs` | Fehlende Quelle und Kapazitätsregeln | Pflichtmount, Dateisystemtyp, Read-only, getrennte Inode-Regel und robuste Trendbasis |
| Interfaces und Netz | `interfaces`, `network_checks` | Freigegebene Interface-Aliase, separater TCP-/DNS-Exporter | Ziel-Allowlist, keine Adressen im Export | Deltas für alle Interface-Zähler, Reset und Ausfall trotz Link, explizite Erwartungen |
| Backup und Storage | `backups`, `hardware`, `storage_categories` | Strikte Exporte und optionale RAID-/Sensorwerte | Exportalter, Backupfehler und Quoten | P2-Produzenten je Rolle. Native P1-Dateisysteme messen die Kapazität separat. |
| Docker, Images, Swarm | v3-Teilbestand, `docker_*`, `swarm` | Opt-in-Kernel-Snapshot, typisierte Exporte, kein Docker-Socket | Mountinventar, Scanfrische und sichere Exporte | P2. Stackgesundheit, Digest und Plattform aus freigegebenen Projektionen ergänzen. |
| Ports, Härtung, Ereignisse | `ports`, `hardening`, `events` | Freigegebene skalare Exporte | Datenabdeckung und Typgrenzen | P3 gemäß Rollout. |
| Zertifikate, Anwendungen, Support | `certificates`, `applications`, `debian_support` | Rollenabhängige Exporte | Frische und Evidenzregeln | P2/P3. Explizite Probe und Herkunft je Rolle nach Freigabe. |

## Datenvertrag und Regeln

Der optionale Block `monitoring` im [v3-Schema](report-v3.schema.json) hat die eigene Version 1. Er ergänzt die vorhandenen Module um native Unit-, Timer-, Mount- und Schnittstellenbeobachtungen sowie APT-Kandidaten. Vor der Aktivierung auf einem Collector braucht der Empfänger denselben Schemastand. Bestehende v2- und v3-Berichte bleiben mit dem aktualisierten Empfänger lesbar.

- Units und Timer verwenden feste systemd-Properties. Für Timer werden Trigger, zugeordneter Job, Ergebnis, Abschluss und letzter belegter Erfolg getrennt erfasst. Ein optionaler Erfolgsmarker ist eine atomar veröffentlichte JSON-Datei nach dem Format `{"schema_version":1,"last_success_at":"2026-12-04T20:00:00Z"}`. Der Eigentümer stammt aus dem Hostprofil. systemd-Timerzeitpunkte verwenden UTC. Das Feld `next_clock` kennzeichnet auf UTC übertragene monotone Zeitpunkte. [systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html) · [systemd.timer](https://www.freedesktop.org/software/systemd/man/latest/systemd.timer.html)
- Jeder Mount wird am exakt freigegebenen Mountpunkt geprüft. Für entfernte Dateisysteme wird der erwartete Dateisystemtyp explizit konfiguriert. Für Kapazität gelten Bytes, verfügbare Bytes für unprivilegierte Prozesse, Inodes und Read-only als getrennte Belege. Ein Trend benötigt drei Beobachtungen mit gleichem Dateisystemtyp und gleicher Kapazität. Reset, Resize, uneinheitlicher Verbrauch und unzureichende Stichproben bleiben als Lücke sichtbar.
- Boot-ID und Interface-Indizes bleiben im lokalen Stichprobenpuffer. Der Bericht enthält Zählerdifferenzen, Fenster, Stichprobenzahl und Reset-Erkennung. Das Zählerfenster umfasst höchstens 96 Messpunkte einschließlich der aktuellen Stichprobe. Bond-Aliase können Mitgliedszahlen und einen beobachteten Wechsel des aktiven Mitglieds melden. Aus den kurzen CPU-Messungen entstehen keine Lastalarme. [Linux PSI](https://docs.kernel.org/accounting/psi.html)
- Netzprüfungen lesen je freigegebenem Alias DNS, TCP, die IPv4-/IPv6-Standardroute der Haupttabelle oder Uhrsynchronisation. Der Bericht enthält boolesche Ergebnisse und bei ausgewählten Prüfungen die Dauer. Der Empfänger führt DNS-Fehler der freigegebenen Checks in einem Vorfall zusammen. Externe Erreichbarkeit erfordert weiterhin einen separat freigegebenen Messpunkt. [Beispiel für Netzprüfungen](../examples/fleet.network-checks.json)
- Die isolierte Einstellung `debian_archive_view` prüft signierte Debian-Archive. Für den effektiven Host-Kandidaten ist bewusst `legacy_apt_view` erforderlich. Diese Einstellung liest die freigegebene lokale APT-Konfiguration. Der Betreiber prüft vor der Freigabe auch lesbare Konfigurationsdateien auf Inline-Zugangsdaten. Die mitgelieferten Sandboxprofile verwenden die isolierte Sicht. Der Erfolgsmarker `apt_success` enthält `{"schema_version":1,"updated_at":"…"}` und wird durch den genehmigten externen Updatejob nach Erfolg geschrieben. Der Collector löst keinen Refresh aus.
- Der Empfänger ordnet nach Debian-Release, Quellpaket und Quellversion zu. Ein bestätigter Kandidat benötigt frische signierte Indizes, passende Paketversion und Architektur, belegte Herkunft und einen im Speicher überprüften APT-Plan. Kandidaten werden von libapt inklusive effektiver Priorität gelesen. Fehlt der Archivnachweis für die installierte Version einer Kandidatenzeile, zählt der Collector diese unter `monitoring.apt.omitted`. Bei maximal 64 Simulationen pro Bericht bleiben weitere Pläne unbekannt. Hold, blockierte Abhängigkeiten, vorgesehene Entfernungen und fehlende Herkunft erscheinen separat. Die Auswertung nutzt `python3-apt` oder als Fallback `dpkg --compare-versions`. Eine Fixversion bescheinigt keinen geladenen Dienststand. Der Kernelvergleich stellt geladene und installierte Version der gleichen Variante gegenüber. [Debian-Paketversionen](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version) · [Debian Security Tracker](https://security-tracker.debian.org/tracker/)

### Cron-Quellen freigeben

`monitoring.cron` ist standardmäßig leer. Ein Eintrag ordnet einen neutralen Quellenalias der System-Crontab, genau einer Datei unter `/etc/cron.d` oder einem Benutzerexport zu. Pro Quelle meldet der Collector Erfassungszeit, Status und bis zu 64 deklarierte Zeitpläne. Er normalisiert kalendarische Makros auf fünf Felder und gibt `@reboot` als eigenes Format aus. Abgeschnittene oder nicht unterstützte Einträge haben getrennte Zähler. Die Felder enthalten lokale Cron-Ausdrücke. Die Ausführung eines Jobs und sein Erfolg benötigen eigene Belege. [Debian crontab(5)](https://manpages.debian.org/trixie/cron/crontab.5.en.html)

```json
{
  "base-jobs": {"kind": "system"},
  "maintenance": {"kind": "system_file", "name": "example-maintenance"},
  "application": {"kind": "user_export", "uid": 1001}
}
```

Kommandos, Benutzernamen, Kommentare, Umgebungswerte, Pfade und Daten nach `%` bleiben lokal. Der Collector liest ausschließlich die konfigurierten Dateien. Die Benutzer-Spool bleibt für ihn gesperrt. `cron.hourly`, `cron.daily` und weitere `run-parts`-Verzeichnisse gehören zur Erhebung nur insoweit, als ein freigegebener Crontab-Eintrag den Aufruf plant. Eine Cron-Daemonprüfung kann über das normale Dienstprofil freigegeben werden.

Für den Benutzerexport legt der Betreiber das Exportverzeichnis `/run/mocu-sysdata-collector/cron` root-verwaltet an. Darunter erhält das jeweilige Konto ein eigenes Verzeichnis pro Alias mit Modus 2750 und der Lesergruppe des Collectors. Das Konto führt die folgende CLI im Installationsverzeichnis aus. Sie projiziert das Ergebnis von `crontab -l` für das eigene Konto atomar. Ein fehlgeschlagener Abruf erscheint als Datenlücke. Die Auswertung listet die Zeitpläne in `hosts[].cron`.

```bash
/usr/bin/python3 -B -m mocu_sysdata.cron publish-user application
```

## Sandbox-Installation und Abnahme

1. Einen freigegebenen Debian-Sandbox-Host wählen. Host-Alias, erlaubte Messpunkte und neutrale Bezeichner in den [Collector-Optionen](../examples/fleet.monitoring.options.json) und das Soll im [Empfängerprofil](../examples/fleet.monitoring.receiver.json) festlegen. Pro Umgebung eigene Konfiguration, Schlüssel und Datenbank verwenden. Einen Empfängerordner mit Modus 0700 und eine private Konfigurationsdatei einrichten. Für den produktiven Dauerbetrieb gelten getrennte Dienstkonten gemäß [Flottendokumentation](fleet-v2.md).
2. Beide Rollen zunächst mit deaktivierten Versandtimern vorbereiten. Der Collector braucht Python 3, `python3-apt`, GnuPG und systemd. Der Bix-Pfad verwendet für Anhänge Node.js mit den in `bix/package-lock.json` festgeschriebenen Abhängigkeiten. Den Standardpfad für Berichte und den privaten Stichprobenpuffer nach der bestehenden systemd-Vorlage einrichten. Für die Sandbox-Abnahme ist kein SMTP-Zugang erforderlich.
3. Die Unit-Tests starten. Auf einer eigenen Debian-13-systemd-Sandbox können zwei kurze tatsächliche Timerläufe mit lokalem Mailersatz geprüft werden. Der Test erzeugt und entfernt eigene transiente Units, einen synthetischen fehlgeschlagenen Job, Schlüssel und private Zustände unter `/run`. Beim zweiten Lauf prüft er, ob der Schlüssel verfügbar bleibt und dieselbe Störung keine zweite Meldung erzeugt.

```bash
/usr/bin/python3 -B -m unittest discover -s tests -q
npm ci --prefix bix --ignore-scripts --no-audit --no-fund
PYTHONPATH=. /usr/bin/python3 -B tests/monitoring_sandbox.py --sandbox
```

4. Für den vereinbarten Mailordner die Connector-Abfrage und den Empfänger auf derselben geplanten Ausführung prüfen. Eine erfolgreiche Abfrage mit leerem Ergebnis ist eine erfolgreiche Route. Einen fehlgeschlagenen Abruf als `error` melden. Erfolgreich authentifizierte Anhänge werden in der Hosthistorie gespeichert. Replay und fehlerhafte Anhänge haben keinen neuen gültigen Bericht zur Folge. Die Umgebung ist an das Zustandsverzeichnis gebunden. Aufbewahrung gemäß Profil, maximal 512 vollständige Berichte und 16 MiB Berichtsinhalt pro Host, zusätzlich das SQLite-Gesamtbudget. Berichts-IDs bleiben innerhalb des Replay-Fensters von 72 Stunden auch bei früherer Verdrängung aus der Historie dedupliziert.

```bash
/usr/bin/python3 -B -m mocu_sysdata.fleet_receiver --config /etc/mocu-sysdata-collector/fleet-receiver.json \
  --state /var/lib/mocu-fleet-receiver --route-result ok route-status
/usr/bin/python3 -B -m mocu_sysdata.fleet_receiver --config /etc/mocu-sysdata-collector/fleet-receiver.json \
  --state /var/lib/mocu-fleet-receiver monitor
```

5. Für die Auswertung durch Bix ausschließlich die Änderungen in `events` als Meldungen ausgeben. Das Ergebnis enthält den Betroffenen, Zeitstempel, Beleg, Auswirkung und nächsten Prüfschritt. Leere Ereignislisten erzeugen keine Tagesmeldung. Ein ausgefallener Connector liefert einen Empfänger-Vorfall. Erst bei belegtem Abruf darf die Hostfrist von standardmäßig 36 Stunden über eine fehlende Meldung entscheiden. Offline-Zeiträume und Wartungen haben explizite UTC-Endzeiten. Testmeldungen sind standardmäßig stumm. Nach zwei erfolgreich verifizierten Lieferungen über die vereinbarte Sandboxroute, einem Ausfalltest und bestätigter Auflösung je Host freigeben.

## Beispiel einer Meldung

> Sandbox `pilot-01`, 20:00 UTC. Der Timer `nightly` hat ausgelöst. Der Job endete mit Exitstatus 1. Ein Erfolg danach ist nicht belegt. Prüfe den Jobfehler und den letzten nachgewiesenen Erfolg.

Ein späterer Bericht mit fehlendem Timerwert aktualisiert den Hostempfang, lässt den Vorfall jedoch offen. Ein jüngerer belegter erfolgreicher Abschluss schließt den Jobfehler. Bei einer veröffentlichten Debian-Fixversion und veraltetem Index lautet der nächste Schritt, den letzten erfolgreichen APT-Refresh zu prüfen.

## Status der Sandbox-Abnahme

Zwei transiente systemd-Timer starteten je einen Collector-Lauf auf Debian 13. Beide Berichte gingen über einen lokalen Mailersatz an den Empfänger. Er las mit gesperrten Unix-Sockets die binären Anhänge und behielt seinen Schlüssel zwischen den Läufen. Dieselbe Berichts-ID wurde dedupliziert, manipulierte Anhänge wurden abgewiesen. Der beobachtete Timer hatte ausgelöst und sein synthetischer Job war fehlgeschlagen. Die erste Auswertung öffnete den Vorfall, der unveränderte Folgelauf blieb stumm. Ein Connector-Ausfall erzeugte einen einzelnen Empfänger-Vorfall.

Fixtures prüfen unter anderem erfolgreichen inaktiven Oneshot, gesunden Socket, fehlenden Pflichtmount, volle Inodes bei freien Bytes, DNS-Fehler bei bestehendem Link, Counter-Reset, Tracker-Ausfall und belegte Auflösung. Der native APT-Lauf verifizierte vorhandene signierte Indexdaten. Die libapt-Fixture prüfte einen lösbaren und einen abhängigkeitenbedingt blockierten Kandidaten. Der Vergleich unterscheidet veralteten Index, Hold, andere Herkunft und bereits installiertes Update.

Für Cron verwendeten die geplanten Läufe eine synthetische Crontab mit Testgeheimnissen und gesperrter Benutzer-Spool. Lediglich der erwartete Zeitplan erschien im Bericht und beim Empfänger. Eine lokale Leseprobe erfasste vier Zeitpläne der System-Crontab des Debian-Testhosts.

Die beiden Sandbox-Läufe verwendeten verkürzte Zeitabstände. Die Abnahme über die echte Mailroute, den geplanten Bix-Lauf und produktive Hostprofile steht aus.

## Rollback und Freigabegrenzen

1. Pilot-Timer und geplante Bix-Auswertung stoppen. Die für den Pilot eingerichtete Mailweitergabe abschalten. Transiente Sandboxprüfungen werden vom Test selbst aufgeräumt.
2. Private Rohberichte, Queue, Empfängerzustand und Schlüssel nach Aufbewahrungsregel behandeln. Ein Empfängerschlüssel mit älteren noch aufbewahrten Berichten bleibt verfügbar, solange diese Berichte entschlüsselbar sein müssen. Die Deaktivierung greift nicht in überwachte Dienste oder Paketstände ein.
3. Für eine Produktionsfreigabe Hostliste, erlaubte Units/Mounts/Checks, Zustell- und Aufbewahrungsgrenzen, Schlüsselrotation, Wartungsfenster, Prioritäten und RPOs entscheiden. Stack-/Image-, Datenbank-/Restore- und Anwendungsprofile folgen in P2, Ereignisse und Härtungskontrollen in P3.
