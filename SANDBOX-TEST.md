# Sandbox-Testbericht

Die Prüfung lief unter Debian 13 mit dem System-Python, `python3-apt` und dem lokalen Debian-Schlüsselbund. Die automatisierten Mailtests verwendeten eine lokale Ablage oder ein Fake-Programm für die Sendmail-Schnittstelle.

| Prüfung | Ergebnis |
| --- | --- |
| Automatisierte Tests | 11 Tests bestanden. Geprüft wurden Berichtsschema und MIME-Anhang, explizite Versandfreigabe, Datenfilterung, fehlende und nicht vertrauenswürdige Marker, Teilfehler, APT-Herkunft und Versionsdaten, Kürzung, lokale Sperre, Wiederholungen und Übergabe-Timeout. |
| Lesender Lauf als unprivilegiertes Konto | Betriebssystem, Kernel und ein freigegebenes lokales Dateisystem wurden erfolgreich erfasst. Die vorhandenen signierten Paketindizes für `trixie`, `trixie-security` und `trixie-updates` wurden verifiziert. |
| Synthetischer Beispielbericht | Der MIME-Anhang ließ sich lesen und enthielt denselben JSON-Datensatz wie die Beispiel-Datei. |
| Lokaler SMTP-Test | `msmtp` übergab einen synthetischen Bericht an Mailpit auf `127.0.0.1:25`. Die empfangene Nachricht wurde anhand der Message-ID gefunden. Betreff, Empfänger und JSON-Anhang stimmten mit dem gesendeten Bericht überein. |
| Datenschutz-Testdaten | Eingeschleuste synthetische Geheimnisse aus privaten Paketwerten, Exportdaten, Markerinhalt und Transportfehlern erschienen weder im Bericht noch in der geprüften technischen Testausgabe. |
| systemd-Vorlagen | `systemd-analyze verify` akzeptierte Dienst und Timer. |

Offen sind der Lauf unter Debian 12, der Start als installierter systemd-Dienst, zwei reale Timerläufe sowie die Bestätigung der Zustellung und der Transportheader im Zielpostfach. Der dokumentierte Mailpit-Test blieb auf dem Sandbox-Host.
