# Hive-Worktree-Wartung

Dieses Verfahren zeigt zuerst eine unverbindliche, nur lesende Vorschau. Eine erste Freigabe bindet die geprüfte Vorschau an den aktuellen Code, die Protokollversion, die konfigurierte Projektliste, die Projekt- und Archivverzeichnisse sowie die erkannte Aufrufabdeckung. Der Benutzer-Timer startet ausschließlich den bereits freigegebenen Lauf. Die Freigabe ersetzt keine erneute Prüfung der Kandidaten, der Lifecycle-Evidenz oder der Prozessreferenzen.

## Status

`worktree-maintenance status --summary` liest Dateisystemdaten, globale
Lifecycle-Barrieren und im gehaltenen Lifecycle-Snapshot beobachtete Nutzungen,
Wartungsclaims und aktive Producer-Bindungen. Gemeinsam genutzte Repository-
und Worktree-Pfade bleiben in jeder betroffenen Projektansicht sichtbar. Die
Ausgabe enthält keine vollständige Kandidatenliste und keine per-Kandidat
ermittelten RAM- oder Qualitätsreferenzen sowie keine Bereinigungsbewertung.
Der vollständige `status` zeigt das verfügbare Kandidateninventar und separate
RAM-Reservierungen; `plan` bleibt die Vorschau zur Freigabe.

## Vorschau und erste Freigabe

Für jedes Projekt wird in `codex-maintenance.json` unter `repositories` ein eigener Eintrag gepflegt. Die Datei verwendet das Schema der Hive-Konfiguration und hat eine leere `principals`-Liste. Der Installer übernimmt sie, wenn sie im geprüften Release enthalten ist, und bindet sie über das Manifest an die installierte Generation. Die Pilotsteuerung bezieht ihre Konfiguration weiterhin aus `codex-hive.json`.

`project_container` enthält den absoluten Pfad zum bestätigten Projektordner. Hive prüft das Git-Repository in `project_container/repo` gegen die registrierte Remote-Identität und den Standardbranch. Die Arbeitskopien, temporären Läufe, Archive und Wiederherstellungen liegen in `.hive/worktrees`, `.hive/tmp`, `.hive/archives` und `.hive/restores` des Projekts.

Die installierte Runtime legt neue Headless-Worktrees für das gebundene Pilotprojekt unter `.hive/worktrees` an. Für laufzeitgebundene G5-Worktrees speichert sie die Identität des temporären Laufverzeichnisses unter `.hive/tmp` und stellt dem Prozess dessen privates Unterverzeichnis `disk` als `TMPDIR` bereit. Die Pflege mehrerer Projekte in der Wartungsübersicht erweitert die Pilotberechtigungen nicht.

Ältere Konfigurationen ohne `project_container` verwenden ihre bisherigen Pfade, wenn die Konfiguration aus dem verifizierten Git-Checkout geladen wird. Die Vorschau meldet fehlgeschlagene Git-Identitätsprüfungen pro Projekt.

Die Vorschau wird mit folgendem Befehl erzeugt:

```sh
the-hive-mcp worktree-maintenance plan
```

Ohne Unterbefehl wird dieselbe lesende Vorschau angezeigt. Für jeden Kandidaten nennt sie den Pfad, den Lifecycle-Nachweis, die belegte Größe, die Ausschlussgründe und das Ergebnis der verfügbaren Host-Referenzprüfung. Ein ausgeschlossener oder nicht prüfbarer Kandidat bleibt geschützt.

Wenn der zuständige Laufzeit-Owner fehlt, zeigt die Vorschau die registrierten Projekte als geschützt an. In diesem Zustand bleiben die Kandidatenliste leer und die beiden Digests auf `null`. Eine Freigabe erfordert wieder eine Vorschau mit qualifiziertem Owner.

Eine Freigabe muss den Digest aus genau der geprüften Vorschau verwenden:

```sh
the-hive-mcp worktree-maintenance approve --preview-digest sha256:<digest-aus-der-vorschau>
```

Die Freigabe speichert nur den Digest und den gebundenen Vertragsdigest im Hive-State. Sie verändert keine Projektquelle. Änderungen an Code, Protokoll, stabiler Projektkonfiguration, konfigurierten Projekt- oder Archivpfaden und Aufrufabdeckung machen die Freigabe ungültig. Eine neue Vorschau und erneute Freigabe sind dann erforderlich. Flüchtige Geräte-, Inode-, Mount- und Namespace-Identitäten gehören nicht zu dieser dauerhaften Freigabe. Der Owner prüft die aktuelle Quell- und Archividentität bei jedem Vorgang erneut und verweigert den Lauf vor einem Claim, wenn die physischen Prüfungen nicht übereinstimmen oder nicht zuverlässig möglich sind. Eine solche momentane Abweichung verbraucht die stabile Freigabe nicht.

Die eigenständigen Befehle `plan` und `status` lesen die kanonische
Lifecycle-Quelle über die bestehenden Sperren und den bestätigten Native- und
Pin-Beleg des Host-Owners. Sie können damit vorhandene Schutzreferenzen und
Claims anzeigen. Fehlt diese Bindung oder stimmt ein Beleg nicht mehr, melden
die Befehle den weiterhin lesbaren Registrierungsstand und behandeln die
betroffenen Quellen als geschützt. Die lesende Abfrage legt keine
Lifecycle-Bindung und keinen Claim an. Die separat erforderliche Abdeckung
der nativen Aufrufwege bleibt eine Voraussetzung für die automatische
Freigabe.

## Schwellen und Schutzregeln

Normale Worktrees werden erst nach fünf Tagen ohne Nutzung vorgeschlagen. Worktrees mit mindestens 10 GiB zugewiesenen Blöcken können nach drei Tagen vorgeschlagen werden. Verwaltete temporäre Verzeichnisse werden frühestens sieben Tage nach einem belegten Ende ihrer erzeugenden Runtime vorgeschlagen. Alter, Verzeichnisname, Prozessstatus oder fehlende Rückmeldung ersetzen keinen Ende-Nachweis.

Aktive oder unklare Nutzungen, fehlende oder fehlerhafte Lifecycle-Daten, Fremdeigentum, Mountgrenzen, offene Prozessreferenzen, nicht lesbare gleich-UID-Prozessdaten und veränderte Identitäten schließen eine Quelle aus. Der Lauf prüft diese Bedingungen erneut. Eine bekannte unvollständige Host-Referenzsicht wird vor einem Claim lesend erkannt und beendet den Lauf ohne Claim.

## Lauf, Archive und Wiederherstellung

Nach einem erneuten Einhängen eines geschützten historischen Datenträgers kann der Operator die akzeptierte Folgerevision mit dem bestehenden Lifecycle-Nachweis verbinden. Dafür prüft Hive erneut die Vorgängerrevision, die beobachteten Verzeichnisidentitäten und die aktiven Projektbindungen. Die Registrierung und der ausstehende Lifecycle-Übergang werden gemeinsam fortgeschrieben. Ein erneuter Aufruf kann einen unterbrochenen Übergang weiterführen.

```sh
the-hive-mcp worktree-maintenance continue-protected-registration
```

Der automatische Lauf verwendet denselben serverseitigen Owner wie die manuellen Aktionen:

```sh
the-hive-mcp worktree-maintenance run
```

Einzelne Archive verwenden `archive` beziehungsweise `archive-temp`; beide nehmen nur Projekt-ID und Quellpfad entgegen. Ein freies Archivziel oder ein vom Aufrufer konstruiertes Kandidatenobjekt wird nicht akzeptiert. Der bestehende Owner enthält einen positiven Apply-Pfad für kontrollierte, belegte Temp-Producer: Er sichert die Quelle im Projektarchiv, übergibt die eigene Quelle an die gebundene Quarantäne und entfernt sie erst nach erneuter Identitäts- und Referenzprüfung. Dieser Pfad ist durch eigene Fixtures geprüft. Der produktive Lauf bleibt dennoch gesperrt, solange Native-Aufrufabdeckung, vollständige Host-Referenzsicht und die übrigen unabhängigen Live-Gates nicht belegt sind. Die Erstfreigabe setzt diese Sicherheitsgates nicht außer Kraft. Archivieren allein entfernt keine Quelle.

Bei Projekten mit `project_container` liegt das Archiv in `.hive/archives`. Das State-Verzeichnis speichert ausschließlich Lifecycle-Journal und Freigabe. Restore ist für bereits verifizierte Archive verfügbar. Er akzeptiert eine Archiv-ID und erstellt ein neues privates Ziel unter `.hive/restores`. Ein vorhandenes Ziel bleibt erhalten.

```sh
the-hive-mcp worktree-maintenance restore \
  --repository-id codex-master \
  --archive-id archive-<geraete-id>-<inode>-<kennung> \
  --destination-name wiederhergestellter-worktree
```

Die CLI gibt den tatsächlich restaurierten Worktree-Pfad aus. Vor einer weiteren Nutzung muss die Wiederherstellung geprüft werden. Recovery wiederholt keine Archiv- oder Löschoperation. Für eine unvollständig entfernte oder kollidierende Worktree-Operation bleibt der Claim in `recovery_hold`; ein altes Claim-Journal erteilt keine Löschfreigabe. Ein positiver Temp-Rückweg ist davon getrennt: Nach nachgewiesenem Ende des alten Writers und Freigabe des Archiv-Locks durch alle Lockhalter sowie einem erneuten Fence kann der Owner eine bereits quarantänisierte Tempquelle nur bei freiem Originalnamen und übereinstimmender Quell-, Receipt- und Inode-Identität mit NOREPLACE zurückstellen. Er schließt diesen Rückweg als `source_restored` ab. Ist der Name belegt oder die Identität beziehungsweise Writerfreiheit unklar, bleibt der Vorgang geschützt; Recovery überschreibt nichts und startet keinen Delete-Replay.

```sh
the-hive-mcp worktree-maintenance recover \
  --repository-id codex-master \
  --source /home/teladi/the_hive/.codex-master-worktrees/<worktree-name>
```

Ein aktiver Owner, ein belegter Writer oder ein unbekannter Lockzustand führt zu einer Verweigerung. Ein erfolgreiches Ergebnis mit `recovery_hold` braucht eine gesonderte Prüfung; es ist kein Abschluss- oder Löschbeleg. Ein wiederhergestellter Temp-Vorgang kann stattdessen `source_restored` melden; dies bestätigt ausschließlich den gebundenen Rückweg und keine Archivierung oder Entfernung.

## Timer und Betrieb

Auf Hosts mit eingeschränkter Procfs-Sicht kann der Wartungseinstieg den systemd-Dienst `the-hive-worktree-reference-observer` für die Prüfung verwenden. Der Dienst läuft unter Root und akzeptiert über Unix-Socket ausschließlich die in `/etc/the-hive/worktree-reference-observer.conf` als `THE_HIVE_WORKTREE_REFERENCE_UID` hinterlegte numerische UID. Ein lokales Socket-Drop-in setzt `SocketGroup` auf die passende Projektgruppe und `SocketMode=0660`. Der Wartungsprozess authentifiziert den Root-Peer und sendet nur numerische Geräte- und Inode-Identitäten. Der Prüfer liefert lediglich das Ergebnis der Referenzprüfung. Bei inkompatiblen Installationsständen oder unvollständiger Sicht bleibt der Kandidat geschützt.

Der administrative Prüfer benötigt die passende, anhand des Releases geprüfte Datei `/usr/local/libexec/the-hive/maintenance_reference_scan.py`. Konfiguration, ausführbare Datei und systemd-Units werden durch die Administration unter Root-Eigentum bereitgestellt. Bei Speicherabbildungen liest der Dienst über `/proc/<PID>/map_files` die tatsächliche Geräte- und Inode-Kennung. Dafür braucht er die begrenzte Kernelberechtigung `CAP_CHECKPOINT_RESTORE`. Die Unit schützt Kernelparameter vor Schreibzugriffen und sperrt den Systemaufruf `clone3`. Ist ein Treffer nicht eindeutig auflösbar, bleibt die Freigabe gesperrt. Der Prüfdienst erteilt weder eine Löschfreigabe noch stellt er Native-Aufrufabdeckung her. Projektoperationen verbleiben beim bestehenden Wartungsowner.

Die zusätzliche Prozessabfrage verwendet denselben Socket. Sie bindet die Anfrage an den authentifizierten lokalen Client und den noch lebenden direkten Keeper. Für RAM muss der Keeper ein privates Tmpfs unter `/tmp` nachweisen. Die Nachlaufabfrage verwendet dieselbe Verbindung und den zuvor gepinnten PID-Dateideskriptor. Ein positives Ergebnis wird zusammen mit der Mount-Identität und dem bestätigten Prozessende im Abschlussbeleg gebunden. Bei fehlender Ansicht eines Mount-Namespaces verwendet der Prüfer eine lesende Kernelabfrage. Fehlt auch diese Sicht oder endet die gebundene Verbindung vor dem Nachweis, verbleibt der Lauf im geschützten Zustand. Eine neue Verbindung kann die alte Keeper-Bindung derzeit nicht übernehmen.

`the-hive-worktree-maintenance.timer` startet den Benutzer-Service zwei Stunden nach Systemstart und zwei Stunden nach Ende des vorherigen Service-Laufs. Der Service ist ein gewöhnlicher Benutzerprozess. Er verwendet keine `ProtectSystem`-/`ReadWritePaths`-Filesystem-Namespace-Sandbox, deren getrennte Bind-Mount-IDs mit gespeicherten Worktree-Identitäten kollidieren könnten. Er erhält keine zusätzliche Schreibberechtigung; Unix-UID/GID-Rechte und die kanonische Server-/Lifecycle-Prüfung bestimmen die zulässigen Operationen. `PrivateTmp` ist nicht gesetzt, sodass verwaltete `/tmp`-Producer sichtbar bleiben.

Die Units wurden durch diese Arbeit weder kopiert noch installiert oder aktiviert. Prüfe zuerst mit `plan`, dass der geladene `repo_root()` und die konfigurierte Repository-Liste den erwarteten Installationsstand zeigen. Die folgenden Schritte sind erst zulässig, wenn Native-Aufrufabdeckung, die produktive Freigabe des Temp-Apply-/Entfernungspfads, Host-Referenzsicht und Service-Startpfad geschlossen und unabhängig geprüft sind. Der Temp-Apply-/Entfernungspfad ist in kontrollierten Fixtures vorhanden, aber wegen der offenen Live-Gates nicht für produktive Quellen freigegeben. Im aktuellen Stand sind diese produktiven Gates offen.

```sh
install -Dm644 systemd/user/the-hive-worktree-maintenance.service \
  "$HOME/.config/systemd/user/the-hive-worktree-maintenance.service"
install -Dm644 systemd/user/the-hive-worktree-maintenance.timer \
  "$HOME/.config/systemd/user/the-hive-worktree-maintenance.timer"
systemctl --user daemon-reload
systemctl --user enable --now the-hive-worktree-maintenance.timer
```

Nach der Installation ist zuerst die aufgelöste Unit zu prüfen. Verwende `systemd-analyze --user verify` mit dem tatsächlichen Service- und Timerpfad. Prüfe zusätzlich `systemctl --user cat the-hive-worktree-maintenance.service` und bestätige den ExecStart-Pfad gegen die installierte Runtime. Die Unit enthält keine schreibenden Mountpfadlisten; sie behauptet deshalb keine Filesystem-Namespace-Isolation.

Zum Pausieren oder Zurücknehmen der Aktivierung:

```sh
systemctl --user disable --now the-hive-worktree-maintenance.timer
systemctl --user stop the-hive-worktree-maintenance.service
rm "$HOME/.config/systemd/user/the-hive-worktree-maintenance.timer" \
  "$HOME/.config/systemd/user/the-hive-worktree-maintenance.service"
systemctl --user daemon-reload
```

Das Zurücknehmen der Units löscht weder Archive noch Hive-State. Prüfe vor einer späteren erneuten Aktivierung den aktuellen Plan und die Freigabe erneut.

Der Timer ist kein Nachweis erfolgreicher Wartung. Ein verweigerter Lauf muss anhand seines Grundes untersucht werden. Ein abgebrochener oder unklarer Claim darf nicht durch Ablaufzeit, PID-Verlust oder einen manuellen Statuswert als abgeschlossen markiert werden.
