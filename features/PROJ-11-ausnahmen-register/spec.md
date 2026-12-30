# PROJ-11: Ausnahmen-Register (befristet akzeptierte Lücken)

**Status:** In Review
**Created:** 2026-12-29

Klickbarer Entwurf: https://claude.ai/artifact/5dG1V3gaTjtrMKXS4AwDAi. Bei Abweichungen gilt diese Spec.

## Requirements
- PROJ-1, PROJ-2 (Detection Requests und Interviews: Bedrohungen ohne Use Case)
- PROJ-3, PROJ-4, PROJ-7 (Tests, Runden, Findings)
- PROJ-6 (Prüfung von Log Sources)

## Begriffe
- **Lücke**: eine Stelle, an der Erkennung fehlt oder nicht ausreicht. Es gibt sechs Arten:

| Art | Lücke liegt vor, wenn | Einstieg |
|---|---|---|
| Test | ein Finding offen ist (Ergebnis „Logged“ oder „Not detected“) | Findings, Testdetail |
| Regel | die Implementierung einer Regel bewertet ist und unter ihrem Ziel liegt | Regelseite, Priorities |
| Technik | ein Use-Case-Vorschlag für eine ATT&CK-Technik in dieser Umgebung nicht zutrifft | ATT&CK coverage, Suggestions |
| Bedrohung | im letzten abgeschlossenen Interview eines Systems kein Use Case eine Bedrohung ab der Schwelle adressiert | Systemseite |
| Log Source | eine Log Source noch nie ohne Befund geprüft wurde oder ihre letzte Prüfung Befunde hatte | Log sources, Due checks |
| Anforderung | eine Compliance-Anforderung keinen verknüpften Use Case oder eine niedrige Abdeckung hat | Settings › Business drivers, Priorities |

- **Ausnahme**: die befristete Entscheidung, eine Lücke zu akzeptieren. Sie hat eine Nummer (EX-001 …) und eine oder mehrere genehmigte **Versionen**.
- **Risk Owner**: die Person, die das Risiko trägt. Ein Kontakt, kein Benutzerkonto.
- **Antragsteller**: wer die Ausnahme beantragt (Admin oder Analyst).
- **Nachweis**: Datei, die zeigt, dass der Risk Owner zustimmt.

## User Stories
- Als Analyst möchte ich eine Lücke dort akzeptieren, wo ich sie sehe, damit sie nicht immer wieder als offene Arbeit erscheint.
- Als Admin möchte ich eine Ausnahme erst nach Prüfung des Nachweises genehmigen, damit niemand Risiken allein akzeptiert.
- Als SOC-Leitung möchte ich, dass jede Ausnahme abläuft, damit keine Lücke unbemerkt dauerhaft bleibt.
- Als Auditor möchte ich alle Ausnahmen eines Zeitraums mit Risk Owner, Nachweis und Genehmigung sehen, damit ich die Risikobehandlung nachvollziehen kann.
- Als Analyst möchte ich rechtzeitig vor dem Ablauf erinnert werden, damit ich verlängern oder die Lücke schließen kann.
- Als Admin möchte ich Risk Owner und ihre Zuständigkeit pflegen, damit Anträge den richtigen Risk Owner vorschlagen.

## Out of Scope
- Anmeldung oder Genehmigung durch den Risk Owner in der App.
- Benachrichtigung per E-Mail, Teams oder Slack.
- Eine neue Rolle „SOC-Leitung“.
- Nachweise als .eml oder .msg. E-Mails werden vorher als PDF gespeichert.
- Ausnahmen für Business-Treiber, für ganze L1/L2 Use Cases und für mehrere Lücken auf einmal.
- Verschobene Vorschläge („Postpone“ mit Datum): sie bleiben, wie sie sind.
- Bedrohungen unter der Vorschlagsschwelle: sie gelten weiter ohne Ausnahme als akzeptiert.
- Einreichen über die SIEM-API.
- Ein ZIP aller Nachweise.

## Acceptance Criteria

### Register
- [ ] AK-1: Angenommen ein Admin, Analyst oder Auditor, wenn er das Menü öffnet, dann steht unter „Plan“ nach „Priorities“ der Eintrag „Exceptions“.
- [ ] AK-2: Angenommen ein Red-Team-Konto, wenn es das Register oder eine Ausnahme über Oberfläche oder API aufruft, dann wird der Zugriff verweigert.
- [ ] AK-3: Angenommen vorhandene Ausnahmen, wenn das Register geöffnet wird, dann zeigt jede Zeile Nummer, Art, Lücke, Restrisiko, Risk Owner, Genehmigenden, Enddatum und Status.
- [ ] AK-4: Angenommen das Register, wenn ein Filter gewählt wird, dann zeigt es nur passende Einträge; Filter sind „All“, „In force“, „In approval“, „Ends in 30 days“, „Open again“, „Needs review“ und „Closed or revoked“ (auch zurückgezogene), jeweils mit Anzahl.
- [ ] AK-5: Angenommen das Register, wenn nach Nummer, Lücke oder Risk Owner gesucht oder nach Art gefiltert wird, dann wirkt das zusätzlich zum gewählten Statusfilter.
- [ ] AK-6: Angenommen keine Ausnahmen, wenn das Register geöffnet wird, dann erklärt ein Leerzustand, was eine Ausnahme ist und wo man sie beantragt.

### Beantragen
- [ ] AK-7: Angenommen eine Lücke nach der Tabelle oben ohne laufende Ausnahme, wenn ein Admin oder Analyst den genannten Einstieg öffnet, dann gibt es dort „Accept risk“, bei Techniken „Not applicable“; das Formular ist mit dieser Lücke vorbelegt.
- [ ] AK-8: Angenommen das Register, wenn „New exception“ gewählt wird, dann wählt der Antragsteller zuerst die Art und dann eine vorhandene Lücke aus einer durchsuchbaren Liste.
- [ ] AK-9: Angenommen eine Lücke außer der Art „Technik“, wenn der Antrag gesendet wird, dann sind Begründung, kompensierende Maßnahmen, Behebungsplan, Behebungsdatum, Restrisiko (1 bis 5), Risk Owner und Laufzeit Pflicht; fehlende Angaben werden benannt und der Server lehnt sie ebenfalls ab.
- [ ] AK-10: Angenommen die Art „Technik“, wenn der Antrag gesendet wird, dann sind nur Begründung und nächstes Prüfdatum Pflicht; Restrisiko, Risk Owner, Maßnahmen, Plan und Nachweis entfallen.
- [ ] AK-11: Angenommen die Laufzeit, wenn sie gewählt wird, dann stehen 3, 6 oder 12 Monate zur Wahl, bei Techniken 6 oder 12; der Server lehnt ein Enddatum ab, das mehr als 12 Monate nach dem Antragsdatum oder nicht in der Zukunft liegt.
- [ ] AK-12: Angenommen eine Lücke mit einer Ausnahme, die weder geschlossen, widerrufen noch zurückgezogen ist, wenn für sie eine weitere beantragt wird, dann wird das abgelehnt und die vorhandene Ausnahme verlinkt.
- [ ] AK-13: Angenommen ein Behebungsdatum in der Vergangenheit, wenn der Antrag gesendet wird, dann wird er abgelehnt.
- [ ] AK-14: Angenommen ein nicht genehmigter erster Antrag, wenn der Antragsteller ihn zurückzieht, dann wird er als „Withdrawn“ geschlossen, bleibt sichtbar, und die Lücke kann neu beantragt werden; bei einer Verlängerung entfällt nur die Verlängerung.

### Nachweis und Genehmigung
- [ ] AK-15: Angenommen ein offener Antrag außer der Art „Technik“, wenn der Antragsteller eine PDF-, PNG- oder JPEG-Datei anhängt, dann gilt der Nachweis als vorhanden; andere Dateiarten werden abgelehnt.
- [ ] AK-16: Angenommen ein offener Antrag ohne Nachweis, wenn er angezeigt wird, dann hat er den Status „Needs proof“ und lässt sich nicht genehmigen.
- [ ] AK-17: Angenommen ein offener Antrag, wenn jemand anderes als der Antragsteller einen Nachweis anhängen oder entfernen will, dann ist das in Oberfläche und API nicht möglich.
- [ ] AK-18: Angenommen ein offener Antrag, wenn ein Admin ihn genehmigen will, der ihn selbst gestellt hat, dann wird das in Oberfläche und API abgelehnt; Analysten und Auditoren können nie genehmigen.
- [ ] AK-19: Angenommen ein Antrag mit Nachweis, wenn ein anderer Admin ihn prüft, dann kann er die Datei öffnen und erst genehmigen, nachdem er bestätigt hat, dass sie vom Risk Owner stammt und zum Antrag passt; bei Techniken bestätigt er, dass sie in der Umgebung nicht vorkommt.
- [ ] AK-20: Angenommen ein offener Antrag, wenn ein anderer Admin ihn zurückgibt, dann ist eine Notiz Pflicht; der Antragsteller sieht sie, kann den Antrag ändern und erneut senden.
- [ ] AK-21: Angenommen eine Genehmigung, wenn sie gespeichert wird, dann gilt die Version ab diesem Tag bis einschließlich Enddatum; Inhalt, Nachweis, Antragsteller, Genehmigender und Zeitpunkte dieser Version sind danach nicht mehr änderbar.
- [ ] AK-22: Angenommen ein Antrag, wenn er zwischen Anzeige und Genehmigung geändert wurde, dann wird die Genehmigung abgelehnt und der aktuelle Stand angezeigt.
- [ ] AK-23: Angenommen nur ein aktiver Admin, wenn er einen Antrag gestellt hat, dann bleibt dieser wartend und ein Hinweis nennt, dass ein zweiter Admin nötig ist.

### Verlängern, schließen, widerrufen
- [ ] AK-24: Angenommen eine gültige Ausnahme mit höchstens 60 Tagen Restlaufzeit oder eine abgelaufene oder wieder geöffnete, wenn ein Admin oder Analyst sie verlängert, dann gibt er Begründung und Behebungsdatum neu ein und hängt einen neuen Nachweis an; bei Techniken nur die Begründung.
- [ ] AK-25: Angenommen eine beantragte Verlängerung, solange sie nicht genehmigt ist, dann gilt die bisherige Version unverändert bis zu ihrem Enddatum weiter.
- [ ] AK-26: Angenommen eine genehmigte Verlängerung, wenn sie gilt, dann endet die bisherige Version am selben Tag und bleibt mit Zeitraum, Nachweis und Genehmigendem lesbar.
- [ ] AK-27: Angenommen eine Ausnahme außer der Art „Technik“, deren Zeitraum von der ersten Genehmigung bis zum (beantragten) Enddatum 12 Monate übersteigt, wenn Antrag oder Ausnahme angezeigt werden, dann nennt ein Hinweis die gesamte Dauer.
- [ ] AK-28: Angenommen eine Ausnahme mit genehmigter Version, wenn ein Admin oder Analyst sie als behoben schließt, dann ist ein kurzer Vermerk Pflicht und eine offene Verlängerung entfällt.
- [ ] AK-29: Angenommen eine gültige Ausnahme, wenn ein Admin sie widerruft, dann ist eine Begründung Pflicht und die Lücke gilt sofort wieder als offen; Analysten können nicht widerrufen.

### Ablauf und Wiederöffnen
- [ ] AK-30: Angenommen eine gültige Ausnahme, wenn ihr Enddatum vorbei ist, dann gilt sie ab dem Folgetag als „Expired“ und die Lücke als offen, ohne dass jemand etwas tun muss.
- [ ] AK-31: Angenommen eine gültige Ausnahme der Art „Test“, wenn für dieselbe Lücke später erneut „Logged“ oder „Not detected“ festgehalten wird, dann wird sie „Reopened“; bei der Art „Regel“ genügt ein solches Ergebnis eines mit der Regel verknüpften Tests.
- [ ] AK-32: Angenommen eine gültige Ausnahme der Art „Test“ oder „Regel“, wenn das Risiko der Regel über den Wert bei der Genehmigung steigt, dann wird sie „Reopened“; bei der Art „Bedrohung“ gilt das, wenn ein neu abgeschlossenes Interview die Bedrohung höher bewertet.
- [ ] AK-33: Angenommen eine wieder geöffnete Ausnahme, wenn sie angezeigt wird, dann nennt sie den Auslöser mit Datum und die Lücke gilt als offen, bis eine neue Version genehmigt ist.
- [ ] AK-34: Angenommen eine gültige Ausnahme, wenn die Lücke nach der Tabelle oben nicht mehr vorliegt, dann schlägt die App vor, sie zu schließen, schließt sie aber nicht selbst.

### Anzeige in der App
- [ ] AK-35: Angenommen eine gültige Ausnahme, wenn die Lücke auf ihrer Seite, in Findings, Priorities, ATT&CK coverage, Suggestions, Due checks oder Treiberabdeckung erscheint, dann trägt sie die Kennzeichnung „Accepted until …“ (Technik: „Not applicable until …“) mit Link zur Ausnahme.
- [ ] AK-36: Angenommen eine gültige Ausnahme, wenn „My work“, offene Findings, offene Vorschläge und „Needs attention“ geladen werden, dann zählt diese Lücke dort nicht als offene Arbeit; andere Arbeit am selben Objekt bleibt sichtbar.
- [ ] AK-37: Angenommen eine Ausnahme in beliebigem Status, wenn Effektivität, Implementierung, Abdeckung, Gewicht, Lücke zum Ziel, Priorität, Treiberabdeckung, Framework-Kennzahlen oder Snapshots berechnet werden, dann sind alle Werte dieselben wie ohne Ausnahme.
- [ ] AK-38: Angenommen „My work“, wenn Ausnahmen zu bearbeiten sind, dann zeigt ein eigener Typ „Exceptions“ dem Antragsteller fehlende Nachweise, zurückgegebene Anträge, abgelaufene und wieder geöffnete Ausnahmen sowie solche, die in 30 Tagen enden (ab 7 Tagen dringender), und jedem anderen Admin die wartenden Genehmigungen.
- [ ] AK-39: Angenommen „Needs attention“ auf Home, wenn Ausnahmen in 30 Tagen enden, abgelaufen oder wieder geöffnet sind, dann nennt es ihre Anzahl mit Link zum gefilterten Register.

### Risk Owner
- [ ] AK-40: Angenommen Settings › Framework, wenn ein Admin oder Analyst „Risk owners“ öffnet, dann kann er Einträge mit Name oder Rolle (Pflicht, eindeutig), Abteilung und E-Mail anlegen und ändern; Auditoren sehen sie nur.
- [ ] AK-41: Angenommen ein Risk Owner, wenn er für L1 Use Cases, Compliance-Quellen oder „Everything else“ als Standard gesetzt wird, dann hat jedes davon höchstens einen Standard.
- [ ] AK-42: Angenommen ein neuer Antrag, wenn das Formular öffnet, dann ist der Risk Owner vorbelegt: bei Bedrohungen mit dem Business Owner des Systems, bei Log Sources mit deren Owner, bei Tests und Regeln mit dem Standard des L1, bei Anforderungen mit dem Standard der Quelle, sonst mit „Everything else“; er bleibt änderbar und das Formular nennt die Herkunft.
- [ ] AK-43: Angenommen ein Risk Owner, der in einer Ausnahme vorkommt, wenn er entfernt wird, dann wird er nur deaktiviert; Name, Abteilung und E-Mail in genehmigten Versionen ändern sich durch spätere Änderungen nicht.

### Nachvollziehbarkeit und Export
- [ ] AK-44: Angenommen ein Antrag, wenn er gesendet wird, dann speichert die Ausnahme eine Kopie der Lücke: Bezeichnung, Art, Datum und die Werte, die sie ausmachen (z. B. Testergebnis, Implementierung und Ziel, Risikowert).
- [ ] AK-45: Angenommen eine Ausnahme, wenn Test, Kampagne, Regel, Log Source, System oder Anforderung dahinter gelöscht wird, dann bleibt sie mit Kopie, Versionen, Nachweisen und Verlauf erhalten, zeigt den Wegfall an und lässt sich nicht mehr verlängern.
- [ ] AK-46: Angenommen eine Ausnahme, wenn Antrag, Nachweis, Rückgabe, Genehmigung, Verlängerung, Schließen, Widerruf, Ablauf oder Wiederöffnen eintritt, dann steht das mit Datum und Person (oder „Vulcan UCF“) im Verlauf der Ausnahme und im Audit-Log.
- [ ] AK-47: Angenommen „Reports & exports“, wenn ein Zeitraum gewählt wird, dann enthält das Register als PDF und als CSV jede Version, die darin mindestens einen Tag galt, auch wenn sie inzwischen ersetzt, abgelaufen, geschlossen oder widerrufen ist oder eine Verlängerung wartet.
- [ ] AK-48: Angenommen dieser Export, wenn er erzeugt wird, dann nennt er je Version Nummer, Lücke, Begründung, Maßnahmen, Plan, Restrisiko, Risk Owner, Dateiname und Prüfsumme des Nachweises, Antragsteller, Genehmigenden, tatsächlichen Zeitraum und heutigen Status; „Include closed and revoked“ ist voreingestellt.
- [ ] AK-49: Angenommen niemand, auch kein Admin, wenn er eine Ausnahme mit genehmigter Version löschen will, dann gibt es dafür keine Funktion.
- [ ] AK-50: Angenommen der JSON-Export, wenn er erzeugt wird, dann enthält er Risk Owner und Ausnahmen mit Versionen und Verlauf; Nachweise nur als Dateiangaben, wie bei Interviews.

### Bestehende Daten
- [ ] AK-51: Angenommen bereits akzeptierte Findings, wenn die neue Version startet, dann stehen sie mit ursprünglicher Begründung, Person und Datum als „Needs review“ im Register und gelten noch 90 Tage als akzeptiert.
- [ ] AK-52: Angenommen Vorschläge mit „Not applicable“, wenn die neue Version startet, dann werden sie ebenso übernommen; zum Abschluss genügt die Bestätigung durch einen anderen Admin.
- [ ] AK-53: Angenommen ein übernommener Eintrag, wenn ein Admin oder Analyst ihn vervollständigt, dann wird er Antragsteller und es gelten die Regeln seiner Art; ohne Genehmigung ist die Lücke nach 90 Tagen wieder offen.

## Edge Cases
- EC-1: Zwei Personen beantragen gleichzeitig dieselbe Lücke: nur der erste Antrag wird gespeichert, der zweite erhält den Hinweis aus AK-12.
- EC-2: Zwei Admins genehmigen gleichzeitig: es entsteht genau eine Version, der zweite sieht den neuen Stand.
- EC-3: Das beantragte Enddatum ist bei der Genehmigung vorbei: Genehmigen ist gesperrt, der Antrag muss mit neuer Laufzeit gesendet werden.
- EC-4: Der Antragsteller ist deaktiviert oder hat keine Schreibrechte mehr: ein Admin oder Analyst kann den Antrag übernehmen und wird Antragsteller; ein vorhandener Nachweis bleibt.
- EC-5: Ein Analyst wird nach seinem Antrag Admin: er darf den eigenen Antrag weiter nicht genehmigen.
- EC-6: Der Risk Owner wird nach dem Anhängen des Nachweises geändert: der Nachweis entfällt und muss neu angehängt werden.
- EC-7: Eine Ausnahme läuft ab, während ihre Verlängerung wartet: die Lücke ist offen, bis die Verlängerung genehmigt ist.
- EC-8: Eine Ausnahme wird wieder geöffnet, während ihre Verlängerung wartet: der Antrag geht mit dem Auslöser als Notiz zurück.
- EC-9: Die Lücke ist behoben, bevor der erste Antrag genehmigt ist: Genehmigen ist gesperrt, der Antragsteller wird gebeten, ihn zurückzuziehen.
- EC-10: Eine Regel hat keine bewertete Implementierung: „Accept risk“ ist nicht möglich, ein Hinweis bittet um die Bewertung.
- EC-11: Ein Finding betrifft mehrere Regeln oder Scopes: jede Kombination ist wie heute eine eigene Lücke.
- EC-12: Eine Bedrohung kommt in einem Re-Interview wieder vor: die Ausnahme bleibt über Komponente und Kategorie zugeordnet; fehlt sie dort, gilt AK-34.
- EC-13: Ein System wird archiviert: seine Ausnahmen bleiben im Register, erzeugen aber keine Erinnerungen.
- EC-14: Neue ATT&CK-Daten kennen die Technik nicht mehr: die Ausnahme behält die Kopie und gilt als weggefallen (AK-45).
- EC-15: Der Speicher für Nachweise ist voll: der Upload wird mit der bekannten Meldung abgelehnt, der Antrag bleibt erhalten.
- EC-16: Laufzeit ab dem 31. eines Monats: das Enddatum ist der letzte Tag des Zielmonats, wenn es den Tag dort nicht gibt.
- EC-17: Es gibt keinen Risk Owner und keinen Standard: das Feld ist leer, und ein Link führt zu den Einstellungen; ohne Risk Owner lässt sich der Antrag nicht senden.
- EC-18: Laden oder Speichern schlägt fehl: die bekannte Fehlermeldung mit „Retry“ erscheint, Eingaben im Formular bleiben stehen.

## Technical Requirements
- Rechte, Vier-Augen-Prinzip, Fristen und die Regel „eine laufende Ausnahme je Lücke“ gelten auf dem Server, nicht nur in der Oberfläche.
- Ablauf hängt nicht davon ab, dass ein Hintergrundlauf pünktlich ist: der Status stimmt bei jedem Lesen.
- Nachweise nutzen Größenlimit, Inhaltsprüfung, Prüfsumme, sichere Anzeige und Speichergrenze der vorhandenen Interview-Nachweise.
- Freitext wird wie andere Markdown-Felder sicher angezeigt; CSV-Zellen dürfen in Tabellenprogrammen keine Formeln ausführen.
- SQLite und PostgreSQL; die Übernahme alter Daten läuft beim Update einmal und ohne Datenverlust.
- Texte der Oberfläche in en, de und nl.
- Benutzerhandbuch (eigener Abschnitt, „I want to …“-Zeile), Hilfe-Link „?“ und README-Funktionstabelle werden ergänzt.
- Bedienbar mit Tastatur und auf dem Smartphone.

## Open Questions
- Keine.

## Product Decisions
- Alle sechs Arten in der ersten Version: ein Auditor soll sofort die vollständige Liste sehen (bigboss, 2026-12-29).
- Risk Owner sind Kontakte, ein Admin genehmigt mit Nachweis: funktioniert ohne zusätzliche Konten (bigboss, 2026-12-29).
- Eigene Einstellungsseite für Risk Owner (bigboss, 2026-12-29).
- Der Antragsteller liefert den Nachweis, der Genehmigende prüft ihn: sonst hätte eine Person beide Schritte in der Hand (2026-12-29).
- „Not applicable“ braucht nur Begründung und zweite Person: es wird kein Risiko getragen (2026-12-29).
- Eine Verlängerung ist ein eigener Antrag neben der gültigen Version: sonst entstünde beim Verlängern eine Lücke im Nachweis (2026-12-29).
- Ausnahmen ändern keine Kennzahl: Akzeptieren darf das SOC nicht besser aussehen lassen (2026-12-29).
- Höchstens 12 Monate je Version, darüber ein Hinweis statt einer Sperre: lange Behebungen kommen vor, sollen aber auffallen (2026-12-29).
- Erinnerungen gehen an den Antragsteller: der Risk Owner hat kein Konto (2026-12-29).
- Kein Selbst-Genehmigen bei nur einem Admin: die Prüfung wird nicht übersprungen (2026-12-29).
- „Log Source nicht angebunden“ wird an der Prüfung (PROJ-6) festgemacht: ein eigenes Feld dafür gibt es in der App nicht (Annahme, 2026-12-29).
- Anforderungen gelten auch bei niedriger Abdeckung als Lücke, nicht nur ohne Use Case (Annahme, 2026-12-29).
- 90 Tage Übergang für alte Einträge: genug Zeit für den Nachweis, ohne dass am Updatetag alles wieder offen ist (Annahme, 2026-12-29).
- Zurückziehen eines Antrags fehlt im Entwurf und wurde ergänzt (Annahme, 2026-12-29).
