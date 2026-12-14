# PROJ-10: Detection Request für mehrere Bedrohungen (Issue #147)

**Status:** In Review
**Created:** 2026-12-14

## Requirements
- PROJ-1 (Detection Requests aktionierbar machen)
- PROJ-2 (Übersicht aller Detection Requests)

## User Stories
- Als Analyst möchte ich einen Detection Request mehreren Bedrohungen zuordnen, damit eine Erkennung, die mehrere Angriffswege abdeckt (z. B. Credential Stuffing auf Web-Frontend und API), als ein Request erfasst wird statt als Duplikate.
- Als Analyst möchte ich Bedrohungen verschiedener Komponenten in einem Request kombinieren, damit komponentenübergreifende Erkennungen abgebildet werden können.
- Als Analyst möchte ich in der Risikoabdeckung bei jeder betroffenen Bedrohung sehen, dass ein Request sie adressiert, damit keine Bedrohung ungedeckt wirkt.
- Als Detection Engineer möchte ich in der Übersicht und im Interview-Report alle Bedrohungen eines Requests sehen, damit ich die Erkennung passend zuschneiden kann.
- Als Analyst möchte ich, dass ein Request beim Entfernen einer seiner Bedrohungen erhalten bleibt, solange er noch andere hat, damit Arbeit nicht verloren geht.

## Out of Scope
- Bedrohungen eines Requests nach Abschluss des Interviews ändern. Das geschieht im nächsten Re-Interview (der Request wird mit Status übernommen, PROJ-1 AK-25).
- Status, Notiz oder Verknüpfung pro Bedrohung. Ein Request hat weiter genau einen Status.
- Requests ohne Bedrohung.
- Ein Kategoriefilter in der Übersicht (gibt es heute nicht, siehe Technical Requirements).
- Neue Screenshots im Benutzerhandbuch (eigener Schritt nach dem Merge).

## Acceptance Criteria

### Zuordnen
- [ ] AK-1: Angenommen ein Interview im Entwurf, wenn der Analyst einen Request anlegt oder bearbeitet, dann wählt er die Bedrohungen in einer Checkbox-Liste „Bedrohungen, die er abdeckt (mindestens eine)“ mit Einträgen „Komponente / Kategorie“, wie beim manuellen Hinzufügen eines Use Cases.
- [ ] AK-2: Angenommen die Checkbox-Liste, wenn Bedrohungen verschiedener Komponenten gewählt werden, dann wird der Request mit allen gewählten Bedrohungen gespeichert.
- [ ] AK-3: Angenommen der Request-Dialog, wenn keine Bedrohung gewählt ist, dann lässt sich der Request nicht speichern und es erscheint „Wähle mindestens eine Bedrohung des Interviews.“; der Server lehnt einen Request ohne Bedrohung ebenfalls ab.
- [ ] AK-4: Angenommen ein Request, wenn der Server eine Bedrohung erhält, die im Interview nicht zutrifft oder doppelt aufgeführt ist, dann wird das Speichern abgelehnt (unbekannt) bzw. die Dopplung zusammengefasst.
- [ ] AK-5: Angenommen eine Zeile der Risikoabdeckung, wenn der Analyst dort „+ Detection request“ wählt, dann öffnet sich der Dialog mit dieser Bedrohung vorausgewählt; weitere können ergänzt werden.
- [ ] AK-6: Angenommen ein angenommener Use Case, den nichts erkennt, wenn der Analyst daraus einen Request startet, dann sind alle Bedrohungen vorausgewählt, für die der Use Case vorgeschlagen wurde (bisher nur die erste).
- [ ] AK-7: Angenommen der Abschnitt „Detection requests“ im Entwurf, wenn der Analyst einen neuen Request anlegen will, dann gibt es dafür eine Schaltfläche „+ Detection request“, die denselben Dialog öffnet; das bisherige Inline-Formular mit einer einzelnen Bedrohungsauswahl entfällt.

### Anzeige
- [ ] AK-8: Angenommen ein Request mit mehreren Bedrohungen, wenn er im Interview, in der Übersicht (PROJ-2) oder auf der Systemseite angezeigt wird, dann werden alle Bedrohungen als „Komponente / Kategorie“ aufgeführt, ohne Einklappen.
- [ ] AK-9: Angenommen der Interview-Report (PDF), wenn ein Request mehrere Bedrohungen hat, dann listet er alle Bedrohungen des Requests.
- [ ] AK-10: Angenommen die Risikoabdeckung, wenn ein Request mehrere Bedrohungen hat, dann erscheint er bei jeder dieser Bedrohungen.
- [ ] AK-11: Angenommen Summen und Zähler (Lückenzahl, Anzahl Requests), wenn ein Request mehrere Bedrohungen hat, dann zählt er genau einmal.

### Risikowert
- [ ] AK-12: Angenommen ein Request mit mehreren Bedrohungen, wenn sein Risikowert in der Übersicht angezeigt oder danach sortiert wird, dann gilt der höchste Risikowert seiner Bedrohungen; sind alle unbewertet, zeigt die Spalte „–“ (PROJ-2 AK-9).

### Entfernen von Bedrohungen
- [ ] AK-13: Angenommen ein Request mit mehreren Bedrohungen im Entwurf, wenn eine seiner Bedrohungen oder ihre Komponente entfernt wird oder nicht mehr zutrifft, dann wird nur diese Bedrohung vom Request gelöst; der Request bleibt mit den übrigen erhalten.
- [ ] AK-14: Angenommen ein Request mit Status „Offen“, wenn seine letzte Bedrohung entfällt, dann wird er nach der bekannten Rückfrage mitgelöscht (PROJ-1 AK-21).
- [ ] AK-15: Angenommen ein Request mit einem anderen Status als „Offen“, wenn seine letzte Bedrohung entfallen soll, dann wird das blockiert und der Request namentlich genannt (PROJ-1 AK-22); entfällt nur eine von mehreren Bedrohungen, wird nicht blockiert.
- [ ] AK-16: Angenommen die Rückfrage beim Entfernen einer Bedrohung, wenn Requests betroffen sind, dann nennt sie getrennt, wie viele Requests nur gelöst und wie viele gelöscht werden.

### Bestehende Daten
- [ ] AK-17: Angenommen Requests, die vor diesem Feature angelegt wurden (Entwürfe, abgeschlossene Interviews, Re-Interviews), wenn sie gelesen werden, dann haben sie genau ihre bisherige Bedrohung als einzige; abgeschlossene Interviews, Report und Systemseite bleiben unverändert lesbar.
- [ ] AK-18: Angenommen ein abgeschlossenes Interview, wenn der Analyst Requests ansieht, dann sind ihre Bedrohungen nicht bearbeitbar (PROJ-1 AK-6).

## Edge Cases
- EC-1: Ein Request mit zwei Bedrohungen derselben Komponente (z. B. Spoofing und Tampering des Web-Frontends): erlaubt.
- EC-2: Eine Komponente wird umbenannt: der Request bleibt zugeordnet (Bezug über den Komponentenschlüssel), angezeigt wird der neue Name.
- EC-3: Eine benutzerdefinierte ATT&CK-Bedrohung (#60) wird gewählt: wie jede andere Bedrohung, angezeigt mit ihrem Titel.
- EC-4: Alle Bedrohungen eines Requests werden in einem Schritt entfernt (Komponente gelöscht): gilt als Entfallen der letzten Bedrohung (AK-14, AK-15).
- EC-5: Ein Re-Interview übernimmt einen Request, von dessen Bedrohungen eine im neuen Entwurf nicht mehr zutrifft: AK-13 bis AK-15 gelten.

## Technical Requirements
- Datenform: `threats: [{component, category}, …]` (mindestens ein Eintrag) statt `threat: {component, category}` im Entwurf; im eingefrorenen Ergebnis entsprechend eine Liste mit Komponentenschlüssel, Komponentenname und Kategorie.
- Keine Datenbankmigration: alte Einträge (`threat` im Entwurf, `component`/`category` im Ergebnis) werden beim Lesen in eine Liste mit einem Eintrag umgewandelt (wie `upgrade_requests`); gespeicherte Ergebnisse abgeschlossener Interviews werden nicht umgeschrieben.
- Die API (auch direkt nutzbar, README „API“) nimmt beim Speichern eines Entwurfs weiter `threat` an und wandelt es in `threats` mit einem Eintrag um; Antworten enthalten nur noch `threats`.
- Bestehende Request-Schlüssel bleiben unverändert, damit Status, Notiz und Verknüpfung (PROJ-1) erhalten bleiben.
- Ein künftiger Kategoriefilter muss einen Request zeigen, sobald eine seiner Bedrohungen passt.
- Die Checkbox-Liste ist eine gemeinsame Komponente für Requests und manuell hinzugefügte Use Cases.
- Texte der Oberfläche in en, de und nl.

## Open Questions
- Keine.

## Product Decisions
- Liste statt Haupt- und Zusatzbedrohung: eine Datenform überall, keine Sonderfälle (2026-12-14).
- Bedrohungen verschiedener Komponenten erlaubt: der typische Fall ist eine Erkennung über mehrere Angriffswege (2026-12-14).
- Mindestens eine Bedrohung: sonst fiele der Request aus Risikoabdeckung und Risikowert (2026-12-14).
- Entfällt eine von mehreren Bedrohungen, wird sie nur gelöst; der Löschschutz für Requests mit Status ≠ „Offen“ greift erst bei der letzten Bedrohung (2026-12-14).
- Risikowert eines Requests ist der höchste seiner Bedrohungen: so dringend wie die schwerste Bedrohung (2026-12-14).
- In der Risikoabdeckung bei jeder Bedrohung sichtbar, in Summen einmal gezählt (2026-12-14).
- Ein Status pro Request, nicht pro Bedrohung (2026-12-14).
- Checkbox-Liste wie beim Hinzufügen von Use Cases; das Inline-Formular wird durch eine Schaltfläche mit Dialog ersetzt (2026-12-14).
- Aus einem Use Case ohne Erkennung werden alle seine Bedrohungen vorausgewählt (2026-12-14).
- Nach Abschluss keine Änderung der Bedrohungen; das eingefrorene, vom Owner bestätigte Ergebnis bleibt unangetastet (2026-12-14).
- Alle Bedrohungen werden aufgeführt, ohne Einklappen: meist 1–3, und im PDF darf nichts verborgen sein (2026-12-14).
