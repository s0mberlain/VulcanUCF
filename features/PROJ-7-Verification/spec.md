# PROJ-7: Verification-Oberfläche (Kampagnen-Landing, Testtabelle, Ergebnismatrix, Testdetail)

**Status:** In Progress
**Created:** 2026-12-01
**Design:** `features/PROJ-7-Verification/VerificationUI.figcraft` (Frames A, B, C, E)

## Zusammenfassung

Die Verification-Seiten bekommen das Layout aus dem Design: eine Landing-Seite mit laufenden Kampagnen und offenen Erkennungslücken (C), eine Kampagnenseite mit Kennzahlenleiste, Tabs, nach ATT&CK-Taktik gruppierter Testtabelle und Seitenpanel (A), eine Ergebnismatrix nach Taktik (B) und ein Testdetail mit Stepper und drei Spalten Run / Red / Blue (E). Die Optik folgt dem bestehenden Designsystem der App (Navigation, Theme, CSS-Klassen), nicht dem dunklen Mock. Aufbauend auf PROJ-3 und PROJ-4 (Kampagnen, Tests, Runden).

## Requirements

- PROJ-3, PROJ-4 (Kampagnen, Tests, Runden, Zusammenarbeit), PROJ-6 (Log Sources bleiben unter Verification).

## Entscheidungen

- Vollständig mit Backend: neue Rundenfelder Quellen, Ziele und Treffer je Regel.
- Die Kampagnenseite ersetzt die Kartenliste (`TestCard`) durch Kennzahlen, Tabs und Tabelle.
- Visuell gilt das Designsystem der App; das Design liefert Struktur und Informationsaufbau.
- `/verification` wird zur neuen Landing-Seite. Die Tabelle fälliger Regeln zieht auf `/verification/rules` um (eigener Navigationseintrag unter Verification).
- Ergebnis-Zuordnung der Kennzahlen: Detected = Blocked, Alerted only = Alerted, Missed = Not detected; Logged gilt als Lücke ohne Alarm („Logged“).
- „N/A“ im Design entspricht dem Red-Status „Nicht ausführbar“; es gibt kein fünftes Blue-Ergebnis.
- „Copy as follow-up“ gehört zum Umfang: neue Kampagne mit Kopien der Tests (ohne Ergebnisse, nur Runde 1) und Verweis `follow_up_of`.
- Der Treffer je Regel („hit“ / „no hit“) ist nur eine Information; das Ergebnis der Runde bleibt maßgeblich und wird nicht davon abhängig gemacht.
- Quellen und Ziele sind Freitext (Bezeichnung und Adresse), nicht mit Assets verknüpft.

## Begriffe

| Begriff | Bedeutung |
|---|---|
| Wer ist dran | Red (Runde offen, noch nicht ausgeführt), Blue (ausgeführt, Ergebnis fehlt), sonst niemand (abgeschlossen). Folgt dem Rundenstatus; Red-Konten sehen bei verdeckter Zusammenarbeit den Zustand „Blue“ weiterhin nur als „wartet“. |
| Fortschritt | Anzahl abgeschlossener Tests der Kampagne im Verhältnis zu allen Tests. |
| Quellen / Ziele | Je Runde Liste aus Bezeichnung und Adresse (Hosts, IPs), von Red eingetragen. |
| Treffer je Regel | Je Runde und verknüpfter Regel: Treffer, Kein Treffer oder nicht angegeben; von Blue eingetragen, für Red wie die Blue-Inhalte nach „Zusammenarbeit“ sichtbar. |

## User Stories

- Als Analyst möchte ich auf einen Blick sehen, welche Kampagnen laufen, wie weit sie sind, wer am Zug ist und welche Lücken offen sind.
- Als Analyst möchte ich in einer Kampagne die Tests nach Taktik gruppiert sehen und die Details eines Tests im Seitenpanel lesen.
- Als Analyst möchte ich eine Ergebnismatrix nach Taktik, um Schwerpunkte der Lücken zu erkennen.
- Als Red-Teamer möchte ich Quellen und Ziele einer Ausführung festhalten.
- Als Analyst möchte ich je Regel festhalten, ob sie getroffen hat.
- Als Analyst möchte ich eine Kampagne als Folgekampagne kopieren.

## Acceptance Criteria

### Backend (Schritt 1)
- [x] AK-1: Eine Runde hat Quellen und Ziele (je höchstens 50 Einträge, Bezeichnung höchstens 200, Adresse höchstens 255 Zeichen), die Red mit dem Red-Teil speichert.
- [x] AK-2: Eine Runde hat je verknüpfter Regel einen Treffer-Status (`hit`, `no_hit`), den Blue mit dem Blue-Teil speichert; unbekannte Regelcodes werden abgelehnt. Red-Konten sehen ihn nur, wenn auch die Blue-Inhalte sichtbar sind.
- [x] AK-3: Tests nennen ihre ATT&CK-Taktiken; Kampagnen nennen Fortschritt (abgeschlossene Tests), Zahl der Tests in Red’s und Blue’s Zug und den Zeitpunkt der letzten Änderung.
- [x] AK-4: `POST /api/campaigns/{id}/follow-up` legt eine geplante Kampagne mit Kopien der Tests (Definition und Regelverknüpfungen, eine leere Runde 1) an, setzt `follow_up_of` und ist im Audit-Log; nur Admin und Analyst.
- [x] AK-5: Migration 0027 für die neuen Spalten; bestehende Daten bleiben unverändert.

### Frontend (folgt in Schritt 2 bis 4)
- [x] AK-6: `/verification` zeigt laufende Kampagnen als Karten und die offenen Erkennungslücken.
- [x] AK-7: Die Tabelle fälliger Regeln ist unter `/verification/rules` erreichbar; Dashboard-Links zeigen dorthin.
- [x] AK-8: Die Kampagnenseite zeigt Kennzahlenleiste, Tabs (Tests, Result matrix, Team & collaboration, Activity), Filter, nach Taktik gruppierte Tabelle und Seitenpanel.
- [x] AK-9: Die Ergebnismatrix zeigt je Taktik die Techniken der Tests, gefärbt nach aktuellem Ergebnis, mit Kennzeichnung „ohne Regel“.
- [x] AK-10: Das Testdetail zeigt Stepper (Red, Blue, Ergebnis) und die Spalten Run, Red und Blue samt Quellen, Zielen, Treffer je Regel und Nachweisen.
- [x] AK-11: Rollen und Zusammenarbeit wirken wie bisher; ein Red-Konto sieht bei „Verdeckt“ weder Ergebnis noch Treffer noch die Kennzahlen Detected, Alerted only und Missed.
- [x] AK-12: Alle neuen Texte stehen auf Englisch, Deutsch und Niederländisch.

## Out of Scope

- Verknüpfung von Quellen und Zielen mit Assets.
- Anpassung der Bewertung (Verifikation, Scores, Lücken) an den Treffer je Regel.
- Neue Blue-Ergebnisse (etwa „N/A“).
- Echtzeit-Aktualisierung.

## API (Schritt 1)

- `PUT /api/tests/{id}/rounds/{n}/red` nimmt zusätzlich `sources`, `targets` an.
- `PUT /api/tests/{id}/rounds/{n}/blue` nimmt zusätzlich `rule_hits` an (Regelcode → `hit` | `no_hit`).
- Runden liefern `sources`, `targets`, `rule_hits`; Tests liefern `tactics`; Kampagnen liefern `progress`, `turns`, `updated_at`, `follow_up_of`.
- `POST /api/campaigns/{id}/follow-up`

## Ergänzungen in Schritt 3

- `GET /api/campaigns/{id}/activity`: die letzten 100 Verlaufseinträge aller Tests einer Kampagne (ohne die je Test doppelt geschriebenen Einträge „Zusammenarbeit“ und „Kampagnenstatus“); sichtbar nach denselben Regeln wie der Verlauf eines Tests.
- Speichert Red nur Quellen, Ziele oder Notizen einer noch nicht ausgeführten Runde, entsteht kein Verlaufseintrag „Ausführung“.
- Im Testdetail steht die jüngste Runde in drei Spalten; frühere Runden stehen eingeklappt darunter und bleiben bearbeitbar wie bisher.
