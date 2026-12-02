# PROJ-8: Test abschließen

**Status:** In Review
**Created:** 2026-12-02

## Zusammenfassung

Sind Red und Blue mit einem Test fertig, schließt ein Admin oder Analyst ihn ab. Ein abgeschlossener Test ist gesperrt, bis er wieder geöffnet wird. Der Fortschritt einer Kampagne zählt abgeschlossene Tests; fertige, noch nicht abgeschlossene Tests erscheinen als „Bereit zum Abschließen“. Aufbauend auf PROJ-4 (Runden) und PROJ-7 (Testdetail, Kampagnenseite).

## Requirements

- PROJ-3, PROJ-4, PROJ-7.

## Entscheidungen

- Abschließen und Wiederöffnen dürfen Admin und Analyst. Das Red Team sieht den Zustand, löst ihn aber nicht aus.
- „Fertig“ heißt: Die jüngste Runde ist abgeschlossen (Ergebnis erfasst oder vom Red Team als nicht ausführbar markiert).
- Ein abgeschlossener Test ist vollständig gesperrt: keine neue Runde, keine Red- oder Blue-Einträge, keine Änderung der Definition, keine Dateien, keine Kommentare, kein Löschen. Wiederöffnen hebt die Sperre auf.
- Tests einer abgeschlossenen Kampagne gelten als abgeschlossen. Das Abschließen der Kampagne selbst bleibt unverändert.
- Abschließen und Wiederöffnen stehen im Verlauf als Systemeintrag (auch für das Red Team bei verdeckter Zusammenarbeit sichtbar) und im Audit-Log.

## User Stories

- Als Analyst möchte ich einen fertigen Test abschließen, damit er nicht versehentlich weiter bearbeitet wird.
- Als Analyst möchte ich einen abgeschlossenen Test wieder öffnen, wenn doch eine weitere Runde nötig ist.
- Als Analyst möchte ich in der Kampagne sehen, welche Tests bereit zum Abschließen sind.

## Acceptance Criteria

### Backend
- [x] AK-1: `POST /api/tests/{id}/close` schließt einen Test ab, wenn die jüngste Runde fertig ist; sonst 409. Red Team und Auditor erhalten 403. Ein zweites Abschließen ergibt 409.
- [x] AK-2: Ein abgeschlossener Test lehnt neue Runden, Red- und Blue-Einträge, Kommentare, Definitionsänderungen und Dateien mit 409 „This test is closed. Reopen it to change it.“ ab; alle `can_*` im Testdetail sind falsch.
- [x] AK-3: `POST /api/tests/{id}/reopen` öffnet einen abgeschlossenen Test wieder (nur Admin und Analyst, nur bei laufender Kampagne); danach ist er bearbeitbar wie zuvor.
- [x] AK-4: Abschließen und Wiederöffnen erzeugen die Verlaufseinträge `test_closed` und `test_reopened` (Seite `system`) und die Audit-Einträge `close` und `reopen`.
- [x] AK-5: Tests liefern `closed`, `closed_by`, `closed_at`; Tests einer abgeschlossenen Kampagne gelten als `closed` ohne `closed_by`. Das Testdetail liefert `can_close` und `can_reopen`.
- [x] AK-6: Der Kampagnen-Fortschritt (`progress`) zählt abgeschlossene Tests; `turns.ready` zählt fertige, nicht abgeschlossene Tests. `turns.red` und `turns.blue` zählen nur offene Tests.
- [x] AK-7: Migration 0028 ergänzt `closed_at` und `closed_by`; bestehende Tests bleiben offen.

### Frontend
- [x] AK-8: Das Testdetail zeigt „Test abschließen“ (mit Bestätigung), „Test wieder öffnen“, den Hinweis „Abgeschlossen“ am Titel, wer wann abgeschlossen hat und im Stepper „Ergebnis · Test abgeschlossen“.
- [x] AK-9: Die Kampagnenseite zählt im Fortschritt abgeschlossene Tests mit dem Zusatz „+ n bereit zum Abschließen“, bietet den Filter „Bereit zum Abschließen“ und markiert Tests in der Tabelle als „Abgeschlossen“ oder „Bereit zum Abschließen“. Die Landing-Seite zeigt den Anteil abgeschlossener Tests.
- [x] AK-10: Alle neuen Texte stehen auf Englisch, Deutsch und Niederländisch.

## Out of Scope

- Automatisches Abschließen (etwa nach einem erfolgreichen Ergebnis).
- Abschließen mehrerer Tests auf einmal.
- Abschließen eines Tests durch das Red Team.

## API

- `POST /api/tests/{id}/close` → Testdetail
- `POST /api/tests/{id}/reopen` → Testdetail
- Tests: `closed`, `closed_by`, `closed_at`; Testdetail: `can_close`, `can_reopen`; Kampagnen: `turns.ready`.

## Auswirkung auf PROJ-7

AK-3 von PROJ-7 („Fortschritt = abgeschlossene Tests“) zählte bisher Tests mit fertiger jüngster Runde. Seit PROJ-8 zählt er abgeschlossene Tests; der Test `test_ak3_tactics_progress_and_turns` ist angepasst.
