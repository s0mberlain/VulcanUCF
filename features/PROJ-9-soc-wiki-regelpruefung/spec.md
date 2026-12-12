# PROJ-9: SDC – SOC-Wissensbasis & Regelprüfung

**Status:** Entfernt (Issue #127, 2026-12-12). Der Code ist in der Git-Historie vor diesem Commit erhalten.
**Created:** 2026-12-10
**Geändert:** 2026-12-10 – umbenannt in SDC; die Prüfung zeigt nur noch die Umstellung auf eine Custom Detection, die Entscheidung „Analytics-Regel oder Custom Detection“ ist entfernt; Texte gekürzt.

## Zusammenfassung

Menüpunkt *Wissen › SDC* (`/soc-wiki`, Seitentitel „SDC“), die SOC-Wissensbasis. Detection Engineers fügen KQL, exportierte Sentinel-Analytics-Regeln oder ARM-Templates ein und sehen, was die Regel braucht, um eine Custom Detection in Defender XDR zu werden: Status, Ausführung (Continuous oder Zeitplan), Änderungen, Response Actions, die neu zu bauende Automatisierung und Schritte vor Go-live. Dazu drei kurze Tabs: Migration, Automatisierung, KQL.

KQL-Abfragen, Quellen und der Parser (`core.js`) kommen aus dem eigenständigen „Unified SOC Wiki“ (Ordner `site-src/` außerhalb dieses Repos, Export mit `site-src/export_vulcan.py`). Die Umstellungslogik und ihre Texte liegen hier in `frontend/src/lib/socWiki/convert.ts`.

## Requirements

- Keine. Unabhängig von den bestehenden Features; das Backend bleibt unverändert.

## Entscheidungen

- Keine Empfehlung mehr zwischen Analytics-Regel und Custom Detection: jede Regel wird als Umstellung auf eine Custom Detection geprüft. Was Custom Detections noch nicht können (`workspace()`, Alerts ohne Incident), erscheint als „Blocked“.
- Alles läuft im Browser. Eingefügte Abfragen werden nicht an den Server geschickt und nicht gespeichert; nur die angehakten Optionen merkt sich der Browser (`localStorage`).
- Menü, Seitentitel, Tabs und der Button am Regel-Konfigurationspanel sind dreisprachig. Inhalt und Prüfergebnisse sind Englisch, wie die Microsoft-Dokumentation und KQL; in DE und NL weist ein Satz darauf hin.
- Fakten nur aus dem Brief des Wikis (Microsoft Learn, Tech Community), mit Quellennummern, Status „as of 3 Dec 2026“ und Kennzeichnungen (Preview, Planned, Docs disagree, Community). KQL wird byte-genau übernommen.
- `core.js` nicht von Hand ändern (im Wiki ändern und neu exportieren); `convert.ts` wird hier gepflegt.
- Sichtbar für alle Rollen außer Red Team (Standard des Menüs).
- Die Seite wird erst beim Öffnen geladen; die Regelseite lädt für den Button nur `handoff.ts`.

## User Stories

- Als Detection Engineer möchte ich eine KQL-Abfrage oder exportierte Analytics-Regel einfügen und sehen, was ich ändern muss, damit sie eine Custom Detection wird.
- Als SOC-Lead möchte ich ein ARM-Template mit vielen Regeln einfügen und sehen, wie viele bereit sind, Änderungen brauchen oder blockiert sind.
- Als Analyst möchte ich nachschlagen, wie ich Automatisierung für eine Custom Detection baue.
- Als Detection Engineer möchte ich aus der JSON-Konfiguration einer Regel direkt in die Prüfung springen.

## Acceptance Criteria

- [x] AK-1: Menügruppe „Knowledge“ mit dem Eintrag „SDC“ (Route `/soc-wiki`, Tabs über `?tab=checker|migrate|automation|kql`).
- [x] AK-2: Die Prüfung liest reines KQL, eine Regel als JSON und ARM-Templates mit mehreren Regeln; Fusion und Microsoft-Security-Regeln gelten als „Nothing to convert“; kaputtes JSON ergibt eine Fehlermeldung.
- [x] AK-3: Pro Regel: Status (Ready to convert, Needs changes, Blocked), Ausführung, Datenquellen, zurückgegebene Spalten, Änderungen, Response Actions, Automatisierung, Schritte vor Go-live, Markdown-Bericht. Bei mehreren Regeln eine Zusammenfassung und „Copy all reports“.
- [x] AK-4: „Explain“-Links öffnen den passenden Tab und Abschnitt; Quellennummern öffnen die Microsoft-Seite in einem neuen Tab.
- [x] AK-5: Am Konfigurationspanel einer Regel erscheint „Check in SDC“, wenn das JSON eine nicht leere `query` enthält; der Text wird per `sessionStorage` übergeben und sofort geprüft.
- [x] AK-6: `npm run socwiki:check` prüft die Umstellung der Beispiele, das ARM-Beispiel, Fusion, kaputtes JSON, dass jeder Link der Prüfung ein Ziel hat, und die Daten (Abfragen, Quellen); CI führt es aus.
- [x] AK-7: Alle Rahmen-Texte stehen auf Englisch, Deutsch und Niederländisch (`npm run i18n:check`).

## Out of Scope

- Speichern von Prüfergebnissen an der Regel oder im Audit-Log.
- Abfragen gegen echte Daten ausführen (Advanced Hunting, Sentinel API).
- Übersetzung des Inhalts.
