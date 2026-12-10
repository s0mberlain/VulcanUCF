# PROJ-9: SOC-Wiki & Regelprüfung

**Status:** In Review
**Created:** 2026-12-10

## Zusammenfassung

Neuer Menüpunkt *Wissen › SOC-Wiki & Prüfung* (`/soc-wiki`, Seitentitel „SOC-Wiki & Regelprüfung“). Detection Engineers prüfen dort KQL, exportierte Sentinel-Analytics-Regeln oder ARM-Templates: Soll die Regel eine Custom Detection in Defender XDR werden oder eine Analytics-Regel bleiben, was fehlt ihr noch, welche Response Actions erlauben ihre Spalten und welche Automatisierung passt. Dazu ein kompaktes Wiki in vier weiteren Tabs: Custom vs. Analytics, Wann automatisieren, Zeitplan & NRT, KQL-Tipps. Inhalt und Prüflogik stammen aus dem eigenständigen „Unified SOC Wiki“ (Ordner `site-src/` außerhalb dieses Repos) und werden mit `site-src/export_vulcan.py` nach `frontend/src/lib/socWiki/` exportiert.

## Requirements

- Keine. Unabhängig von den bestehenden Features; das Backend bleibt unverändert.

## Entscheidungen

- Alles läuft im Browser. Eingefügte Abfragen und Regeln werden nicht an den Server geschickt und nicht gespeichert; nur die angehakten Optionen merkt sich der Browser (`localStorage`).
- Menü, Seitentitel, Tabs und der Button am Regel-Konfigurationspanel sind dreisprachig. Wiki-Inhalt und Prüfergebnisse sind Englisch, wie die Microsoft-Dokumentation und KQL, auf denen sie beruhen; in DE und NL weist ein Satz darauf hin.
- Fakten nur aus dem Brief des Wikis (Microsoft Learn, Tech Community), mit Quellennummern, Status „as of 3 Dec 2026“ und Kennzeichnungen (Preview, Docs disagree, Community, Assessment). KQL wird byte-genau übernommen.
- Die Prüflogik (`core.js`) ist der unveränderte CORE-Block des Wikis (getestet im Wiki und mit `npm run socwiki:check`), Typen in `core.d.ts`. Nicht von Hand ändern, sondern im Wiki ändern und neu exportieren.
- Sichtbar für alle Rollen außer Red Team (Standard des Menüs).
- Die Seite wird erst beim Öffnen geladen; die Regelseite lädt für den Button nur `handoff.ts` (ohne Wiki-Daten).

## User Stories

- Als Detection Engineer möchte ich eine KQL-Abfrage oder eine exportierte Analytics-Regel einfügen und sehen, ob sie eine Custom Detection werden kann und was dafür fehlt.
- Als SOC-Lead möchte ich ein ARM-Template mit vielen Regeln einfügen und sehen, wie viele konvertierbar sind, umgeschrieben werden müssen oder Analytics-Regeln bleiben.
- Als Analyst möchte ich nachschlagen, wann ich eine Automation Rule, ein Playbook oder native Response Actions brauche.
- Als Detection Engineer möchte ich aus der JSON-Konfiguration einer Regel direkt in die Regelprüfung springen.

## Acceptance Criteria

- [x] AK-1: Menügruppe „Knowledge“ mit dem Eintrag „SOC wiki & checker“ (Seitentitel „SOC wiki & rule checker“) (Route `/soc-wiki`, Tabs über `?tab=checker|engines|automation|scheduling|kql`).
- [x] AK-2: Die Regelprüfung liest reines KQL, eine Regel als JSON und ARM-Templates mit mehreren Regeln; Fusion und Microsoft-Security-Regeln gelten als „Nothing to convert“; kaputtes JSON ergibt eine Fehlermeldung.
- [x] AK-3: Pro Regel: Empfehlung (Engine, Modus, Begründung, Alternative), Datenquellen, zurückgegebene Spalten, Continuous ja/nein, Checkliste für die Custom Detection, Tabelle der Response Actions, Automatisierungsplan, Liste für die Analytics-Regel, Schritte vor Go-live, Markdown-Bericht zum Kopieren. Bei mehreren Regeln eine Zusammenfassung und „Copy all reports“.
- [x] AK-4: „Explain“-Links und Rezeptnummern öffnen den passenden Tab und Abschnitt; Quellennummern öffnen die Microsoft-Seite in einem neuen Tab.
- [x] AK-5: Am Konfigurationspanel einer Regel erscheint „Check in rule checker“, wenn das JSON eine nicht leere `query` enthält; der Text wird per `sessionStorage` übergeben und sofort geprüft (bei der Vorlage `detection.query` wird die Abfrage herausgelöst).
- [x] AK-6: `npm run socwiki:check` prüft Empfehlungen für die Beispiele, das ARM-Beispiel, Fusion, kaputtes JSON und die Datenintegrität (Entscheidungsbaum, Quellen, Rezepte); CI führt es aus.
- [x] AK-7: Alle neuen Rahmen-Texte stehen auf Englisch, Deutsch und Niederländisch (`npm run i18n:check`).

## Out of Scope

- Speichern von Prüfergebnissen an der Regel oder im Audit-Log.
- Abfragen gegen echte Daten ausführen (Advanced Hunting, Sentinel API).
- Übersetzung des Wiki-Inhalts.
