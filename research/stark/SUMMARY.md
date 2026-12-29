# Forschungs-Zusammenfassung — ZK-STARK-Freigaben für geschützte Ausgaben in Mimblewimble (Epic Cash)

Stand: 28.12.2026 · Update 29.12.2026 (Credential-Split-Schicht, §7) · reiner Forschungs-Prototyp

## 1. Das Problem

Epic Cash verbirgt Beträge und Empfänger-Details (Mimblewimble). Damit niemand fremde Ausgaben tätigen kann, muss jeder Node prüfen können: „Wer diese geschützte Ausgabe ausgeben will, besitzt den geheimen Wallet-Schlüssel dazu."

Dieser Nachweis ruht heute auf einer Annahme: Den privaten Schlüssel aus dem öffentlichen Anteil zurückzurechnen (diskretes Logarithmus-Problem auf elliptischen Kurven, „EC DLP") sei praktisch unlösbar. Kippt diese Annahme — etwa durch einen leistungsfähigen Quantencomputer — fällt die gesamte Sicherheit: Ein Angreifer könnte Schlüssel rekonstruieren und geschützte Ausgaben fälschen.

## 2. Die Idee

Den Nachweis nicht mehr auf die Kurven-Annahme stützen, sondern auf **Zero-Knowledge-STARKs**: mathematische Beweise, die ausschließlich Hash-Funktionen verwenden und damit **post-quantensicher** sind.

Jede geschützte Ausgabe erhält bei jeder Transaktion einen korten, **nicht-interaktiven** Beweis (ein einziges Paket, das jeder sofort prüfen kann):

> „Der Ausgebende kennt den geheimen Ableitungsschlüssel zum öffentlichen 17-Byte-Index — ohne ihn preiszugeben."

Erzeugt wird mit **RISC Zero 3.2.0**: einem STARK-Prover, der beliebigen Rust-Code (als RISC-V-„Guest"-Programm) beweist. Der geheime Schlüssel verlässt die Wallet nie.

## 3. Die Mimblewimble-Spezialität: Cut-Through

Bei Mimblewimble können Zwischen-Ausgänge spurlos verschwinden („Cut-Through"): Zahlt Alice an Bob und Bob weiter an Charlie, verschmelzen Bobs Zwischenausgänge und müssen in der Blockchain nicht mehr einzeln auftauchen.

**Gefahr:** Ein Zwischenschritt könnte so unauffällig verschwinden, ohne dass je geprüft wurde, ob er autorisiert war.

**Lösung — rekursive STARK-Ebenen:**

| Ebene | Beweist |
|---|---|
| Leaf (`authorized_input`) | Ein einzelner geschützter Eingang ist autorisiert |
| Tx (`authorized_tx`) | Eine komplette Transaktion über alle Eingänge |
| Root (`cutthrough`) | Der gesamte Cut-Through-Ablauf (Alice → Bob → Charlie) |

Alle Ebenen werden zu **einem einzigen Block-Root-Beweis (~223 kB)** verdichtet, den jeder Node pro Block in ~100 ms prüfen kann. Weil der Validator nur finalisierte Transaktions-Effekte plus Receipt prüft — ohne Mempool-Historie — funktioniert der Beweis auch beim direkten Block-Import für frische Nodes.
## 4. Privacy-Eigenschaften

- **Private Eingaben:** `root`, Chain-Code, 17-Byte-Index `i`, Betrag `v` und Switch-Typ. Der abgeleitete Blindierungsfaktor `r` steht ebenfalls nicht im Journal. Die Testvektoren sind öffentlich.
- **Sichtbarkeit:** Credential- und Leaf-Journale verknüpfen `C` mit dem öffentlichen Autorisierungsanker `P`. Das Root-Journal enthält nur Digests für Aggregat und Ankermenge. Der Validator erhält beide Transaktionseffekte separat und kann Zwischenoutputs ihren Ausgaben zuordnen.
- Verknüpfung über die Ableitung: `P = SHA512(domain ‖ root ‖ chain ‖ i)`; die BIP32-artige HMAC-SHA512-Ableitung vom geheimen `root` über den Pfad muss den committeten Schlüssel reproduzieren — bewiesen, ohne `root` oder den abgeleiteten Schlüssel preiszugeben.

## 5. Was gebaut wurde (Tasks 1–5, alle abgeschlossen)

1. **Testvektoren** — eingefrorene Referenz-Fixtures (Alice → Bob → Charlie).
2. **Logik-Schicht** `epic_stark_logic` (no_std) — Parsing, Aggregation, Cut-Through-Journal.
3. **Leaf-Guest** — RISC-Zero-Guest-Programm für die Eingangsfreigabe.
4. **Host + echte Beweise** — Beweiserzeugung und -verifikation auf allen Ebenen; echte Artefakte erzeugt und geprüft.
5. **Validator** `validate_candidate(...)` — prüft finale Effekte gegen Receipt, Journal und Freigabe-Liste korrekter Image-IDs; inklusive Direct-Import-Tests ohne Mempool-Zustand.

## 6. Gemessene Zahlen

| Größe | Wert |
|---|---|
| Block-Root-Receipt | 223.610 Bytes (~223 kB) |
| Beweiserstellung (Root-Ebene) | 44,2 s · Prover-Peak ~5,0 GiB RAM |
| Verifikation | ~95–100 ms · Verifier-Peak nur ~11,9 MiB RAM |
| Ignored-Testsuite (echte Beweise) | **15/15 grün** (566,9 s + 40,6 s) |

## 7. Credential-Split-Schicht (korrigierte Option B, 29.12.2026)

Die fused v1-Kette trägt den vollständigen Ableitungs-Witness durch jeden
Spend-Leaf-Beweis (~118 s pro Leaf, überwiegend EC-Ableitung). Die Split-
Schicht verlagert die Ableitung offline: pro geschütztem Output gibt es genau
einen Credential-Beweis, der Spend-Pfad präsentiert nur den
Autorisierungs-Secret:

- `auth_secret = HMAC-SHA512(key = root_secret, msg = AUTH_DOMAIN ‖ C ‖ P)`
  mit `AUTH_DOMAIN = b"MWID:EPIC:AUTHSECRET:v1\0"`, dazu
  `h_auth = SHA512(auth_secret)` im Credential-Journal (224 Byte).
- Der Leaf-Guest beweist nur noch `SHA512(presented) == h_auth` — keine EC-
  Skalarmultiplikation, keine BIP32-Ableitung, keine Abhängigkeit vom
  Blindierungsfaktor. **Soundness hängt nicht an der EC-DLP-Annahme.**
- `sk`, `r`, `v`, `switch_type` bleiben privat; public bleibt der 17-Byte-
  Index `i` und `P = SHA512(domain ‖ root ‖ chain ‖ i)`.
- Die fused v1-Kette bleibt source-level protokolldidentisch als A/B-Baseline
  laufen (nach Codegen-Drift am 29.12.2026 neu bewiesen; Journal- und
  Image-Äquivalenz durch die Testsuites abgesichert).

### Gemessen (Apple M4 Pro, Details: `credential-split-benchmark.md`)

| Größe | Split | Fused | Faktor |
|---|---:|---:|---:|
| Spend-Leaf-Beweis (B2) | 22,4 s | 117,8 s | **5,25×** |
| End-to-End Leaf+Tx+Root (B5) | 129,8 s | 320,8 s | **2,47×** |
| Tx-Beweis (B3) / Root-Beweis (B4) | 22,4 s / 40,2 s | unverändert | 1,00× |
| Credential offline (B1) | 128,8 s / 137,4 s | — | — |
| Receipt-Größe | +64 B (223.674 B) | 223.610 B | — |
| Prover-Peak-RSS (Credential) | ~9,9 GiB | — | größter Einzelverbraucher |

Amdahl-Dilution: das unveränderte Tx+Root-Stück (~85 s) drückt den
End-to-End-Faktor (2,47×) unter den Leaf-Faktor (5,25×). Alle ignored-
Suites grün: 5/5 Cut-Through-Artefakte, 6/6 Direct-Import (fused),
7/7 Direct-Import (Split).

### Sicherheitsmerkmale

- Der Tx-v2-Journal (188 Byte) committet `leaf_image` **und** `cred_image`;
  `authorize_tx_v2` prüft zusätzlich pro Claim das `cred_image` gegen den
  Credential-Guest — ein „Rogue"-Guest, der ein wohlgeformtes Credential-
  Journal fälscht, wird abgelehnt.
- Coverage-/Anchor-Semantik identisch zur fused-Kette: Cut-Through-
  Zwischen-Ausgänge werden wie jeder andere Eingang autorisiert; Direct-Block-
  Import ohne Mempool-Historie funktioniert unverändert.
- Reproduktion: `sh reprove_split.sh` (komplette Kette von cleanem Stand);
  Detail-Doku in `README.md`, Abschnitt „Credential split tier".

## 8. Ehrliche Grenzen (dokumentiert)

- **Soundness-Lücke v1 → geschlossen (v2):** Der erste Root-Beweis band nicht an die Anchor-Menge, gegen die er erzeugt wurde — der Validator akzeptierte einen Beweis, der gegen Anchor-Datensätze erzeugt worden war, die der Node nicht authentifiziert hatte (die gesamte Freigabe-Kette war von einem fremden, „erweiterten" Zustand entkoppelbar). Der v2-Root-Journal (192 Byte) hängt einen `anchor_set_digest` an: SHA-256 über die sortierten, duplikatfreien 98-Byte-`(features ‖ C ‖ P)`-Datensätze der authentifizierten Anchor-Menge. Der Validator rekonstruiert diesen Digest aus seinem eigenen authentifizierten Zustand und vergleicht Byte-für-Byte — ein Beweis unter jeder anderen Anchor-Menge wird abgelehnt (`Journal`), auch wenn jedes P-blinde Feld weiterhin passt. Ein Regressionstest demonstriert die v1-Akzeptanz und die v2-Ablehnung.
- **Keine übertriebene Reichweite:** keine Aussage über Inflationserkennung, keine eigenen Axiome, keine Produktionsreife.
- **Offene Forschungspunkte:** Legacy-Output-Migration, Konsens-Integration, Multi-Input-Freigaben, Privacy-Messung bei Cut-Through, Coinbase/HeightLocked-Support, Anchor-Verfügbarkeit beim Direct Import.

## 9. Einordnung

Isolierter Research-Worktree. **Keine** Änderung an Epic-/Mimblewimble-Code, Konsens oder Output-Serialisierung.

Details: `research/stark/README.md`
