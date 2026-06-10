# A07:2025 Authentication Failures — ISPRAVLJENA verzija

Ista aplikacija kao `a07-auth-vulnerable`, s ispravnom autentikacijom prema OWASP/NIST smjernicama.

## Pokretanje

```bash
mvn spring-boot:run
```
- Aplikacija: <http://localhost:8080> (port dijele oba projekta — pokreći jedan po jedan)
- Demo nalozi: `admin / Korbatlic-9xQ!`, `korisnik / Ljubicasta-trava-42`
- Prijava je **dvostepena**: lozinka → MFA (TOTP) kod.

### MFA kod za demo
Demo TOTP tajna (Base32) je `JBSWY3DPEHPK3PXP`. Dvije opcije:
1. Dodaj je u Google Authenticator / Authy i prepiši kod.
2. Radi lakšeg demoa, MFA ekran prikazuje **trenutni kod** (samo u ovoj nastavnoj verziji —
   u stvarnom sustavu kod generira uređaj korisnika, server ga nikad ne prikazuje).

## Pregled ispravaka

| # | Propust | Ispravak | Datoteka |
|---|---------|----------|----------|
| 1 | Bez throttlinga | Zaključavanje nakon 5 neuspjeha (15 min) | `service/LoginAttemptService.java` |
| 2 | Slabe/zadane lozinke | Jake lozinke + provjera protiv liste loših/procurenih | `service/UserService.java` |
| 3 | Hardkodiran backdoor | Uklonjen; korisnici samo iz UserService (BCrypt) | `service/UserService.java` |
| 4 | Enumeracija računa | Jedinstvena poruka „Neispravno korisničko ime ili lozinka" | `web/AuthController.java` |
| 5 | Session fixation | Migracija ID-a sesije nakon prijave (`changeSessionId`) | `web/AuthController.java` |
| 6 | Loša odjava/istek | Invalidacija sesije + brisanje kolačića + timeout 15 min | `config/SecurityConfig.java` + properties |
| 7 | Bez MFA | TOTP (RFC 6238) kao drugi faktor | `service/TotpService.java` |

## Provjera da napadi više ne rade

```text
brute force        → nakon 5 pokušaja "Previše pokušaja..." (privremeno zaključano)
zadana admin/admin → ne postoji; lozinke su jake i BCrypt
backdoor support   → uklonjen
enumeracija        → ista poruka za nepostojećeg korisnika i krivu lozinku
session fixation   → Session ID se promijeni nakon prijave (vidljivo na početnoj)
odjava             → sesija invalidirana, kolačić obrisan
samo lozinka       → nedovoljno; traži se i MFA kod
```

## Usklađenost s NIST 800-63b (suvremene smjernice)

- **Bez prisilne rotacije** lozinki (osim na sumnju o probijanju) — rotacija potiče slabe lozinke.
- **Provjera protiv liste procurenih** lozinki umjesto pravila kompleksnosti.
- **MFA** umjesto oslanjanja na lozinku kao jedini faktor.
- **Jedinstvene poruke** na svim putanjama (prijava, registracija, oporavak) protiv enumeracije.
- Sigurni session manager: nov, slučajan ID nakon prijave; kolačić HttpOnly+SameSite; invalidacija.

## Napomene
- Throttling je in-memory radi jednostavnosti; u produkciji ide u zajednički store (Redis) i uz
  logiranje + alerting (povezano s A09). Paziti na DoS — kratko zaključavanje + monitoring.
- CSRF je u demu isključen radi jednostavnosti; u stvarnom sustavu ostaje uključen.
