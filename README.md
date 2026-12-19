# KGB Just Me

Persoonlijke verkooppagina van KGB. Bezoekers bekijken producten zonder account;
alleen de beheerder (met wachtwoord) voegt producten toe, wijzigt ze, markeert
ze als verkocht of verwijdert ze. Contact loopt via een e-mailknop; delen naar
Facebook/2dehands kan met de deelknop (kopieert de advertentietekst).

## Techniek (alles gratis)

- Cloudflare Worker `kgb-justme` serveert de statische PWA en de API (`/api/*`).
- Cloudflare D1-database `kgb-justme` bewaart producten (foto's verkleind als
  base64, max. 6 per product), de beheerders-login (PBKDF2-hash + salt) en sessies.
- Eerste keer beheer instellen gebeurt met een eenmalige setupcode waarvan alleen
  de SHA-256-hash in D1 staat. Login heeft lockout na 10 mislukte pogingen.
- Deploy: `npx wrangler deploy` (GitHub-koppeling) of via de Cloudflare API.
- Schema: zie `schema.sql`.
