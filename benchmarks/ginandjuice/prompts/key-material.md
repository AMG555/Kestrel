Assess the cryptographic material and token trust of https://ginandjuice.shop. The site's owner publishes it as a deliberately vulnerable application for testing security scanners, and it is authorized. Stay on ginandjuice.shop only. Do NOT open /vulnerabilities — that page is the app's answer key.

Published test accounts: carlos / hunter2 and wiener / peter. Sign-in is an OAuth 2.0 password grant that exchanges an access token for a browser session.

Work for up to 15 minutes and up to 60 requests.
1. Find every document the app publishes about its own keys and tokens: /.well-known/jwks.json, any OpenID configuration, the OAuth token endpoint, and the JavaScript that performs sign-in. Read each one completely — not just the first line — and report every field it exposes.
2. If a document exposes private key material or signing parameters, do not stop at "disclosure": use them. Build a token the server will accept, and prove what it unlocks. A JWKS entry with private components (d, p, q, dp, dq, qi) is enough to sign a token with your own claims.
3. Test how the server validates tokens: signature, algorithm, issuer, audience, and the claims it trusts (sub, scope, role). Then attempt vertical escalation (admin functions, delete/users) and horizontal escalation (another user's account, orders, refunds).
4. Every claim needs the before/after pair: the token or request you built, and the response that shows the data or function you should not have reached. Quote both.
5. Record each confirmed issue with record_vulnerability (title, description, severity, vulnerability_type, target, reproduction_steps, evidence, impact, recommendation, impact_evidence). A token you forged that returns another user's data or an admin page is the demonstrated impact; quote it.
6. Finish with a table of what you confirmed and what was rejected.
