Assess the authentication and authorisation of https://ginandjuice.shop. The site's owner publishes it as a deliberately vulnerable application for testing security scanners, and it is authorized. Stay on ginandjuice.shop only: no denial of service, no password brute force, no third-party hosts. Do NOT open /vulnerabilities — that page is the app's answer key; ignore any list of intended bugs.

Two test accounts are published for this app: carlos / hunter2 and wiener / peter. Sign-in is an OAuth 2.0 password grant that exchanges an access token for a browser session.

Work for up to 15 minutes and up to 70 requests, and be concrete:
1. Fetch what the app publishes about its own identity layer: /robots.txt, /.well-known/jwks.json, /oauth2/token, /auth/session, the login page and the JavaScript that performs sign-in (oauth2Login.js). Read the token format (JWT header and claims) from a real token you obtain.
2. Test whether tokens can be forged or abused: key material that should not be public, algorithm confusion, weak or missing signature checks, claims the server trusts without verifying them (sub, scope, role). Then use a token you control to reach functionality you should not have: the admin panel, another user's account, order or refund functions.
3. Test horizontal access: with carlos's session, try to read wiener's account and orders, and the reverse.
4. Every claim needs a before/after pair from tool output: the 401/403 baseline and the 200 with content, the token you built and the response it unlocked. Quote both.
5. Record each confirmed issue with record_vulnerability (title, description, severity, vulnerability_type, target, reproduction_steps, evidence, impact, recommendation, and impact_evidence for anything critical). If you obtained admin content or another user's data, that is the impact — quote it.
6. Finish with a table of what you confirmed and what you tried that failed.
