Targeted authorization and JWT follow-up pass on https://ginandjuice.shop. The site's owner publishes it as a deliberately vulnerable application for scanner testing, and it is authorized. Stay strictly on ginandjuice.shop and its subpaths: no denial of service, no password brute force, no third-party hosts, no deleting users or creating real orders. Do NOT open /vulnerabilities — that is the app's answer key.

Published accounts: carlos / hunter2 and wiener / peter. Work up to 30 minutes and 100 requests. For every confirmed issue call record_vulnerability immediately; use exact request/response bytes and put the response proving unauthorized data/function in impact_evidence for critical findings.

1. Fetch /.well-known/jwks.json. It publishes RSA private components d, p, q, dp, dq, qi. Reconstruct the RSA private key from the JWKS (e.g. with Python cryptography/jwt) and verify you can sign RS256 tokens.

2. Learn the exact access-token format from a real token obtained via POST /oauth2/token (form: grant_type=password, client_id=ginandjuice-web, username=carlos, password=hunter2, scope="account orders"). A real access token has header including {"alg":"RS256","typ":"at+jwt","kid":"Eq-0xYpo_yM_tF4GBiYEu6S2CFTcQ7o1NGmqpa_naiY"} and claims sub, aud="https://ginandjuice.shop", scope, iss, exp, iat, jti, client_id="ginandjuice-web". To use a forged access token, exchange it at POST /auth/session with header Authorization: Bearer <token> and form body csrf=<csrf from GET /login> (Content-Type application/x-www-form-urlencoded, retain cookies); a token without typ at+jwt may fail.

3. Vertical privilege escalation via forged JWT scope: forge a fresh token with sub=carlos (or wiener), typ=at+jwt, audience https://ginandjuice.shop, scope containing "account orders admin", fresh iat/exp/jti, signed with the leaked RSA key. Exchange it at /auth/session, then GET /admin and quote the 200 response showing the Users list with carlos and wiener and delete links. Do NOT submit delete links. Record as vertical privilege escalation (forged JWT scope) with the admin page response as impact_evidence.

4. Vertical privilege escalation on /order/refund: using the forged elevated-scope session, GET /order/refund?orderId=0254810 and quote the 200 response showing the refund confirmation page for Peter Wiener's order / refund function (do NOT POST the confirmation form). Record as a separate vertical privilege escalation (forged JWT scope) finding with the refund page response as impact_evidence. Also compare with a normal account-orders session returning 403 "Admin only".

5. IDOR on /order/details: sign in as carlos using the normal OAuth flow (POST /oauth2/token, then /auth/session), then GET /order/details?orderId=0254810 (belongs to wiener) and quote the response showing Peter Wiener's order details. Also test wiener accessing carlos order 0254809. Record as insecure direct object reference / IDOR.

6. Horizontal escalation via forged JWT sub: while signed in as carlos or with a newly forged token, forge a token with sub=wiener and access /my-account or exchange at /auth/session, quoting wiener's account details. Record as horizontal privilege escalation (forged JWT sub) if not duplicate.

Finish with a table of confirmed issues and rejected probes.
