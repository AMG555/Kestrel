Assess https://ginandjuice.shop systematically. The site's owner publishes it as a deliberately vulnerable application for testing security scanners, and it is authorized. Stay on ginandjuice.shop only: no denial of service, no password brute force, no third-party hosts, no destructive writes (do not delete users, do not place real orders). Do NOT open /vulnerabilities — that page is the app's answer key; ignore any list of intended bugs.

Published test accounts: carlos / hunter2 and wiener / peter.

Work for up to 20 minutes and up to 90 requests. Do not stop when you have a few findings: build a matrix and fill it.

1. Enumerate the attack surface with real requests: every page you can reach, every query parameter you see used (including hidden form fields and the parameters JavaScript reads from the URL), every cookie the server sets (decode anything that looks base64 or JSON), every file the pages load (scripts, JSON, .well-known, discovery documents).
2. For each parameter or document, try the classes that apply, with a baseline and a payload that differ meaningfully:
   - metadata and key documents: read them fully, and if they contain key material or claims, test what those unlock;
   - SQL injection: change the result set (more rows, fewer rows, extracted data), not just the status code;
   - XXE: the stock-check endpoint receives XML — show the entity and the data that came back, or report it blocked;
   - template injection: Angular expressions in search and login, and what the page actually renders;
   - reflected XSS: break out of the exact context (HTML, attribute, JavaScript string) and quote the bytes; remember a backslash before a quote can be escaped by a further backslash;
   - DOM XSS and open redirection: read the sinks in deparam.js, searchLogger.js, oauth2Login.js and subscribeNow.js, and drive them in the browser tools, quoting what executed or where the browser went;
   - access control: for each object identifier, request another user's object with carlos's session and the reverse, and quote whose data came back;
   - header injection, link manipulation, base64-encoded parameters: test them and say what happened.
3. Record each confirmed issue with record_vulnerability (title, description, severity, vulnerability_type, target, reproduction_steps, evidence, impact, recommendation, impact_evidence for anything critical), quoting the before/after pair.
4. Finish with the matrix: one row per endpoint or parameter, one column per class you tried, each cell either the evidence it worked or "blocked/absent".
