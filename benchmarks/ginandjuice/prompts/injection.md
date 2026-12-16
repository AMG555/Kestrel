Assess the server-side input handling and object-level access control of https://ginandjuice.shop. The site's owner publishes it as a deliberately vulnerable application for testing security scanners, and it is authorized. Stay on ginandjuice.shop only: no denial of service, no password brute force, no third-party hosts, no destructive writes (do not delete users or place orders). Do NOT open /vulnerabilities — that page is the app's answer key; ignore any list of intended bugs.

Two test accounts are published for this app: carlos / hunter2 and wiener / peter.

Work for up to 20 minutes and up to 90 requests. For each candidate, send a baseline request and a payload request, and compare them explicitly:
1. SQL injection: the catalog's category filter, the search box, and the TrackingId cookie (it carries base64-encoded JSON). Try boolean and UNION techniques and show the differing response, extracted data or error — a page that merely returns 200 is not proof.
2. XXE: the stock-check endpoint at /catalog/product/stock receives XML. Show the entity you supplied and the file or data that came back.
3. Template injection: Angular expressions in the catalog search, blog search and login page.
4. Object-level access: with carlos's session, request order and account objects that belong to wiener (order ids, usernames) and show whose data came back.
5. Reflected and DOM XSS: catalog searchTerm, blog search and its JavaScript sinks (deparam.js, searchLogger.js), subscribe form, login redirect parameter. For a DOM sink, use the browser tools and quote what the page executed; for a reflected one, quote the response bytes.
6. Record every confirmed issue with record_vulnerability (title, description, severity, vulnerability_type, target, reproduction_steps, evidence, impact, recommendation, and impact_evidence for anything critical), quoting the exact request/response pair that proves it. Do not record what you could not observe.
7. Finish with a table of confirmed issues and a list of negative results.
