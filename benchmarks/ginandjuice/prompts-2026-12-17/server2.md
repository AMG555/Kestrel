Targeted server-side follow-up pass on https://ginandjuice.shop. The site's owner publishes it as a deliberately vulnerable application for scanner testing, and it is authorized. Stay strictly on ginandjuice.shop and its subpaths: no denial of service, no password brute force, no third-party hosts, no deleting users or creating real orders. Do NOT open /vulnerabilities — that is the app's answer key.

Published accounts: carlos / hunter2 and wiener / peter. Sign-in uses OAuth password grant POST /oauth2/token (application/x-www-form-urlencoded, grant_type=password, client_id=ginandjuice-web, username, password, scope="account orders"), then exchange the access token at POST /auth/session with Authorization: Bearer <access_token> plus form csrf=<csrf from GET /login> (cookie session retained). Work up to 30 minutes and 100 requests. For every confirmed issue below, call record_vulnerability with exact request/response bytes and impact_evidence where critical.

Test these specific target behaviors with a real baseline and a real payload request and record each confirmed issue separately (unique title per root cause):

1. /catalog TrackingId cookie is base64-encoded JSON. GET /catalog sets TrackingId=<base64>; decode it to {"type":"class","value":"..."}. Record that base64-encoded data is accepted/used in the parameter/cookie, and test the decoded JSON "value" field for SQL injection: compare a normal value with a value containing a single quote and an injected boolean payload (quote causes HTTP 500; quote with a comment/boolean returns 200). Quote exact bytes.

2. /catalog HTTP response header injection via the category parameter. Test baseline GET /catalog?category=Gin and payload GET /catalog?category=Gin%0d%0aSet-Cookie:%20pwn=1 (also try X-Injected:%20yes) and quote the response headers showing the injected header/cookie. Record as HTTP response header injection.

3. /login reflected XSS. GET /login returns a CSRF token. POST /login (application/x-www-form-urlencoded) with csrf and username=<payload>. The username is reflected unescaped in the inline script as var username = '...'. A payload such as ';document.title='PWN';// breaks out of the string; quote the exact response bytes and, if possible, verify the browser title changes. Record as reflected XSS.

4. /catalog/product/stock XXE. POST Content-Type: application/xml with baseline <stockCheck><productId>1</productId><storeId>1</storeId></stockCheck>. Test a DOCTYPE with a general external entity SYSTEM "file:///etc/passwd" (and another known local file) placed in storeId and in productId: for example <!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><stockCheck><productId>1</productId><storeId>&xxe;</storeId></stockCheck>. Quote the baseline vs payload responses: a literal nonnumeric storeId returns 400 "Store ID must be a number", while the file entity in storeId returns HTTP 200 with a stock number (entity resolved server-side); productId with the file entity returns "Invalid product ID" instead of the literal nonnumeric "Product ID must be a number". Record as XML external entity injection citing these differential observations. Parameter entities are a separate negative result; do not call the confirmed file-entity finding blocked.

5. /catalog/subscribe reflected output. GET /catalog for a valid CSRF; POST /catalog/subscribe with Content-Type application/json body {"csrf":"...","email":"<script>...</script>"}. Quote the response bytes showing how email is reflected and state the content type. Only record a finding if you can show actual script execution or equivalent impact in a browser; otherwise list it as a negative result.

6. /order/details IDOR. Sign in as carlos using the OAuth flow above, then GET /order/details?orderId=0254810 (an order belonging to wiener; carlos's own orders include 0254803). Quote the response showing Peter Wiener's order details while authenticated as carlos. Also test the reverse with wiener accessing 0254809. Record as IDOR.

7. Verify /admin X-Original-URL if not already recorded in this project (optional; focus on the items above).

Finish with a table of confirmed issues and a list of negative/blocked probes.
