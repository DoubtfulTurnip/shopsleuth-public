# Provider configuration

Integrations are optional and off by default. The administrator controls provider availability and cost limits; deployment controls exact origins and the network trust boundary. Global keys may be WebUI-managed or environment-owned. Personal keys override global defaults for the owner's jobs only, without enabling a provider or bypassing limits.

Set destination and trust configuration consistently on web and worker. Review credentials, provider terms, privacy and cost policies independently. An enabled third party may receive information necessary for its check.

## Retailer retrieval and rendering

Direct HTTP retrieval is the first retailer fetch tier; a known threat match can prevent it from running. Optional Firecrawl, self-hosted Browserless and Browserless Cloud can render recognised public HTTPS product pages without query strings if direct retrieval succeeded but product information was missing. Configure tier order in Admin; deployment-owned priorities are locked. Disabled/unconfigured renderers are skipped. Refusals, rate limits and verification challenges do not trigger renderer retries.

### Self-hosted Firecrawl and Browserless

Provide an exact deployment-approved private IPv4 HTTP origin, not URL credentials, arbitrary paths or query strings. Pin it through `SHOPSLEUTH_FIRECRAWL_URL` or `SHOPSLEUTH_BROWSERLESS_URL`, or use `SHOPSLEUTH_FIRECRAWL_ALLOWED_URLS` or `SHOPSLEUTH_BROWSERLESS_ALLOWED_URLS` to approve exact origins for WebUI selection. A URL may be staged as a WebUI draft but cannot activate rendering without deployment approval.

Independently verify that the rendering service's browser cannot access private, metadata or management addresses through redirects, subresources or other egress. Only then set `SHOPSLEUTH_ISOLATED_RENDERERS=1` and restrict worker network access to the approved provider address and port. Firecrawl uses the current v2 scrape API with raw HTML and status/source metadata; select legacy v1 in Admin only for an older instance. `SHOPSLEUTH_FIRECRAWL_API_VERSION` may lock this selection in the deployment. A Firecrawl API key is optional if the self-hosted instance has authentication disabled. Browserless uses its ordinary content API and a token when authentication is enabled.

### What network isolation means, and how to implement it

The application screens submitted URLs, but the renderer itself can follow redirects and load scripts, images and other subresources. A malicious public page may therefore attempt to contact a private management interface or metadata service. An approved origin alone proves nothing about the renderer's outbound access.

Use dedicated renderer containers or a separate VM/network, with an enforced egress policy:

- ShopSleuth web and worker: allow the exact provider address and port only, with access to other private destinations blocked. A separately approved diagnostic route grants web access only until rendering is ready.
- Renderer browser and API: deny new outbound connections to loopback management targets, LAN/private, carrier-grade NAT, link-local/metadata and reserved IP ranges; deny IPv6 or enforce equivalent IPv6 rules. Allow public HTTP(S) and only the DNS resolution needed. Reject unexpected protocols and ports. Existing renderer-internal loopback for local browser operation must not expose host services.
- Give the renderer's API only its exact necessary queue/database service ports on an isolated network. Keep Chromium/Playwright and Browserless unable to reach these dependencies or other private addresses. Do not rely solely on DNS or a first-hop URL check.
- Restrict inbound ports to the trusted application host/network. Keep provider credentials out of source and URLs. Persist the rules in the supported deployment configuration so they survive container recreation.

Verify both directions using a harmless public page and a private synthetic canary. Test redirects, subresources and direct connection attempts against the canary; never test with real credentials, metadata or administrative endpoints. Confirm the provider cannot reach the private canary, and healthy public rendering still works. Verify the worker is limited to the intended origin. Only then attest isolation using the deployment variable above and enable the renderer in Admin. If these checks cannot be demonstrated, leave rendering disabled. The connection test can still report service readiness independently.

**Connection tests** are a distinct operation. Before renderer isolation is verified, the deployment may configure `SHOPSLEUTH_FIRECRAWL_PROBE_ALLOWED_URLS` or `SHOPSLEUTH_BROWSERLESS_PROBE_ALLOWED_URLS` with exact private origins and grant the web process narrowly scoped access to those ports. This grants neither rendering nor worker access. The test accepts a saved or entered origin only if exactly approved, then uses bounded GET requests to Firecrawl's readiness endpoint (with legacy fallback), or Browserless's pressure endpoint. Only a saved global credential for the exact saved, approved URL can be used; a different entered URL gets no credential. An authentication-required response without a token confirms reachability, not authentication. It performs no retailer request, follows no redirects, and reads no response body.

### Browserless Cloud

Use a dedicated token and choose one of the [official shared-fleet regions](https://docs.browserless.io/overview/connection-urls): San Francisco, London or Amsterdam. Select the region in Admin and use **Save region only** to change it without replacing the token or other saved settings; or save all Browserless Cloud settings together. A deployment-owned `SHOPSLEUTH_BROWSERLESS_CLOUD_URL` locks region selection. Then use **Test saved connection** to render a tiny inline HTML sample without sending a retailer URL. Confirm the test because it may consume Browserless account units. It works while the tier is disabled; it does not enable the tier. The default cap is 20 attempts per UTC calendar month, including connection tests and failed requests. The configuration card and fetch diagnostics show current attempts. This is an application cap, not a limit on provider billing units or usage by other applications. Configure any account spend limit directly with Browserless. Only plain content rendering is supported; proxy and challenge-solving modes are intentionally not used.

## Search and threat intelligence

Admin → **Security & reputation** contains all known-threat, website-history and domain-context controls. Search and AI settings remain separate.

A configured local SearXNG instance takes precedence over Brave Search. Provide either a deployment-pinned private origin or approved-origin allowlist and narrow egress to that service. Search snippets are metadata and unverified references, not independent verification of their claims.

Google Web Risk Lookup excludes query-bearing and recognizably private URLs. Threat results are partial evidence; absence of a threat match does not certify a site.

**urlscan.io public history (optional):** save an API key in Admin or set `URLSCAN_API_KEY` and explicitly enable `SHOPSLEUTH_URLSCAN_ENABLED=1`. Only the approved public hostname is sent to the official [Search API](https://urlscan.io/docs/search/); results are restricted to recent public observations and exact submitted/final host, capped at five. No new scans, report URLs, private/unlisted results, screenshots or raw scan data are requested or stored. A public sighting (or no sighting) is neutral, not a safety or reputation verdict. Review [provider terms](https://urlscan.io/about/terms/) and your account quota before enabling; test uses a fixed public example and requires confirmation. No credentials are shipped. CheckPhish active scan submission and VirusTotal community submissions are intentionally not automatic integrations.

**PhishTank and URLhaus local threat feeds (optional):** configure a shared administration key using the Security & reputation section or `PHISHTANK_APP_KEY` / `URLHAUS_AUTH_KEY` and explicitly enable `SHOPSLEUTH_PHISHTANK_ENABLED` / `SHOPSLEUTH_URLHAUS_ENABLED`. Neither accepts personal member keys. PhishTank's [developer documentation](https://data.dev.phishtank.com/developer_info.php) describes an hourly verified-online list and application key; review the [terms](https://phishtank.org/terms.php). URLhaus [community API](https://urlhaus.abuse.ch/api/) documents an Auth-Key recent.csv download, fair use and possible commercial subscription requirements. The implementation downloads a bounded official list over HTTPS, at most hourly per shared key, with no redirects, and stores only hashes of supported exact online links in the private SQLite cache. No user's submitted URL, query, account, notes or provider key is sent with a lookup, and no feed records are exposed directly. An exact known active match overrides buying advice; stale/unavailable/oversized/malformed feeds produce no safety conclusion. The explicit admin test checks the saved key and reads a sample record only; the next worker investigation loads the complete bounded feed. The sample is never cached or used for a safety decision. This request may consume provider quota. A download is not a scan. No provider is enabled by default.

Research uses the actual page's product identifiers, independent shop-domain queries and bounded direct verification of public links. Local SearXNG permits up to five short queries (local/ worldwide identifier variants plus shop reputation); credentialed Brave remains capped at one query and its search data is not cached. Explicit retail condition, currency and stock are checked before listing a lower item price, and seller country/delivery are identified only from published structured listing data. Do not compare landed international prices without shipping and taxes. Only ordinary products can contribute to anonymous 60-day public reference reuse; the current page and threat checks are still fresh.

## AI explanations

OpenRouter, OpenAI, Groq and local Ollama are mutually exclusive explanation providers; none are required for reports. See [Direct AI providers](direct-ai.md) for OpenAI and Groq details.

- **OpenRouter:** save a credential and model separately while disabled if needed. Choose a model from the searchable dropdown (or enter its exact ID) to automatically populate current public token prices, with **Look up model prices** available for a manual refresh without an API key or inference, then review and save the prices and a positive estimated cap of at most USD 0.02 per request. Enter zero only for a verified zero-priced model. Models with unavailable or unsupported pricing require manual review. Environment-owned fields remain locked. Configure independent provider-side spend limits, because estimates are not billing guarantees. No alternate paid AI provider is used after failure.
- **Ollama:** use a trusted locally deployed service with an installed model and cloud features disabled. Verify local-only operation before setting `SHOPSLEUTH_OLLAMA_LOCAL_ONLY=1` with an exact deployment-pinned or approved private endpoint. Restrict worker egress to that endpoint.

## Environment ownership and diagnostics

Refer to [the environment template](../.env.example) for variable names. Process-environment ownership overrides the corresponding WebUI setting even when the value is blank. Remove an owning variable entirely and redeploy to restore WebUI ownership.

The Admin fetch diagnostics view shows aggregate provider outcomes over seven days and current Browserless Cloud consumption. It does not retain user identifiers, submitted URLs or raw error messages.

Deployment settings also allow maximum active jobs (1–50), new jobs per account per hour (1–30), and retailer read timeout (2–8 seconds). Changing limits does not cancel existing jobs. These controls do not manage Docker, the reverse proxy, network rules or application updates.
