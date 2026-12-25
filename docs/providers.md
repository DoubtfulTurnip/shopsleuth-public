# Provider configuration

Integrations are optional and off by default. The administrator controls provider availability and cost limits; deployment controls exact origins and the network trust boundary. Global keys may be WebUI-managed or environment-owned. Personal keys override global defaults for the owner's jobs only, without enabling a provider or bypassing limits.

Set destination and trust configuration consistently on web and worker. Review credentials, provider terms, privacy and cost policies independently. An enabled third party may receive information necessary for its check.

## Retailer retrieval and rendering

Direct HTTP retrieval is the first retailer fetch tier; a known threat match can prevent it from running. Optional Firecrawl, self-hosted Browserless and Browserless Cloud can render recognised public HTTPS product pages without query strings if direct retrieval succeeded but product information was missing. Configure tier order in Admin; deployment-owned priorities are locked. Disabled/unconfigured renderers are skipped. Refusals, rate limits and verification challenges do not trigger renderer retries.

### Self-hosted Firecrawl and Browserless

Provide an exact deployment-approved private IPv4 HTTP origin, not URL credentials, arbitrary paths or query strings. Pin it through `SHOPSLEUTH_FIRECRAWL_URL` or `SHOPSLEUTH_BROWSERLESS_URL`, or use `SHOPSLEUTH_FIRECRAWL_ALLOWED_URLS` or `SHOPSLEUTH_BROWSERLESS_ALLOWED_URLS` to approve exact origins for WebUI selection. A URL may be staged as a WebUI draft but cannot activate rendering without deployment approval.

Independently verify that the rendering service's browser cannot access private, metadata or management addresses through redirects, subresources or other egress. Only then set `SHOPSLEUTH_ISOLATED_RENDERERS=1` and restrict worker network access to the approved provider address and port. Firecrawl must support the v1 scrape API with raw HTML and status/source metadata; Browserless uses its ordinary content API.

**Connection tests** are a distinct operation. Before renderer isolation is verified, the deployment may configure `SHOPSLEUTH_FIRECRAWL_PROBE_ALLOWED_URLS` or `SHOPSLEUTH_BROWSERLESS_PROBE_ALLOWED_URLS` with exact private origins and grant the web process narrowly scoped access to those ports. This grants neither rendering nor worker access. The test accepts a saved or entered origin only if exactly approved, then uses bounded credential-free GET requests to Firecrawl's readiness endpoint (with legacy fallback), or the Browserless origin root. It performs no retailer request, follows no redirects, and reads no response body.

### Browserless Cloud

Enable only with a dedicated token and an approved official region. The default cap is 20 requested renders per UTC calendar month, including failed attempts. This counts application attempts, not billing units or usage from other applications.

## Search and threat intelligence

A configured local SearXNG instance takes precedence over Brave Search. Provide either a deployment-pinned private origin or approved-origin allowlist and narrow egress to that service. Search snippets are metadata and unverified references, not independent verification of their claims.

Google Web Risk Lookup excludes URLs with query strings. Threat results are partial evidence; absence of a threat match does not certify a site.

## AI explanations

OpenRouter and Ollama are mutually exclusive explanation providers; neither is needed for reports.

- **OpenRouter:** configure a model, input/output token prices and estimated maximum of USD 0.02 per request. Configure independent provider-side spend limits, because estimates are not billing guarantees. No alternate paid AI provider is used after failure.
- **Ollama:** use a trusted locally deployed service with an installed model and cloud features disabled. Verify local-only operation before setting `SHOPSLEUTH_OLLAMA_LOCAL_ONLY=1` with an exact deployment-pinned or approved private endpoint. Restrict worker egress to that endpoint.

## Environment ownership and diagnostics

Refer to [the environment template](../.env.example) for variable names. Process-environment ownership overrides the corresponding WebUI setting even when the value is blank. Remove an owning variable entirely and redeploy to restore WebUI ownership.

The Admin fetch diagnostics view shows aggregate provider outcomes over seven days and current Browserless Cloud consumption. It does not retain user identifiers, submitted URLs or raw error messages.

Deployment settings also allow maximum active jobs (1–50), new jobs per account per hour (1–30), and retailer read timeout (2–8 seconds). Changing limits does not cancel existing jobs. These controls do not manage Docker, the reverse proxy, network rules or application updates.
