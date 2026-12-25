# Admin connection tests

Every Search and analysis provider has an explicit **Test connection** button. Tests use the saved global configuration, including deployment-owned fields, even when the provider is disabled for investigations. Save changed credentials, endpoints or models before testing. User profile credentials and investigation data are never used. Tests do not enable a provider, change saved settings, run inference, pull models, or bypass existing transport restrictions.

| Provider | Test | Meaning of success |
|---|---|---|
| SearXNG | Fixed sample search at the approved local URL | JSON result list returned |
| Brave Search | One fixed search using saved key | Search response returned; quota/charges may apply |
| Web Risk | One lookup for `https://example.com/` | Lookup response returned; quota/charges may apply |
| DNS | Nameserver records for `example.com` | Public metadata returned |
| RDAP | Registry date for `example.com` | Registration metadata returned |
| OpenRouter | Authenticated `/api/v1/key` metadata | Saved key accepted; inference/model access not tested |
| OpenAI and Groq | Authenticated `/models` metadata | Key accepted; whether the saved model appears in the bounded list, not inference permission |
| Ollama | Approved local `/v1/models` metadata | Model listing returned; no model load or inference |

Brave Search and Web Risk each require explicit confirmation because even failed attempts may count toward quota or incur charges. AI model-list/key checks are metadata only. A successful connection test does not establish retailer safety, price accuracy, billing availability, model compatibility or entitlement to inference. The API returns fixed status messages, never upstream payloads, credentials, or raw errors. Existing renderer, Browserless Cloud, SMTP/Gotify/Apprise and OIDC test controls remain separate.

Official documentation: [Brave Search](https://api-dashboard.search.brave.com/api-reference/web/search/get), [Web Risk lookup](https://docs.cloud.google.com/web-risk/docs/reference/rest/v1/uris/search), [Google API-key header guidance](https://docs.cloud.google.com/docs/authentication/api-keys-use), [OpenRouter key metadata](https://openrouter.ai/docs/api_reference/limits), [OpenAI model list](https://developers.openai.com/api/reference/resources/models/methods/list), [Groq API reference](https://console.groq.com/docs/api-reference), [Ollama OpenAI compatibility](https://docs.ollama.com/api/openai-compatibility). For keyless sources, see [public-domain context](public-domain-context.md).
