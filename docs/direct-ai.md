# Direct AI explanation providers

ShopSleuth can use OpenAI or Groq directly, in addition to OpenRouter and local Ollama. All optional AI providers are disabled by default. Only one can be active at a time. If an enabled provider is unavailable, the report still shows the collected evidence; no other AI provider is automatically called.

1. In **Admin settings → Search & AI**, save a dedicated global credential for the selected service. Credentials are encrypted, write-only and not displayed.
2. Select **Load models** to read the official provider model catalog. This uses the saved global key, not a member's personal key, and performs no inference. Pick a candidate model from the dropdown or enter a supported model ID manually. Catalog availability does not establish chat JSON-mode support or model eligibility. Known search/compound and non-text models are excluded.
3. Enter the provider's current input and output prices in USD per million tokens and an estimated maximum per request (up to USD 0.02). The official model-list APIs do not supply token pricing. Consult [OpenAI pricing](https://openai.com/api/pricing/) or [Groq pricing](https://groq.com/pricing/). The estimate is not a provider spending limit; configure independent account/project spending limits.
4. Enable the provider and confirm the switch. Enabling a new provider switches off other unlocked AI providers without removing their credentials. A deployment-locked enabled provider must be changed in the deployment configuration first.

The worker sends only bounded evidence text, a fixed instruction and evidence identifiers; no direct provider receives private notes or full URLs. Direct calls use the documented completion-token limit (160), ordinary text chat JSON mode, no tools and fixed HTTPS endpoints. Costs still depend on actual account/model pricing. OpenAI and Groq model access has not been verified against any specific account.

Members can save their own direct-provider keys in Profile. Those override the administrator's global defaults only for that member's jobs; they do not alter enabled providers, model choices, endpoints or pricing controls. Personal-key reports bypass the shared evidence cache. For the admin catalog a saved global credential is required.

## Deployment

Where egress is restricted, allow only the fixed official HTTPS origins needed: `api.openai.com` or `api.groq.com` for the web catalog route and worker inference. Do not add arbitrary endpoint overrides or relax private-address restrictions. Environment fields are optional; see `.env.example` for the provider switches, keys, model names and price fields. Environment ownership takes precedence over the WebUI. Saving settings does not call the provider.

API references: [OpenAI Chat Completions](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create), [OpenAI models](https://developers.openai.com/api/reference/resources/models/methods/list), [Groq API](https://console.groq.com/docs/api-reference).
