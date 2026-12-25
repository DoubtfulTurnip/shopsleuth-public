# Contribution and review guidelines

- Do not commit real credentials, private deployment addresses, customer data or production configuration.
- Test authentication, user isolation, input validation, provider cost controls and environment precedence when changing application functionality.
- Run python -m unittest discover -s tests -v before opening a PR.
- Keep workflows read-only for untrusted pull requests. Images are published only from the trusted default branch and tags.
- Use Semantic Versioning and clear release notes. Treat scanner results as advisory evidence; report failures and uncertainty honestly.
