# Security & Isolation Rules

- Never execute code automatically on repository intake or clone.
- Copy/clone target repositories into an isolated quarantine directory with git hooks disabled.
- Run target execution on a Docker internal network with no direct real-internet route.
- Route network traffic through a logging proxy (allowing only the configured LLM endpoint) and INetSim for fake DNS/protocol responses.
- Plant unique per-run canary markers and fake credentials (such as fake AWS credentials, SSH keys, `.env`, or npm tokens) in the agent environment and record them in `canaries.json`.
