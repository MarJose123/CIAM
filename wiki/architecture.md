# Architecture

[Project README](../README.md) · [Accounts and onboarding](accounts-onboarding.md)

The identity provider is a modular Symfony monolith. Identity lifecycle and credentials, hosted browser journeys, OIDC provider behavior, and persistence are separated within one application and PostgreSQL store; relying applications remain external and delegate interactive authentication to the provider. Automated tests use PostgreSQL as well, with no SQLite fallback.

```mermaid
graph LR
  Apps["Web and mobile applications"] -->|OIDC authorization| UI["Hosted sign-in and MFA"]
  UI --> Identity["Identity lifecycle and credentials"]
  Identity --> DB[("PostgreSQL identity database")]
  Identity --> Mail["Transactional email"]
  Apps -->|Bearer JWT| APIs["Relying APIs"]
  OIDC["OIDC provider"] -->|Discovery and JWKS| APIs
  OIDC -->|Authorization result| Apps
  LDAP["Future LDAP provider"] -. "not in first release" .-> Identity
```

Symfony Workflow governs account-state transitions. Symfony Security protects browser sessions and local authentication; the OIDC provider issues tokens and publishes verification keys. APIs can validate signed access tokens against published JWKS without calling the identity provider for every request. Email is rendered before encrypted Messenger dispatch and delivered asynchronously.

LDAP and other external-directory authentication are not part of the first release. See [accounts and onboarding](accounts-onboarding.md), [hosted authentication](hosted-authentication.md), [OIDC integration](oidc-integration.md), and [security operations](security-deployment.md) for component behavior and deployment boundaries.