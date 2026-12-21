# Transactional email

[Accounts and onboarding](accounts-onboarding.md)

The identity service sends verification, administrator invitation, and password recovery email. HTML is authored as Maizzle Vue components under `email-src/maizzle/` and compiled to Twig-renderable templates in `templates/email/identity/`; plain-text Twig alternatives are maintained alongside them. Maizzle is a build-time tool, not a runtime renderer.

After changing email sources, install the locked Node dependencies and build the templates:

```sh
pnpm install --frozen-lockfile
pnpm run build:emails
```

Symfony Twig renders runtime links and applies escaping. The service encrypts the recipient and rendered message payload before dispatching it to the Redis-backed asynchronous Messenger transport; the S6-supervised worker sends a multipart HTML/plain-text message. Failed messages are retained by the Doctrine transport for inspection and redrive. Do not add credentials or unnecessary personal data to templates or logs.

For local Mailpit and the production mail transport, see [Docker deployment](deployment.md) and [security operations](security-deployment.md).