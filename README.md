# ses-lmtp-bridge

Delivers Amazon SES inbound mail (stored in S3, announced through SNS/SQS) to an LMTP server such as Dovecot.

**Status: work in progress.** Nothing here is ready to run yet. The original implementation this project
grew from is kept under [`legacy/`](legacy/) for reference; see [NOTICE.md](NOTICE.md).

> **Post-quantum only.** Every connection ses-lmtp-bridge makes (to AWS and to your LMTP server) uses TLS 1.3
> with hybrid ML-KEM key exchange, and there is deliberately no way to turn this off, because mail captured in
> transit today could be decrypted once quantum computers mature ("harvest now, decrypt later"). If your LMTP
> server, proxy or network path can't negotiate ML-KEM (for example Dovecot built against OpenSSL older than 3.5,
> or a TLS-intercepting proxy), the bridge won't connect, and we won't add a bypass.
>
> The only plain-HTTP traffic is what AWS and operators require by design: the link-local AWS credential
> endpoints (instance metadata and container credentials), and the bridge's own `/metrics` and `/healthz`
> endpoints, which carry no mail and belong on a private network.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md).

## Licence

[MIT](LICENSE).
