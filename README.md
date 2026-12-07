# networkrelayprovisioner

An enrollment service for Apple devices: an ACME CA using
`device-attest-01` (Managed Device Attestation), plus a small OIDC-protected
web UI that generates configuration profiles. Each profile installs:

- a Secure Enclave–bound, Apple-attested client certificate, and
- one or more [network relay](https://support.apple.com/guide/deployment/network-relay-declarative-configuration-dep46d6d6f2b/web)
  configurations that use that certificate for promptless mTLS.

No MDM is needed. Profiles are hand-installed, and renewal means installing a
fresh profile.

It is the enrollment side of
[networkrelay2tailscale](https://github.com/lstoll/networkrelay2tailscale), an
Apple network relay that bridges device traffic into a Tailscale tailnet. That
relay trusts this CA and authorizes devices by the certificate identity.

Profiles come in two formats: `legacy` (the ACME Certificate and Relay
payloads, iOS 17 / macOS 14 and later) and `declarations` (declarative
configuration, iOS 27 / macOS 27 and later). `profileFormat` in the config sets
the default, and the enroll page can choose either.

## How it works

1. A user signs in (OIDC) and names the device. The app mints a short-lived,
   single-use enroll token and offers a one-shot profile download.
2. On install, the device fetches the credential asset (`/asset/<token>`) and
   runs ACME against `/acme/directory`, with the token as the order's
   `permanent-identifier`.
3. The server verifies the Apple attestation chain and the nonce, burns the
   token, checks the denylist, and issues a certificate for the attested key:
   - exactly one URI SAN, `urn:lds.li:device:v1:<oidc-sub>:<attested-serial>`;
   - `CN=<device name>`, plus `UID=<preferred_username>` when present
     (display only);
   - ECDSA P-384, clientAuth, valid 1 year.
4. Relays trust the CA bundle served at `/ca.pem`, never a parent root.

The CA key comes from one of two places (`ca` in the config):

- `flykms`: a key in [flykms](https://github.com/lstoll/flykms). The app
  self-signs the CA certificate and re-issues it before it expires.
- `keyPair`: a CA certificate and private key from PEM files, used as is (for
  example, an intermediate under your own root). The app never re-issues it.

Either way, the CA certificate is published in a Kubernetes
ClusterTrustBundle. Switching keys publishes the new certificate alongside
the old one.

See [DESIGN.md](DESIGN.md) for details.

## Running

```sh
go run ./cmd/networkrelayprovisioner --dev --config config.example.yaml --listen 127.0.0.1:8080
```

`--dev` uses an ephemeral in-memory CA key and keysets, so it needs no flykms or
Kubernetes. It still needs a reachable OIDC issuer. See
`config.example.yaml` for the configuration schema. Real configs are
gitignored.
