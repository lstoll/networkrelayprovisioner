# networkrelayprovisioner — design

Device-cert CA (ACME `device-attest-01`) plus an enrollment homepage that
generates Apple declarations profiles: one hardware-bound ACME identity plus
1..N network relays. Background: `~/src/infra/docs/network-relay-experiment.md`. The relay it
enrolls for is [networkrelay2tailscale](https://github.com/lstoll/networkrelay2tailscale).

## Host (kube1, DO LB → ingress, backend mTLS)

One host, `enroll.lds.li`. The app decides auth per path:

| Paths | Auth | Serves |
|---|---|---|
| `/`, `/enroll`, … | OIDC session (`id.lds.li`) | homepage, token minting, profile download |
| `/acme/*`, `/asset/<token>`, `/ca.pem` | none (bearer token / public) | ACME, credential-asset JSON, CA bundle |
| `/oidc/callback`, `/oidc/jwks` | none (OIDC protocol) | login callback, private_key_jwt public keys |

The ACME client (`com.apple.security.acmeclient`) and `RemoteManagementDaemon`
can't log in (or send cookies), so those paths never require a session.

## Login

The app does its own OIDC (`oauth2ext/middleware`, with a private_key_jwt client).
It does not trust ingress-injected headers. Ingress just routes the hosts with backend mTLS.
- Identity for the cert (`<user>`) comes from the verified ID token's `sub`,
  never from a header or form field.
- Minting an enroll token requires a recent login (`max_age`/`auth_time`, e.g.
  5 min; otherwise re-authenticate) and, optionally, a configured group.
- Minting is a POST with CSRF protection; profile download is a one-shot
  redirect to the token-bearing URL.
- Sessions: `lds.li/session` with its in-memory store (one replica; a restart
  means signing in again).
- Keys (enroll-token AES-256-GCM key, OIDC private_key_jwt client key (ES384), session key):
  `lds.li/keyset` + `k8sstore`, created and rotated by the app in a Secret in
  its own namespace (ingress pattern). RBAC: get/update on that one Secret.

OIDC client: passidp `fly/lstoll-idp/config.fly.yaml` in infra, client ID `https://enroll.lds.li`,
with no `overrideSubject` claimsPolicy so `sub` stays the UUID.

## Signing

- Self-managed CA (not chained to the offline root; relays pin the CA directly
  anyway). The key is an EC P-384 flykms key (`ca.flykms`: service URL, a
  handle file mounted from a Secret, and a projected service account token
  file with the flykms URL as audience). flykms policy
  `networkrelayprovisioner-device-ca` allows sign and public for the
  `provisioner` service account. (Moved from GCP KMS on 2026-12-06 as a clean
  break: new key, new CA, devices re-enrolled.)
- Alternative, `ca.keyPair: {certFile, keyFile}`: a CA certificate (exactly
  one, CA:TRUE, certSign if KU is present) and its private key from PEM files.
  It's used as is: published to the bundle if missing, never re-issued, and
  leaves are capped at its notAfter. `commonName`/`caValidity` don't apply.
- ClusterTrustBundle `lds.li:device-signer:ca` (signerName `lds.li/device-signer`)
  is the source of truth for CA certs. On startup, if there's no cert for the
  configured key, the app self-signs one (about 10 years, CA:TRUE,
  pathlen 0, KU certSign) and adds it. It checks that the key's public key matches.
  RBAC: CTB get/list/watch/create/update and `attest` on the signer.
- Rotation: switching to a new key self-signs a new CA and appends it; certs
  for other keys stay in the bundle until they expire, so old leaves keep
  working. For a clean break, delete the CTB first and the app recreates it
  with only the new CA.
- The bundle (all CTB certs) is also served at `https://enroll.lds.li/ca.pem`
  for off-cluster relays (Fly).
- Leaf: ECDSA P-384 (Secure Enclave), EKU clientAuth, KU digitalSignature,
  validity 1 year capped at the CA's notAfter.
- Identity: exactly one URI SAN `urn:lds.li:device:v1:<user>:<device-id>`
  (6 ':' fields). `user` = normalised OIDC subject `[a-z0-9._-]+`, `device-id`
  = attested serial (OID 1.2.840.113635.100.8.9.1), uppercased. Reject either
  if it contains anything else. passidp's default `sub` is the user's UUID, which fits.
- Subject (display/logging only, never used for authz): `CN=<device name>`, plus
  `UID=<preferred_username>` (OID 0.9.2342.19200300.100.1.1) when the claim is set.
  `preferred_username` is mutable and not guaranteed unique, so it stays out of the URN.
- No groups, model/UDID/OS, CRL or OCSP in the cert; those are logged at issuance.

## State: mostly stateless

- Enroll token = short-TTL (20 min; the device only uses it at install
  time, after a manual Settings step) `<kid>.<base64url(nonce || AES-256-GCM(JSON))>` (key id as AAD) binding
  user, device name and profile id, with a `jti`. Only this app mints and opens
  it, so it is not a JWT; encrypting keeps identities out of URL/access logs. It is used as both the credential-asset URL token and the ACME
  `ClientIdentifier`. The credential-asset GET is idempotent (it checks validity but
  doesn't burn the token). The token is burned when the `device-attest-01`
  challenge validates, via an in-memory jti seen-set. The burn logs jti + user +
  attested serial, so replays are visible. A restart re-admits unexpired tokens;
  attestation plus the TTL bounds that. The enroll page tells the user to install now.
- ACME accounts, orders, nonces: in memory. An order finishes in seconds; a
  restart mid-order fails it, and the user reinstalls the profile.
- Run one replica (an in-memory seen-set doesn't work across replicas).
- Device denylist lives in the YAML config (refuses re-enrollment). Relays
  keep their own denylists for blocking connections.
- No durable issuance log; issuance is logged via slog.

## ACME

Own minimal RFC 8555 server, only what Apple's client uses: directory,
new-nonce, new-account, new-order (`permanent-identifier`), authz,
`device-attest-01`, finalize, cert. Proper JWS/nonce verification. Attestation:
the `apple` fmt x5c chains to the Apple Enterprise Attestation Root CA, the nonce
OID `.8.11.1` == sha256(token), the attested key == CSR key, and the order
identifier is a valid, unused enroll token.

## Profiles

`PayloadScope: System`, a stable `PayloadIdentifier` per (user, device) shared
by both formats (so either replaces the other), and fresh payload UUIDs /
declaration Identifiers / ServerTokens on every download. Renewal is the same
flow. Two formats; `profileFormat` sets the default and the enroll page can
override it per download:

- `legacy` (default): `com.apple.security.acme` (ACME settings and the enroll
  token inline) + one `com.apple.relay.managed` per relay, whose
  `PayloadCertificateUUID` points at the ACME payload. iOS 17 / macOS 14 and
  later; Apple marks the Relay payload deprecated in 27. Settings shows the
  payload details.
- `declarations`: one `com.apple.declarations` payload with
  `com.apple.asset.credential.acme` (settings fetched from `/asset/<token>`) +
  one `com.apple.configuration.network.relay` per relay +
  `com.apple.activation.simple`. The relay configuration needs iOS 27 /
  macOS 27. Settings shows only an opaque declarations item.

Both request the same key (P-384, hardware-bound, attested) from one shared
definition. A hand-installed legacy profile attests without MDM (verified on
an iPhone, iOS 27, 2026-12-06).

## Config (YAML)

This repo is public, so it only carries an example (`config.example.yaml`).
Real config (`config.yaml`, `*.local.yaml`) is gitignored. The deployed copy
lives in `~/src/infra/kubernetes/networkrelayprovisioner/config/`.

```yaml
issuer: https://id.example.com
baseURL: https://enroll.example.com
ca:
  flykms: {url: https://kms.example.com, handleFile: /path/handle, tokenFile: /path/token}
  leafValidity: 8760h
relays:            # 1..N; start with one, more later
  - id: tailnet
    name: Tailnet bridge
    http2URL: https://relay.example.com/
    matchDomains: [example.ts.net]
denylist:
  deviceIDs: []
```

Deployed starting config: one relay, the tailnet bridge (tsbridge, matching the
tailnet domain), built by the networkrelay2tailscale session. More relays come later;
the code supports N from the start.

## Deployment

- Image `ghcr.io/lstoll/networkrelayprovisioner`, built by CI
  (`.github/workflows/ci.yml`).
- Deployed config and manifests live outside this repo. The app listens on
  `127.0.0.1:8080` behind ingress backend mTLS (backendsidecar), with one replica
  and the Recreate strategy.
- flykms access is through a projected service account token (issuer
  `https://oidc.kube1.lds.li`); the key handle is in a Secret.

## Open

- Ingress relay (in-process inner TLS termination for `lds.li`): deferred.
- Profile signing (profiles currently install as "Unsigned").
- Revocation is relay-side (denylists). The provisioner's denylist only blocks
  re-enrollment.
