# Enterprise OS × Contrast — verified facts and citations

Everything below was checked on 2026-08-05 against the official Contrast
documentation (docs.edgeless.systems/contrast, latest version 1.23) and the
official release artifacts (github.com/edgelesssys/contrast, v1.23.0). All
Contrast claims are quoted from those sources; **none of them is verified on
real TEE hardware in this repository** — local runs are simulations.

Sources are cited per claim; the short names are:

| Short | URL |
| --- | --- |
| [deploy-prep] | https://docs.edgeless.systems/contrast/howto/workload-deployment/deployment-file-preparation |
| [multi-runtime] | https://docs.edgeless.systems/contrast/howto/multi-runtime-class |
| [getting-started] | https://docs.edgeless.systems/contrast/getting-started/deployment |
| [service-mesh] | https://docs.edgeless.systems/contrast/architecture/components/service-mesh |
| [secrets] | https://docs.edgeless.systems/contrast/architecture/secrets |
| [tls] | https://docs.edgeless.systems/contrast/howto/workload-deployment/TLS-configuration |
| [coordinator] | https://docs.edgeless.systems/contrast/architecture/components/coordinator |
| [initializer] | https://docs.edgeless.systems/contrast/architecture/components/initializer |
| [manifest] | https://docs.edgeless.systems/contrast/architecture/components/manifest |
| [generate] | https://docs.edgeless.systems/contrast/howto/workload-deployment/generate-annotations |
| [hardening] | https://docs.edgeless.systems/contrast/howto/hardening |
| [runtime-deploy] | https://docs.edgeless.systems/contrast/howto/workload-deployment/runtime-deployment |
| [coordinator.yml] | https://github.com/edgelesssys/contrast/releases/download/v1.23.0/coordinator.yml |
| [runtime-snp.yml] | https://github.com/edgelesssys/contrast/releases/download/v1.23.0/runtime-metal-qemu-snp.yml |
| [cli-install] | https://docs.edgeless.systems/contrast/howto/install-cli |

## 1. runtimeClassName

- The placeholder name is `contrast-cc`: *"To specify that a workload (pod,
  deployment, etc.) should be executed with Contrast, add
  `runtimeClassName: contrast-cc` … This is a placeholder name that will be
  replaced by a versioned `runtimeClassName` when generating policies."*
  [deploy-prep]
- `contrast generate` rewrites the placeholder to the platform's versioned
  RuntimeClass; on bare-metal SEV-SNP the CLI is invoked with
  `--reference-values metal-qemu-snp`. [getting-started]
- Versioned names (higher-specificity placeholders taken as-is by `generate`),
  table in [multi-runtime]:
  `contrast-cc-metal-qemu-snp`, `contrast-cc-metal-qemu-snp-gpu`,
  `contrast-cc-metal-qemu-tdx`, `contrast-cc-metal-qemu-tdx-gpu`.
- The RuntimeClass actually installed in the cluster is hash-suffixed: the
  official runtime YAML for SEV-SNP installs `RuntimeClass`
  `contrast-cc-metal-qemu-snp-75d09030` [runtime-snp.yml]; the docs show the
  node-restricted classes as `contrast-cc-metal-qemu-snp-<hash>` /
  `contrast-cc-metal-qemu-tdx-<hash>` [multi-runtime].
- Memory request == limit: *"To prevent Kubernetes from over-commiting nodes,
  set the memory request to the same value as the limit."* [getting-started];
  *"the accounting is only correct if the request is equal to the limit."*
  [deploy-prep]. Contrast computes the CVM size from the sum of container
  memory `limits` plus a static `RuntimeClass` overhead. [deploy-prep]

## 2. Annotations the Initializer / Coordinator honor

- `contrast.edgeless.systems/workload-secret-id` — overrides the per-workload
  secret identity used (together with the Coordinator's secret seed) to derive
  the workload secret; defaults to the qualified Kubernetes resource name.
  [secrets] [manifest] (`Policies.*.WorkloadSecretID`)
- `contrast.edgeless.systems/servicemesh-ingress` — format
  `<name>#<port>#<disable-TLS> || DISABLED`; multiple entries separated by `##`;
  empty string `""` = enforce mTLS on all incoming; `<name>#port#false` =
  reachable from outside the mesh, TLS still terminated by Envoy but no client
  certificate required; `<name>#port#true` = no TLS at all on that port;
  `DISABLED` cannot be combined with other entries. [service-mesh]
- `contrast.edgeless.systems/servicemesh-egress` — format
  `<name>#<chosen IP>:<chosen port>#<original-hostname-or-ip>:<original-port>`,
  multiple entries `##`; an empty value is an error at `contrast generate`.
  [service-mesh]
- `contrast.edgeless.systems/servicemesh-admin-interface-port` — optional Envoy
  admin interface port. [service-mesh]
- Presence of either ingress or egress annotation causes `contrast generate` to
  inject the service-mesh sidecar (env `CONTRAST_INGRESS_PROXY_CONFIG`,
  `CONTRAST_EGRESS_PROXY_CONFIG`, `CONTRAST_ADMIN_PORT`). [service-mesh]
- Also documented: `contrast.edgeless.systems/secure-pv` (encrypted block
  device), `contrast.edgeless.systems/skip-initializer` [secrets] [generate];
  `contrast.edgeless.systems/expose-service` (coordinator LoadBalancer
  annotation) [coordinator.yml]. Not used by this overlay.

### Coordinator services / ports

- Two services: `coordinator` (LoadBalancer, user API for the CLI, backs all
  replicas) and `coordinator-ready` (only ready Coordinators; mesh API used by
  Initializers). [coordinator]
- Official `coordinator.yml` (v1.23.0) exposes on both services:
  1313 `userapi`, 1314 `httpapi`, 7777 `meshapi`, 8200 `transitapi`
  (transit secrets API — *"served on Coordinator port 8200"* [secrets]).
  [coordinator.yml]
- The Initializer connects to `coordinator-ready` *"in its own namespace until
  it receives a successful response"*; pods stay `Init` until a manifest is
  set. [initializer] The manual Initializer example sets
  `COORDINATOR_HOST=coordinator-ready`. [generate]

## 3. Where the Initializer writes the workload secret seed and TLS config

- *"The Coordinator provides each workload a secret seed during attestation …
  written to the `secrets/workload-secret-seed` path under the shared Kubernetes
  volume `contrast-secrets`."* [secrets]
- The volume is mounted at `/contrast` (the manual Initializer injection and the
  service-mesh sidecar both mount `contrast-secrets` at `/contrast`; the
  sidecar example shows `volumeMounts: [{ name: contrast-secrets,
  mountPath: /contrast }]`). [generate] [service-mesh]
- ⇒ full seed path = `/contrast/secrets/workload-secret-seed`. This is the
  exact path used in our `ENTERPRISE_KEY_SOURCE=contrast-seed:…` value — it is
  documented, not invented.
- TLS config is written by the Initializer into the same volume: the Go
  integration example reads `/contrast/tls-config/mesh-ca.pem`,
  `/contrast/tls-config/certChain.pem`, `/contrast/tls-config/key.pem`. [tls]
- The volume is declared as `emptyDir` (the manual example uses
  `emptyDir: { medium: Memory }`) and is *populated by the Initializer, never
  by the workload manifest* — matching our overlay's read-only
  `contrast-secrets` emptyDir. [generate]

## 4. Digest-pinned images

- *"Container image references from Kubernetes resource definitions are taken
  into account when generating the policy. A mutable reference may lead to
  policy failures or unverified image content, depending on the Contrast
  runtime. Reliability and security can only be ensured with a full image
  reference, including digest."* [hardening]
- `contrast generate` pulls the images to derive the policies, so a mutable tag
  would also make policy generation unstable across runs. [generate]
- Our base therefore keeps digest placeholders (`$…_DIGEST`) and the contrast
  overlay render **fails** unless every image is `@sha256:`-pinned.

## 5. `contrast generate` / apply flow and policy inputs

- CLI install: download the release binary and place it on `PATH`. [cli-install]
- `contrast generate --reference-values metal-qemu-snp resources/`:
  - injects the Initializer into every workload with the `contrast-cc` runtime
    class and the service mesh into every workload with mesh annotations
    [generate];
  - generates execution policies, wraps them in initdata documents, and adds
    them as pod annotations [generate];
  - creates `manifest.json` (trusted reference values: `Policies` with
    `SANs` / `WorkloadSecretID` / `Role`, `ReferenceValues.snp|tdx`,
    `WorkloadOwnerPubKeys`, `SeedshareOwnerPubKeys`) [manifest];
  - additionally creates `rules.rego` and `settings.json` (the basis of the
    runtime policies), `seedshare-owner.pem`, `workload-owner.pem`,
    `layers-cache.json` in the working directory. [generate]
- Then the resources are applied with `kubectl apply -f resources/`; workloads
  block in the initialization phase until a manifest is set. [getting-started]
- `contrast set -c "<coordinator>:1313" resources/` attests the Coordinator
  using the manifest's reference values and activates the manifest; the
  Coordinator then issues mesh certificates and workload secrets. [getting-started]
  (The documented CLI has `generate` / `set` / `verify` — there is no
  `contrast apply` subcommand in the current reference; "apply" in this repo
  means `kubectl apply` + `contrast set`.) [getting-started]
- `contrast verify -c "<coordinator>:1313" -m manifest.json` verifies the
  deployment and writes `mesh-ca.pem` etc. into `verify/`. [getting-started]

## 6. Design decisions derived from the above (and how they map to files)

- `base/` is platform-generic: no `runtimeClassName`, no
  `contrast.edgeless.systems/*` annotations, no attested key source. It is
  still hard: default-deny NetworkPolicies, non-root, read-only rootfs,
  digest placeholders, no Secrets.
- `overlay/contrast/` adds the documented seams; the backup CronJob uses the
  **same** `workload-secret-id` as the backend because the workload secret is
  derived from seed + ID [secrets] [manifest] — different IDs would produce
  different KEKs and the backup ciphertext could not be restored by the backend.
- `overlay/local/` is the SIMULATION-NOT-ATTESTED counterpart: same production
  code paths, dev-only key file, no runtime class, no Contrast bits.
- Everything here remains unverified on real hardware; a real deployment needs
  the runtime install [runtime-deploy], a live coordinator, and the CLI flow
  in §5.
