# Contrast on AWS EKS — Deployment Artifacts & Key-Release Surface Map

Scout: `ContrastArtifacts` · Research date: 2026-08-05 · Docs version investigated: **Contrast 1.23** (latest, versionless URLs at docs.edgeless.systems/contrast) · Source: `edgelesssys/contrast@v1.23.0` (cloned to /tmp/librarian-contrast).

Purpose: author the groundwork in-repo (manifests, policies, key-release seam) **without creating AWS resources**. Everything below is either an offline-authorable artifact or a documented placeholder to fill at live-cluster time.

---

## 1. Deployment model — how a workload becomes confidential

**No operator, no mutating webhook, no namespace labels.** Confidentiality is opt-in per pod via `runtimeClassName`; the rest is tooling applied at `contrast generate` time. Marker chain:

1. Author the Deployment with `runtimeClassName: contrast-cc` (placeholder; docs: "This is a placeholder name that will be replaced by a versioned `runtimeClassName` when generating policies").
2. `contrast generate --reference-values metal-qemu-snp resources/` then:
   - rewrites `contrast-cc` → versioned handler `contrast-cc-metal-qemu-snp` (`cli/cmd/generate.go:760-761`; valid names in `internal/platforms/platforms.go:147-157`: `contrast-cc-metal-qemu-snp`, `-tdx`, `-snp-gpu`, `-tdx-gpu`),
   - injects the **Contrast Initializer** init container into every pod with that runtime class,
   - injects the **service-mesh proxy** init container into pods that carry service-mesh annotations,
   - adds the **initdata annotation** `io.katacontainers.config.hypervisor.cc_init_data` (base64 TOML; `internal/kuberesource/constants.go:52-53`; applied at `cli/cmd/generate.go:482`) whose SHA-256 becomes the VM's `HOSTDATA`/`MRCONFIGID`,
   - emits `manifest.json` (Coordinator reference values) + workspace keys (`seedshare-owner.pem`, `workload-owner.pem`) + `rules.rego`, `settings.json`, `layers-cache.json`.

**Cluster-side install (not offline-authorable):** apply `runtime-metal-qemu-snp.yml` from the release — installs `RuntimeClass`, `node-installer` DaemonSet (containerd shim `containerd-shim-contrast-cc-v2`, QEMU/cloud-hypervisor VMM, pod-VM image, containerd reconfig) in `contrast-system`, plus `coordinator.yml` (Coordinator StatefulSet + Services + RBAC). Prereqs per node: kernel ≥ 6.11, containerd ≥ 2.0, `/opt` writable, cgroupsv2.

### Manifest shape (source: emojivoto-demo.yml release asset + docs)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: emoji
spec:
  template:
    metadata:
      annotations:
        contrast.edgeless.systems/servicemesh-ingress: ""   # mTLS on all inbound ports
        # contrast.edgeless.systems/servicemesh-egress: "name#127.137.0.1:8081#svc:8080##..."
        # contrast.edgeless.systems/workload-secret-id: my-stable-id   # pin derived key
        # contrast.edgeless.systems/secure-pv: "device:mount"          # LUKS-encrypted Block PV
    spec:
      runtimeClassName: contrast-cc        # → contrast-cc-metal-qemu-snp after generate
      containers:
        - name: app
          image: registry/app:v1@sha256:...   # MANDATORY digest pin (unpinned unsupported)
          resources:
            requests: { memory: 800Mi }        # request MUST equal limit
            limits:   { memory: 800Mi }
```

- **Images MUST be digest-pinned**: "unpinned images aren't supported" — the in-VM image puller verifies manifest+layer digests; policy enforces the exact digest observed at generate time.
- **Memory**: request == limit (node accounting correctness); CVM memory = sum of container limits + static RuntimeClass overhead (docs example: 256Mi). Each pod needs ≥ 1 CPU (fractional CPU rounded up).
- **Volumes**: no hostFS sharing; only `configMap`, `downwardAPI`, `emptyDir`, `projected`, `secret` + `volumeMode: Block` PVs. HostPath/image data is copied in, never written back.
- **Service mesh annotations** (format from service-mesh docs):
  - `contrast.edgeless.systems/servicemesh-ingress: "<name>#<port>#<disable-tls>"` (`""` = full mTLS; `DISABLED`; `##`-separated).
  - `contrast.edgeless.systems/servicemesh-egress: "<name>#<chosen 127.0.0.0/8 IP>:<port>#<original host>:<original port>"` — app must point at the proxy address.
  - Presence of either injects the proxy sidecar; a systemd unit inside the pod-VM installs a **deny-all incoming rule before any container starts** ("Service mesh startup enforcement") — deny-by-default even before the mesh is up.
- **Coordinator** (from `coordinator.yml` release asset): StatefulSet, 1 replica (scale ≥3 for HA), `runtimeClassName: contrast-cc`, NET_ADMIN, ports **1313 userapi / 1314 httpapi / 7777 meshapi / 8200 transitapi**; RBAC Role = `configmaps` get/create/update/watch + `pods` get/list; Service `coordinator` (LoadBalancer, `publishNotReadyAddresses`) + `coordinator-ready` (selects ready pods only, for initializers).
- **Namespace**: workloads can be in any namespace; the initializer resolves `coordinator-ready` in **its own namespace** (env `COORDINATOR_HOST` is the seam if the Coordinator lives elsewhere).

## 2. Attestation & key release (Coordinator / initializer / manifest / policies)

**Flow (docs Trust section):** CLI generates policy → pod annotated with initdata → containerd/Kata boots CVM with initdata digest as `HOSTDATA`/`MRCONFIGID` → initdata-processor verifies digest and hands the OPA (Rego) policy to the Kata agent (which gates all host→guest API calls: image digests, args, env) → Initializer requests a mesh cert from the Coordinator over the mesh API (`coordinator-ready:7777`) → Coordinator attests the report against the manifest `ReferenceValues` AND checks the pod's `HOSTDATA`/`MRCONFIGID` matches a permitted **policy hash** → on success issues mesh cert + **workload secret seed**.

**Coordinator/KBS role:** central remote-attestation service AND CA. Stateless (secret seed derived from HKDF(secret seed, workloadSecretID)); manifest history persisted in `ConfigMap`s (content-addressed SHA-256, signed chain = Merkle tree); states: uninitialized → recovery → ready. No KBS/attestation service outside the cluster: "a Contrast deployment is self-contained."

**Policy format & image references:**
- `manifest.json` (JSON, generated): `Policies` keyed by **policy hash** (= SHA-256 of the initdata document = HOSTDATA/MRCONFIGID value), each with `SANs`, `WorkloadSecretID` (default: qualified resource name, e.g. `apps/v1/Deployment/default/web`), `Role` (only `coordinator` used); `ReferenceValues.snp|tdx` (TrustedMeasurement/APEIP/MinimumTCB/GuestPolicy/PlatformInfo/AllowedChipIDs, or MrTd/MrSeam/Rtmrs/Xfam…); `WorkloadOwnerPubKeys` (authenticates manifest updates); `SeedshareOwnerPubKeys` (recovery).
- Workload "policy" = generated **Rego** (`rules.rego` + `settings.json` data from PodSpec): enforces exact image digest, command/args, env set; "Executing additional processes in a container is prohibited." ConfigMaps/Secrets referenced in the PodSpec are folded in.
- Coordinator accepts a workload only if its attestation matches one of the listed reference-value sets *and* its initdata hash is in `Policies`.

**"Fail closed without attested key release" — operational semantics (source-verified):**
- The Initializer (init container) loops every 5 s calling `NewMeshCert` against `coordinator-ready` until it succeeds (`initializer/main.go:105-148`). No manifest set / attestation mismatch → error → retry forever → **pod stuck in `Init` phase**: "workload pods with an initializer will stay in the `Init` phase until a Coordinator manifest is set that allows their specific configuration."
- On success it writes `/contrast/tls-config/{mesh-ca.pem,certChain.pem,key.pem,coordinator-root-ca.pem}` and the hex-encoded workload secret to **`/contrast/secrets/workload-secret-seed`** (`initializer/main.go:34-35,174-191`).
- The OPA policy inside the guest independently blocks container start if image digests don't match the pinned ones; initdata-processor refuses mismatched HOSTDATA.
- => Application code must treat "no `/contrast/secrets/workload-secret-seed`" as fatal: the key legitimately never exists until the pod is attested.

## 3. Key-release seam — client-side encryption keyed by attestation (S3 use case)

S3 SSE is not the security boundary (cloud admin holds KMS/SSE keys). The design goal: a data-encryption key that exists **only inside an attested pod**. Contrast gives two seams:

**Seam A — workload secret seed (primary).** After attestation, the seed (hex) is at `/contrast/secrets/workload-secret-seed` in a shared in-memory `emptyDir` (`contrast-secrets`, mounted at `/contrast`). It is `HKDF(secret seed, WorkloadSecretID)` — stable across restarts, manifest updates, Coordinator recovery. Pin a stable ID per workload via annotation:

```yaml
metadata:
  annotations:
    contrast.edgeless.systems/workload-secret-id: os-storage-key
```

In-app: read seed → HKDF → derive KEK/DEK → client-side envelope-encrypt objects before PUT to S3 (wrap DEK under derived KEK; object stored with wrapped DEK + IV; S3 then only ever sees ciphertext). Rotate by changing the annotation (LUKS/PV data becomes unreadable on change — by design). Reference pattern: Contrast's own LUKS `secure-pv` uses exactly this seed-derived key (`contrast.edgeless.systems/secure-pv: "device:mount"` annotation + Block PV + emptyDir target).

**Seam B — Coordinator transit secrets engine (Vault-compatible).** Port **8200**, subset of OpenBao/Vault transit API; workload authenticates with its mesh cert; can only use the key named after its own `WorkloadSecretID`: `/v1/transit/encrypt/<id>` and `/v1/transit/decrypt/<id>`, optional `key_version` param for rotation. AES-256-GCM, random nonces (docs warn about nonce-reuse limits for high-volume use). The documented Vault/OpenBao auto-unseal pattern (`seal "transit" { address = "https://coordinator:8200" ... }`, key_name = WorkloadSecretID) is the canonical integration example.

**Placement of the seam in our codebase:** a `keySource` interface in the backend with two implementations — (a) file seed reader (`/contrast/secrets/workload-secret-seed` + HKDF, fail-closed on missing file) for Contrast runtime, (b) env/flag-injected key for celld/dev fallback. All S3 object crypto should consume keys only through that interface.

## 4. NetworkPolicy default-deny on EKS

Standard k8s `NetworkPolicy` (L3/L4, namespace-scoped) is supported by the Amazon VPC CNI since **v1.21.0** (both standard and admin-tier `ClusterNetworkPolicy`, `networking.k8s.aws/v1alpha1`). Default-deny pattern — one policy per namespace, empty rules (k8s semantics: any policy selecting a pod with an empty rules list denies everything not explicitly allowed):

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: os
spec:
  podSelector: {}          # all pods
  policyTypes: [Ingress, Egress]
```

Then allow-list, per workload:
- **Egress** to the Coordinator mesh API `coordinator-ready:7777` (same namespace or cross-namespace) — required for attestation/key release; egress to DNS; egress to container registries (images are pulled **inside the pod-VM**, so registry egress comes from pod IPs, not node); egress to the k8s API server (Coordinator needs `configmaps`/`pods`; initializer needs nothing else).
- **Ingress** only from peers that should talk to the pod (mesh mTLS already authenticates; the policy is the L3/L4 top cover).
- EKS caveats (from AWS docs): policies apply to EC2 Linux nodes only (no Fargate/Windows); IPv4 XOR IPv6; standalone pods without `ownerReferences` unreliable; max 24 port/protocol combos per CIDR; service port must equal container port for named ports; mind IMDS egress for anything using instance-role creds (our workloads use EKS Pod Identity / IRSA, which bypass IMDS). Alternatives: Calico or Cilium CNI (drop-in NetworkPolicy), or admin-tier `ClusterNetworkPolicy` for a cluster-wide baseline.

## 5. Offline-authorable vs live-cluster-only — placeholders

| Offline-authorable now (no AWS resources) | Needs live cluster / `contrast generate` / CLI |
|---|---|
| Deployments/StatefulSets: `runtimeClassName: contrast-cc`, digest-pinned images (pin at build/release time), memory req==limit, service-mesh annotations, `workload-secret-id`, `secure-pv` annotations | Versioned runtimeClassName `contrast-cc-metal-qemu-snp` (generate rewrites) |
| `coordinator.yml` (release artifact — already complete; namespace override via kustomize) | initdata annotation value (`io.katacontainers.config.hypervisor.cc_init_data`) — policy hash per pod |
| NetworkPolicies (default-deny + allow-lists) | `manifest.json` — `ReferenceValues` (TrustedMeasurement, MinimumTCB, APEIP) are platform/CPU-specific; MinimumTCB needs AMD firmware SVN data (`snphost show tcb`); MrSeam needs TDX module hash |
| Dockerfiles + image digest pins (use `docker buildx imagetools inspect` to capture digests) | Coordinator address `<lb-ip>:1313` (user API) for `contrast set` / `contrast verify`; LB IP is unknown until apply |
| ImagePuller auth Secret `contrast-node-installer-imagepuller-config` (TOML: basic auth / CA certs / mirror) if private registry | `seedshare-owner.pem` + `workload-owner.pem` (generated into workspace by CLI; must be kept out of repo!) |
| `runtime-metal-qemu-snp.yml` + `node-installer-target-config-*.yml` (release assets; k3s/RKE2 variants exist, EKS uses default containerd config) | SANs (e.g., LB IP for frontend certs) — added to manifest after `contrast set` |
| | `rules.rego` / `settings.json` / `layers-cache.json` (CLI derives from images + PodSpec; requires registry access with basic auth on the operator machine) |

**Placeholders to keep templated in-repo:** `__RUNTIME_CLASS__` (`contrast-cc-metal-qemu-snp`), `__COORDINATOR_ADDR__` (`<lb-ip>:1313`), `__COORDINATOR_NAMESPACE__`/`__WORKLOAD_NAMESPACE__`, `__WORKLOAD_SECRET_ID__`, `__INITDATA__` (per-pod, generate-time), `__MIN_TCB__` / `__TRUSTED_MEASUREMENT__` (platform-specific), coordinator/initializer/proxy image digests (per Contrast release; initializer example: `ghcr.io/edgelesssys/contrast/initializer:v1.23.0@sha256:a85aaedd…`).

**Notable constraints for our design:** (a) CLI is Linux-only; (b) registry auth for in-VM pulls is limited (single per-runtime-class config, basic-auth only, configured via the node-installer Secret — public images avoid this); (c) `contrast generate` pulls every image on the operator machine (network + registry creds needed at authoring time); (d) policy cannot enforce container startup order or volume contents (ConfigMap/Secret mounts are not integrity-checked — don't put secrets in ConfigMaps); (e) no CPU limits ("Adding a resource request for CPUs" was an attestation-failure risk on bare metal in earlier versions; current docs remove the CPU-limits caveat but keep request==limit memory guidance); (f) AWS-specific: Contrast docs scope public cloud to **bare-metal instances** (features-limitations: "Public cloud is limited to cloud vendors providing the required hardware as bare-metal instances"); AWS currently documents SEV-SNP on m6a/c6a/r6a (dedicated hosts + shared tenancy, non-metal, VCEK/VLEK) — nested virtualization (needed by Kata CVM) requires a `.metal`/dedicated-host flavor with SNP exposed to the guest, so **verify current EC2/EKS bare-metal SNP availability in the field** (AWS expanded dedicated-host SNP support July 2026). AWS Marketplace lists Contrast for EKS. Nitro Enclaves unsupported under SNP on AWS ("Hibernation and Nitro Enclaves aren't supported") — consistent with the ban on Nitro/Dstack anyway.

## 6. Doc URLs (verified live 2026-08-05)

- Intro: https://docs.edgeless.systems/contrast/getting-started/overview (v1.23)
- Workload deployment: https://docs.edgeless.systems/contrast/getting-started/deployment
- Prepare deployment files: https://docs.edgeless.systems/contrast/howto/workload-deployment/deployment-file-preparation
- Generate annotations: https://docs.edgeless.systems/contrast/howto/workload-deployment/generate-annotations
- Runtime: https://docs.edgeless.systems/contrast/architecture/components/runtime
- Initializer: https://docs.edgeless.systems/contrast/architecture/components/initializer
- Coordinator: https://docs.edgeless.systems/contrast/architecture/components/coordinator
- Manifest: https://docs.edgeless.systems/contrast/architecture/components/manifest
- Policies: https://docs.edgeless.systems/contrast/architecture/components/policies
- Secrets & recovery: https://docs.edgeless.systems/contrast/architecture/secrets
- Service mesh: https://docs.edgeless.systems/contrast/architecture/components/service-mesh
- Features/limitations: https://docs.edgeless.systems/contrast/architecture/features-limitations
- Cluster setup (bare metal): https://docs.edgeless.systems/contrast/howto/cluster-setup/bare-metal
- Vault/transit: https://docs.edgeless.systems/contrast/howto/vault
- Registry auth: https://docs.edgeless.systems/contrast/howto/registry-authentication (also repo: docs/docs/howto/registry-authentication.md)
- Release assets v1.23.0: https://github.com/edgelesssys/contrast/releases/tag/v1.23.0
- AWS SEV-SNP: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/sev-snp.html
- EKS network policy: https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy.html
- Contrast on AWS Marketplace: https://aws.amazon.com/marketplace/pp/prodview-s5ubacqa7gxf2

## 7. Key source citations (edgelesssys/contrast@v1.23.0, clone at /tmp/librarian-contrast)

- `internal/kuberesource/constants.go:7,17-53` — annotation keys incl. `io.katacontainers.config.hypervisor.cc_init_data` (line 53), `workload-secret-id`, `secure-pv`, `servicemesh-{ingress,egress}`, `skip-initializer`.
- `cli/cmd/generate.go:760-761` — runtimeClassName `contrast-cc` → defaultHandler patch; `:482` — initdata annotation injection.
- `internal/platforms/platforms.go:147-157` — runtime class name grammar (`contrast-cc-metal-qemu-snp[-gpu]` etc.).
- `initializer/main.go:34-35` — `/contrast/secrets/workload-secret-seed`; `:105-148` — 5s retry loop on `NewMeshCert` (fail-closed); `:174-191` — cert + seed writes.
- Release assets (v1.23.0): `coordinator.yml` (ports 1313/1314/7777/8200, RBAC, Services), `emojivoto-demo.yml` (digest-pinned, req==limit, mesh annotations), `runtime-metal-qemu-snp.yml`, `node-installer-target-config-{k3s,rke2}.yml`.
