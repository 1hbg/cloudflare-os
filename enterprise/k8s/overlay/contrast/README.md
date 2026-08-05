# Contrast overlay (confidential computing)

This overlay turns the generic base (`enterprise/k8s/base/`) into a deployment
shaped for [Contrast](https://github.com/edgelesssys/contrast), Edgeless
Systems' confidential-container runtime for Kubernetes. It adds only the seams
Contrast documents — every value below is cited against the official Contrast
docs in `enterprise/k8s/NOTES.md`.

**This overlay is a wiring template, NOT attestation.** Nothing here is
verified on real TEE hardware. Producing an actually-attested deployment still
requires a live cluster, the Contrast runtime, and the CLI flow
(`contrast generate` → `kubectl apply` → `contrast set`; see NOTES.md §5).

## What the overlay adds

| Bit | Value | Notes |
| --- | --- | --- |
| `runtimeClassName` | `$CONTRAST_RUNTIME_CLASS` (default `contrast-cc-metal-qemu-snp`) | Versioned `contrast-cc-*` placeholder; the generic `contrast-cc` is replaced by `contrast generate` (NOTES.md §1). |
| `contrast.edgeless.systems/workload-secret-id` | `enterprise-os-backend-v1` (backend **and** backup) | Pins the workload secret identity; same ID for backup ⇒ identical KEK for the state-at-rest ciphertext (NOTES.md §2, §6). |
| `contrast.edgeless.systems/servicemesh-ingress` | `backend#9000#false` | Documented `<name>#<port>#<disable-TLS>` form: Envoy TLS-terminates 9000 but exempts the non-TEE frontend from client certs (NOTES.md §2). |
| `contrast-secrets` volume | `emptyDir`, mounted at `/contrast` (read-only) | Populated by the Contrast Initializer, never by us (NOTES.md §3). |
| `ENTERPRISE_KEY_SOURCE` | `contrast-seed:/contrast/secrets/workload-secret-seed` | Attested seed → HKDF KEK for state-at-rest encryption (NOTES.md §3). |
| `contrast-coordinator-egress` NetworkPolicy | mesh API 7777, transit API 8200 | Initializer ↔ `coordinator-ready`; workloads may call transit (NOTES.md §4). |

The frontend stays outside the TEE by default: it serves static content and
holds no sensitive state, so it keeps the smallest TCB. It reaches the backend
through the ingress exemption above; upgrading to full mTLS means moving the
frontend into a CVM, giving it a mesh egress annotation, and pointing the nginx
upstream at the local Envoy proxy address (NOTES.md §2).

## Render

```sh
cp enterprise/k8s/overlay/contrast/vars.example.env enterprise/k8s/overlay/contrast/vars.env
# ... fill in BACKEND_IMAGE_DIGEST / FRONTEND_IMAGE_DIGEST (from build-images.sh digests.env) ...
node enterprise/scripts/render-overlay.mjs \
  --overlay contrast \
  --vars enterprise/k8s/overlay/contrast/vars.env \
  --out enterprise/k8s/generated/contrast
```

The render **fails (exit 1)** when the contrast overlay is selected and:

1. image digests are missing (not `@sha256:`-pinned after render),
2. `runtimeClassName` is missing or still a placeholder after render,
3. `ENTERPRISE_KEY_SOURCE` is missing on the TEE workloads.

It also enforces memory request == limit on the TEE workloads (CVM sizing,
NOTES.md §1). The rendered `all.yaml` is then fed to the Contrast CLI:

```sh
contrast generate --reference-values metal-qemu-snp enterprise/k8s/generated/contrast/
kubectl apply -f enterprise/k8s/generated/contrast/
contrast set -c "<coordinator-ip>:1313" enterprise/k8s/generated/contrast/
```

Workloads stay in `Init` until a manifest is set on the Coordinator
(NOTES.md §5). This directory contains no live credentials and no real
attestation claims; all attestation claims quoted here are Contrast's own
documentation, and none of them is verified in this repository.
