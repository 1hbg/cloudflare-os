# Real-hardware test plan (AWS EKS + Contrast)

This plan runs exactly when AWS/EKS/Contrast access and real TDX/SEV-SNP hardware
are granted. Every step names the artifact it uses and the expected outcome. Local
results so far (2026-08-05): the E2E vertical slice, restart persistence, encrypted
backup (canary/tamper/wrong-key/replay) and manifest validation all pass against
self-hosted workerd — but **nothing here has been attested on real hardware**.

## 0. Preconditions

- Built images with digests: `enterprise/scripts/build-images.sh` (renders
  `enterprise/k8s/generated/`).
- `contrast` CLI (v1.23+ per docs.edgeless.systems/contrast) available in the cluster
  admin environment; cluster with CVM-capable nodes.
- State bucket (S3-compatible) created; its endpoint/CIDRs go into the
  NetworkPolicy placeholders. No static AWS keys: use pod identity / IRSA.

## 1. Provision EKS (or compatible) with confidential-capable workers

```sh
eksctl create cluster --name enterprise-os --region <region> \
  --nodegroup-name confidential --node-type <tdx|snp instance type> \
  --node-labels "contrast-cc=true"
```

## 2. Install Contrast

Per https://docs.edgeless.systems/contrast — install coordinator, set up
`contrast-setup` CLI, generate ReferenceValues for the platform (`metal-tdx` /
`metal-snp` as applicable), and `contrast apply` the coordinator.

## 3. Deploy the same signed OCI images

- `kubectl apply -f enterprise/k8s/generated/` (digest-pinned images).
- Backend pod must reach `Running` with the readiness probe passing. The Initializer
  must attest the pod against the manifest before the container starts.

## 4. Generate / apply the Contrast manifest

- `contrast generate` with the rendered manifests + policies pinning image digests,
  env, args. `contrast apply` the generated manifest + `rules.rego`.
- Assert: `contrast verify` reports the backend and backup workloads as attested
  with the expected runtime class and policies.

## 5. Verify genuine attestation

- `contrast verify` (or `kubectl describe pod` showing Initializer success) —
  genuine hardware attestation, not simulation. The pod must receive
  `/contrast/secrets/workload-secret-seed` (hex seed) written by the initializer.

## 6. Verify correct policy releases the key

- Backend log line `key source OK: mode=production keyId=...` (from
  `key-source.mjs verify` in the entrypoint) with the seed-derived KEK.
- Encrypted backup CronJob runs: `backup OK: epoch=N keyId=...`; bucket objects are
  JSON envelopes (`{"v":1,...`), never plaintext.

## 7. Verify wrong image / measurement / policy denies the key

- Deploy the same manifests with a tampered image digest or a policy pinning a
  different measurement; the pod must stay in Init (fail closed), no key material
  released, backend never starts.
- Deploy with `ENTERPRISE_MODE=dev` / `ENTERPRISE_DEV_KEY` set: production image
  entrypoint must refuse to start.

## 8. Execute the workspace/Gadget flow

- Port-forward/ingress to the frontend; run the browser flow or
  `packages/workshop-backend/scripts/e2e-selfhost.mjs create` against the ingress
  URL; gadget code must execute (ping -> pong) and write state.

## 9. Restart / reschedule

- `kubectl rollout restart deployment/enterprise-os-backend` — same pod storage:
  state must survive (run `e2e-selfhost.mjs verify`).
- `kubectl delete pod` (reschedule onto another node): emptyDir is recreated; the
  restore path must rehydrate state from the encrypted bucket (boot-time restore),
  then `e2e-selfhost.mjs verify` must pass again.

## 10. Inspect S3 and logs for plaintext

- Download bucket objects: assert they are ciphertext envelopes containing none of
  the canary strings from the test state (re-run the canary check from
  `enterprise/tests/backup.test.mjs` against the real bucket).
- Check backend + backup pod logs for key material, tokens, or prompt content
  (must be absent; the `no key material in logs` test is the local proxy).
- Exercise the SigV4 S3 adapter (not covered locally): real PUT/GET/LIST round trip.

## 11. Destroy resources

- Delete the bucket objects, `kubectl delete -f enterprise/k8s/generated/`, delete
  the cluster. Rotate any pod-identity role created for the test.

## Rollback note

Steps 9-10 also determine the freshness story: until a monotonic external counter
(external coordinator, S3 Object Lock, or versioned bucket with retention) is wired
in, restoring an older snapshot after a full wipe is possible. Decide and implement
before treating the bucket as an append-only trusted log.
