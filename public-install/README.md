# k8shealth - install files

Everything needed to run the k8shealth manager and agent in your own Kubernetes cluster.
Container images and Helm charts are published to GitHub Container Registry (`ghcr.io/k8shealth`).

| Path | What |
|---|---|
| `charts/health-manager` | The manager (dashboard + API), with an optional bundled MySQL |
| `charts/k8shealth-agent-script` | ConfigMap holding `health-agent.sh`, cloned into each namespace that has monitored pods |
| `charts/k8shealth-policy` | Kyverno policy that injects the agent sidecar into pods labelled `k8shealth.io/enabled: enabled` (optionally bundles Kyverno) |
| `demo/demo-workloads.yaml` | Three small demo apps with checks, one failing on purpose |
| `install.sh` | One-command install of all of the above |

## Quick start

```sh
./install.sh
kubectl -n k8shealth port-forward svc/health-manager 8080:80   # then open http://localhost:8080
kubectl apply -f demo/demo-workloads.yaml
```

Requires `kubectl` and `helm` (3.8+) pointed at the cluster. The full step-by-step guide, including
cloud-specific setup (EKS, AKS, GKE, bare metal), is at https://k8shealth.io/quickstart.

## Monitor your own pods

Label the pod template and describe the checks in an annotation:

```yaml
metadata:
  labels:
    k8shealth.io/enabled: "enabled"
  annotations:
    k8shealth.io/health-agent-checks: |
      [{"name":"Health","kind":"http","value":{"url":"http://localhost:8080/actuator/health","statusCode":"200"}}]
```

Supported check kinds: `http`, `mysql`, `postgres`, `redis`, `mongodb`, `kafka`, `file`.

## Restart and redeploy from the dashboard

Off by default. **Restart this pod** evicts one pod; **Redeploy all pods** restarts a whole Deployment, StatefulSet
or DaemonSet by its own rollout strategy. Users need the matching permission and two-step verification. Redeploy
also needs Kubernetes 1.27+ and the policy chart's redeploy rule, so turn that on first (`helm list -A` shows its
release name; Helm 3.14+):

```sh
helm upgrade k8shealth-policy ./charts/k8shealth-policy -n k8shealth --reset-then-reuse-values --set redeploy.enabled=true
helm upgrade k8shealth ./charts/health-manager -n k8shealth --reset-then-reuse-values \
  --set podRestart.enabled=true --set 'podRestart.namespaces={shop,web}' \
  --set redeploy.enabled=true --set 'redeploy.namespaces={shop,web}'
```

## Install options

`install.sh` reads these environment variables (all optional):

- `K8SH_MANAGER_IMAGE`, `K8SH_AGENT_IMAGE` - use your own mirror of the images
- `K8SH_MANAGER_CHART` - path to a different manager chart
- `K8SH_INGRESS_HOST` - expose the dashboard through an Ingress (a hostname, or `any`); optional `K8SH_INGRESS_CLASS` (default `nginx`) and `K8SH_INGRESS_ALLOW` (comma-separated source CIDRs, ingress-nginx; the installer adds the cluster pod network so secure-tunnel sign-in is not blocked, override with `K8SH_POD_CIDR`). Off by default: use `kubectl port-forward`, and put the dashboard behind your own authentication/TLS before exposing it

## License

Apache License 2.0 - see [LICENSE](LICENSE). The k8shealth manager image is distributed separately under its own terms.
