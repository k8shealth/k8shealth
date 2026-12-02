# k8shealth - Kubernetes health monitoring from inside every pod

k8shealth runs health checks **inside your pods** with a lightweight sidecar agent, so it can reach the things an external pinger cannot: internal services, private endpoints and mounted volumes. A self-hosted manager collects the results into one dashboard with incidents, alerting and escalation.

This repository holds the open-source agent, the Helm charts and the installer. Website and docs: https://k8shealth.io

![k8shealth dashboard: pods with pass and fail status, check history, uptime, memory use, health score and ongoing incidents](https://k8shealth.io/img/landing/dashboard.webp)

## What it checks

The agent runs these check kinds from inside the container:

`http` · `mysql` · `postgres` · `redis` · `mongodb` · `kafka` · `file`

You describe the checks in one pod annotation. There are no code changes to your app.

## Quick start

You need `kubectl` and `helm` (3.8+) pointed at a cluster.

```sh
cd public-install
./install.sh
kubectl -n k8shealth port-forward svc/health-manager 8080:80   # then open http://localhost:8080
kubectl apply -f demo/demo-workloads.yaml                      # three demo apps, one failing on purpose
```

Cloud-specific steps (EKS, AKS, GKE, bare metal) are in the [quickstart](https://k8shealth.io/quickstart).

## Monitor your own pods

Label the pod template and describe the checks in an annotation. A Kyverno policy from this repo injects the agent sidecar for you:

```yaml
metadata:
  labels:
    k8shealth.io/enabled: "enabled"
  annotations:
    k8shealth.io/health-agent-checks: |
      [{"name":"Health","kind":"http","value":{"url":"http://localhost:8080/actuator/health","statusCode":"200"}}]
```

## What you get

- **Checks from inside the pod**, not only from outside the cluster.
- **Multi-cluster dashboard** with a per-deployment health score and an incident timeline.
- **Alerting and escalation policies** with on-call rotation, delivered to Slack, Microsoft Teams, Telegram and more.
- **Self-hosted and private.** The manager and agents run in your infrastructure, and agent data stays there.

![k8shealth incident history: failing checks by deployment and pod with start time and duration, an incident timeline and a maintenance window](https://k8shealth.io/img/landing/incidents.webp)

## Guides

- [Kubernetes liveness, readiness and startup probes](https://k8shealth.io/guides/kubernetes-liveness-readiness-startup-probes)
- [Check a database connection from a Kubernetes pod](https://k8shealth.io/guides/check-database-connection-from-kubernetes-pod)
- [Monitor Kubernetes pods without Prometheus](https://k8shealth.io/guides/monitor-kubernetes-pods-without-prometheus)
- [Spring Boot health checks on Kubernetes](https://k8shealth.io/guides/spring-boot-health-checks-kubernetes)
- [Stop false alerts from Kubernetes health checks](https://k8shealth.io/guides/stop-false-alerts-kubernetes-health-checks)
- [Inject a sidecar with a Kyverno policy](https://k8shealth.io/guides/inject-sidecar-with-kyverno)

## How it compares

- [Kubernetes health monitoring tools compared](https://k8shealth.io/compare/kubernetes-health-monitoring-tools-compared)
- [Uptime Kuma alternative for Kubernetes](https://k8shealth.io/compare/uptime-kuma-alternative-for-kubernetes)
- [Gatus alternative for Kubernetes](https://k8shealth.io/compare/gatus-alternative-for-kubernetes)
- [Kuberhealthy and Canary Checker alternative](https://k8shealth.io/compare/kuberhealthy-canary-checker-alternative)

## Repository layout

- `health-agent-go/` - the open-source agent (Go).
- `public-install/` - installer, Helm charts and a demo workload. Start with [public-install/README.md](public-install/README.md).

## License

The k8shealth manager is distributed as a container image (`ghcr.io/k8shealth/health-manager`) under the proprietary [Manager EULA](MANAGER-EULA.md); it is not open source. The agent, charts and scripts in this repository are licensed under the Apache License 2.0, see [LICENSE](LICENSE).

Copyright 2026 Myfxbook Ltd.
