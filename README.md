# Kubernetes Hardening Lab

A hands-on lab for learning Kubernetes security through progressive infrastructure hardening.

The lab includes a deliberately vulnerable application (Phoenix) with Remote Code Execution. Instead of fixing the code, you harden the infrastructure to make the vulnerability unexploitable.

## Architecture

```mermaid
graph TB
    subgraph "Developer Workstation"
        DEV[Developer]
    end

    subgraph "Git + CI/CD Server"
        GITEA[Gitea]
        RUNNER[Gitea Actions Runner]
    end

    subgraph "Registry Server"
        HARBOR[Harbor Registry]
    end

    subgraph "Kubernetes Cluster"
        ARGOCD[ArgoCD]

        subgraph "web namespace"
            PHOENIX[Phoenix App<br/>RCE - Privileged]
        end

        subgraph "payments namespace"
            PAYAPI[Payment API]
            CHECKOUT[Checkout Service]
        end
    end

    DEV -- git push --> GITEA
    GITEA -- triggers --> RUNNER
    RUNNER -- docker build + push --> HARBOR
    RUNNER -- updates deployment YAML --> GITEA
    ARGOCD -- watches deployments repo --> GITEA
    ARGOCD -- syncs manifests --> PHOENIX
    ARGOCD -- syncs manifests --> PAYAPI
    ARGOCD -- syncs manifests --> CHECKOUT
    HARBOR -- pulls images --> PHOENIX
    HARBOR -- pulls images --> PAYAPI
    HARBOR -- pulls images --> CHECKOUT
    CHECKOUT -- polls /transactions --> PAYAPI
```

## Repo Structure

```
k8s-hardening-lab/
├── apps/                  # Application source code
│   ├── phoenix/           # Vulnerable app with RCE (the target)
│   ├── payment-api/       # Internal payment service (lateral movement target)
│   └── checkout/          # Microservice that polls payment-api
├── deployments/           # Kubernetes manifests (ArgoCD syncs from here)
│   ├── phoenix/           # Deployment, RBAC, Service
│   ├── payment-api/       # Deployment, Service
│   └── checkout/          # Deployment
├── attack-scripts/        # Attack simulation scripts (Day 1, 2, 3)
├── harbor/                # Harbor container registry setup
├── gitea/                 # Gitea git hosting + CI/CD setup
└── argocd/                # ArgoCD Application manifests
```

## Prerequisites

- A Kubernetes cluster (any provider)
- Docker
- Python 3.x (for attack scripts)
- A server (or VM) for Harbor and Gitea

## Setup

### 1. Gitea (Git Hosting + CI/CD)

Use `gitea/docker-compose.yml` to run Gitea with PostgreSQL.

1. Update `docker-compose.yml`: set `ROOT_URL`, `DOMAIN`, `SSH_DOMAIN` to your domain, set database passwords
2. Run `docker compose up -d`
3. Complete the initial setup at `http://your-server:3000`
4. Create four repositories: `phoenix`, `payment-api`, `checkout`, `deployments`
5. Push the contents of each `apps/<name>/` directory to its corresponding Gitea repo
6. Push the contents of `deployments/` to the `deployments` repo
7. Set up a Gitea Actions runner ([docs](https://docs.gitea.com/usage/actions/act-runner))
8. Configure repository secrets: `HARBOR_TOKEN`, `HARBOR_USERNAME`, `DEPLOY_TOKEN`
9. Configure repository variables: `HARBOR_PROJECT`

Official docs: https://docs.gitea.com/installation/install-with-docker

### 2. Harbor (Container Registry)

Use `harbor/` for the Harbor configuration reference.

1. Download the Harbor offline installer from https://github.com/goharbor/harbor/releases
2. Copy `harbor/harbor.yml` and update: hostname, passwords, cert paths
3. Run the Harbor installer (`./install.sh`)
4. The `harbor/docker-compose.yml` is a reference for the running stack

**Note:** Do not put Harbor behind Cloudflare. Cloudflare's upload size limits will cause Docker image pushes to fail with request size exceeded errors. Point your DNS directly at the server.

Official docs: https://goharbor.io/docs/2.12.0/install-config/

### 3. ArgoCD (GitOps)

1. Install ArgoCD on your Kubernetes cluster:
   ```bash
   kubectl create namespace argocd
   kubectl apply -n argocd -f https://raw.githubusercontent.com/argoproj/argo-cd/stable/manifests/install.yaml
   ```
2. Reduce the polling interval so changes sync faster (default is 3 minutes):
   ```bash
   kubectl -n argocd patch configmap argocd-cm --type merge -p '{"data":{"timeout.reconciliation":"10s"}}'
   kubectl -n argocd rollout restart deployment argocd-repo-server
   ```
3. Update `argocd/applications.yaml` with your Gitea URL and org name, then apply:
   ```bash
   kubectl apply -f argocd/applications.yaml
   ```

Official docs: https://argo-cd.readthedocs.io/en/stable/getting_started/

### 4. Kubernetes Namespaces and Secrets

Create the required namespaces and image pull secrets:

```bash
kubectl create namespace web
kubectl create namespace payments

# Create Harbor pull secret in each namespace
kubectl create secret docker-registry harbor-secret \
  --docker-server=YOUR_REGISTRY \
  --docker-username=YOUR_USER \
  --docker-password=YOUR_PASSWORD \
  -n web

kubectl create secret docker-registry harbor-secret \
  --docker-server=YOUR_REGISTRY \
  --docker-username=YOUR_USER \
  --docker-password=YOUR_PASSWORD \
  -n payments

# Create Phoenix config (the RCE path)
kubectl create configmap phoenix-config \
  --from-literal=DEBUG_PATH=your-secret-path \
  -n web
```

### 5. Placeholders to Replace

Before using the files, replace these placeholders with your values:

| Placeholder | Replace with | Found in |
|-------------|-------------|----------|
| `YOUR_REGISTRY` | Your Harbor domain (e.g., `registry.example.com`) | CI/CD workflows, deployment YAMLs |
| `YOUR_GITEA` | Your Gitea domain (e.g., `git.example.com`) | CI/CD workflows, ArgoCD applications |
| `YOUR_ORG` | Your Gitea organization name | ArgoCD applications |
| `{{ ORG_NAME }}` | Your organization/project name | Deployment YAMLs |
| `CHANGE_ME` | Secure passwords | `harbor/harbor.yml`, `gitea/docker-compose.yml` |

## Attack Scripts

The attack scripts simulate real-world Kubernetes attacks against the Phoenix app:

```bash
# Day 1: Metadata access, secret enumeration, egress
python3 attack-scripts/attack_day1.py --rce-url http://<phoenix-endpoint>/<debug-path>/

# Day 2: Container escape, token theft, privilege escalation
python3 attack-scripts/attack_day2.py --rce-url http://<phoenix-endpoint>/<debug-path>/

# Day 3: Lateral movement, crypto mining simulation
python3 attack-scripts/attack_day3.py --rce-url http://<phoenix-endpoint>/<debug-path>/
```

## How It Works

1. Phoenix app is deployed with intentional misconfigurations (privileged, hostPID, hostNetwork, overpermissive RBAC)
2. The CI/CD pipeline (Gitea Actions) builds images and pushes to Harbor
3. ArgoCD detects deployment changes and syncs to the cluster
4. Attack scripts exploit the RCE to demonstrate what an attacker can do
5. You apply progressive defenses (NetworkPolicy, PSS, RBAC hardening, runtime security) to block attacks
