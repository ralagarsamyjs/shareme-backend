# Environment Configuration Guide

## ✅ Automatic ConfigMap from .env-backend File

The Helm chart **automatically creates a ConfigMap** from the `.env-backend` file. No manual kubectl commands needed!

## 🔄 How It Works

```
.env-backend (root directory)
       ↓
   Copy to helm_charts/env-backend
       ↓
   Helm template reads file → Creates ConfigMap
       ↓
   All Pods get environment variables
```

---

## 📋 Setup Steps

### 1. Copy .env-backend to Helm Chart Directory

```bash
# From repository root
cp .env-backend helm_charts/env-backend
```

**Important:** Helm can only read files within the chart directory, so the file must be copied to `helm_charts/env-backend`.

### 2. Create Secret (Still Manual - Contains Sensitive Data)

```bash
kubectl create secret generic hosting-crash-backend-secret \
  --from-env-file=.env-backend.secret \
  -n hostingcrash
```

### 3. Deploy with Helm

```bash
helm upgrade --install hosting-crash ./helm_charts \
  -f ./helm_charts/values-backend.yaml \
  -n hostingcrash
```

That's it! Helm automatically creates the ConfigMap from `helm_charts/env-backend`.

---

## 📂 File Structure

```
clearTicket/
├── .env-backend                    ← Source of truth (edit here)
├── .env-backend.secret             ← Sensitive data (gitignored)
└── helm_charts/
    ├── env-backend                 ← Copy of .env-backend (for Helm)
    ├── values-backend.yaml
    └── templates/
        ├── configmap.yaml          ← Auto-generates ConfigMap from env-backend
        ├── deployment.yaml
        └── celery-worker-*.yaml
```

---

## 🎯 How ConfigMap is Generated

The `configmap.yaml` template reads `helm_charts/env-backend` and parses it:

```yaml
# templates/configmap.yaml
apiVersion: v1
kind: ConfigMap
data:
  {{- range lines from env-backend file }}
  {{- parse key=value pairs }}
  key: "value"
  {{- end }}
```

---

## 🔄 Updating Configuration

### When you modify `.env-backend`:

```bash
# 1. Copy updated file to helm chart
cp .env-backend helm_charts/env-backend

# 2. Upgrade Helm deployment (ConfigMap will be updated automatically)
helm upgrade hosting-crash ./helm_charts \
  -f ./helm_charts/values-backend.yaml \
  -n hostingcrash

# Pods will automatically restart with new config
```

### When you modify `.env-backend.secret`:

```bash
# Update Secret manually
kubectl create secret generic hosting-crash-backend-secret \
  --from-env-file=.env-backend.secret \
  -n hostingcrash \
  --dry-run=client -o yaml | kubectl apply -f -

# Restart pods to pick up new secrets
kubectl rollout restart deployment -l app=hosting-crash-backend -n hostingcrash
```

---

## ✅ Benefits

✅ **No Manual ConfigMap Creation** - Helm does it automatically  
✅ **No Hardcoded Values** - ConfigMap generated from file  
✅ **Single Source of Truth** - `.env-backend` is the only place to edit  
✅ **No Duplication** - No envVars in values.yaml  
✅ **Version Controlled** - `env-backend` in helm chart is tracked in git  

---

## 📝 All Pods Get Environment Variables

Environment variables are automatically injected into:
- Backend API pod
- Celery worker: analysis  
- Celery worker: minidump
- Celery worker: rootfs
- Celery worker: jenkins
- Celery worker: events

---

## ⚠️ Git Tracking

| File | Git Tracked | Purpose |
|------|-------------|---------|
| `.env-backend` | ✅ Yes | Non-sensitive config (source) |
| `helm_charts/env-backend` | ✅ Yes | Copy for Helm to read |
| `.env-backend.secret` | ❌ No | Sensitive data (gitignored) |
| `.env-backend.secret.example` | ✅ Yes | Template for secrets |

**Note:** Both `.env-backend` and `helm_charts/env-backend` should have the same content. Copy when you update the root file.
