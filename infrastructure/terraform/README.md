# Google Cloud reference stack

A design to read and check, not a running system. It has only been through `terraform fmt` and `terraform validate`. Nothing here has been planned against a real project or applied, and applying it would cost money (the load balancer and Cloud Armor bill even when idle).

| Part | What it does |
|---|---|
| Cloud Run | Runs the API. Accepts traffic from the load balancer only. |
| Secret Manager | Holds the API key. You add the value by hand, so it never reaches Terraform state. |
| Service account | Can read that one secret. It has no other role. |
| Load balancer, Cloud Armor | TLS 1.2+, 120 requests a minute per client. Injection rules start in preview mode because scam texts look like attacks. |
| Vertex AI endpoint | Off by default. The API does not call it. |

Check it without an account:

```powershell
docker run --rm -v "${PWD}/infrastructure/terraform:/tf" -w /tf hashicorp/terraform:1.17.3 fmt -check
docker run --rm -v "${PWD}/infrastructure/terraform:/tf" -w /tf --entrypoint sh hashicorp/terraform:1.17.3 -c "terraform init -backend=false && terraform validate"
```

Before real use: move alerts from SQLite to a database, keep Terraform state in a locked bucket, and set `invoker_members`.
