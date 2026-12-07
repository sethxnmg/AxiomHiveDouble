# Human-Controlled Workflow Dashboard

A static, browser-based control-room prototype for planning and reviewing defensive software tasks with human approval gates. It is intentionally limited to synthetic/local workflow records: it does not connect to tools, execute commands, contact hosts or devices, or perform security testing.

The canonical workflow specification is [`docs/HUMAN_CONTROLLED_DEFENSIVE_AUTOMATION_WORKFLOW.json`](../docs/HUMAN_CONTROLLED_DEFENSIVE_AUTOMATION_WORKFLOW.json).

## Run locally

Open `site/index.html` in a modern browser, or serve the repository root with any static file server and open `/site/`. No package install or backend is needed. The dashboard uses browser `localStorage` for demo tasks and audit events. Use **Export audit** to download a JSON snapshot.

## Workflow

1. Create a task and supply its objective, authorized scope, authorization reference, preconditions, acceptance criteria, ordered proposed actions, risks, and recovery plan.
2. Validate required fields and review the plan.
3. Record an explicit local approval bound to the exact listed scope.
4. Mark preconditions reviewed, record a simulation-only action result, review acceptance criteria, and sign off.
5. Inspect and export the local event list.

This demonstrates task sequencing and evidence capture; it does not independently verify authorization, operator identity, target ownership, external preconditions, action outcomes, or acceptance evidence. The approval is a browser-local acknowledgement, not an authenticated signature. Browser storage and exported JSON are not tamper-proof, encrypted, or a compliance-grade audit store. Do not enter secrets, personal data, production information, or operationally sensitive details.

## GitHub Pages

The workflow at `.github/workflows/pages.yml` validates the static assets and deploys `site/` on pushes to `main` or manual dispatch. In repository **Settings → Pages**, set the source to **GitHub Actions**. The first deployment requires that setting and appropriate repository Actions permissions. This workflow file is included in the feature branch; merge it to `main` before automatic deployment on pushes to `main`.

## Safety boundaries

- External tool integrations and command execution are deliberately absent.
- The action recording step is simulation-only; it cannot change a repository, host, service, robot, or other system.
- A supplied authorization reference is recorded as a claim and is not independently validated.
- Human review and local sign-off do not establish that a task is safe or authorized for real-world execution.
