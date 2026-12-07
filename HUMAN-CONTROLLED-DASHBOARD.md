# Human-Controlled Defensive Automation Workflow — Dashboard Build

This branch adds a GitHub Pages-compatible static dashboard in `site/`. It visualizes a sequential, human-reviewed task workflow: required-field intake, scope/plan review, local approval, precondition acknowledgment, simulation-only action recording, acceptance review, and operator sign-off. It also provides task filtering, local audit history, and JSON export.

## Limitations

This is a user-interface prototype, not an operational execution engine. It does not authenticate users, verify authorization or scope, validate external preconditions, call tools, run commands, communicate with robots/devices, or verify operational results. Approval and audit records are local browser data and are not cryptographically protected. The demo must not be used as evidence of production authorization, safety, successful execution, or compliance.

## Deployment

Merge to `main`, set repository Pages source to **GitHub Actions**, and the workflow deploys `site/` after changes to `site/**`. The initial repository setting may require an owner to enable Pages and Actions permissions.
