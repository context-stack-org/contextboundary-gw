# Gateway agent guide

The reference MCP gateway applies compiled ContextBoundary policy to calls. It is a self-hosted reference implementation.

## Setup and checks

Use Node.js 22.19.0 or later and OPA on PATH. Run `npm ci` and set the two disposable local test values from the README.

Run `npm run test:conformance`, `npm run test:approvals`, and `npm run test:subject-rules`. On Windows use `npm.cmd`. The PR gate runs the additional checks.

Use the synthetic fixtures. Keep runtime code, policy and generated artifacts in sync. Deploy only with approval.
