# SignalGuard AI

SignalGuard AI analyzes suspicious messages with a dataset-trained TF-IDF + Logistic Regression classifier and explains what to do next.

## Run & Operate

- `pnpm --filter @workspace/api-server run dev` — run the API server (port 5000)
- `pnpm run typecheck` — full typecheck across all packages
- `pnpm run build` — typecheck + build all packages
- `pnpm --filter @workspace/api-spec run codegen` — regenerate API hooks and Zod schemas from the OpenAPI spec
- `pnpm --filter @workspace/db run push` — push DB schema changes (dev only)
- The SignalGuard API reads `attached_assets/phishing_nlp_dataset_1787074723031.xlsx` at runtime.

## Stack

- pnpm workspaces, Node.js 24, TypeScript 5.9
- API: Express 5
- DB: PostgreSQL + Drizzle ORM
- Validation: Zod (`zod/v4`), `drizzle-zod`
- API codegen: Orval (from OpenAPI spec)
- Build: esbuild (CJS bundle)

## Where things live

- `artifacts/signalguard-ai` — responsive SignalGuard AI web app
- `artifacts/api-server/src/lib/signalguard/model.ts` — workbook loader, TF-IDF vectorizer, Logistic Regression training, prediction, and evaluation
- `artifacts/api-server/src/routes/signalguard.ts` — model, category, sample, and analysis endpoints
- `lib/api-spec/openapi.yaml` — source-of-truth API contract
- `attached_assets/phishing_nlp_dataset_1787074723031.xlsx` — source dataset; do not replace with fabricated records

## Architecture decisions

- The classifier is trained from the uploaded workbook at API startup-on-first-use so metrics and predictions stay tied to the actual file.
- The model pipeline intentionally contains one classifier: TF-IDF feature extraction followed by Logistic Regression.
- Analysis history is browser-local only; messages are not persisted to a server or account.
- Dataset labels are normalized from the final recognized tab-delimited label suffix because three source rows split label text across the workbook columns.

## Product

Users can paste or speak a suspicious message, review a real six-category probability distribution, understand visible language signals, read practical safety guidance, explore the threat library, inspect holdout evaluation metrics, and revisit local analysis history.

## User preferences

The user requested a premium editorial cybersecurity feel rather than a generic hacker dashboard, with warm ivory, deep forest green, muted coral/terracotta, warm amber, and soft sage accents.

## Gotchas

- After changing `lib/api-spec/openapi.yaml`, run `pnpm --filter @workspace/api-spec run codegen`.
- The uploaded workbook has labels embedded in the `Corpus` cell for most rows; preserve the loader's normalization logic when changing the dataset reader.

## Pointers

- See the `pnpm-workspace` skill for workspace structure, TypeScript setup, and package details
