# SignalGuard AI

**See the threat behind the message.**

SignalGuard AI is a message safety tool that analyzes suspicious email, SMS, and direct-message text. It predicts a threat category using the uploaded phishing NLP dataset, shows the real model probability distribution, explains visible language signals, and gives practical next steps without claiming certainty.

## Project objective

Help someone make a calmer decision in the moment before they click, reply, download, or share sensitive information.

## Dataset

The application reads only:

`attached_assets/phishing_nlp_dataset_1787074723031.xlsx`

The workbook contains the `in` sheet with `Corpus` and `Labels` columns and 624 usable labeled records. The model panel in the app reports the live row count, label distribution, holdout size, and evaluation metrics at runtime. The workbook has three rows where label text is split across the two stored columns; the loader preserves those records by taking the final recognized label suffix.

## Features

- Message analysis with a real probability distribution across six dataset categories
- Browser Web Speech API input where supported; voice recordings are never stored
- Dataset-backed sample messages
- Plain-language reasons based on implemented message indicators
- Safety guidance for malicious and not-strongly-malicious results
- Threat category field guide
- Model and trust view with real holdout metrics and confusion matrix
- Browser-only analysis history with replay and clear-history controls
- Responsive layout, keyboard focus states, reduced-motion support, and accessible labels

## ML pipeline

The application uses exactly one classifier:

```text
Uploaded dataset
→ text preprocessing
→ deterministic stratified train/test split
→ TF-IDF Vectorizer
→ Logistic Regression
→ prediction + probabilities
→ evaluation
```

TF-IDF is feature extraction. Logistic Regression is the only ML classification model. The implementation trains the model from the uploaded workbook when the API first needs it; no LLM, external AI API, deep-learning model, or second classifier is used.

## Evaluation

The app calculates accuracy, macro precision, macro recall, macro F1-score, and a confusion matrix from the held-out split. These values are returned by the `/api/signalguard/model` endpoint and shown in the Model & trust section. They are not fabricated or hardcoded.

## How to run

From the workspace root:

```bash
pnpm --filter @workspace/api-server run dev
```

The frontend is served through its managed workflow:

```bash
pnpm --filter @workspace/signalguard-ai run dev
```

## How the website works

1. Paste or speak a suspicious message.
2. SignalGuard sends the text to the local API service.
3. The service predicts a category and probability distribution with the trained TF-IDF + Logistic Regression pipeline.
4. The browser stores the returned analysis in local storage so history stays in that browser only.

No account or server-side message history is required.