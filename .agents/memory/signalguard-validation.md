---
name: SignalGuard validation
description: Durable model-selection and warning behavior for the SignalGuard classifier.
---

SignalGuard must keep Logistic Regression as its only classifier, select TF-IDF configuration and class weighting with stratified validation, and report holdout metrics from the selected pipeline. A malicious category is a warning, not proof: low-confidence predictions need an explicit caution state and practical verification advice.

**Why:** The original fixed-order holdout and unbalanced training produced 65.4% accuracy and poor malicious recall; seeded stratification plus validation-selected balancing raised the live holdout accuracy to 87.2% without fabricating data.

**How to apply:** Any future dataset or pipeline change should compare against a fresh stratified holdout and keep the result UI transparent about confidence and detected text signals.