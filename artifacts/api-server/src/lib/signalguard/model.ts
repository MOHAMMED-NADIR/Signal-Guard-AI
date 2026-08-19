import path from "node:path";
import * as XLSX from "xlsx";

export const SIGNALGUARD_LABELS = [
  "Phishing",
  "Malware",
  "Scareware",
  "Baiting",
  "Pretexting",
  "NOT-Malicious General Class",
] as const;

export type SignalGuardLabel = (typeof SIGNALGUARD_LABELS)[number];

export interface SignalGuardAnalysis {
  message: string;
  category: string;
  probability: number;
  probabilities: Record<string, number>;
  reasons: string[];
  explanation: string;
  advice: string[];
  malicious: boolean;
  warningLevel: "high" | "caution" | "low";
  warningTitle: string;
  simpleExplanation: string;
  threatBreakdown: Array<{ signal: string; status: "DETECTED" }>;
  highlightedPhrases: string[];
  evaluatedAt: string;
}

interface DatasetRecord {
  text: string;
  label: SignalGuardLabel;
}

interface Vector {
  indices: number[];
  values: number[];
}

interface EvaluationMetrics {
  accuracy: number;
  precision: number;
  recall: number;
  f1: number;
  labels: string[];
  confusionMatrix: number[][];
}

interface ModelInfo {
  dataset: {
    filename: string;
    sheet: string;
    totalRows: number;
    dataRows: number;
    columns: string[];
    labelDistribution: Record<string, number>;
    malformedLabelRows: number;
  };
  pipeline: string[];
  model: string;
  trainRows: number;
  testRows: number;
  metrics: EvaluationMetrics;
  validation: {
    folds: number;
    candidates: Array<{ name: string; macroF1: number; accuracy: number }>;
    selected: string;
  };
}

interface SampleMessage {
  id: string;
  title: string;
  message: string;
  category: string;
}

interface ThreatCategory {
  name: string;
  definition: string;
  example: string;
  tone: string;
}

const DATASET_FILENAME = "phishing_nlp_dataset_1787074723031.xlsx";
const LABEL_PATTERN =
  /(NOT-Malicious General Class|Phishing|Scareware|Malware|Baiting|Pretexting)\s*$/i;

const CATEGORY_DEFINITIONS: Record<
  SignalGuardLabel,
  { definition: string; tone: string }
> = {
  Phishing: {
    definition:
      "Messages that impersonate a trusted person or service to pull you toward a link, login, or sensitive detail.",
    tone: "impersonation",
  },
  Malware: {
    definition:
      "Messages that encourage a download, attachment, or installation that could put harmful software on a device.",
    tone: "payload",
  },
  Scareware: {
    definition:
      "Messages that use fear, penalties, or urgent warnings to make a person act before thinking.",
    tone: "pressure",
  },
  Baiting: {
    definition:
      "Messages that use a tempting reward, free offer, or curiosity hook to make a person engage.",
    tone: "temptation",
  },
  Pretexting: {
    definition:
      "Messages that invent a believable story or identity to persuade someone to share information or help.",
    tone: "fabrication",
  },
  "NOT-Malicious General Class": {
    definition:
      "Messages from the dataset without a strong malicious pattern. This is not a guarantee of safety.",
    tone: "caution",
  },
};

function findDatasetPath(): string {
  const candidates = [
    path.resolve(process.cwd(), "attached_assets", DATASET_FILENAME),
    path.resolve(process.cwd(), "..", "..", "attached_assets", DATASET_FILENAME),
    path.resolve(
      process.cwd(),
      "artifacts",
      "api-server",
      "attached_assets",
      DATASET_FILENAME,
    ),
  ];

  const existing = candidates.find((candidate) => {
    try {
      return Boolean(XLSX.readFile(candidate, { bookProps: true }));
    } catch {
      return false;
    }
  });

  if (!existing) {
    throw new Error(`Uploaded dataset not found: ${DATASET_FILENAME}`);
  }

  return existing;
}

function normalizeLabel(value: string): SignalGuardLabel | undefined {
  const normalized = value.trim().toLowerCase();
  return SIGNALGUARD_LABELS.find(
    (label) => label.toLowerCase() === normalized,
  );
}

function readDataset(): {
  records: DatasetRecord[];
  totalRows: number;
  columns: string[];
  sheet: string;
  malformedLabelRows: number;
} {
  const workbook = XLSX.readFile(findDatasetPath(), {
    cellDates: false,
    raw: false,
  });
  const sheet = workbook.SheetNames[0];

  if (!sheet) {
    throw new Error("Uploaded workbook does not contain a worksheet");
  }

  const worksheet = workbook.Sheets[sheet];
  if (!worksheet) {
    throw new Error(`Uploaded worksheet "${sheet}" could not be read`);
  }

  const rows = XLSX.utils.sheet_to_json<unknown[]>(worksheet, {
    header: 1,
    defval: "",
    raw: false,
  });
  const headerRow = rows[0] ?? [];
  const columns = headerRow.map((value) => String(value));
  const records: DatasetRecord[] = [];
  let malformedLabelRows = 0;

  for (const row of rows.slice(1)) {
    const corpus = String(row[0] ?? "").trim();
    const labelsCell = String(row[1] ?? "").trim();
    const combined = [corpus, labelsCell].filter(Boolean).join("\t");
    const match = combined.match(LABEL_PATTERN);
    if (!match) {
      continue;
    }

    const label = normalizeLabel(match[1]);
    if (!label) {
      continue;
    }

    const text = combined.slice(0, match.index ?? combined.length).trim();
    if (labelsCell) {
      malformedLabelRows += 1;
    }

    records.push({ text, label });
  }

  if (records.length === 0) {
    throw new Error("Uploaded dataset contains no labeled text records");
  }

  return {
    records,
    totalRows: rows.length,
    columns,
    sheet,
    malformedLabelRows,
  };
}

type VectorizerConfig = {
  name: string;
  wordNgramMax: number;
  charNgram?: [number, number];
  minDf: number;
  maxFeatures: number;
  c: number;
  balanced: boolean;
};

const MODEL_CONFIGS: VectorizerConfig[] = [
  { name: "Word 1–2 grams · C=1", wordNgramMax: 2, minDf: 2, maxFeatures: 12000, c: 1, balanced: false },
  { name: "Word 1–3 grams · C=0.5", wordNgramMax: 3, minDf: 2, maxFeatures: 16000, c: 0.5, balanced: false },
  { name: "Word + character 3–5 grams · C=1", wordNgramMax: 2, charNgram: [3, 5], minDf: 2, maxFeatures: 18000, c: 1, balanced: false },
  { name: "Word + character 3–5 grams · balanced · C=0.5", wordNgramMax: 2, charNgram: [3, 5], minDf: 2, maxFeatures: 18000, c: 0.5, balanced: true },
  { name: "Word 1–2 grams · balanced · C=0.5", wordNgramMax: 2, minDf: 2, maxFeatures: 12000, c: 0.5, balanced: true },
];

function extractFeatures(text: string, config: VectorizerConfig): string[] {
  const words = text
    .toLowerCase()
    .replace(/https?:\/\/\S+/g, " url ")
    .match(/[a-z0-9]+(?:'[a-z0-9]+)?/g);

  if (!words) {
    return [];
  }

  const tokens = words.map((word) => `w:${word}`);
  for (let size = 2; size <= config.wordNgramMax; size += 1) {
    for (let index = 0; index <= words.length - size; index += 1) {
      tokens.push(`w:${words.slice(index, index + size).join("_")}`);
    }
  }
  if (config.charNgram) {
    const normalized = ` ${text.toLowerCase().replace(/\s+/g, " ").trim()} `;
    const [minSize, maxSize] = config.charNgram;
    for (let size = minSize; size <= maxSize; size += 1) {
      for (let index = 0; index <= normalized.length - size; index += 1) {
        tokens.push(`c:${normalized.slice(index, index + size)}`);
      }
    }
  }
  return tokens;
}

function seededShuffle<T>(items: T[], seed: number): T[] {
  const shuffled = [...items];
  let state = seed >>> 0;
  for (let index = shuffled.length - 1; index > 0; index -= 1) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const swapIndex = state % (index + 1);
    [shuffled[index], shuffled[swapIndex]] = [shuffled[swapIndex], shuffled[index]];
  }
  return shuffled;
}

function stratifiedSplit(records: DatasetRecord[]): {
  train: DatasetRecord[];
  test: DatasetRecord[];
} {
  const byLabel = new Map<SignalGuardLabel, DatasetRecord[]>();
  for (const label of SIGNALGUARD_LABELS) {
    byLabel.set(label, []);
  }

  for (const record of records) {
    byLabel.get(record.label)?.push(record);
  }

  const train: DatasetRecord[] = [];
  const test: DatasetRecord[] = [];
  for (const label of SIGNALGUARD_LABELS) {
    const group = seededShuffle(byLabel.get(label) ?? [], 20260820 + SIGNALGUARD_LABELS.indexOf(label));
    for (const [index, record] of group.entries()) {
      if (index < Math.max(1, Math.round(group.length * 0.2))) {
        test.push(record);
      } else {
        train.push(record);
      }
    }
  }

  return { train, test };
}

class TfidfLogisticRegression {
  private readonly config: VectorizerConfig;
  private readonly vocabulary = new Map<string, number>();
  private readonly idf: number[] = [];
  private weights: Float64Array[] = [];
  private biases: number[] = [];

  public constructor(config: VectorizerConfig) {
    this.config = config;
  }

  public fit(records: DatasetRecord[]): void {
    this.vocabulary.clear();
    this.idf.length = 0;
    const tokenSets = records.map((record) => new Set(extractFeatures(record.text, this.config)));
    const documentFrequency = new Map<string, number>();

    for (const tokens of tokenSets) {
      for (const token of tokens) {
        documentFrequency.set(token, (documentFrequency.get(token) ?? 0) + 1);
      }
    }

    const terms = [...documentFrequency.entries()]
      .filter(([, count]) => count >= this.config.minDf)
      .sort(([, left], [, right]) => right - left)
      .slice(0, this.config.maxFeatures)
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([term]) => term);

    terms.forEach((term, index) => {
      this.vocabulary.set(term, index);
      this.idf[index] =
        Math.log((1 + records.length) / (1 + (documentFrequency.get(term) ?? 0))) +
        1;
    });

    const vectors = records.map((record) => this.vectorize(record.text));
    const labelIndexes = records.map((record) =>
      SIGNALGUARD_LABELS.indexOf(record.label),
    );
    const classCount = SIGNALGUARD_LABELS.length;
    this.weights = Array.from(
      { length: classCount },
      () => new Float64Array(this.vocabulary.size),
    );
    this.biases = new Array<number>(classCount).fill(0);

    const classWeights = this.config.balanced
      ? SIGNALGUARD_LABELS.map((label) => {
          const count = records.filter((record) => record.label === label).length;
          return records.length / (SIGNALGUARD_LABELS.length * Math.max(1, count));
        })
      : SIGNALGUARD_LABELS.map(() => 1);
    const learningRate = 0.22;
    const regularization = 0.00012 / this.config.c;
    const epochs = 220;

    for (let epoch = 0; epoch < epochs; epoch += 1) {
      const gradients = Array.from(
        { length: classCount },
        () => new Float64Array(this.vocabulary.size),
      );
      const biasGradients = new Array<number>(classCount).fill(0);

      for (let rowIndex = 0; rowIndex < vectors.length; rowIndex += 1) {
        const vector = vectors[rowIndex];
        const probabilities = this.predictVector(vector);
        const actual = labelIndexes[rowIndex];
        const rowWeight = classWeights[actual] ?? 1;

        for (let classIndex = 0; classIndex < classCount; classIndex += 1) {
          const error = (probabilities[classIndex] - (classIndex === actual ? 1 : 0)) * rowWeight;
          biasGradients[classIndex] += error;
          for (let valueIndex = 0; valueIndex < vector.indices.length; valueIndex += 1) {
            const featureIndex = vector.indices[valueIndex];
            gradients[classIndex][featureIndex] +=
              error * vector.values[valueIndex];
          }
        }
      }

      const scale = 1 / vectors.length;
      for (let classIndex = 0; classIndex < classCount; classIndex += 1) {
        this.biases[classIndex] -= learningRate * biasGradients[classIndex] * scale;
        for (let featureIndex = 0; featureIndex < this.vocabulary.size; featureIndex += 1) {
          const gradient =
            gradients[classIndex][featureIndex] * scale +
            regularization * this.weights[classIndex][featureIndex];
          this.weights[classIndex][featureIndex] -= learningRate * gradient;
        }
      }
    }
  }

  public predict(text: string): {
    label: SignalGuardLabel;
    probability: number;
    probabilities: Record<string, number>;
  } {
    const probabilities = this.predictVector(this.vectorize(text));
    let winner = 0;
    for (let index = 1; index < probabilities.length; index += 1) {
      if (probabilities[index] > probabilities[winner]) {
        winner = index;
      }
    }

    return {
      label: SIGNALGUARD_LABELS[winner],
      probability: probabilities[winner],
      probabilities: Object.fromEntries(
        SIGNALGUARD_LABELS.map((label, index) => [label, probabilities[index]]),
      ),
    };
  }

  private vectorize(text: string): Vector {
    const counts = new Map<number, number>();
    for (const token of extractFeatures(text, this.config)) {
      const index = this.vocabulary.get(token);
      if (index !== undefined) {
        counts.set(index, (counts.get(index) ?? 0) + 1);
      }
    }

    const indices = [...counts.keys()].sort((left, right) => left - right);
    const values = indices.map((index) => {
      const termFrequency = counts.get(index) ?? 0;
      return termFrequency * (this.idf[index] ?? 1);
    });
    const norm = Math.sqrt(values.reduce((sum, value) => sum + value * value, 0));

    return {
      indices,
      values: norm > 0 ? values.map((value) => value / norm) : values,
    };
  }

  private predictVector(vector: Vector): number[] {
    const logits = this.weights.map((weights, classIndex) => {
      let score = this.biases[classIndex] ?? 0;
      for (let index = 0; index < vector.indices.length; index += 1) {
        score +=
          (weights[vector.indices[index]] ?? 0) * (vector.values[index] ?? 0);
      }
      return score;
    });

    const maxLogit = Math.max(...logits);
    const exponentials = logits.map((logit) => Math.exp(logit - maxLogit));
    const total = exponentials.reduce((sum, value) => sum + value, 0);
    return exponentials.map((value) => value / total);
  }
}

function calculateMetrics(
  model: TfidfLogisticRegression,
  test: DatasetRecord[],
): EvaluationMetrics {
  const confusionMatrix = SIGNALGUARD_LABELS.map(() =>
    new Array<number>(SIGNALGUARD_LABELS.length).fill(0),
  );

  let correct = 0;
  for (const record of test) {
    const predicted = model.predict(record.text).label;
    const actualIndex = SIGNALGUARD_LABELS.indexOf(record.label);
    const predictedIndex = SIGNALGUARD_LABELS.indexOf(predicted);
    confusionMatrix[actualIndex][predictedIndex] += 1;
    if (predicted === record.label) {
      correct += 1;
    }
  }

  const perClass = SIGNALGUARD_LABELS.map((_, index) => {
    const truePositive = confusionMatrix[index][index];
    const falsePositive = confusionMatrix.reduce(
      (sum, row, rowIndex) => sum + (rowIndex === index ? 0 : row[index]),
      0,
    );
    const falseNegative = confusionMatrix[index].reduce(
      (sum, value, columnIndex) => sum + (columnIndex === index ? 0 : value),
      0,
    );
    const precision =
      truePositive + falsePositive === 0
        ? 0
        : truePositive / (truePositive + falsePositive);
    const recall =
      truePositive + falseNegative === 0
        ? 0
        : truePositive / (truePositive + falseNegative);
    const f1 =
      precision + recall === 0
        ? 0
        : (2 * precision * recall) / (precision + recall);
    return { precision, recall, f1 };
  });

  return {
    accuracy: correct / test.length,
    precision:
      perClass.reduce((sum, metric) => sum + metric.precision, 0) /
      perClass.length,
    recall:
      perClass.reduce((sum, metric) => sum + metric.recall, 0) /
      perClass.length,
    f1:
      perClass.reduce((sum, metric) => sum + metric.f1, 0) / perClass.length,
    labels: [...SIGNALGUARD_LABELS],
    confusionMatrix,
  };
}

function makeStratifiedFolds(records: DatasetRecord[], foldCount: number): DatasetRecord[][] {
  const folds = Array.from({ length: foldCount }, () => [] as DatasetRecord[]);
  for (const label of SIGNALGUARD_LABELS) {
    const group = seededShuffle(
      records.filter((record) => record.label === label),
      2048 + SIGNALGUARD_LABELS.indexOf(label),
    );
    group.forEach((record, index) => folds[index % foldCount]?.push(record));
  }
  return folds;
}

function selectConfiguration(records: DatasetRecord[]): {
  config: VectorizerConfig;
  folds: number;
  candidates: Array<{ name: string; macroF1: number; accuracy: number }>;
} {
  const foldCount = 3;
  const folds = makeStratifiedFolds(records, foldCount);
  const candidates = MODEL_CONFIGS.map((config) => {
    let macroF1 = 0;
    let accuracy = 0;
    for (let validationIndex = 0; validationIndex < foldCount; validationIndex += 1) {
      const validation = folds[validationIndex] ?? [];
      const training = folds
        .filter((_, index) => index !== validationIndex)
        .flat();
      const candidateModel = new TfidfLogisticRegression(config);
      candidateModel.fit(training);
      const metrics = calculateMetrics(candidateModel, validation);
      macroF1 += metrics.f1;
      accuracy += metrics.accuracy;
    }
    return {
      name: config.name,
      macroF1: macroF1 / foldCount,
      accuracy: accuracy / foldCount,
    };
  });
  const selectedIndex = candidates.reduce((bestIndex, candidate, index) => {
    const best = candidates[bestIndex];
    if (candidate.macroF1 > best.macroF1 + 0.000001) return index;
    if (Math.abs(candidate.macroF1 - best.macroF1) <= 0.000001 && candidate.accuracy > best.accuracy) return index;
    return bestIndex;
  }, 0);
  return {
    config: MODEL_CONFIGS[selectedIndex] ?? MODEL_CONFIGS[0],
    folds: foldCount,
    candidates: candidates.map((candidate) => ({
      name: candidate.name,
      macroF1: Number(candidate.macroF1.toFixed(4)),
      accuracy: Number(candidate.accuracy.toFixed(4)),
    })),
  };
}

const SIGNAL_RULES: Array<{ key: string; pattern: RegExp; label: string; reason: string }> = [
  { key: "urgency", pattern: /\b(urgent|immediately|act now|as soon as|within \d+|right away|today)\b/i, label: "Urgency language", reason: "Urgent language pushes for a rushed decision" },
  { key: "information", pattern: /\b(verify|confirm|password|otp|one[- ]time|bank|account|login|code|credentials|details)\b/i, label: "Sensitive information request", reason: "It asks for account or sensitive information" },
  { key: "reward", pattern: /\b(prize|reward|winner|won|free|gift|claim|bonus|offer)\b/i, label: "Reward or incentive language", reason: "It uses a reward or prize as an attention hook" },
  { key: "link", pattern: /(https?:\/\/|www\.|click|link|url|visit)\b/i, label: "Link or click-through action", reason: "It directs you toward a link or click-through action" },
  { key: "fear", pattern: /\b(suspended|blocked|warning|security|penalty|arrest|legal|expire|infected|virus|breach)\b/i, label: "Fear or consequence language", reason: "Fear or consequences are used to create pressure" },
  { key: "payload", pattern: /\b(download|install|attachment|attached|invoice|document|file|software|app)\b/i, label: "Download or attachment request", reason: "It references a download, attachment, or file" },
  { key: "impersonation", pattern: /\b(customer service|support team|bank|government|police|irs|tax|admin|security team|ceo|manager)\b/i, label: "Possible impersonation language", reason: "It invokes an authority or trusted identity" },
];

function detectSignals(message: string) {
  return SIGNAL_RULES.filter((rule) => rule.pattern.test(message));
}

function buildReasons(message: string, category: SignalGuardLabel): string[] {
  const signals = detectSignals(message);
  const reasons: string[] = [];
  const categorySignals: Record<SignalGuardLabel, string[]> = {
    Phishing: ["information", "link", "impersonation", "urgency"],
    Baiting: ["reward", "link", "urgency"],
    Scareware: ["fear", "urgency", "information"],
    Malware: ["payload", "link", "fear"],
    Pretexting: ["impersonation", "information", "urgency"],
    "NOT-Malicious General Class": [],
  };
  const preferred = categorySignals[category];
  for (const key of [...preferred, ...signals.map((signal) => signal.key)]) {
    const signal = signals.find((candidate) => candidate.key === key);
    if (signal && !reasons.includes(signal.reason)) reasons.push(signal.reason);
  }
  if (reasons.length < 2 && category !== "NOT-Malicious General Class") {
    reasons.push(
      `The classifier found wording that overlaps with labeled ${category.toLowerCase()} examples`,
    );
  }
  if (reasons.length < 2) {
    reasons.push("No strong malicious text signal was detected in the submitted message");
  }

  return reasons.slice(0, 5);
}

function buildExplanation(category: SignalGuardLabel, message: string, confidence: number): string {
  const firstSentence = message.trim().split(/[.!?]\s/)[0] ?? message;
  const lead = firstSentence.length > 120 ? `${firstSentence.slice(0, 117)}…` : firstSentence;
  if (category === "NOT-Malicious General Class") {
    return `This message does not strongly match the malicious patterns learned from the dataset. That is a signal to stay measured, not proof that the message is safe.`;
  }
  const certainty = confidence < 0.6 ? "The prediction is uncertain, so treat it as a caution rather than a verdict." : "The result is a strong warning, but it is still a model judgment rather than proof.";
  return `The message begins with “${lead}”. Its wording overlaps with ${category.toLowerCase()} patterns in the trained dataset. ${certainty}`;
}

function buildAdvice(category: SignalGuardLabel, confidence: number): string[] {
  if (category === "NOT-Malicious General Class") {
    return [
      "No model can guarantee that a message is safe.",
      "Stay careful with unexpected links, attachments, and requests.",
      "When in doubt, verify through the official app or website.",
    ];
  }

  const advice = [
    "Do not click suspicious links or open unexpected attachments.",
    "Do not share passwords, OTPs, banking information, or recovery codes.",
    "Verify the request through the official app or website you open yourself.",
    "Report, block, or delete the message when appropriate.",
  ];
  if (confidence < 0.6) {
    advice.unshift("The model is not highly certain; use the same caution if the message feels unexpected.");
  }
  return advice;
}

function buildSimpleExplanation(category: SignalGuardLabel, signals: ReturnType<typeof detectSignals>, confidence: number): string {
  if (category === "NOT-Malicious General Class") {
    return "No strong malicious pattern was detected in this message. That does not prove it is safe, so verify unexpected requests through a trusted channel.";
  }
  const names = signals.slice(0, 2).map((signal) => signal.label.toLowerCase());
  const joined = names.length > 1 ? `${names[0]} and ${names[1]}` : names[0] ?? `${category.toLowerCase()} wording`;
  const uncertainty = confidence < 0.6 ? " The model is not fully certain, so use caution." : "";
  return `This message combines ${joined}, patterns often associated with ${category.toLowerCase()} attempts.${uncertainty}`;
}

function createSamples(records: DatasetRecord[]): SampleMessage[] {
  const find = (patterns: RegExp[], fallback: SignalGuardLabel): DatasetRecord => {
    return (
      records.find(
        (record) =>
          patterns.some((pattern) => pattern.test(record.text)) &&
          record.label !== "NOT-Malicious General Class",
      ) ??
      records.find((record) => record.label === fallback) ??
      records[0]
    );
  };

  const samples = [
    {
      id: "account-verification",
      title: "Account verification",
      record: find([/verify|confirm|account|login|password/i], "Phishing"),
    },
    {
      id: "prize-reward",
      title: "Fake prize or reward",
      record: find([/prize|reward|winner|won|gift/i], "Baiting"),
    },
    {
      id: "security-warning",
      title: "Security warning",
      record: find([/security|suspend|blocked|warning|expire/i], "Scareware"),
    },
    {
      id: "delivery-message",
      title: "Package delivery message",
      record: find([/delivery|package|shipment/i], "NOT-Malicious General Class"),
    },
  ];

  return samples.map(({ id, title, record }) => ({
    id,
    title,
    message: record.text,
    category: record.label,
  }));
}

function createCategories(records: DatasetRecord[]): ThreatCategory[] {
  return SIGNALGUARD_LABELS.map((label) => ({
    name: label,
    definition: CATEGORY_DEFINITIONS[label].definition,
    example:
      records.find((record) => record.label === label)?.text ??
      "No example available",
    tone: CATEGORY_DEFINITIONS[label].tone,
  }));
}

class SignalGuardModel {
  private readonly records: DatasetRecord[];
  private readonly model: TfidfLogisticRegression;
  private readonly info: ModelInfo;
  private readonly samples: SampleMessage[];
  private readonly categories: ThreatCategory[];

  public constructor() {
    const dataset = readDataset();
    const split = stratifiedSplit(dataset.records);
    this.records = dataset.records;
    const selection = selectConfiguration(split.train);
    this.model = new TfidfLogisticRegression(selection.config);
    this.model.fit(split.train);
    const labelDistribution = Object.fromEntries(
      SIGNALGUARD_LABELS.map((label) => [
        label,
        dataset.records.filter((record) => record.label === label).length,
      ]),
    );

    this.info = {
      dataset: {
        filename: DATASET_FILENAME,
        sheet: dataset.sheet,
        totalRows: dataset.totalRows,
        dataRows: dataset.records.length,
        columns: dataset.columns,
        labelDistribution,
        malformedLabelRows: dataset.malformedLabelRows,
      },
      pipeline: [
        "Uploaded dataset",
        "Text preprocessing",
        "Stratified train/test split",
        "TF-IDF Vectorizer",
        "Logistic Regression",
        "Prediction and probabilities",
        "Holdout evaluation",
      ],
      model: "TF-IDF → Logistic Regression",
      trainRows: split.train.length,
      testRows: split.test.length,
      metrics: calculateMetrics(this.model, split.test),
      validation: {
        folds: selection.folds,
        candidates: selection.candidates,
        selected: selection.config.name,
      },
    };
    this.samples = createSamples(this.records);
    this.categories = createCategories(this.records);
  }

  public getInfo(): ModelInfo {
    return this.info;
  }

  public getSamples(): SampleMessage[] {
    return this.samples;
  }

  public getCategories(): ThreatCategory[] {
    return this.categories;
  }

  public analyze(message: string): SignalGuardAnalysis {
    const prediction = this.model.predict(message);
    const malicious = prediction.label !== "NOT-Malicious General Class";
    const signals = detectSignals(message);
    const warningLevel = !malicious ? "low" : prediction.probability < 0.6 ? "caution" : "high";
    return {
      message,
      category: prediction.label,
      probability: prediction.probability,
      probabilities: prediction.probabilities,
      reasons: buildReasons(message, prediction.label),
      explanation: buildExplanation(prediction.label, message, prediction.probability),
      advice: buildAdvice(prediction.label, prediction.probability),
      malicious,
      warningLevel,
      warningTitle: !malicious
        ? "No strong malicious pattern detected"
        : warningLevel === "caution"
          ? "Caution: prediction is uncertain"
          : "Potentially malicious",
      simpleExplanation: buildSimpleExplanation(prediction.label, signals, prediction.probability),
      threatBreakdown: signals.map((signal) => ({ signal: signal.label, status: "DETECTED" as const })),
      highlightedPhrases: signals
        .map((signal) => message.match(signal.pattern)?.[0])
        .filter((phrase): phrase is string => Boolean(phrase))
        .slice(0, 5),
      evaluatedAt: new Date().toISOString(),
    };
  }
}

let modelInstance: SignalGuardModel | undefined;

export function getSignalGuardModel(): SignalGuardModel {
  modelInstance ??= new SignalGuardModel();
  return modelInstance;
}