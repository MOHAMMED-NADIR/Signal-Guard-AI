import { type FormEvent, useEffect, useRef, useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import {
  Activity,
  AlertTriangle,
  ArrowDownRight,
  BookOpen,
  Check,
  ChevronRight,
  Clipboard,
  Clock3,
  Database,
  History,
  Info,
  ListChecks,
  LockKeyhole,
  Menu,
  Mic,
  MicOff,
  RotateCcw,
  ScanSearch,
  SearchCheck,
  ShieldCheck,
  Sparkles,
  Trash2,
  X,
} from 'lucide-react';
import {
  useAnalyzeSignalGuardMessage,
  useGetSignalGuardCategories,
  useGetSignalGuardModel,
  useGetSignalGuardSamples,
  useHealthCheck,
} from '@workspace/api-client-react';
import type {
  AnalysisResult,
  ModelInfo,
  SampleMessage,
  ThreatCategory,
} from '@workspace/api-client-react';
import { ErrorBoundary } from '@/components/error-boundary';
import { Toaster } from '@/components/ui/toaster';
import { TooltipProvider } from '@/components/ui/tooltip';
import { Route, Switch, Router as WouterRouter } from 'wouter';
import NotFound from '@/pages/not-found';

const queryClient = new QueryClient();
const HISTORY_KEY = 'signalguard-analysis-history';
const sampleFallback: SampleMessage[] = [];
const categoryColors = ['#dce96a', '#edb489', '#9fc8c1', '#c8b8df', '#e1c77d'];

type HistoryEntry = AnalysisResult & { savedAt: string };
type VoiceRecognition = {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  start: () => void;
  stop: () => void;
  onresult: ((event: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
  onend: (() => void) | null;
  onerror: (() => void) | null;
};
type VoiceRecognitionConstructor = new () => VoiceRecognition;

function readHistory(): HistoryEntry[] {
  try {
    const stored = window.localStorage.getItem(HISTORY_KEY);
    return stored ? (JSON.parse(stored) as HistoryEntry[]) : [];
  } catch {
    return [];
  }
}

function formatDate(value: string) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Just now';
  return new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit' }).format(date);
}

function percent(value: number) {
  return `${(value * 100).toFixed(1)}%`;
}

function displayCategory(category: string) {
  return category === 'NOT-Malicious General Class' ? 'Not malicious' : category;
}

function HighlightedMessage({ message, phrases }: { message: string; phrases: string[] }) {
  if (!phrases.length) return <p className="whitespace-pre-wrap text-sm leading-6 opacity-80">{message}</p>;
  const escaped = phrases.map((phrase) => phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  const matcher = new RegExp(`(${escaped.join('|')})`, 'gi');
  return (
    <p className="whitespace-pre-wrap text-sm leading-6 opacity-80">
      {message.split(matcher).map((part, index) => phrases.some((phrase) => phrase.toLowerCase() === part.toLowerCase())
        ? <mark key={`${part}-${index}`} className="rounded bg-[hsl(var(--accent)/.7)] px-1 text-[hsl(var(--foreground))]">{part}</mark>
        : part)}
    </p>
  );
}

function LogoMark({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-3" data-testid="brand-signalgurad">
      <div className="relative flex size-9 shrink-0 items-center justify-center rounded-[11px] bg-[hsl(var(--accent))] text-[hsl(var(--primary))] shadow-sm">
        <ShieldCheck size={21} strokeWidth={2.3} />
        <span className="absolute -right-1 -top-1 size-2.5 rounded-full border-2 border-[hsl(var(--primary))] bg-[hsl(5_65%_51%)]" />
      </div>
      {!compact && (
        <span className="text-[15px] font-bold tracking-[-0.02em]">
          SignalGuard <span className="font-mono text-[10px] font-medium uppercase tracking-[0.16em] opacity-60">AI</span>
        </span>
      )}
    </div>
  );
}

function Sidebar({ mobileOpen, setMobileOpen }: { mobileOpen: boolean; setMobileOpen: (open: boolean) => void }) {
  const links = [
    { id: 'analyze', label: 'Analyze a message', icon: ScanSearch },
    { id: 'how-it-works', label: 'How it works', icon: ListChecks },
    { id: 'threat-library', label: 'Threat library', icon: BookOpen },
    { id: 'model-trust', label: 'Model & trust', icon: Activity },
    { id: 'local-history', label: 'Local history', icon: History },
  ];
  return (
    <>
      {mobileOpen && <button aria-label="Close navigation" data-testid="button-close-navigation" className="fixed inset-0 z-30 bg-[hsl(var(--primary)/.42)] lg:hidden" onClick={() => setMobileOpen(false)} />}
      <aside className={`fixed inset-y-0 left-0 z-40 flex w-[258px] flex-col bg-[hsl(var(--primary))] px-5 py-6 text-[hsl(var(--primary-foreground))] transition-transform duration-300 lg:translate-x-0 ${mobileOpen ? 'translate-x-0' : '-translate-x-full'}`} aria-label="Primary navigation">
        <div className="flex items-center justify-between">
          <LogoMark />
          <button aria-label="Close menu" data-testid="button-close-menu" className="rounded-md p-1.5 opacity-60 hover:bg-white/10 hover:opacity-100 lg:hidden" onClick={() => setMobileOpen(false)}><X size={18} /></button>
        </div>
        <div className="mt-14">
          <p className="mono mb-3 px-3 text-[10px] uppercase tracking-[.18em] text-[hsl(var(--accent)/.72)]">Workspace</p>
          <nav className="space-y-1">
            {links.map(({ id, label, icon: Icon }, index) => (
              <a href={`#${id}`} key={id} data-testid={`link-sidebar-${id}`} onClick={() => setMobileOpen(false)} className={`group flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors ${index === 0 ? 'bg-white/10 text-white' : 'text-white/60 hover:bg-white/8 hover:text-white'}`}>
                <Icon size={17} strokeWidth={1.8} />
                <span>{label}</span>
                {index === 0 && <span className="ml-auto size-1.5 rounded-full bg-[hsl(var(--accent))]" />}
              </a>
            ))}
          </nav>
        </div>
        <div className="mt-auto rounded-xl border border-white/10 bg-white/5 p-4">
          <div className="mb-3 flex items-center gap-2 text-[hsl(var(--accent))]"><LockKeyhole size={15} /><span className="mono text-[10px] uppercase tracking-[.14em]">Private by design</span></div>
          <p className="text-xs leading-5 text-white/55">Messages are analyzed for this session. Your local history stays in this browser.</p>
        </div>
        <div className="mt-5 flex items-center gap-2 px-3 text-[11px] text-white/40"><span className="size-1.5 rounded-full bg-[hsl(166_35%_55%)]" /> SignalGuard is ready</div>
      </aside>
    </>
  );
}

function Topbar({ onMenu }: { onMenu: () => void }) {
  return (
    <header className="sticky top-0 z-20 flex h-[68px] items-center justify-between border-b border-[hsl(var(--border)/.65)] bg-[hsl(var(--background)/.9)] px-5 backdrop-blur-md lg:ml-[258px] lg:px-10">
      <button data-testid="button-open-menu" aria-label="Open navigation" onClick={onMenu} className="rounded-lg p-2 hover:bg-[hsl(var(--muted))] lg:hidden"><Menu size={21} /></button>
      <div className="hidden items-center gap-2 text-xs text-[hsl(var(--muted-foreground))] lg:flex"><span className="mono text-[10px] uppercase tracking-[.16em]">Security workspace</span><ChevronRight size={13} /><span>Message clarity, without the panic</span></div>
      <div className="ml-auto flex items-center gap-4">
        <a href="#how-it-works" data-testid="link-top-how-it-works" className="hidden text-sm text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))] sm:block">How it works</a>
        <a href="#local-history" data-testid="link-top-history" className="flex items-center gap-2 rounded-full border border-[hsl(var(--border))] bg-[hsl(var(--card))] px-3 py-1.5 text-xs font-semibold hover:border-[hsl(var(--foreground)/.35)]"><History size={14} /> Local only</a>
      </div>
    </header>
  );
}

function LoadingCard({ label }: { label: string }) {
  return <div className="space-y-3 rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-5" aria-label={label} data-testid="loading-card"><div className="skeleton h-4 w-1/3 rounded" /><div className="skeleton h-7 w-2/3 rounded" /><div className="skeleton h-3 w-full rounded" /></div>;
}

function SampleChips({ samples, onSelect, error, onRetry }: { samples: SampleMessage[]; onSelect: (sample: SampleMessage) => void; error?: boolean; onRetry?: () => void }) {
  return (
    <div className="mt-5" data-testid="sample-messages">
      <div className="mb-2 flex items-center justify-between"><p className="mono text-[10px] uppercase tracking-[.16em] text-[hsl(var(--muted-foreground))]">Or start with a sample</p><span className="text-[11px] text-[hsl(var(--muted-foreground))]">Dataset-backed</span></div>
      <div className="flex gap-2 overflow-x-auto pb-1">
        {samples.slice(0, 5).map((sample) => <button key={sample.id} type="button" data-testid={`button-sample-${sample.id}`} onClick={() => onSelect(sample)} className="shrink-0 rounded-full border border-[hsl(var(--border))] bg-[hsl(var(--card))] px-3 py-2 text-xs font-semibold transition-all hover:-translate-y-0.5 hover:border-[hsl(var(--primary)/.5)] hover:bg-[hsl(var(--secondary))]">{sample.title}</button>)}
        {!samples.length && !error && <span className="text-xs text-[hsl(var(--muted-foreground))]">Samples are loading from the dataset…</span>}
        {error && <span className="flex items-center gap-2 text-xs text-[hsl(var(--destructive))]">Samples could not load <button type="button" onClick={onRetry} data-testid="button-retry-samples" className="font-bold underline">Retry</button></span>}
      </div>
    </div>
  );
}

function AnalysisComposer({ samples, onResult, samplesError, onRetrySamples }: { samples: SampleMessage[]; onResult: (result: AnalysisResult) => void; samplesError?: boolean; onRetrySamples?: () => void }) {
  const [message, setMessage] = useState('');
  const [voiceActive, setVoiceActive] = useState(false);
  const [voiceFeedback, setVoiceFeedback] = useState('');
  const [localError, setLocalError] = useState('');
  const [analysisStage, setAnalysisStage] = useState(0);
  const recognitionRef = useRef<VoiceRecognition | null>(null);
  const analyze = useAnalyzeSignalGuardMessage();
  const canSpeak = typeof window !== 'undefined' && Boolean((window as Window & { SpeechRecognition?: VoiceRecognitionConstructor; webkitSpeechRecognition?: VoiceRecognitionConstructor }).SpeechRecognition || (window as Window & { webkitSpeechRecognition?: VoiceRecognitionConstructor }).webkitSpeechRecognition);

  useEffect(() => {
    if (!analyze.isPending) {
      setAnalysisStage(0);
      return;
    }
    const timers = [
      window.setTimeout(() => setAnalysisStage(1), 700),
      window.setTimeout(() => setAnalysisStage(2), 1400),
    ];
    return () => timers.forEach((timer) => window.clearTimeout(timer));
  }, [analyze.isPending]);

  const startVoice = () => {
    const constructors = window as Window & { SpeechRecognition?: VoiceRecognitionConstructor; webkitSpeechRecognition?: VoiceRecognitionConstructor };
    const Recognition = constructors.SpeechRecognition || constructors.webkitSpeechRecognition;
    if (!Recognition) return;
    if (voiceActive) { recognitionRef.current?.stop(); setVoiceActive(false); setVoiceFeedback('Voice captured'); return; }
    const recognition = new Recognition();
    recognition.lang = 'en-US'; recognition.continuous = false; recognition.interimResults = true;
    recognition.onresult = (event) => {
      const transcript = Array.from(event.results).map((result) => result[0]?.transcript || '').join('');
      setMessage(transcript);
      setVoiceFeedback('Voice captured');
    };
    recognition.onend = () => setVoiceActive(false);
    recognition.onerror = () => { setVoiceActive(false); setVoiceFeedback(''); setLocalError('Voice input could not start. You can paste the message instead.'); };
    recognitionRef.current = recognition;
    recognition.start(); setVoiceActive(true); setVoiceFeedback('Listening'); setLocalError('');
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = message.trim();
    if (trimmed.length < 3) { setLocalError('Add at least a few words so the model has something to read.'); return; }
    setLocalError('');
    setAnalysisStage(0);
    analyze.mutate({ data: { message: trimmed } }, { onSuccess: (result) => onResult(result), onError: () => setLocalError('The analysis could not be completed. Check your connection and try again.') });
  };
  const selectSample = (sample: SampleMessage) => { setMessage(sample.message); setLocalError(''); setVoiceFeedback(''); document.getElementById('message-composer')?.scrollIntoView({ behavior: 'smooth', block: 'center' }); };
  const clearMessage = () => { recognitionRef.current?.stop(); setVoiceActive(false); setVoiceFeedback(''); setMessage(''); setLocalError(''); };
  const analysisStages = ['Reading message…', 'Extracting language patterns…', 'Generating security assessment…'];
  return (
    <div id="analyze" className="scroll-mt-24">
      <form onSubmit={submit} className="relative overflow-hidden rounded-[20px] border border-[hsl(var(--border))] bg-[hsl(var(--card))] shadow-[var(--shadow)]" data-testid="form-message-analyzer">
        <div className="absolute left-0 top-0 h-1 w-full bg-[hsl(var(--accent))]" />
        {analyze.isPending && <div className="scan-line absolute left-0 top-0 z-10 h-0.5 w-full bg-[hsl(var(--accent))] shadow-[0_0_18px_hsl(var(--accent))]" />}
        <div className="flex items-center justify-between border-b border-[hsl(var(--border)/.7)] px-5 py-4 sm:px-7">
          <div className="flex items-center gap-3"><span className="flex size-8 items-center justify-center rounded-lg bg-[hsl(var(--primary))] text-[hsl(var(--accent))]"><ScanSearch size={17} /></span><div><p className="text-sm font-bold">Message analyzer</p><p className="text-[11px] text-[hsl(var(--muted-foreground))]">Paste the whole message, including links</p></div></div>
          <span className="mono hidden text-[10px] uppercase tracking-[.14em] text-[hsl(var(--muted-foreground))] sm:block">Private session</span>
        </div>
        <div id="message-composer" className="p-5 sm:p-7">
          <label htmlFor="message-input" className="sr-only">Suspicious message to analyze</label>
          <textarea id="message-input" data-testid="input-message" value={message} onChange={(event) => setMessage(event.target.value)} placeholder="Paste a suspicious email, text, or direct message here…" className="min-h-[172px] w-full resize-y border-0 bg-transparent text-[16px] leading-7 text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground)/.7)] focus:outline-none" maxLength={10000} aria-describedby="message-help" />
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-[hsl(var(--border)/.7)] pt-4">
            <div className="flex items-center gap-3 text-xs text-[hsl(var(--muted-foreground))]" id="message-help">
              <span className="mono">{message.length.toLocaleString()} / 10,000</span>
              {canSpeak && <button type="button" data-testid="button-voice-input" onClick={startVoice} className={`flex items-center gap-1.5 rounded-full px-2 py-1 font-semibold transition-colors ${voiceActive ? 'bg-[hsl(var(--destructive)/.12)] text-[hsl(var(--destructive))]' : 'hover:bg-[hsl(var(--muted))]'}`} aria-label={voiceActive ? 'Stop voice input' : 'Use voice input'}>{voiceActive ? <MicOff size={14} /> : <Mic size={14} />}{voiceActive ? 'Listening' : voiceFeedback || 'Voice input'}</button>}
            </div>
            <div className="flex items-center gap-2">
              {message && <button type="button" data-testid="button-clear-message" onClick={clearMessage} className="flex items-center gap-1.5 rounded-lg border border-[hsl(var(--border))] px-3 py-2.5 text-xs font-bold text-[hsl(var(--muted-foreground))] hover:bg-[hsl(var(--muted))]"><X size={14} /> Clear</button>}
              <button type="submit" data-testid="button-analyze-message" disabled={analyze.isPending} className="group flex items-center gap-2 rounded-lg bg-[hsl(var(--primary))] px-4 py-2.5 text-sm font-bold text-[hsl(var(--primary-foreground))] transition-transform hover:-translate-y-0.5 disabled:cursor-wait disabled:opacity-70"><span>{analyze.isPending ? analysisStages[analysisStage] : 'Analyze message'}</span>{analyze.isPending ? <Activity size={16} className="animate-pulse" /> : <ArrowDownRight size={16} className="transition-transform group-hover:translate-x-0.5 group-hover:translate-y-0.5" />}</button>
            </div>
          </div>
          {localError && <div role="alert" data-testid="status-analysis-error" className="mt-4 flex items-start gap-2 rounded-lg border border-[hsl(var(--destructive)/.25)] bg-[hsl(var(--destructive)/.08)] px-3 py-2.5 text-xs text-[hsl(var(--destructive))]"><AlertTriangle size={15} className="mt-0.5 shrink-0" />{localError}</div>}
        </div>
      </form>
      <SampleChips samples={samples} error={samplesError} onRetry={onRetrySamples} onSelect={selectSample} />
    </div>
  );
}

function AnalysisResultCard({ result, onReset }: { result: AnalysisResult; onReset: () => void }) {
  const [copied, setCopied] = useState(false);
  const copyResult = async () => {
    await navigator.clipboard?.writeText(`${result.category}: ${result.explanation}\n\nAdvice:\n${result.advice.join('\n')}`);
    setCopied(true); window.setTimeout(() => setCopied(false), 1800);
  };
  return (
    <section className={`rise-in mt-8 overflow-hidden rounded-[20px] border shadow-[var(--shadow)] ${result.malicious ? 'result-danger' : 'result-safe'}`} aria-live="polite" data-testid="card-analysis-result">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-current/15 px-5 py-5 sm:px-7">
        <div className="flex gap-4"><div className="flex size-11 shrink-0 items-center justify-center rounded-full border border-current/20 bg-[hsl(var(--card)/.55)]">{result.malicious ? <AlertTriangle size={21} /> : <ShieldCheck size={22} />}</div><div><p className="mono text-[10px] uppercase tracking-[.15em] opacity-70">{result.warningTitle}</p><h2 className="mt-1 text-2xl font-bold tracking-[-.03em]">{result.malicious ? 'Pause before you act' : 'Keep your judgment switched on'}</h2><p className="mt-1 text-sm opacity-75">Category: {displayCategory(result.category)} · Model confidence: {percent(result.probability)} · {result.warningLevel === 'high' ? 'High alert' : result.warningLevel === 'caution' ? 'Caution' : 'Low alert'}</p></div></div>
        <div className="flex gap-2"><button data-testid="button-copy-result" onClick={copyResult} className="flex items-center gap-1.5 rounded-lg border border-current/20 bg-[hsl(var(--card)/.45)] px-3 py-2 text-xs font-bold hover:bg-[hsl(var(--card)/.8)]">{copied ? <Check size={14} /> : <Clipboard size={14} />}{copied ? 'Copied' : 'Copy insight'}</button><button data-testid="button-reset-analysis" onClick={onReset} className="flex items-center gap-1.5 rounded-lg border border-current/20 bg-[hsl(var(--card)/.45)] px-3 py-2 text-xs font-bold hover:bg-[hsl(var(--card)/.8)]"><RotateCcw size={14} /> New check</button></div>
      </div>
       <div className="grid gap-6 p-5 sm:p-7 lg:grid-cols-[1.1fr_.9fr]">
         <div><p className="mono mb-2 text-[10px] uppercase tracking-[.15em] opacity-65">Why the model thinks this</p><p className="text-[15px] leading-7 opacity-90">{result.explanation}</p><ul className="mt-5 space-y-3">{result.reasons.map((reason, index) => <li key={`${reason}-${index}`} className="flex gap-3 text-sm leading-6 opacity-85"><span className="mono mt-0.5 text-xs opacity-60">0{index + 1}</span><span>{reason}</span></li>)}</ul><div className="mt-6 rounded-xl border border-current/15 bg-[hsl(var(--card)/.32)] p-4"><p className="mono mb-2 text-[10px] uppercase tracking-[.15em] opacity-65">In simple words</p><p className="text-sm leading-6">{result.simpleExplanation}</p></div></div>
        <div className="rounded-xl border border-current/15 bg-[hsl(var(--card)/.38)] p-5"><p className="mono mb-3 text-[10px] uppercase tracking-[.15em] opacity-65">What to do next</p><ul className="space-y-3">{result.advice.map((advice, index) => <li key={`${advice}-${index}`} className="flex gap-3 text-sm leading-6"><span className="mt-1 flex size-4 shrink-0 items-center justify-center rounded-full bg-current/15"><Check size={10} /></span><span>{advice}</span></li>)}</ul><p className="mt-5 border-t border-current/15 pt-4 text-[11px] opacity-60">Evaluated {formatDate(result.evaluatedAt)}</p></div>
      </div>
       <div className="border-t border-current/15 px-5 py-5 sm:px-7"><div className="grid gap-5 lg:grid-cols-[1.1fr_.9fr]"><div><p className="mono mb-3 text-[10px] uppercase tracking-[.15em] opacity-65">Suspicious text detected</p><HighlightedMessage message={result.message} phrases={result.highlightedPhrases} /></div>{result.threatBreakdown.length > 0 && <div><p className="mono mb-3 text-[10px] uppercase tracking-[.15em] opacity-65">Threat breakdown</p><ul className="space-y-2">{result.threatBreakdown.map((item) => <li key={item.signal} className="flex items-center justify-between gap-3 text-sm"><span>{item.signal}</span><span className="mono text-[10px] font-bold tracking-[.12em] text-current/70">{item.status}</span></li>)}</ul></div>}</div></div>
      <div className="border-t border-current/15 px-5 py-5 sm:px-7">
        <div className="mb-4 flex items-center justify-between gap-3">
          <p className="mono text-[10px] uppercase tracking-[.15em] opacity-65">Probability across all six categories</p>
          <span className="text-[11px] opacity-60">TF-IDF + Logistic Regression</span>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {Object.entries(result.probabilities).sort(([, left], [, right]) => right - left).map(([category, value]) => (
            <div key={category}>
              <div className="mb-1.5 flex items-center justify-between gap-3 text-xs">
                <span className="font-semibold">{displayCategory(category)}</span>
                <span className="mono opacity-70">{percent(value)}</span>
              </div>
              <div className="h-2 overflow-hidden rounded-full bg-current/10">
                <div className="h-full rounded-full bg-current/65 transition-all duration-700" style={{ width: `${value * 100}%` }} />
              </div>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}

function ModelSection({ model, loading, error, retry }: { model?: ModelInfo; loading: boolean; error: boolean; retry: () => void }) {
  if (loading) return <div id="model-trust" className="scroll-mt-24"><LoadingCard label="Loading model information" /></div>;
  if (error || !model) return <div id="model-trust" className="scroll-mt-24 rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-6"><div className="flex items-center gap-3"><Info className="text-[hsl(var(--destructive))]" size={18} /><p className="text-sm">Model details are taking a moment to load.</p><button onClick={retry} data-testid="button-retry-model" className="ml-auto rounded-lg bg-[hsl(var(--primary))] px-3 py-2 text-xs font-bold text-[hsl(var(--primary-foreground))]">Retry</button></div></div>;
  const metricItems = [['Accuracy', model.metrics.accuracy], ['Precision', model.metrics.precision], ['Recall', model.metrics.recall], ['F1 score', model.metrics.f1]];
  return (
    <section id="model-trust" className="scroll-mt-24">
      <div className="mb-8 flex flex-wrap items-end justify-between gap-4"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[hsl(var(--muted-foreground))]">Evidence, not magic</p><h2 className="serif mt-2 text-4xl leading-none sm:text-5xl">Know what’s under<br className="hidden sm:block" /> the hood.</h2></div><p className="max-w-sm text-sm leading-6 text-[hsl(var(--muted-foreground))]">Real holdout evaluation from the model currently running this analysis. No invented benchmark numbers.</p></div>
      <div className="grid gap-4 lg:grid-cols-[1.2fr_.8fr]">
        <div className="rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-5 sm:p-7">
          <div className="flex items-start justify-between gap-4"><div><p className="mono text-[10px] uppercase tracking-[.15em] text-[hsl(var(--muted-foreground))]">Model evaluation</p><p className="mt-2 text-xl font-bold">{model.model}</p><p className="mt-1 text-xs text-[hsl(var(--muted-foreground))]">{model.trainRows.toLocaleString()} train rows · {model.testRows.toLocaleString()} held out for testing</p></div><div className="flex size-10 items-center justify-center rounded-xl bg-[hsl(var(--accent)/.55)]"><Activity size={18} /></div></div>
          <div className="mt-8 grid grid-cols-2 gap-x-5 gap-y-6 sm:grid-cols-4">{metricItems.map(([label, value]) => <div key={label as string}><p className="mono text-[10px] uppercase tracking-[.1em] text-[hsl(var(--muted-foreground))]">{label}</p><p className="mt-1 text-2xl font-bold tracking-[-.04em]">{percent(value as number)}</p><div className="mt-2 h-1 rounded-full bg-[hsl(var(--muted))]"><div className="h-1 rounded-full bg-[hsl(var(--primary))]" style={{ width: `${(value as number) * 100}%` }} /></div></div>)}</div>
          <div className="mt-8 border-t border-[hsl(var(--border))] pt-5"><p className="mono mb-3 text-[10px] uppercase tracking-[.15em] text-[hsl(var(--muted-foreground))]">Confusion matrix · labels in model order</p><div className="grid max-w-md grid-cols-6 gap-1 overflow-x-auto text-center text-xs">{model.metrics.confusionMatrix.flatMap((row, rowIndex) => row.map((cell, cellIndex) => <div key={`${rowIndex}-${cellIndex}`} className={`min-w-8 rounded px-1 py-2 ${rowIndex === cellIndex ? 'bg-[hsl(var(--accent)/.55)] font-bold' : 'bg-[hsl(var(--muted))] text-[hsl(var(--muted-foreground))]'}`}>{cell}</div>))}</div><p className="mt-2 text-[11px] text-[hsl(var(--muted-foreground))]">{model.metrics.labels.join(' · ')}</p></div>
        </div>
        <div className="rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--primary))] p-5 text-[hsl(var(--primary-foreground))] sm:p-7"><div className="flex items-center gap-2 text-[hsl(var(--accent))]"><Database size={17} /><p className="mono text-[10px] uppercase tracking-[.15em]">The simple version</p></div><h3 className="serif mt-5 text-3xl leading-tight">One dataset + one ML classification model.</h3><p className="mt-4 text-sm leading-6 text-white/65">SignalGuard turns language patterns into a useful second opinion. It does not decide for you, and it never sees more than the message you choose to send.</p><div className="mt-7 space-y-3">{model.pipeline.map((step, index) => <div key={`${step}-${index}`} className="flex items-center gap-3 border-t border-white/10 pt-3 text-sm"><span className="mono text-[10px] text-[hsl(var(--accent))]">0{index + 1}</span><span>{step}</span></div>)}</div><div className="mt-7 border-t border-white/10 pt-4 text-[11px] text-white/45">Dataset: {model.dataset.filename} · {model.dataset.dataRows.toLocaleString()} usable rows</div></div>
      </div>
    </section>
  );
}

function HistorySection({ history, onClear, onSelect }: { history: HistoryEntry[]; onClear: () => void; onSelect: (item: HistoryEntry) => void }) {
  return (
    <section id="local-history" className="scroll-mt-24">
      <div className="mb-6 flex items-end justify-between gap-4"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[hsl(var(--muted-foreground))]">Your private record</p><h2 className="serif mt-2 text-4xl">Recent checks.</h2></div>{history.length > 0 && <button onClick={onClear} data-testid="button-clear-history" className="flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-bold text-[hsl(var(--muted-foreground))] hover:bg-[hsl(var(--muted))] hover:text-[hsl(var(--destructive))]"><Trash2 size={14} /> Clear history</button>}</div>
      {history.length === 0 ? <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[hsl(var(--border))] bg-[hsl(var(--card)/.45)] px-6 py-14 text-center"><div className="mb-4 flex size-12 items-center justify-center rounded-full bg-[hsl(var(--muted))] text-[hsl(var(--muted-foreground))]"><History size={21} /></div><h3 className="font-bold">No checks saved yet</h3><p className="mt-1 max-w-sm text-sm leading-6 text-[hsl(var(--muted-foreground))]">Your analyses will appear here, stored only in this browser. Nothing is synced to an account.</p><a href="#analyze" data-testid="link-history-to-analyzer" className="mt-5 flex items-center gap-2 text-sm font-bold underline decoration-[hsl(var(--accent))] decoration-2 underline-offset-4">Analyze your first message <ArrowDownRight size={15} /></a></div> : <div className="divide-y divide-[hsl(var(--border))] overflow-hidden rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))]">{history.slice(0, 6).map((item, index) => <button key={`${item.evaluatedAt}-${index}`} data-testid={`button-history-${index}`} onClick={() => onSelect(item)} className="group flex w-full items-center gap-4 p-4 text-left transition-colors hover:bg-[hsl(var(--muted)/.55)] sm:p-5"><span className={`flex size-9 shrink-0 items-center justify-center rounded-full ${item.malicious ? 'bg-[hsl(var(--destructive)/.12)] text-[hsl(var(--destructive))]' : 'bg-[hsl(166_35%_42%/.12)] text-[hsl(166_35%_33%)]'}`}>{item.malicious ? <AlertTriangle size={16} /> : <ShieldCheck size={16} />}</span><span className="min-w-0 flex-1"><span className="flex flex-wrap items-center gap-2"><span className="text-sm font-bold">{item.category}</span><span className="mono text-[10px] text-[hsl(var(--muted-foreground))]">{percent(item.probability)}</span></span><span className="mt-1 block truncate text-xs text-[hsl(var(--muted-foreground))]">{item.message}</span></span><span className="hidden items-center gap-2 text-[11px] text-[hsl(var(--muted-foreground))] sm:flex"><Clock3 size={13} />{formatDate(item.savedAt)}<ChevronRight size={15} className="transition-transform group-hover:translate-x-1" /></span></button>)}</div>}
    </section>
  );
}

function Home() {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [history, setHistory] = useState<HistoryEntry[]>(readHistory);
  const samplesQuery = useGetSignalGuardSamples();
  const categoriesQuery = useGetSignalGuardCategories();
  const modelQuery = useGetSignalGuardModel();
  const healthQuery = useHealthCheck();
  const samples = samplesQuery.data || sampleFallback;
  const categories = categoriesQuery.data || [];

  useEffect(() => { document.title = 'SignalGuard AI — See the threat behind the message.'; }, []);
  const saveResult = (analysis: AnalysisResult) => {
    setResult(analysis);
    const entry = { ...analysis, savedAt: new Date().toISOString() };
    setHistory((current) => {
      const next = [entry, ...current.filter((item) => item.message !== analysis.message)].slice(0, 20);
      window.localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
      return next;
    });
    window.setTimeout(() => document.getElementById('result')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 80);
  };
  const clearHistory = () => { setHistory([]); window.localStorage.removeItem(HISTORY_KEY); };
  return (
    <div className="noise min-h-[100dvh]">
      <Sidebar mobileOpen={mobileOpen} setMobileOpen={setMobileOpen} />
      <Topbar onMenu={() => setMobileOpen(true)} />
      <main className="lg:ml-[258px]">
        <section className="relative overflow-hidden px-5 pb-14 pt-12 sm:px-10 sm:pb-20 sm:pt-20">
          <div className="pointer-events-none absolute -right-24 -top-32 size-[480px] rounded-full border border-[hsl(var(--accent)/.32)] opacity-60 sm:size-[620px]"><div className="absolute inset-14 rounded-full border border-[hsl(var(--accent)/.2)]" /><div className="absolute inset-32 rounded-full border border-[hsl(var(--accent)/.17)]" /></div>
          <div className="relative mx-auto max-w-[1100px]">
            <div className="rise-in flex items-center gap-2 text-[hsl(var(--muted-foreground))]"><span className="size-2 rounded-full bg-[hsl(166_35%_42%)]" /><span className="mono text-[10px] uppercase tracking-[.18em]">A calmer second opinion for suspicious messages</span></div>
            <div className="mt-8 max-w-4xl"><h1 className="rise-in delay-1 text-[clamp(3.2rem,8vw,7.6rem)] font-bold leading-[.88] tracking-[-.075em]">See the threat<br /><span className="serif font-normal italic text-[hsl(var(--destructive))]">behind the message.</span></h1><p className="rise-in delay-2 mt-8 max-w-xl text-[17px] leading-7 text-[hsl(var(--muted-foreground))]">Analyze suspicious messages, understand the threat, and know what to do next.</p></div>
            <div className="mt-12 max-w-3xl"><AnalysisComposer samples={samples} samplesError={samplesQuery.isError} onRetrySamples={() => samplesQuery.refetch()} onResult={saveResult} /></div>
            <div className="mt-6 flex flex-wrap items-center gap-x-6 gap-y-2 text-xs text-[hsl(var(--muted-foreground))]"><span className="flex items-center gap-2"><LockKeyhole size={14} /> Nothing saved to a server</span><span className="flex items-center gap-2"><Sparkles size={14} /> Plain-language explanations</span><span className="flex items-center gap-2"><span className={`size-1.5 rounded-full ${healthQuery.isError ? 'bg-[hsl(var(--destructive))]' : 'bg-[hsl(166_35%_42%)]'}`} /> {healthQuery.data?.status === 'ok' ? 'Analyzer online' : healthQuery.isLoading ? 'Checking analyzer' : 'Ready for a check'}</span></div>
            {result && <div id="result" className="scroll-mt-24"><AnalysisResultCard result={result} onReset={() => setResult(null)} /></div>}
          </div>
        </section>

        <section id="how-it-works" className="scroll-mt-24 border-y border-[hsl(var(--border))] bg-[hsl(var(--secondary)/.5)] px-5 py-16 sm:px-10 sm:py-24">
          <div className="mx-auto max-w-[1100px]"><div className="grid gap-10 lg:grid-cols-[.8fr_1.2fr]"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[hsl(var(--muted-foreground))]">Three quiet steps</p><h2 className="serif mt-3 max-w-sm text-5xl leading-[.95]">Clarity is a process, not a verdict.</h2><p className="prose-copy mt-6 max-w-sm text-sm">You bring the message. SignalGuard surfaces the patterns. You stay in control of the next move.</p></div><div className="grid gap-3 sm:grid-cols-3">{[{ number: '01', title: 'Bring the signal', copy: 'Paste an email, text, or DM exactly as it arrived.' }, { number: '02', title: 'Read the patterns', copy: 'A trained classifier weighs language, urgency, and familiar threat signals.' }, { number: '03', title: 'Choose your move', copy: 'Get practical next steps without the fear-inducing jargon.' }].map((step) => <div key={step.number} className="rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-5 sm:p-6"><span className="mono text-xs text-[hsl(var(--destructive))]">{step.number}</span><h3 className="mt-10 text-lg font-bold">{step.title}</h3><p className="mt-2 text-sm leading-6 text-[hsl(var(--muted-foreground))]">{step.copy}</p></div>)}</div></div></div>
        </section>

        <section id="threat-library" className="scroll-mt-24 px-5 py-16 sm:px-10 sm:py-24">
          <div className="mx-auto max-w-[1100px]"><div className="mb-8 flex flex-wrap items-end justify-between gap-4"><div><p className="mono text-[10px] uppercase tracking-[.18em] text-[hsl(var(--muted-foreground))]">A small field guide</p><h2 className="serif mt-3 text-5xl">Name the pattern.</h2></div><p className="max-w-xs text-sm leading-6 text-[hsl(var(--muted-foreground))]">Recognizing the shape of a threat makes it easier to pause before it works.</p></div>{categoriesQuery.isLoading ? <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3"><LoadingCard label="Loading threat categories" /><LoadingCard label="Loading threat categories" /><LoadingCard label="Loading threat categories" /></div> : categoriesQuery.isError ? <div className="flex items-center gap-3 rounded-xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-5 text-sm text-[hsl(var(--muted-foreground))]">Threat definitions are unavailable right now. <button onClick={() => categoriesQuery.refetch()} data-testid="button-retry-categories" className="rounded-lg bg-[hsl(var(--primary))] px-3 py-2 text-xs font-bold text-[hsl(var(--primary-foreground))]">Retry</button></div> : <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">{categories.map((category: ThreatCategory, index) => <article key={category.name} className="group rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--card))] p-5 transition-transform duration-300 hover:-translate-y-1 sm:p-6" data-testid={`card-threat-category-${index}`}><div className="mb-9 flex items-start justify-between"><span className="flex size-9 items-center justify-center rounded-lg text-[hsl(var(--primary))]" style={{ backgroundColor: categoryColors[index % categoryColors.length] }}><SearchCheck size={18} /></span><span className="mono text-[10px] uppercase tracking-[.12em] text-[hsl(var(--muted-foreground))]">{category.tone}</span></div><h3 className="text-xl font-bold tracking-[-.025em]">{category.name}</h3><p className="mt-3 text-sm leading-6 text-[hsl(var(--muted-foreground))]">{category.definition}</p><div className="mt-5 border-t border-[hsl(var(--border))] pt-4"><p className="mono text-[10px] uppercase tracking-[.12em] text-[hsl(var(--muted-foreground))]">Example signal</p><p className="mt-2 text-xs italic leading-5 text-[hsl(var(--foreground)/.75)]">“{category.example}”</p></div></article>)}</div>}</div>
        </section>

        <section className="px-5 pb-16 sm:px-10 sm:pb-24"><div className="mx-auto max-w-[1100px]"><ModelSection model={modelQuery.data} loading={modelQuery.isLoading} error={modelQuery.isError} retry={() => modelQuery.refetch()} /></div></section>
        <section className="border-t border-[hsl(var(--border))] bg-[hsl(var(--secondary)/.35)] px-5 py-16 sm:px-10 sm:py-24"><div className="mx-auto max-w-[1100px]"><HistorySection history={history} onClear={clearHistory} onSelect={(item) => { setResult(item); window.setTimeout(() => document.getElementById('result')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50); }} /></div></section>
      </main>
      <footer className="border-t border-[hsl(var(--border))] bg-[hsl(var(--primary))] px-5 py-8 text-[hsl(var(--primary-foreground))] lg:ml-[258px] sm:px-10"><div className="mx-auto flex max-w-[1100px] flex-wrap items-center justify-between gap-4"><LogoMark /><p className="text-xs text-white/45">A thoughtful tool for the moment before you click.</p><a href="#analyze" data-testid="link-footer-analyze" className="flex items-center gap-2 text-xs font-bold text-[hsl(var(--accent))]">Run a check <ArrowDownRight size={14} /></a></div></footer>
    </div>
  );
}

function Router() {
  return <ErrorBoundary><Switch><Route path="/" component={Home} /><Route component={NotFound} /></Switch></ErrorBoundary>;
}

function App() {
  return <QueryClientProvider client={queryClient}><TooltipProvider><WouterRouter base={import.meta.env.BASE_URL.replace(/\/$/, '')}><Router /></WouterRouter><Toaster /></TooltipProvider></QueryClientProvider>;
}

export default App;