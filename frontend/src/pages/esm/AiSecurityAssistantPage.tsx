import { useState } from "react";
import { Bot, Send, Sparkles, AlertTriangle } from "lucide-react";
import { esmApi } from "../../services/esmApi";
import { EsmModeBar, useEsm } from "../../components/esm/EsmContext";
import { PageHeader, SectionCard } from "../../components/ui/Card";
import { Badge } from "../../components/ui/Badge";
import { Button } from "../../components/ui/Button";

interface ChatTurn {
  role: "user" | "assistant" | "error";
  content: string;
  model?: string;
  explanationLevel?: "simple" | "technical";
  timestamp: string;
  evidence?: {
    endpoints: number;
    vulnerabilities: number;
    incidents: number;
    events: number;
    correlations: number;
  };
}

const SUGGESTED_QUESTIONS = [
  "Which endpoint has the highest risk?",
  "Which devices have critical vulnerabilities?",
  "Summarize today's endpoint incidents.",
  "Why was the top endpoint classified as high risk?",
  "What security improvements are required?",
  "Which incidents require immediate investigation?",
];

export function AiSecurityAssistantPage() {
  const { mode } = useEsm();
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [explanationLevel, setExplanationLevel] = useState<"simple" | "technical">("simple");
  const [turns, setTurns] = useState<ChatTurn[]>([]);

  const ask = async (question: string) => {
    const q = question.trim();
    if (!q || loading) return;
    setInput("");
    setTurns((prev) => [...prev, { role: "user", content: q, timestamp: new Date().toISOString() }]);
    setLoading(true);
    try {
      const res = await esmApi.askAssistant(q, mode, explanationLevel);
      setTurns((prev) => [
        ...prev,
        {
          role: "assistant",
          content: res.answer,
          model: res.model,
          explanationLevel,
          evidence: res.evidence_counts,
          timestamp: res.generated_at,
        },
      ]);
    } catch (err) {
      setTurns((prev) => [
        ...prev,
        {
          role: "error",
          content: err instanceof Error ? err.message : "Unable to reach AI Security Assistant.",
          timestamp: new Date().toISOString(),
        },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Endpoint Security Management · Gemini AI"
        title="AI Security Assistant"
        subtitle="Ask grounded natural-language questions over your active Endpoint Security Management records, CVEs, correlations, and incidents."
      />

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex-1">
          <EsmModeBar />
        </div>
        <div className="inline-flex shrink-0 items-center gap-1 rounded-xl border border-line bg-panel p-1 text-xs">
          <button
            type="button"
            onClick={() => setExplanationLevel("simple")}
            className={`cursor-pointer rounded-lg px-3 py-1.5 font-medium transition ${
              explanationLevel === "simple" ? "bg-cyan/15 text-cyan" : "text-muted hover:text-ink"
            }`}
          >
            Simple Explanation
          </button>
          <button
            type="button"
            onClick={() => setExplanationLevel("technical")}
            className={`cursor-pointer rounded-lg px-3 py-1.5 font-medium transition ${
              explanationLevel === "technical" ? "bg-cyan/15 text-cyan" : "text-muted hover:text-ink"
            }`}
          >
            Technical Explanation
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
        <SectionCard title="Suggested SOC Queries" icon={<Sparkles className="h-4 w-4" />}>
          <div className="space-y-2">
            {SUGGESTED_QUESTIONS.map((q) => (
              <button
                key={q}
                type="button"
                onClick={() => ask(q)}
                disabled={loading}
                className="w-full cursor-pointer rounded-lg border border-line bg-canvas/50 px-3 py-2 text-left text-xs text-muted transition hover:border-cyan/50 hover:text-ink disabled:opacity-50"
              >
                {q}
              </button>
            ))}
          </div>
          <p className="mt-4 text-[10px] leading-relaxed text-faint">
            Grounded strictly on active {mode} mode CyberKill ESM records. Responses cite actual device, CVE, event, and incident IDs.
          </p>
        </SectionCard>

        <SectionCard title="Analyst Console" icon={<Bot className="h-4 w-4" />} className="lg:col-span-3">
          <div className="flex min-h-[380px] flex-col justify-between gap-4">
            <div className="max-h-[480px] space-y-3 overflow-y-auto pr-1">
              {turns.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-16 text-center text-xs text-muted">
                  <Bot className="h-10 w-10 text-cyan" />
                  <p className="mt-3 text-sm font-semibold text-ink">CyberKill AI Endpoint Analyst Ready</p>
                  <p className="mt-1 max-w-md">
                    Select a suggested query or ask about endpoint risk scores, CVE exposure, compliance gaps, or cross-channel incidents in <strong>{mode}</strong> mode.
                  </p>
                </div>
              ) : (
                turns.map((turn, i) => (
                  <div
                    key={i}
                    className={
                      turn.role === "user"
                        ? "ml-auto max-w-[85%] rounded-xl border border-brand/30 bg-brand/15 px-4 py-3 text-xs text-ink"
                        : turn.role === "error"
                          ? "rounded-xl border border-warn/40 bg-warn/10 px-4 py-3 text-xs text-warn"
                          : "max-w-[92%] rounded-xl border border-line bg-canvas/70 px-4 py-3 text-xs text-ink"
                    }
                  >
                    {turn.role === "error" && (
                      <div className="mb-1 flex items-center gap-1.5 font-semibold">
                        <AlertTriangle className="h-3.5 w-3.5" />
                        Assistant Unavailable
                      </div>
                    )}
                    <div className="whitespace-pre-wrap leading-relaxed">{turn.content}</div>
                    {turn.evidence && (
                      <div className="mt-2.5 flex flex-wrap items-center gap-1.5 border-t border-line/60 pt-2 text-[10px] text-faint">
                        <Badge tone="cyan">{turn.model}</Badge>
                        <span>Grounded on {turn.evidence.endpoints} endpoints · {turn.evidence.vulnerabilities} CVEs · {turn.evidence.incidents} incidents · {turn.evidence.events} events</span>
                      </div>
                    )}
                  </div>
                ))
              )}
              {loading && (
                <div className="max-w-[60%] rounded-xl border border-line bg-canvas/50 px-4 py-3 text-xs text-muted animate-pulse">
                  Analyzing active {mode} mode telemetry snapshot...
                </div>
              )}
            </div>

            <form
              onSubmit={(e) => {
                e.preventDefault();
                ask(input);
              }}
              className="flex items-center gap-2 border-t border-line pt-3"
            >
              <input
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder={`Ask CyberKill AI about ${mode} endpoints, CVEs, or incidents...`}
                className="flex-1 rounded-lg border border-line bg-canvas px-3 py-2 text-xs text-ink outline-none focus:border-cyan"
                disabled={loading}
              />
              <Button type="submit" variant="primary" size="sm" loading={loading} disabled={!input.trim()}>
                <Send className="h-3.5 w-3.5" />
                Ask
              </Button>
            </form>
          </div>
        </SectionCard>
      </div>
    </div>
  );
}
