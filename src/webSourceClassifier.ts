import { SourceId, WebSource } from "./types";

const TECHNICAL_INDICATORS = [
  "api",
  "endpoint",
  "protocol",
  "specification",
  "implementation",
  "algorithm",
  "architecture",
  "documentation",
  "schema",
  "interface",
];

const INACCURATE_INDICATORS = [
  "rumor",
  "unverified claim",
  "anonymous source",
  "allegedly",
  "clickbait",
  "misinformation",
];

export class WebSourceClassifier {
  private sources: Map<SourceId, WebSource> = new Map();
  private counter = 0;

  classify(input: {
    url: string;
    title: string;
    content: string;
  }): WebSource {
    const id = `src_${++this.counter}`;
    const now = new Date();
    const lower = (input.title + " " + input.content).toLowerCase();

    let score = 0.5;
    let classification: WebSource["classification"] = "unverified";

    const technicalHits = TECHNICAL_INDICATORS.filter((k) => lower.includes(k)).length;
    const inaccurateHits = INACCURATE_INDICATORS.filter((k) => lower.includes(k)).length;

    score += technicalHits * 0.08;
    score -= inaccurateHits * 0.15;
    score = Math.min(Math.max(score, 0), 1);

    if (inaccurateHits > 0) {
      classification = "technical-inaccurate";
    } else if (technicalHits >= 3) {
      classification = "technical-accurate";
    } else if (technicalHits > 0) {
      classification = "unverified";
    } else {
      classification = "technical-inaccurate";
    }

    const source: WebSource = {
      id,
      url: input.url,
      title: input.title,
      content: input.content,
      fetchedAt: now,
      classification,
      accuracyScore: Math.round(score * 100) / 100,
      reviewed: false,
    };

    this.sources.set(id, source);
    return source;
  }

  getSource(id: SourceId): WebSource | undefined {
    return this.sources.get(id);
  }

  getAllSources(): WebSource[] {
    return [...this.sources.values()];
  }

  markReviewed(id: SourceId): WebSource | undefined {
    const source = this.sources.get(id);
    if (!source) return undefined;
    const updated: WebSource = { ...source, reviewed: true };
    this.sources.set(id, updated);
    return updated;
  }

  getUnreviewed(): WebSource[] {
    return this.getAllSources().filter((s) => !s.reviewed);
  }
}
