// Describes what a disagreement between the signals of a device suggests, and the evidence for it. The
// server writes the words. It takes no imports, so that its tests can load the source as well as the
// compiled file.

export interface EvidenceLine {
  signal: string;
  said: string;
}

export interface CrossCheckFinding {
  id: number;
  device_id: string;
  gap_id: number | null;
  rule: string;
  rules_version: number;
  confidence: string;
  started_at: number;
  ended_at: number;
  detected_at: number;
  summary: string;
  confidence_label: string;
  evidence: EvidenceLine[] | null;
  unavailable: string[] | null;
}

/// The plain-language summary of the finding, with its confidence.
export function findingText(finding: CrossCheckFinding): string {
  return `${finding.summary} (${finding.confidence_label}, rules version ${finding.rules_version})`;
}

/// One line for each signal the finding was drawn from, saying what it said.
export function evidenceLines(finding: CrossCheckFinding): string[] {
  if (finding.evidence === null) {
    return ["The evidence for this finding was not recorded, because it was found before Vigil kept evidence."];
  }
  return finding.evidence.map((line) => `${line.signal}: ${line.said}`);
}

/// The signals that could have confirmed or contradicted the finding but were not reported, if any.
export function unavailableText(finding: CrossCheckFinding): string | null {
  if (finding.unavailable === null) return "Which signals were not available is unknown.";
  if (finding.unavailable.length === 0) return null;
  return `Not available on this device: ${finding.unavailable.join(", ")}.`;
}
