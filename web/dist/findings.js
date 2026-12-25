// Describes what a disagreement between the signals of a device suggests.
const FINDING_RULES = {
    use_without_lookups: "The device was in use for most of an hour, but its filter saw almost no lookups. The filter may have been bypassed",
    use_during_silence: "The device reported use for time in which it sent no heartbeats. It was in use while Vigil was not reporting",
    gateway_saw_silent_device: "The home network filter saw the device while it sent no heartbeats. The Vigil app or its tunnel may have been off",
    analysis_off_during_browsing: "The device was used for browsing while content analysis was off or failing, although the policy asks for it",
};
const CONFIDENCES = {
    low: "low confidence",
    medium: "medium confidence",
    high: "high confidence",
};
/// A sentence about the finding. A rule or confidence from a newer server is named, not hidden.
export function findingText(finding) {
    const what = FINDING_RULES[finding.rule] ?? `Signals of the device disagree (rule "${finding.rule}")`;
    const confidence = CONFIDENCES[finding.confidence] ?? "unknown confidence";
    return `${what} (${confidence}, rules version ${finding.rules_version}).`;
}
