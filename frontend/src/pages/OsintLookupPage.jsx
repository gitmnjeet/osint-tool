import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  Radar,
  Play,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  ExternalLink,
  Loader2,
  Info,
  KeyRound,
  ShieldPlus,
  FileCode2,
} from "lucide-react";
import { Link } from "react-router-dom";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { LookupStatusBadge } from "../components/LookupStatusBadge";
import { RawResponseModal } from "../components/RawResponseModal";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import { listInvestigationIdentifiers } from "../services/identifierService";
import { createEvidenceFromOsint } from "../services/evidenceService";
import {
  fetchOsintSources,
  getOsintRawResponse,
  listInvestigationOsintLookups,
  runOsintLookup,
} from "../services/osintService";

const ENRICHABLE_TYPES = new Set(["DOMAIN", "IP_ADDRESS", "URL", "FILE_HASH"]);
const FAILED_STATUSES = new Set([
  "ERROR",
  "RATE_LIMITED",
  "UNAVAILABLE",
  "TIMEOUT",
  "INVALID_RESPONSE",
]);

export function OsintLookupPage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";
  const initialValue = searchParams.get("value") || "";
  const initialType = searchParams.get("type") || "AUTO";

  const [sources, setSources] = useState([]);
  const [selectedSources, setSelectedSources] = useState([]);
  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [savedIdentifiers, setSavedIdentifiers] = useState([]);
  const [savedLookups, setSavedLookups] = useState([]);

  const [indicatorValue, setIndicatorValue] = useState(initialValue);
  const [identifierType, setIdentifierType] = useState(initialType);
  const [saveToCase, setSaveToCase] = useState(Boolean(initialCaseId));
  const [forceRefresh, setForceRefresh] = useState(false);

  const [bootLoading, setBootLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [activeLookup, setActiveLookup] = useState(null);
  const [savingResultId, setSavingResultId] = useState(null);
  const [savedEvidenceMap, setSavedEvidenceMap] = useState({});
  const [error, setError] = useState("");
  const [rawModalState, setRawModalState] = useState({
    data: null,
    loading: false,
    error: "",
  });

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedInvestigationId)
  );
  const myMembership = selectedInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canSaveToCase =
    Boolean(selectedInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedInvestigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  useEffect(() => {
    let cancelled = false;
    const bootstrap = async () => {
      setBootLoading(true);
      try {
        const [sourcesRes, casesRes] = await Promise.all([
          fetchOsintSources(),
          listInvestigations({ includeArchived: false }),
        ]);
        if (!cancelled) {
          const items = sourcesRes.items || [];
          setSources(items);
          setSelectedSources(items.map((s) => s.source_name));
          setInvestigations(casesRes.items || []);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "Unable to load OSINT lookup configuration.");
        }
      } finally {
        if (!cancelled) {
          setBootLoading(false);
        }
      }
    };
    bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  const loadCaseContext = useCallback(async (caseId) => {
    if (!caseId) {
      setSavedIdentifiers([]);
      setSavedLookups([]);
      return;
    }
    try {
      const [idRes, lookupRes] = await Promise.all([
        listInvestigationIdentifiers(caseId),
        listInvestigationOsintLookups(caseId),
      ]);
      setSavedIdentifiers(
        (idRes.items || []).filter((item) => ENRICHABLE_TYPES.has(item.identifier_type))
      );
      setSavedLookups(lookupRes.items || []);
    } catch (err) {
      setError(err.message || "Unable to load case identifiers or lookups.");
    }
  }, []);

  useEffect(() => {
    loadCaseContext(selectedInvestigationId);
  }, [selectedInvestigationId, loadCaseContext]);

  const handleInvestigationChange = (newId) => {
    setSelectedInvestigationId(newId);
    if (!newId) {
      setSaveToCase(false);
      setSearchParams({});
    } else {
      setSearchParams({ investigationId: newId });
    }
  };

  const toggleSource = (sourceName) => {
    setSelectedSources((prev) =>
      prev.includes(sourceName)
        ? prev.filter((name) => name !== sourceName)
        : [...prev, sourceName]
    );
  };

  const handlePreserveEvidence = async (resultId, allowFailed = false) => {
    if (!selectedInvestigationId || !resultId) return;
    setSavingResultId(resultId);
    setError("");
    try {
      const evidence = await createEvidenceFromOsint(
        selectedInvestigationId,
        resultId,
        allowFailed
      );
      setSavedEvidenceMap((prev) => ({ ...prev, [resultId]: evidence.id }));
    } catch (err) {
      setError(err.message || "Unable to preserve OSINT result into evidence ledger.");
    } finally {
      setSavingResultId(null);
    }
  };

  const handleInspectRaw = async (resultId) => {
    if (!resultId) return;
    setRawModalState({ data: null, loading: true, error: "" });
    try {
      const raw = await getOsintRawResponse(resultId);
      setRawModalState({ data: raw, loading: false, error: "" });
    } catch (err) {
      setRawModalState({
        data: null,
        loading: false,
        error: err.message || "Unable to retrieve preserved original response.",
      });
    }
  };

  const handleStartLookup = async (e) => {
    e.preventDefault();
    setError("");

    if (!indicatorValue.trim()) {
      setError("Enter or select an indicator (domain, public IP, URL, or file hash).");
      return;
    }
    if (selectedSources.length === 0) {
      setError("Select at least one passive OSINT source.");
      return;
    }

    setRunning(true);
    try {
      const res = await runOsintLookup({
        value: indicatorValue.trim(),
        identifierType,
        sources: selectedSources,
        investigationId: selectedInvestigationId || null,
        saveToInvestigation: Boolean(selectedInvestigationId && saveToCase && canSaveToCase),
        forceRefresh,
      });
      setActiveLookup(res);
      if (res.saved_to_investigation && selectedInvestigationId) {
        await loadCaseContext(selectedInvestigationId);
      }
    } catch (err) {
      setError(err.message || "OSINT lookup could not be executed.");
    } finally {
      setRunning(false);
    }
  };

  if (bootLoading) {
    return <LoadingState message="Loading passive OSINT connectors..." rows={4} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Intelligence Lookup"
        subtitle="Query approved passive public technical & threat-intelligence connectors for authorized investigations."
        badge="Phase 5 Passive OSINT"
      />

      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/55 px-4 py-3 text-xs text-[#96919F]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p>
          Passive technical lookups only (Domain, Public IP, URL, File Hash).
          Private/loopback IPs, arbitrary URL fetching, and private-person
          attribution are blocked. Results reflect raw source telemetry prepared
          for Phase 6 Evidence Ledger verification.
        </p>
      </div>

      {/* Lookup Configuration Form */}
      <section className="ts-glass-card rounded-2xl p-6 space-y-5">
        <form onSubmit={handleStartLookup} className="space-y-5">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <label className="block space-y-1.5 lg:col-span-5">
              <span className="text-xs font-medium text-[#96919F]">
                Investigation Context
              </span>
              <select
                aria-label="Investigation Context"
                value={selectedInvestigationId}
                onChange={(e) => handleInvestigationChange(e.target.value)}
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="">Standalone lookup (not attached to a case)</option>
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.case_reference} — {inv.case_title}
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1.5 lg:col-span-4">
              <span className="text-xs font-medium text-[#96919F]">
                Target Indicator *
              </span>
              <input
                type="text"
                maxLength={2048}
                value={indicatorValue}
                onChange={(e) => setIndicatorValue(e.target.value)}
                placeholder="example.com, 8.8.8.8, https://..., or SHA-256"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3.5 font-mono text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </label>

            <label className="block space-y-1.5 lg:col-span-3">
              <span className="text-xs font-medium text-[#96919F]">
                Indicator Type
              </span>
              <select
                aria-label="Indicator Type"
                value={identifierType}
                onChange={(e) => setIdentifierType(e.target.value)}
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="AUTO">Auto-Detect</option>
                <option value="DOMAIN">Domain (DOMAIN)</option>
                <option value="IP_ADDRESS">Public IP (IP_ADDRESS)</option>
                <option value="URL">Web URL (URL)</option>
                <option value="FILE_HASH">File Hash (FILE_HASH)</option>
              </select>
            </label>
          </div>

          {/* Saved Identifiers Picker when Investigation selected */}
          {selectedInvestigationId && savedIdentifiers.length > 0 && (
            <div className="space-y-2 rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3.5">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                Quick-Fill from Validated Case Identifiers
              </div>
              <div className="flex flex-wrap gap-2">
                {savedIdentifiers.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      setIndicatorValue(item.normalized_value);
                      setIdentifierType(item.identifier_type);
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-[#8B5CF6]/35 bg-[#17151B] px-2.5 py-1.5 font-mono text-xs text-[#F5F3F7] hover:border-[#8B5CF6] cursor-pointer"
                  >
                    <span className="text-[#A855F7]">{item.identifier_type}:</span>
                    <span className="truncate max-w-[200px]">{item.normalized_value}</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          {/* Available Sources Selector */}
          <div className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-xs font-semibold uppercase tracking-wider text-[#96919F]">
                Available Passive Connectors ({selectedSources.length}/{sources.length} Selected)
              </span>
              <div className="flex gap-2 text-xs">
                <button
                  type="button"
                  onClick={() => setSelectedSources(sources.map((s) => s.source_name))}
                  className="text-[#A855F7] hover:text-[#D946EF] cursor-pointer"
                >
                  Select all
                </button>
                <span className="text-[#303039]">|</span>
                <button
                  type="button"
                  onClick={() => setSelectedSources([])}
                  className="text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
                >
                  Clear
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
              {sources.map((src) => {
                const checked = selectedSources.includes(src.source_name);
                const supportsCurrent =
                  identifierType === "AUTO" ||
                  src.supported_types.includes(identifierType);

                return (
                  <label
                    key={src.source_name}
                    className={`flex items-start gap-3 rounded-xl border p-3 transition-colors cursor-pointer ${
                      checked
                        ? "border-[#8B5CF6]/55 bg-[#241D2B]/65"
                        : "border-[#303039] bg-[#08070C]/60 opacity-80"
                    } ${!supportsCurrent ? "opacity-50" : ""}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleSource(src.source_name)}
                      className="mt-0.5 h-4 w-4 rounded border-[#303039] accent-[#8B5CF6]"
                    />
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <span className="text-xs font-semibold text-[#F5F3F7]">
                          {src.display_name}
                        </span>
                        {src.requires_api_key && (
                          <span
                            className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-medium ${
                              src.configured
                                ? "bg-[#22C55E]/15 text-[#22C55E]"
                                : "bg-[#241D2B] text-[#96919F]"
                            }`}
                          >
                            <KeyRound className="h-2.5 w-2.5" />
                            {src.configured ? "Key Set" : "Optional Key"}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] leading-snug text-[#96919F]">
                        {src.description}
                      </p>
                      <div className="flex flex-wrap gap-1">
                        {src.supported_types.map((t) => (
                          <span
                            key={t}
                            className="rounded border border-[#303039] bg-[#17151B] px-1.5 py-0.5 font-mono text-[9px] text-[#96919F]"
                          >
                            {t}
                          </span>
                        ))}
                      </div>
                    </div>
                  </label>
                );
              })}
            </div>
          </div>

          {/* Options + Submit */}
          <div className="flex flex-col gap-3 border-t border-[#303039] pt-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-wrap items-center gap-5 text-xs">
              <label className="inline-flex items-center gap-2 text-[#F5F3F7] cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveToCase && canSaveToCase}
                  disabled={!canSaveToCase}
                  onChange={(e) => setSaveToCase(e.target.checked)}
                  className="h-4 w-4 rounded border-[#303039] accent-[#8B5CF6]"
                />
                <span className={!canSaveToCase ? "text-[#96919F]" : ""}>
                  Save lookup results to selected investigation
                </span>
              </label>

              <label className="inline-flex items-center gap-2 text-[#96919F] cursor-pointer">
                <input
                  type="checkbox"
                  checked={forceRefresh}
                  onChange={(e) => setForceRefresh(e.target.checked)}
                  className="h-4 w-4 rounded border-[#303039] accent-[#8B5CF6]"
                />
                <span>Bypass recent deduplication cache</span>
              </label>
            </div>

            <button
              type="submit"
              disabled={running}
              className="ts-btn-primary inline-flex min-h-[42px] items-center justify-center gap-2 rounded-xl px-5 py-2.5 text-xs font-semibold text-[#F5F3F7] disabled:opacity-60 cursor-pointer"
            >
              {running ? (
                <>
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Querying Connectors...</span>
                </>
              ) : (
                <>
                  <Play className="h-4 w-4" />
                  <span>Start Passive Lookup</span>
                </>
              )}
            </button>
          </div>
        </form>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
        )}
      </section>

      {/* Active Lookup Results Grouped by Source */}
      {running ? (
        <LoadingState message="Executing eligible passive OSINT connectors..." rows={4} />
      ) : activeLookup ? (
        <section className="space-y-4">
          <div className="ts-glass-card flex flex-wrap items-center justify-between gap-3 rounded-2xl px-5 py-4">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-base font-bold text-[#F5F3F7]">
                  Lookup #{activeLookup.id} Results
                </h3>
                <span className="rounded-lg border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 font-mono text-xs text-[#C4B5FD]">
                  {activeLookup.identifier_type}: {activeLookup.normalized_value}
                </span>
                {activeLookup.deduplicated && (
                  <span className="inline-flex items-center gap-1 rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 text-[11px] text-[#96919F]">
                    <RefreshCw className="h-3 w-3" />
                    Deduplicated Recent Query
                  </span>
                )}
              </div>
              <p className="mt-1 text-xs text-[#96919F]">
                Executed at {new Date(activeLookup.created_at).toUTCString()} •{" "}
                {activeLookup.saved_to_investigation
                  ? `Saved to Investigation #${activeLookup.investigation_id}`
                  : "Standalone Session Result"}
              </p>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            {activeLookup.results.map((res, idx) => (
              <div
                key={`${res.source_name}-${idx}`}
                className="ts-glass-card flex flex-col justify-between rounded-2xl p-5 space-y-4"
              >
                <div className="space-y-3">
                  <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[#303039] pb-3">
                    <div>
                      <div className="font-mono text-sm font-bold uppercase text-[#F5F3F7]">
                        {res.source_name}
                      </div>
                      <div className="mt-0.5 text-[11px] text-[#96919F]">
                        UTC: {new Date(res.collected_at_utc).toISOString()}
                      </div>
                    </div>
                    <LookupStatusBadge status={res.lookup_status} />
                  </div>

                  {res.error_message && (
                    <div className="rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#F5B942]">
                      {res.error_message}
                    </div>
                  )}

                  {res.normalized_data &&
                    Object.keys(res.normalized_data).length > 0 && (
                      <pre className="max-h-64 overflow-auto rounded-xl border border-[#303039] bg-[#08070C]/85 p-3 font-mono text-[11px] leading-relaxed text-[#F5F3F7]">
                        {JSON.stringify(res.normalized_data, null, 2)}
                      </pre>
                    )}
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#303039] pt-3 text-[11px] text-[#96919F]">
                  <span className="inline-flex items-center gap-1 truncate max-w-[240px]">
                    <ExternalLink className="h-3 w-3 shrink-0 text-[#A855F7]" />
                    <span className="truncate font-mono">{res.source_reference}</span>
                  </span>

                  <div className="flex flex-wrap items-center gap-2">
                    {res.id && res.has_raw_response && (
                      <button
                        type="button"
                        onClick={() => handleInspectRaw(res.id)}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 font-medium text-[#C4B5FD] hover:border-[#8B5CF6]/50 cursor-pointer"
                      >
                        <FileCode2 className="h-3 w-3 text-[#A855F7]" />
                        <span>Raw Response</span>
                      </button>
                    )}

                    {res.id &&
                      selectedInvestigationId &&
                      canSaveToCase &&
                      (savedEvidenceMap[res.id] ? (
                        <Link
                          to={`/evidence?investigationId=${selectedInvestigationId}`}
                          className="inline-flex items-center gap-1 rounded-lg border border-[#22C55E]/40 bg-[#22C55E]/15 px-2.5 py-1 font-medium text-[#22C55E]"
                        >
                          <CheckCircle2 className="h-3 w-3" />
                          <span>EV-{String(savedEvidenceMap[res.id]).padStart(4, "0")}</span>
                        </Link>
                      ) : FAILED_STATUSES.has(res.lookup_status) ? (
                        activeLookup.saved_to_investigation ? (
                          <Link
                            to={`/evidence?investigationId=${selectedInvestigationId}`}
                            className="inline-flex items-center gap-1 rounded-lg border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2.5 py-1 font-medium text-[#F5B942]"
                          >
                            <span>Failed Telemetry Logged</span>
                          </Link>
                        ) : (
                          <button
                            type="button"
                            disabled={savingResultId === res.id}
                            onClick={() => handlePreserveEvidence(res.id, true)}
                            className="inline-flex items-center gap-1.5 rounded-lg border border-[#F59E0B]/45 bg-[#F59E0B]/15 px-2.5 py-1 font-medium text-[#F5B942] hover:bg-[#F59E0B]/25 disabled:opacity-50 cursor-pointer"
                          >
                            {savingResultId === res.id ? (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            ) : (
                              <ShieldPlus className="h-3 w-3" />
                            )}
                            <span>Preserve Failed Attempt</span>
                          </button>
                        )
                      ) : (
                        <button
                          type="button"
                          disabled={savingResultId === res.id}
                          onClick={() => handlePreserveEvidence(res.id, false)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-2.5 py-1 font-medium text-[#F5F3F7] hover:bg-[#8B5CF6]/25 disabled:opacity-50 cursor-pointer"
                        >
                          {savingResultId === res.id ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <ShieldPlus className="h-3 w-3 text-[#A855F7]" />
                          )}
                          <span>Save as Evidence</span>
                        </button>
                      ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </section>
      ) : (
        <EmptyState
          icon={Radar}
          badge="Ready"
          title="No passive lookup executed yet"
          description="Select an investigation (optional), enter a validated domain, public IP, URL, or file hash, and choose your passive OSINT connectors above."
        />
      )}

      {/* Saved Investigation Lookups History */}
      {selectedInvestigationId && savedLookups.length > 0 && (
        <section className="ts-glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-base font-semibold text-[#F5F3F7]">
                Saved Investigation Lookups ({savedLookups.length})
              </h3>
              <p className="text-xs text-[#96919F]">
                Previously persisted passive lookups for{" "}
                {selectedInvestigation?.case_reference || `Case #${selectedInvestigationId}`}
              </p>
            </div>
          </div>

          <div className="space-y-2.5">
            {savedLookups.map((item) => (
              <div
                key={item.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#303039] bg-[#241D2B]/45 px-4 py-3"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-[#C4B5FD]">
                      #{item.id}
                    </span>
                    <span className="rounded border border-[#303039] bg-[#17151B] px-2 py-0.5 font-mono text-[11px] text-[#96919F]">
                      {item.identifier_type}
                    </span>
                    <span className="font-mono text-xs text-[#F5F3F7] truncate">
                      {item.normalized_value}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-[#96919F]">
                    {new Date(item.created_at).toUTCString()} • Sources:{" "}
                    {(item.requested_sources || []).join(", ")}
                  </div>
                </div>

                <button
                  type="button"
                  onClick={() => setActiveLookup(item)}
                  className="rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:bg-[#8B5CF6]/25 cursor-pointer"
                >
                  View Results
                </button>
              </div>
            ))}
          </div>
        </section>
      )}

      <RawResponseModal
        rawResponse={rawModalState.data}
        loading={rawModalState.loading}
        error={rawModalState.error}
        onClose={() => setRawModalState({ data: null, loading: false, error: "" })}
      />
    </div>
  );
}
