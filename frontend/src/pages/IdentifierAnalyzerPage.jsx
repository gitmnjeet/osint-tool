import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import {
  ScanSearch,
  Sparkles,
  CheckCircle2,
  AlertCircle,
  AlertTriangle,
  Copy,
  Check,
  Loader2,
  Trash2,
  FolderSearch,
  Info,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { DataTable } from "../components/DataTable";
import { EmptyState } from "../components/EmptyState";
import { LoadingState } from "../components/LoadingState";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";
import {
  detectIdentifierType,
  fetchSupportedIdentifierTypes,
  listInvestigationIdentifiers,
  removeInvestigationIdentifier,
  validateIdentifier,
} from "../services/identifierService";

function ValidationStatusBadge({ status }) {
  const normalized = (status || "").toUpperCase();
  if (normalized === "VALID") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#22C55E]/40 bg-[#22C55E]/15 px-2.5 py-1 text-xs font-semibold text-[#22C55E] whitespace-nowrap">
        <CheckCircle2 className="h-3.5 w-3.5" />
        <span>VALID</span>
      </span>
    );
  }
  if (normalized === "NEEDS_REVIEW") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-[#F5B942]/45 bg-[#F59E0B]/15 px-2.5 py-1 text-xs font-semibold text-[#F5B942] whitespace-nowrap">
        <AlertTriangle className="h-3.5 w-3.5" />
        <span>NEEDS REVIEW</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-[#EC4899]/45 bg-[#EC4899]/15 px-2.5 py-1 text-xs font-semibold text-[#EC4899] whitespace-nowrap">
      <AlertCircle className="h-3.5 w-3.5" />
      <span>INVALID</span>
    </span>
  );
}

export function IdentifierAnalyzerPage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [supportedTypes, setSupportedTypes] = useState([]);
  const [investigations, setInvestigations] = useState([]);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(initialCaseId);
  const [saveToCase, setSaveToCase] = useState(Boolean(initialCaseId));

  const [inputValue, setInputValue] = useState("");
  const [manualType, setManualType] = useState("AUTO");
  const [regionHint, setRegionHint] = useState("");

  const [detecting, setDetecting] = useState(false);
  const [detectionInfo, setDetectionInfo] = useState(null);
  const [validating, setValidating] = useState(false);
  const [validationResult, setValidationResult] = useState(null);
  const [error, setError] = useState("");
  const [copiedKey, setCopiedKey] = useState("");

  const [historyItems, setHistoryItems] = useState([]);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [removingId, setRemovingId] = useState(null);

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedInvestigationId)
  );
  const myMembership = selectedInvestigation?.members?.find(
    (m) => m.user_id === user?.id
  );
  const canEditSelectedCase =
    Boolean(selectedInvestigation) &&
    user?.role !== "VIEWER" &&
    (user?.role === "ADMIN" ||
      selectedInvestigation?.created_by === user?.id ||
      myMembership?.permission === "OWNER" ||
      myMembership?.permission === "EDITOR");

  useEffect(() => {
    let cancelled = false;
    const bootstrap = async () => {
      try {
        const [typesRes, casesRes] = await Promise.all([
          fetchSupportedIdentifierTypes(),
          listInvestigations({ includeArchived: false }),
        ]);
        if (!cancelled) {
          setSupportedTypes(typesRes.items || []);
          setInvestigations(casesRes.items || []);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err.message || "Unable to load analyzer metadata.");
        }
      }
    };
    bootstrap();
    return () => {
      cancelled = true;
    };
  }, []);

  const loadCaseHistory = useCallback(async (caseId) => {
    if (!caseId) {
      setHistoryItems([]);
      return;
    }
    setHistoryLoading(true);
    try {
      const res = await listInvestigationIdentifiers(caseId);
      setHistoryItems(res.items || []);
    } catch (err) {
      setError(err.message || "Unable to load investigation identifier history.");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    loadCaseHistory(selectedInvestigationId);
  }, [selectedInvestigationId, loadCaseHistory]);

  const handleInvestigationChange = (newId) => {
    setSelectedInvestigationId(newId);
    if (!newId) {
      setSaveToCase(false);
      setSearchParams({});
    } else {
      setSearchParams({ investigationId: newId });
    }
  };

  const handleAutoDetect = async () => {
    if (!inputValue.trim()) {
      setError("Enter an identifier before running detection.");
      return;
    }
    setError("");
    setDetecting(true);
    try {
      const res = await detectIdentifierType(inputValue);
      setDetectionInfo(res);
      if (res.detected_type && !res.is_ambiguous) {
        setManualType(res.detected_type);
      } else {
        setManualType("AUTO");
      }
    } catch (err) {
      setError(err.message || "Unable to detect identifier type.");
    } finally {
      setDetecting(false);
    }
  };

  const runValidation = async (overrideType = null) => {
    if (!inputValue.trim()) {
      setError("Enter an identifier value to validate.");
      return;
    }
    setError("");
    setValidating(true);

    const effectiveType =
      overrideType || (manualType !== "AUTO" ? manualType : null);

    try {
      const res = await validateIdentifier({
        value: inputValue,
        identifierType: effectiveType,
        defaultRegion:
          effectiveType === "PHONE_NUMBER" || (!effectiveType && regionHint)
            ? regionHint.trim() || null
            : null,
        investigationId: selectedInvestigationId || null,
        saveToInvestigation: Boolean(selectedInvestigationId && saveToCase && canEditSelectedCase),
      });
      setValidationResult(res);
      if (res.saved_record_id && selectedInvestigationId) {
        await loadCaseHistory(selectedInvestigationId);
      }
    } catch (err) {
      setError(err.message || "Identifier validation failed.");
    } finally {
      setValidating(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    runValidation();
  };

  const handleCopy = async (text, key) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(""), 1600);
    } catch {
      setError("Clipboard copy failed in this browser context.");
    }
  };

  const handleRemoveHistoryItem = async (identifierId) => {
    if (!selectedInvestigationId) return;
    setRemovingId(identifierId);
    setError("");
    try {
      await removeInvestigationIdentifier(selectedInvestigationId, identifierId);
      await loadCaseHistory(selectedInvestigationId);
    } catch (err) {
      setError(err.message || "Unable to remove identifier.");
    } finally {
      setRemovingId(null);
    }
  };

  const historyColumns = [
    {
      key: "identifier_type",
      label: "Type",
      render: (row) => (
        <span className="rounded-lg border border-[#8B5CF6]/35 bg-[#8B5CF6]/12 px-2.5 py-1 font-mono text-[11px] font-semibold text-[#C4B5FD]">
          {row.identifier_type}
        </span>
      ),
    },
    {
      key: "normalized_value",
      label: "Normalized Value",
      render: (row) => (
        <div className="flex items-center gap-2 max-w-[260px]">
          <span className="font-mono text-xs text-[#F5F3F7] truncate">
            {row.normalized_value}
          </span>
          <button
            type="button"
            onClick={() => handleCopy(row.normalized_value, `row-${row.id}`)}
            aria-label={`Copy ${row.normalized_value}`}
            className="shrink-0 rounded p-1 text-[#96919F] hover:bg-[#241D2B] hover:text-[#F5F3F7] cursor-pointer"
          >
            {copiedKey === `row-${row.id}` ? (
              <Check className="h-3.5 w-3.5 text-[#22C55E]" />
            ) : (
              <Copy className="h-3.5 w-3.5" />
            )}
          </button>
        </div>
      ),
    },
    {
      key: "validation_status",
      label: "Status",
      render: (row) => <ValidationStatusBadge status={row.validation_status} />,
    },
    {
      key: "classification",
      label: "Classification",
      render: (row) => (
        <span className="text-xs text-[#96919F]">{row.classification}</span>
      ),
    },
    {
      key: "added_by",
      label: "Added By",
      render: (row) => (
        <span className="text-xs text-[#96919F]">
          {row.added_by_user?.full_name || `User #${row.added_by}`}
        </span>
      ),
    },
    {
      key: "action",
      label: "Action",
      render: (row) =>
        canEditSelectedCase ? (
          <button
            type="button"
            disabled={removingId === row.id}
            onClick={() => handleRemoveHistoryItem(row.id)}
            aria-label="Remove identifier from case"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-[#EC4899]/35 bg-[#EC4899]/10 text-[#EC4899] hover:bg-[#EC4899]/20 disabled:opacity-50 cursor-pointer"
          >
            {removingId === row.id ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Trash2 className="h-3.5 w-3.5" />
            )}
          </button>
        ) : (
          <span className="text-xs text-[#96919F]">Read-only</span>
        ),
    },
  ];

  const candidateTypes =
    validationResult?.metadata?.candidate_types ||
    detectionInfo?.candidate_types ||
    [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Identifier Analyzer"
        subtitle="Detect, validate, normalize, and associate target identifiers with permitted investigations."
        badge="Phase 4 Engine"
      />

      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B]/55 px-4 py-3 text-xs text-[#96919F]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <p>
          Syntax validation and technical classification run locally without
          fetching external URLs, executing files, or querying private profiles.
          A <strong className="text-[#F5F3F7]">VALID</strong> format does not
          imply real-world identity or malicious activity.
        </p>
      </div>

      {/* Analyzer Form */}
      <section className="ts-glass-card rounded-2xl p-6 space-y-5">
        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
            <label className="block space-y-1.5 lg:col-span-6">
              <span className="text-xs font-medium text-[#96919F]">
                Identifier Value *
              </span>
              <input
                type="text"
                maxLength={2048}
                value={inputValue}
                onChange={(e) => {
                  setInputValue(e.target.value);
                  setDetectionInfo(null);
                }}
                placeholder="Email, domain, IPv4/IPv6, URL, username, +E.164 phone, or MD5/SHA-1/SHA-256 hash"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3.5 font-mono text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </label>

            <label className="block space-y-1.5 lg:col-span-3">
              <span className="text-xs font-medium text-[#96919F]">
                Identifier Type
              </span>
              <select
                aria-label="Identifier Type"
                value={manualType}
                onChange={(e) => setManualType(e.target.value)}
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-sm text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="AUTO">Auto-Detect</option>
                {supportedTypes.map((item) => (
                  <option key={item.type} value={item.type}>
                    {item.label} ({item.type})
                  </option>
                ))}
              </select>
            </label>

            <label className="block space-y-1.5 lg:col-span-3">
              <span className="text-xs font-medium text-[#96919F]">
                Region Hint (Phone Optional)
              </span>
              <input
                type="text"
                maxLength={2}
                value={regionHint}
                onChange={(e) => setRegionHint(e.target.value.toUpperCase())}
                placeholder="e.g. US, IN, GB"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 font-mono text-sm uppercase text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </label>
          </div>

          <div className="grid grid-cols-1 gap-4 border-t border-[#303039] pt-4 lg:grid-cols-12 lg:items-end">
            <label className="block space-y-1.5 lg:col-span-5">
              <span className="text-xs font-medium text-[#96919F]">
                Investigation Context (Optional)
              </span>
              <select
                aria-label="Investigation Context"
                value={selectedInvestigationId}
                onChange={(e) => handleInvestigationChange(e.target.value)}
                className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/85 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
              >
                <option value="">No investigation selected (standalone validation)</option>
                {investigations.map((inv) => (
                  <option key={inv.id} value={inv.id}>
                    {inv.case_reference} — {inv.case_title}
                  </option>
                ))}
              </select>
            </label>

            <div className="lg:col-span-3">
              <label className="inline-flex min-h-[40px] items-center gap-2.5 text-xs text-[#F5F3F7] cursor-pointer">
                <input
                  type="checkbox"
                  checked={saveToCase && canEditSelectedCase}
                  disabled={!canEditSelectedCase}
                  onChange={(e) => setSaveToCase(e.target.checked)}
                  className="h-4 w-4 rounded border-[#303039] accent-[#8B5CF6]"
                />
                <span className={!canEditSelectedCase ? "text-[#96919F]" : ""}>
                  Save validated result to case
                </span>
              </label>
            </div>

            <div className="flex flex-wrap justify-end gap-2.5 lg:col-span-4">
              <button
                type="button"
                disabled={detecting || validating}
                onClick={handleAutoDetect}
                className="inline-flex min-h-[42px] items-center gap-2 rounded-xl border border-[#303039] bg-[#241D2B] px-4 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-50 cursor-pointer"
              >
                {detecting ? (
                  <Loader2 className="h-4 w-4 animate-spin text-[#A855F7]" />
                ) : (
                  <Sparkles className="h-4 w-4 text-[#A855F7]" />
                )}
                <span>Detect Type</span>
              </button>

              <button
                type="submit"
                disabled={validating}
                className="ts-btn-primary inline-flex min-h-[42px] items-center gap-2 rounded-xl px-5 py-2 text-xs font-semibold text-[#F5F3F7] disabled:opacity-60 cursor-pointer"
              >
                {validating ? (
                  <Loader2 className="h-4 w-4 animate-spin" />
                ) : (
                  <ScanSearch className="h-4 w-4" />
                )}
                <span>Validate</span>
              </button>
            </div>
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

        {detectionInfo && !validationResult && (
          <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4 text-xs space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-[#F5F3F7]">
                Detection Result:{" "}
                <span className="font-mono text-[#C4B5FD]">
                  {detectionInfo.detected_type || "AMBIGUOUS"}
                </span>
              </span>
              <ValidationStatusBadge status={detectionInfo.validation_status} />
            </div>
            <p className="text-[#96919F]">{detectionInfo.message}</p>
          </div>
        )}
      </section>

      {/* Validation Result Panel */}
      {validating ? (
        <LoadingState message="Running identifier detection and validation..." rows={3} />
      ) : validationResult ? (
        <section className="ts-glass-card rounded-2xl p-6 space-y-5">
          <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#303039] pb-4">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-[#A855F7]">
                Validation Output
              </div>
              <h3 className="mt-1 text-base font-bold text-[#F5F3F7]">
                {validationResult.detected_type || "Manual Type Selection Required"}
              </h3>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-full border border-[#303039] bg-[#241D2B] px-3 py-1 font-mono text-xs text-[#96919F]">
                {validationResult.classification}
              </span>
              <ValidationStatusBadge status={validationResult.validation_status} />
            </div>
          </div>

          <p className="text-sm text-[#F5F3F7]">
            {validationResult.validation_message}
          </p>

          {validationResult.saved_record_id && (
            <div className="flex items-center gap-2 rounded-xl border border-[#22C55E]/35 bg-[#22C55E]/10 px-3.5 py-2.5 text-xs text-[#22C55E]">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>
                Saved to investigation #{validationResult.investigation_id} (Record ID{" "}
                #{validationResult.saved_record_id}).
              </span>
            </div>
          )}

          {candidateTypes.length > 0 && validationResult.validation_status === "NEEDS_REVIEW" && !validationResult.detected_type && (
            <div className="space-y-2">
              <div className="text-xs font-medium text-[#96919F]">
                Select an identifier type manually to validate:
              </div>
              <div className="flex flex-wrap gap-2">
                {candidateTypes.map((cand) => (
                  <button
                    key={cand}
                    type="button"
                    onClick={() => {
                      setManualType(cand);
                      runValidation(cand);
                    }}
                    className="rounded-lg border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3 py-1.5 font-mono text-xs font-semibold text-[#C4B5FD] hover:bg-[#8B5CF6]/25 cursor-pointer"
                  >
                    Validate as {cand}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4">
              <div className="text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                Original Value
              </div>
              <div className="mt-1.5 break-all font-mono text-xs text-[#F5F3F7]">
                {validationResult.original_value}
              </div>
            </div>

            <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wider text-[#96919F]">
                  Normalized Value
                </span>
                {validationResult.normalized_value && (
                  <button
                    type="button"
                    onClick={() =>
                      handleCopy(validationResult.normalized_value, "normalized")
                    }
                    className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-[11px] font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 cursor-pointer"
                  >
                    {copiedKey === "normalized" ? (
                      <>
                        <Check className="h-3 w-3 text-[#22C55E]" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                )}
              </div>
              <div className="mt-1.5 break-all font-mono text-xs text-[#C4B5FD]">
                {validationResult.normalized_value || "Not available"}
              </div>
            </div>
          </div>

          {validationResult.metadata &&
            Object.keys(validationResult.metadata).length > 0 && (
              <div>
                <div className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  Technical Metadata
                </div>
                <div className="flex flex-wrap gap-2">
                  {Object.entries(validationResult.metadata).map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded-lg border border-[#303039] bg-[#08070C]/80 px-2.5 py-1 font-mono text-[11px] text-[#96919F]"
                    >
                      <span className="text-[#F5F3F7]">{k}:</span>{" "}
                      {Array.isArray(v) ? v.join(", ") : String(v)}
                    </span>
                  ))}
                </div>
              </div>
            )}
        </section>
      ) : (
        <EmptyState
          icon={ScanSearch}
          badge="Ready"
          title="No identifier analyzed yet"
          description="Enter an email, domain, IP address, URL, username, international phone number, or file hash above to validate and normalize it."
        />
      )}

      {/* Case Validation History */}
      {selectedInvestigationId && (
        <section className="space-y-3">
          {historyLoading ? (
            <LoadingState message="Loading investigation identifier history..." rows={3} />
          ) : (
            <DataTable
              title="Investigation Identifier History"
              subtitle={`Validated records saved to ${
                selectedInvestigation?.case_reference || `Case #${selectedInvestigationId}`
              }`}
              badge={`${historyItems.length} Saved`}
              columns={historyColumns}
              data={historyItems}
              rowKey="id"
              emptyState={
                <EmptyState
                  icon={FolderSearch}
                  badge="Empty Case History"
                  title="No identifiers associated with this investigation"
                  description="Check 'Save validated result to case' and validate an identifier above to store normalized indicators here."
                />
              }
            />
          )}
        </section>
      )}
    </div>
  );
}
