import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Award,
  Info,
  ShieldCheck,
  GitCompare,
  Database,
  FileText,
  Lock,
  AlertCircle,
  FolderSearch,
  AlertTriangle,
} from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { LoadingState } from "../components/LoadingState";
import { EmptyState } from "../components/EmptyState";
import { useAuth } from "../context/AuthContext";
import { listInvestigations } from "../services/investigationService";

const IQS_DIMENSIONS = [
  {
    title: "Source Reliability & Corroboration",
    description:
      "Measure independent OSINT source diversity and distinguish high-reliability registries from uncorroborated single-source indicators.",
    icon: GitCompare,
    status: "Planned IQS Metric",
  },
  {
    title: "Evidence Integrity & External Checkpoints",
    description:
      "Track SHA-256 hash-chain verification recency and external checkpoint anchoring status prior to finalizing reports.",
    icon: ShieldCheck,
    status: "Planned IQS Metric",
  },
  {
    title: "Unresolved Warnings & Conflict Audit",
    description:
      "Surface pending false-link warnings, missing metadata, or contradictory timestamps before an investigation moves to report finalization.",
    icon: AlertTriangle,
    status: "Planned IQS Metric",
  },
];

export function InvestigationQualityPage() {
  const { user } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const initialCaseId = searchParams.get("investigationId") || "";

  const [investigations, setInvestigations] = useState([]);
  const [selectedId, setSelectedId] = useState(initialCaseId);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    const loadCases = async () => {
      setLoading(true);
      setError("");
      try {
        const res = await listInvestigations({ includeArchived: true });
        if (!cancelled) {
          const items = res.items || [];
          setInvestigations(items);
          if (!initialCaseId && items.length > 0) {
            setSelectedId(String(items[0].id));
          }
        }
      } catch (err) {
        if (!cancelled) setError(err?.message || "Unable to load investigations.");
      } finally {
        if (!cancelled) setLoading(false);
      }
    };
    loadCases();
    return () => {
      cancelled = true;
    };
  }, [initialCaseId]);

  const handleSelectCase = (nextId) => {
    setSelectedId(nextId);
    if (nextId) setSearchParams({ investigationId: nextId });
    else setSearchParams({});
  };

  const selectedInvestigation = investigations.find(
    (inv) => String(inv.id) === String(selectedId)
  );

  if (loading) {
    return <LoadingState message="Loading investigation quality workspace..." rows={4} />;
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Investigation Quality"
        subtitle="Investigation Quality Score (IQS), evidence completeness, source reliability readiness, and auditability diagnostics."
        badge="NEW · Development Status"
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {selectedId && (
              <Link
                to={`/evidence?investigationId=${selectedId}`}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#8B5CF6]/45 bg-[#8B5CF6]/15 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:bg-[#8B5CF6]/25"
              >
                <Database className="h-4 w-4 text-[#A855F7]" />
                <span>Verify Ledger Integrity</span>
              </Link>
            )}
            {selectedId && (
              <Link
                to={`/reports?investigationId=${selectedId}`}
                className="inline-flex min-h-[40px] items-center gap-1.5 rounded-xl border border-[#303039] bg-[#241D2B]/70 px-3.5 py-2 text-xs font-semibold text-[#F5F3F7] hover:border-[#8B5CF6]/50"
              >
                <FileText className="h-4 w-4 text-[#D946EF]" />
                <span>Reports</span>
              </Link>
            )}
          </div>
        }
      />

      {/* Honest Development Status Banner */}
      <div className="flex items-start gap-3 rounded-2xl border border-[#8B5CF6]/35 bg-[#241D2B]/65 px-4 py-3.5 text-xs text-[#96919F]">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
        <div className="space-y-1">
          <div className="font-semibold text-[#F5F3F7]">
            IQS Scoring Engine In Planned Development — No Fabricated Quality Scores Shown
          </div>
          <p className="leading-relaxed">
            The Investigation Quality navigation route and UI structure are active. Automated
            Investigation Quality Score (IQS) computation and source-reliability weights are not
            implemented yet and will connect to persisted Evidence Ledger, Correlation, and Report
            data in the upcoming engine phase.
          </p>
        </div>
      </div>

      {error && (
        <div
          role="alert"
          className="flex items-center gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-4 py-3 text-xs text-[#F5F3F7]"
        >
          <AlertCircle className="h-4 w-4 shrink-0 text-[#EC4899]" />
          <span>{error}</span>
        </div>
      )}

      {/* Investigation Selector + Quality Dimensions */}
      <section className="ts-glass-card rounded-2xl p-5 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Award className="h-5 w-5 text-[#A855F7]" />
            <div>
              <h3 className="text-sm font-semibold text-[#F5F3F7]">
                Quality Assessment Scope
              </h3>
              <p className="text-xs text-[#96919F]">
                {selectedInvestigation
                  ? `Case ${selectedInvestigation.case_reference} — IQS Status: Not Yet Calculated`
                  : "Select an authorized investigation to view planned quality dimensions."}
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {user?.role === "VIEWER" && (
              <span className="inline-flex items-center gap-1 rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-1 text-[11px] font-medium text-[#96919F]">
                <Lock className="h-3 w-3" /> Read-Only Role
              </span>
            )}
            <select
              aria-label="Select investigation for quality assessment"
              value={selectedId}
              onChange={(e) => handleSelectCase(e.target.value)}
              className="h-10 min-w-[230px] rounded-xl border border-[#303039] bg-[#08070C]/80 px-3 text-xs text-[#F5F3F7] focus:border-[#8B5CF6] focus:outline-none"
            >
              <option value="">Select an investigation...</option>
              {investigations.map((inv) => (
                <option key={inv.id} value={String(inv.id)}>
                  {inv.case_reference} — {inv.case_title}
                </option>
              ))}
            </select>
          </div>
        </div>

        {!selectedInvestigation ? (
          <EmptyState
            icon={FolderSearch}
            title="No Investigation Selected"
            description="Choose an authorized investigation above or run manual integrity checks in the Evidence Ledger."
          />
        ) : (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {IQS_DIMENSIONS.map((dim) => {
              const Icon = dim.icon;
              return (
                <div
                  key={dim.title}
                  className="rounded-xl border border-[#303039] bg-[#08070C]/65 p-4 space-y-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <Icon className="h-4 w-4 text-[#D946EF]" />
                    <span className="rounded-full border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-2 py-0.5 text-[10px] font-semibold text-[#F5B942]">
                      {dim.status}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-[#F5F3F7]">{dim.title}</div>
                  <p className="text-[11px] leading-relaxed text-[#96919F]">
                    {dim.description}
                  </p>
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
