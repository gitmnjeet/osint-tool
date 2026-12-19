import { useState } from "react";
import { X, Copy, Check, FileCode2, AlertTriangle, ShieldAlert } from "lucide-react";
import { LookupStatusBadge } from "./LookupStatusBadge";

export function RawResponseModal({ rawResponse, loading, error, onClose }) {
  const [copiedHash, setCopiedHash] = useState(false);

  if (!rawResponse && !loading && !error) return null;

  const handleCopyHash = async () => {
    if (!rawResponse?.response_sha256) return;
    try {
      await navigator.clipboard.writeText(rawResponse.response_sha256);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1500);
    } catch {
      // ignore clipboard errors
    }
  };

  let formattedBody = rawResponse?.raw_body || "";
  if (rawResponse?.response_format === "JSON" && formattedBody) {
    try {
      formattedBody = JSON.stringify(JSON.parse(formattedBody), null, 2);
    } catch {
      // render sanitized text directly
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="raw-response-modal-title"
    >
      <div
        className="fixed inset-0 bg-[#08070C]/85 backdrop-blur-sm"
        onClick={onClose}
      />

      <div className="relative z-10 flex max-h-[88vh] w-full max-w-3xl flex-col rounded-2xl border border-[#303039] bg-[#17151B] shadow-2xl">
        <div className="flex items-start justify-between gap-3 border-b border-[#303039] px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <FileCode2 className="h-4 w-4 text-[#A855F7]" />
              <span className="font-mono text-xs font-semibold uppercase text-[#C4B5FD]">
                Preserved Original OSINT Response
              </span>
              {rawResponse?.lookup_status && (
                <LookupStatusBadge status={rawResponse.lookup_status} />
              )}
            </div>
            <h3
              id="raw-response-modal-title"
              className="mt-1 text-base font-bold text-[#F5F3F7] truncate"
            >
              {rawResponse
                ? `${rawResponse.provider_name} · ${rawResponse.lookup_type}`
                : "Loading Original Response"}
            </h3>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close raw response modal"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#303039] bg-[#241D2B] text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 space-y-4 text-xs">
          <div className="flex items-start gap-2.5 rounded-xl border border-[#F59E0B]/35 bg-[#F59E0B]/10 px-3.5 py-2.5 text-[11px] text-[#F5B942]">
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              Untrusted external provider telemetry preserved in sanitized, bounded form. API keys, tokens, and authorization credentials are stripped prior to storage.
            </span>
          </div>

          {loading ? (
            <div className="rounded-xl border border-[#303039] bg-[#08070C]/60 p-6 text-center text-[#96919F]">
              Retrieving preserved original response...
            </div>
          ) : error ? (
            <div className="rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 p-4 text-[#F5F3F7]">
              {error}
            </div>
          ) : rawResponse ? (
            <>
              <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Format &amp; Content-Type
                  </div>
                  <div className="mt-1 font-mono text-[#F5F3F7]">
                    {rawResponse.response_format}
                    {rawResponse.content_type ? ` (${rawResponse.content_type})` : ""}
                  </div>
                </div>
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    HTTP Status &amp; Bytes
                  </div>
                  <div className="mt-1 font-mono text-[#F5F3F7]">
                    {rawResponse.http_status_code ?? "N/A"} · {rawResponse.stored_byte_size} /{" "}
                    {rawResponse.original_byte_size} B
                  </div>
                </div>
                <div className="rounded-xl border border-[#303039] bg-[#241D2B]/40 p-3">
                  <div className="text-[10px] uppercase tracking-wider text-[#96919F]">
                    Lookup Timestamp (UTC)
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-[#F5F3F7]">
                    {new Date(rawResponse.lookup_timestamp_utc).toISOString()}
                  </div>
                </div>
              </div>

              <div className="rounded-xl border border-[#303039] bg-[#241D2B]/45 p-3.5 space-y-1.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-semibold uppercase tracking-wider text-[#96919F]">
                    Original Response SHA-256
                  </span>
                  <button
                    type="button"
                    onClick={handleCopyHash}
                    className="inline-flex items-center gap-1 rounded-lg border border-[#303039] bg-[#17151B] px-2.5 py-1 text-[11px] text-[#F5F3F7] hover:border-[#8B5CF6] cursor-pointer"
                  >
                    {copiedHash ? (
                      <>
                        <Check className="h-3 w-3 text-[#22C55E]" />
                        <span>Copied</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" />
                        <span>Copy Hash</span>
                      </>
                    )}
                  </button>
                </div>
                <div className="break-all font-mono text-[11px] text-[#C4B5FD]">
                  {rawResponse.response_sha256}
                </div>
              </div>

              {rawResponse.is_truncated && (
                <div className="flex items-center gap-2 rounded-xl border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3 py-2 text-[11px] text-[#F5B942]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>
                    Response exceeded configured preservation cap and was truncated safely on a UTF-8 boundary ({rawResponse.stored_byte_size} bytes stored of {rawResponse.original_byte_size} bytes).
                  </span>
                </div>
              )}

              <div className="space-y-1.5">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                  Preserved Response Body
                </div>
                <pre className="max-h-72 overflow-auto rounded-xl border border-[#303039] bg-[#08070C] p-3.5 font-mono text-[11px] leading-relaxed text-[#F5F3F7] whitespace-pre-wrap break-words">
                  {formattedBody || "(Empty response body — provider returned no payload or request failed before HTTP response)"}
                </pre>
              </div>

              {rawResponse.request_metadata &&
                Object.keys(rawResponse.request_metadata).length > 0 && (
                  <div className="space-y-1.5">
                    <div className="text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
                      Sanitized Request Attribution Metadata
                    </div>
                    <pre className="max-h-36 overflow-auto rounded-xl border border-[#303039] bg-[#08070C] p-3 font-mono text-[11px] text-[#96919F]">
                      {JSON.stringify(rawResponse.request_metadata, null, 2)}
                    </pre>
                  </div>
                )}
            </>
          ) : null}
        </div>
      </div>
    </div>
  );
}
