export function formatUtcShort(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  } catch {
    return String(iso);
  }
}

export function truncateHash(hash, lead = 12, tail = 8) {
  const text = String(hash || "");
  if (text.length <= lead + tail + 3) return text || "—";
  return `${text.slice(0, lead)}...${text.slice(-tail)}`;
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes)) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
