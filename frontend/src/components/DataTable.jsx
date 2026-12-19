export function DataTable({
  title,
  subtitle,
  badge,
  headerAction,
  columns = [],
  data = [],
  rowKey = "id",
  emptyState = null,
}) {
  return (
    <div className="ts-glass-card rounded-2xl overflow-hidden">
      {(title || subtitle || badge || headerAction) && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#303039] px-5 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {title && (
                <h3 className="text-base font-semibold text-[#F5F3F7]">
                  {title}
                </h3>
              )}
              {badge && (
                <span className="rounded-full border border-[#8B5CF6]/35 bg-[#8B5CF6]/12 px-2.5 py-0.5 text-[11px] font-medium text-[#C4B5FD]">
                  {badge}
                </span>
              )}
            </div>
            {subtitle && (
              <p className="mt-0.5 text-xs text-[#96919F]">{subtitle}</p>
            )}
          </div>
          {headerAction && <div className="shrink-0">{headerAction}</div>}
        </div>
      )}

      <div className="w-full overflow-x-auto">
        <table className="w-full min-w-[680px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-[#303039] bg-[#241D2B]/60 text-[11px] font-semibold uppercase tracking-wider text-[#96919F]">
              {columns.map((col) => (
                <th
                  key={col.key}
                  className={`px-5 py-3.5 whitespace-nowrap ${col.headerClassName || ""}`}
                >
                  {col.label}
                </th>
              ))}
            </tr>
          </thead>

          {data.length > 0 && (
            <tbody className="divide-y divide-[#303039]/80">
              {data.map((row, rowIndex) => (
                <tr
                  key={row[rowKey] ?? rowIndex}
                  className="transition-colors duration-150 hover:bg-[#241D2B]/45"
                >
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={`px-5 py-3.5 text-[#F5F3F7] whitespace-nowrap ${
                        col.cellClassName || ""
                      }`}
                    >
                      {col.render ? col.render(row) : row[col.key]}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          )}
        </table>
      </div>

      {data.length === 0 && emptyState && (
        <div className="p-5">{emptyState}</div>
      )}
    </div>
  );
}
