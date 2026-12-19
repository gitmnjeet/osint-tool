export function ChartCard({ title, subtitle, badge, action, children, className = "" }) {
  return (
    <div className={`ts-glass-card rounded-2xl p-5 flex flex-col min-w-0 ${className}`}>
      <div className="flex flex-wrap items-start justify-between gap-2 mb-4">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h3 className="text-base font-semibold text-[#F5F3F7] truncate">
              {title}
            </h3>
            {badge && (
              <span className="rounded-full border border-[#303039] bg-[#241D2B] px-2 py-0.5 text-[10px] font-medium text-[#96919F]">
                {badge}
              </span>
            )}
          </div>
          {subtitle && (
            <p className="mt-0.5 text-xs text-[#96919F]">{subtitle}</p>
          )}
        </div>
        {action && <div className="shrink-0">{action}</div>}
      </div>

      <div className="flex-1 min-w-0 w-full">{children}</div>
    </div>
  );
}
