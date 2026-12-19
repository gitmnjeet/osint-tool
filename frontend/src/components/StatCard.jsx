export function StatCard({
  title,
  value,
  caption,
  icon: Icon,
  accent = "purple",
  isDemo = true,
}) {
  const accentStyles = {
    purple: "border-[#8B5CF6]/35 bg-[#8B5CF6]/15 text-[#A855F7]",
    magenta: "border-[#D946EF]/35 bg-[#D946EF]/15 text-[#D946EF]",
    pink: "border-[#EC4899]/35 bg-[#EC4899]/15 text-[#EC4899]",
    green: "border-[#22C55E]/35 bg-[#22C55E]/15 text-[#22C55E]",
  };

  return (
    <div className="ts-glass-card rounded-2xl p-5 transition-all duration-200 hover:border-[#8B5CF6]/45 hover:bg-[#1C1824]">
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-[#96919F]">
            {title}
          </p>
          <div className="mt-2.5 flex items-baseline gap-2">
            <span className="text-2xl font-bold tracking-tight text-[#F5F3F7] sm:text-3xl">
              {value}
            </span>
            {isDemo && (
              <span className="rounded border border-[#303039] bg-[#241D2B] px-1.5 py-0.5 text-[10px] font-medium text-[#96919F]">
                Sample
              </span>
            )}
          </div>
        </div>

        {Icon && (
          <div
            className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border ${
              accentStyles[accent] || accentStyles.purple
            }`}
          >
            <Icon className="h-5 w-5" />
          </div>
        )}
      </div>

      {caption && (
        <p className="mt-3 text-xs text-[#96919F]">{caption}</p>
      )}
    </div>
  );
}
