export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
  badge,
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-2xl border border-dashed border-[#303039] bg-[#17151B]/60 px-6 py-12 text-center">
      {Icon && (
        <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[#8B5CF6]/30 bg-[#241D2B] text-[#A855F7] shadow-[0_0_24px_-6px_rgba(139,92,246,0.45)]">
          <Icon className="h-6 w-6" />
        </div>
      )}
      {badge && (
        <span className="mt-4 rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 text-[11px] font-medium text-[#96919F]">
          {badge}
        </span>
      )}
      <h3 className="mt-4 text-base font-semibold text-[#F5F3F7]">{title}</h3>
      {description && (
        <p className="mt-1.5 max-w-md text-sm leading-relaxed text-[#96919F]">
          {description}
        </p>
      )}
      {action && <div className="mt-6 flex flex-wrap justify-center gap-3">{action}</div>}
    </div>
  );
}
