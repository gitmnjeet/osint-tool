import { Loader2 } from "lucide-react";

export function LoadingState({ message = "Loading workspace...", rows = 3 }) {
  return (
    <div className="ts-glass-card rounded-2xl p-6 space-y-4" role="status" aria-live="polite">
      <div className="flex items-center gap-2.5 text-sm font-medium text-[#96919F]">
        <Loader2 className="h-4 w-4 animate-spin text-[#8B5CF6]" />
        <span>{message}</span>
      </div>
      <div className="space-y-3">
        {Array.from({ length: rows }).map((_, index) => (
          <div
            key={index}
            className="h-10 w-full animate-pulse rounded-xl border border-[#303039]/60 bg-[#241D2B]/55"
          />
        ))}
      </div>
    </div>
  );
}
