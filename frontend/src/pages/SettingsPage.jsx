import { useState } from "react";
import { Link } from "react-router-dom";
import { User, Sliders, Palette, RefreshCw, Server } from "lucide-react";
import { PageHeader } from "../components/PageHeader";
import { StatusBadge } from "../components/StatusBadge";
import { useHealthCheck } from "../hooks/useHealthCheck";
import { useAuth } from "../context/AuthContext";

function PreferenceToggle({ label, description, checked, onChange }) {
  return (
    <div className="flex items-center justify-between gap-4 rounded-xl border border-[#303039] bg-[#241D2B]/45 px-4 py-3.5">
      <div className="min-w-0">
        <div className="text-sm font-medium text-[#F5F3F7]">{label}</div>
        <p className="mt-0.5 text-xs text-[#96919F]">{description}</p>
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={checked}
        onClick={onChange}
        className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors cursor-pointer ${
          checked
            ? "border-[#8B5CF6] bg-[#8B5CF6]"
            : "border-[#303039] bg-[#08070C]"
        }`}
      >
        <span
          className={`inline-block h-4 w-4 transform rounded-full bg-[#F5F3F7] transition-transform ${
            checked ? "translate-x-6" : "translate-x-1"
          }`}
        />
      </button>
    </div>
  );
}

export function SettingsPage() {
  const { user } = useAuth();
  const { loading, api, db, error, refresh } = useHealthCheck();
  const initials = (user?.full_name || "IN")
    .split(" ")
    .map((part) => part[0])
    .join("")
    .slice(0, 2)
    .toUpperCase();
  const [preferences, setPreferences] = useState({
    compactTables: false,
    showTrustLabels: true,
    reducedMotion: false,
  });

  const togglePref = (key) => {
    setPreferences((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  const apiState = loading ? "loading" : api?.status === "OK" ? "ok" : "error";
  const dbState = loading ? "loading" : db?.status === "OK" ? "ok" : "error";

  return (
    <div className="space-y-6">
      <PageHeader
        title="Settings"
        subtitle="Manage your authenticated investigator profile, interface preferences, and system health."
        badge={user?.role}
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Profile Card */}
        <section className="ts-glass-card rounded-2xl p-6 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <User className="h-5 w-5 text-[#A855F7]" />
              <h3 className="text-base font-semibold text-[#F5F3F7]">
                Investigator Profile
              </h3>
            </div>
            <Link
              to="/profile"
              className="rounded-full border border-[#8B5CF6]/40 bg-[#8B5CF6]/15 px-2.5 py-0.5 text-[11px] font-medium text-[#C4B5FD] hover:bg-[#8B5CF6]/25"
            >
              Open Full Profile
            </Link>
          </div>

          <div className="flex items-center gap-4 rounded-xl border border-[#303039] bg-[#241D2B]/45 p-4">
            <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-[#8B5CF6] to-[#EC4899] text-base font-bold text-[#F5F3F7]">
              {initials}
            </div>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-[#F5F3F7] truncate">
                {user?.full_name}
              </div>
              <div className="text-xs text-[#96919F] truncate">
                {user?.email}
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-[#96919F]">
                Display Name
              </span>
              <input
                type="text"
                readOnly
                value={user?.full_name || ""}
                className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/70 px-3 text-sm text-[#F5F3F7] focus:outline-none"
              />
            </label>
            <label className="block space-y-1.5">
              <span className="text-xs font-medium text-[#96919F]">
                Assigned Role
              </span>
              <input
                type="text"
                readOnly
                value={user?.role || ""}
                className="h-10 w-full rounded-xl border border-[#303039] bg-[#08070C]/70 px-3 text-sm text-[#F5F3F7] focus:outline-none"
              />
            </label>
          </div>
        </section>

        {/* Application Preferences */}
        <section className="ts-glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Sliders className="h-5 w-5 text-[#D946EF]" />
              <h3 className="text-base font-semibold text-[#F5F3F7]">
                Application Preferences
              </h3>
            </div>
            <span className="rounded-full border border-[#303039] bg-[#241D2B] px-2.5 py-0.5 text-[11px] font-medium text-[#96919F]">
              Local UI State
            </span>
          </div>

          <div className="space-y-3">
            <PreferenceToggle
              label="Compact Table Density"
              description="Preview tighter row padding for high-volume evidence tables."
              checked={preferences.compactTables}
              onChange={() => togglePref("compactTables")}
            />
            <PreferenceToggle
              label="Always Show Trust Text Labels"
              description="Pair color badges with explicit trust category names."
              checked={preferences.showTrustLabels}
              onChange={() => togglePref("showTrustLabels")}
            />
            <PreferenceToggle
              label="Reduce Glass & Motion Effects"
              description="Minimize subtle animations and backdrop transitions."
              checked={preferences.reducedMotion}
              onChange={() => togglePref("reducedMotion")}
            />
          </div>
        </section>

        {/* Theme Overview */}
        <section className="ts-glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center gap-2.5">
            <Palette className="h-5 w-5 text-[#EC4899]" />
            <h3 className="text-base font-semibold text-[#F5F3F7]">
              Appearance Theme
            </h3>
          </div>
          <p className="text-xs leading-relaxed text-[#96919F]">
            Active theme: <span className="font-semibold text-[#F5F3F7]">Neon Purple Glassmorphism</span>{" "}
            optimized for dark-room intelligence workflows with restrained blur and accessible contrast.
          </p>
          <div className="flex flex-wrap gap-2">
            {[
              { name: "Main BG", hex: "#08070C" },
              { name: "Card", hex: "#17151B" },
              { name: "Violet", hex: "#8B5CF6" },
              { name: "Magenta", hex: "#D946EF" },
              { name: "Success", hex: "#22C55E" },
            ].map((swatch) => (
              <div
                key={swatch.name}
                className="flex items-center gap-2 rounded-xl border border-[#303039] bg-[#241D2B]/55 px-3 py-1.5 text-xs"
              >
                <span
                  className="h-3.5 w-3.5 rounded-full border border-white/15"
                  style={{ backgroundColor: swatch.hex }}
                />
                <span className="text-[#F5F3F7]">{swatch.name}</span>
              </div>
            ))}
          </div>
        </section>

        {/* Backend Health Check (Preserved from Phase 1) */}
        <section className="ts-glass-card rounded-2xl p-6 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Server className="h-5 w-5 text-[#22C55E]" />
              <h3 className="text-base font-semibold text-[#F5F3F7]">
                Backend Connectivity
              </h3>
            </div>
            <button
              type="button"
              onClick={refresh}
              disabled={loading}
              className="inline-flex min-h-[36px] items-center gap-1.5 rounded-lg border border-[#303039] bg-[#241D2B] px-3 py-1.5 text-xs font-medium text-[#F5F3F7] hover:border-[#8B5CF6]/50 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>Recheck</span>
            </button>
          </div>

          <div className="space-y-2.5">
            <StatusBadge
              label="FastAPI Service"
              state={apiState}
              detail={
                loading
                  ? "Checking..."
                  : api
                  ? `${api.status} (${api.environment})`
                  : "Unavailable"
              }
            />
            <StatusBadge
              label="SQLite Database"
              state={dbState}
              detail={
                loading
                  ? "Checking..."
                  : db
                  ? `${db.database} (${db.backend})`
                  : "Unavailable"
              }
            />
          </div>

          {error && (
            <p className="text-xs text-[#EC4899]">
              Backend check note: {error}
            </p>
          )}
        </section>
      </div>
    </div>
  );
}
