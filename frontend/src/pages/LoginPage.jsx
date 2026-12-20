import { useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { Waypoints, Shield, Mail, Lock, Eye, EyeOff, Loader2, AlertCircle, CheckCircle2 } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState(location.state?.registeredEmail || "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const registrationNotice = location.state?.registered
    ? "Account created with Investigator access. Sign in to open your workspace."
    : "";

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    const trimmedEmail = email.trim();
    if (!trimmedEmail || !trimmedEmail.includes("@")) {
      setError("Please enter a valid email address.");
      return;
    }
    if (!password) {
      setError("Please enter your password.");
      return;
    }

    setSubmitting(true);
    try {
      await login({ email: trimmedEmail, password });
      const from = location.state?.from;
      const caseId = new URLSearchParams(from?.search).get("investigationId");
      const destination = (from?.pathname || "/") + (/^[1-9]\d*$/.test(caseId)?"?investigationId="+caseId:"");
      navigate(destination, { replace: true });
    } catch (err) {
      setError(err.message || "Unable to sign in. Please check your credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="ts-app-backdrop min-h-screen flex items-center justify-center p-4 sm:p-6">
      <div className="ts-glass-card w-full max-w-md rounded-2xl p-6 sm:p-8 shadow-2xl">
        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#8B5CF6]/45 bg-gradient-to-br from-[#8B5CF6]/25 via-[#A855F7]/20 to-[#EC4899]/20 shadow-[0_0_18px_-4px_rgba(139,92,246,0.55)]">
            <Shield className="h-5 w-5 text-[#A855F7]" />
          </div>
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-[#A855F7]">
              TraceSutra Access
            </div>
            <h1 className="text-xl font-bold text-[#F5F3F7]">
              Sign in to Workspace
            </h1>
          </div>
        </div>

        <p className="mt-3 text-sm text-[#96919F]">
          Authenticate to access authorized investigations and case ledgers.
        </p>

        <a href="/TraceSutra-Demo.html" target="_blank" rel="noreferrer" className="mt-5 flex items-center gap-3 rounded-xl border border-violet-400/25 bg-violet-500/10 p-3 text-sm text-violet-200 hover:border-violet-400">
          <Waypoints size={22}/><span><b>Explore a sample case ↗</b><small className="block text-slate-300">Offline demo · No account required</small></span>
        </a>
        {registrationNotice && (
          <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#22C55E]/35 bg-[#22C55E]/10 px-3.5 py-3 text-xs text-[#22C55E]">
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{registrationNotice}</span>
          </div>
        )}

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-3.5 py-3 text-xs text-[#F5F3F7]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-6 space-y-4" noValidate>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">Email Address</span>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
              <input
                type="email"
                autoComplete="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="investigator@agency.org"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-10 pr-4 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </div>
          </label>

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">Password</span>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
              <input
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter your password"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-10 pr-11 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
              <button
                type="button"
                onClick={() => setShowPassword((prev) => !prev)}
                aria-label={showPassword ? "Hide password" : "Show password"}
                className="absolute right-2.5 top-1/2 flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-lg text-[#96919F] hover:text-[#F5F3F7] cursor-pointer"
              >
                {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
              </button>
            </div>
          </label>

          <button
            type="submit"
            disabled={submitting}
            className="ts-btn-primary mt-2 flex h-11 w-full items-center justify-center gap-2 rounded-xl text-sm font-semibold text-[#F5F3F7] disabled:opacity-60 cursor-pointer"
          >
            {submitting ? (
              <>
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Signing in...</span>
              </>
            ) : (
              <span>Sign In</span>
            )}
          </button>
        </form>

        <div className="mt-6 border-t border-[#303039] pt-4 text-center text-xs text-[#96919F]">
          Need an investigator account?{" "}
          <Link
            to="/register"
            className="font-semibold text-[#A855F7] hover:text-[#D946EF] transition-colors"
          >
            Create account
          </Link>
        </div>
      </div>
    </div>
  );
}
