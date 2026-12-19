import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Shield, User, Mail, Lock, Eye, EyeOff, Loader2, AlertCircle, Info } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    const cleanName = fullName.trim();
    const cleanEmail = email.trim();

    if (cleanName.length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }
    if (!cleanEmail || !cleanEmail.includes("@")) {
      setError("Please provide a valid email address.");
      return;
    }
    if (
      password.length < 8 ||
      !/[A-Za-z]/.test(password) ||
      !/\d/.test(password)
    ) {
      setError("Password must be at least 8 characters and include letters and numbers.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Password confirmation does not match.");
      return;
    }

    setSubmitting(true);
    try {
      await register({
        full_name: cleanName,
        email: cleanEmail,
        password,
      });
      navigate("/login", {
        replace: true,
        state: { registered: true, registeredEmail: cleanEmail },
      });
    } catch (err) {
      setError(err.message || "Registration failed. Please verify your details.");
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
              TraceSutra Onboarding
            </div>
            <h1 className="text-xl font-bold text-[#F5F3F7]">
              Create Investigator Account
            </h1>
          </div>
        </div>

        <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#303039] bg-[#241D2B]/55 px-3.5 py-2.5 text-xs text-[#96919F]">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#A855F7]" />
          <span>
            New public accounts are provisioned with the{" "}
            <strong className="text-[#F5F3F7]">INVESTIGATOR</strong> role by
            default.
          </span>
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#EC4899]/40 bg-[#EC4899]/10 px-3.5 py-3 text-xs text-[#F5F3F7]"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#EC4899]" />
            <span>{error}</span>
          </div>
        )}

        <form onSubmit={handleSubmit} className="mt-5 space-y-4" noValidate>
          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">Full Name</span>
            <div className="relative">
              <User className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
              <input
                type="text"
                autoComplete="name"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Aarav Mehta"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-10 pr-4 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
            </div>
          </label>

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
                autoComplete="new-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Min 8 chars, letters & numbers"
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

          <label className="block space-y-1.5">
            <span className="text-xs font-medium text-[#96919F]">
              Confirm Password
            </span>
            <div className="relative">
              <Lock className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#96919F]" />
              <input
                type={showPassword ? "text" : "password"}
                autoComplete="new-password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your password"
                className="h-11 w-full rounded-xl border border-[#303039] bg-[#08070C]/80 pl-10 pr-4 text-sm text-[#F5F3F7] placeholder-[#96919F]/60 focus:border-[#8B5CF6] focus:outline-none"
              />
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
                <span>Creating account...</span>
              </>
            ) : (
              <span>Register Account</span>
            )}
          </button>
        </form>

        <div className="mt-6 border-t border-[#303039] pt-4 text-center text-xs text-[#96919F]">
          Already have an account?{" "}
          <Link
            to="/login"
            className="font-semibold text-[#A855F7] hover:text-[#D946EF] transition-colors"
          >
            Sign in
          </Link>
        </div>
      </div>
    </div>
  );
}
