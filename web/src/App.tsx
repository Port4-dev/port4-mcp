import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  Compass,
  Copy,
  Github,
  KeyRound,
  Layers,
  LogOut,
  Menu,
  ReceiptText,
  ShieldCheck,
  Star,
  TerminalSquare,
  X
} from "lucide-react";
import type { TenantItem } from "./components/EndpointForm";
import type { DailyLedgerPoint, LedgerFilters, LedgerTransaction } from "./components/RevenueTable";
import type { FeaturedTenant } from "./components/Docs";

// Code-split heavy views so `/` loads minimal JS on throttled 3G connections
const Docs = lazy(() => import("./components/Docs").then((m) => ({ default: m.Docs })));
const EndpointForm = lazy(() =>
  import("./components/EndpointForm").then((m) => ({ default: m.EndpointForm }))
);
const RevenueTable = lazy(() =>
  import("./components/RevenueTable").then((m) => ({ default: m.RevenueTable }))
);
const AdminDashboard = lazy(() =>
  import("./components/AdminDashboard").then((m) => ({ default: m.AdminDashboard }))
);

type PageView = "home" | "docs" | "dashboard" | "admin" | "terms" | "privacy" | "notfound";
type DashboardTab = "endpoints" | "ledger" | "deploy";

interface AuthState {
  loaded: boolean;
  authenticated: boolean;
  githubConfigured: boolean;
  user: {
    id: string;
    login: string;
    avatar_url: string | null;
    is_admin: number;
    plan: "free" | "pro";
  } | null;
}

function viewFromPath(pathname: string): PageView {
  const clean = pathname.replace(/\/+$/, "") || "/";
  if (clean === "/") return "home";
  if (clean === "/docs" || clean === "/sandbox") return "docs";
  if (clean === "/dashboard" || clean === "/console") return "dashboard";
  if (clean === "/admin") return "admin";
  if (clean === "/terms") return "terms";
  if (clean === "/privacy") return "privacy";
  return "notfound";
}

function pathFromView(view: Exclude<PageView, "notfound">): string {
  if (view === "docs") return "/docs";
  if (view === "dashboard") return "/dashboard";
  if (view === "admin") return "/admin";
  if (view === "terms") return "/terms";
  if (view === "privacy") return "/privacy";
  return "/";
}

function ViewSkeleton() {
  return (
    <div className="cf-card rounded-2xl p-6 animate-pulse flex flex-col gap-3">
      <div className="h-5 w-40 bg-zinc-200 rounded" />
      <div className="h-3.5 w-64 bg-zinc-100 rounded" />
      <div className="h-32 w-full bg-zinc-100 rounded-xl mt-2" />
    </div>
  );
}

export default function App() {
  const [view, setView] = useState<PageView>(() => viewFromPath(window.location.pathname));
  const [currentPath, setCurrentPath] = useState<string>(() => window.location.pathname);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [tab, setTab] = useState<DashboardTab>("endpoints");
  const [auth, setAuth] = useState<AuthState>({
    loaded: false,
    authenticated: false,
    githubConfigured: false,
    user: null
  });
  const [featured, setFeatured] = useState<FeaturedTenant[]>([]);
  const [tenants, setTenants] = useState<TenantItem[]>([]);
  const [transactions, setTransactions] = useState<LedgerTransaction[]>([]);
  const [summary, setSummary] = useState({ total_calls: 0, total_usd: "0.0000", avg_latency_ms: 0 });
  const [dailySeries, setDailySeries] = useState<DailyLedgerPoint[]>([]);
  const [ledgerPagination, setLedgerPagination] = useState<{
    limit: number;
    offset: number;
    total: number;
    has_more: boolean;
  }>({ limit: 50, offset: 0, total: 0, has_more: false });
  const [ledgerFilters, setLedgerFilters] = useState<LedgerFilters>({
    tool: "",
    status: "",
    offset: 0,
    limit: 50
  });
  const [upgradeMessage, setUpgradeMessage] = useState<string | null>(null);
  const [upgradingPlan, setUpgradingPlan] = useState(false);
  const [apiKeys, setApiKeys] = useState<
    Array<{
      id: string;
      name: string;
      key_prefix: string;
      scopes?: string;
      expires_at: string | null;
      created_at: string;
      last_used_at: string | null;
    }>
  >([]);
  const [newApiKey, setNewApiKey] = useState<string | null>(null);
  const [keyCopied, setKeyCopied] = useState(false);
  const [keyName, setKeyName] = useState("CLI Deploy Key");
  const [keyScopes, setKeyScopes] = useState<string[]>(["tenant:read", "tenant:write"]);
  const [expiresInDays, setExpiresInDays] = useState<string>("");
  const [keyError, setKeyError] = useState<string | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);
  const creatingKeyRef = useRef(false);
  const upgradingPlanRef = useRef(false);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const navigate = useCallback((next: Exclude<PageView, "notfound">) => {
    setView(next);
    setMobileMenuOpen(false);
    const targetPath = pathFromView(next);
    setCurrentPath(targetPath);
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, "", targetPath);
    }
    window.scrollTo({ top: 0, behavior: "smooth" });
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setCurrentPath(window.location.pathname);
      setView(viewFromPath(window.location.pathname));
      setMobileMenuOpen(false);
    };
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const loadData = useCallback(async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const meRes = await fetch("/api/auth/me", { signal: controller.signal });
      const meJson = (await meRes.json()) as Omit<AuthState, "loaded">;
      setAuth({ ...meJson, loaded: true });

      // Only fetch heavier data when on views that actually display it (saves 3G bandwidth on `/`)
      if (view === "home") return;
      if (view === "docs") {
        const featRes = await fetch("/api/public/featured", { signal: controller.signal });
        if (featRes.ok) {
          const fJson = (await featRes.json()) as { featured: FeaturedTenant[] };
          setFeatured(fJson.featured);
        }
      }

      if (view === "dashboard") {
        if (meJson.authenticated) {
          const ledgerParams = new URLSearchParams({
            limit: String(ledgerFilters.limit),
            offset: String(ledgerFilters.offset)
          });
          if (ledgerFilters.tool.trim()) ledgerParams.set("tool", ledgerFilters.tool.trim());
          if (ledgerFilters.status) ledgerParams.set("status", ledgerFilters.status);

          const [tRes, lRes, kRes] = await Promise.all([
            fetch("/api/tenants", { signal: controller.signal }),
            fetch(`/api/ledger?${ledgerParams.toString()}`, { signal: controller.signal }),
            fetch("/api/keys", { signal: controller.signal })
          ]);
          if (tRes.ok) {
            const tJson = (await tRes.json()) as { tenants: TenantItem[] };
            setTenants(tJson.tenants);
          }
          if (lRes.ok) {
            const lJson = (await lRes.json()) as {
              transactions: LedgerTransaction[];
              summary: { total_calls: number; total_usd: string; avg_latency_ms: number };
              daily_series?: DailyLedgerPoint[];
              pagination?: { limit: number; offset: number; total: number; has_more: boolean };
            };
            setTransactions(lJson.transactions);
            setSummary(lJson.summary);
            setDailySeries(lJson.daily_series ?? []);
            if (lJson.pagination) setLedgerPagination(lJson.pagination);
          }
          if (kRes.ok) {
            const kJson = (await kRes.json()) as {
              keys: Array<{
                id: string;
                name: string;
                key_prefix: string;
                scopes?: string;
                expires_at: string | null;
                created_at: string;
                last_used_at: string | null;
              }>;
            };
            setApiKeys(kJson.keys);
          }
        } else {
          setTenants([]);
          setApiKeys([]);
          setNewApiKey(null);
          setKeyError(null);
          const pubRes = await fetch("/api/public/ledger", { signal: controller.signal });
          if (pubRes.ok) {
            const pubJson = (await pubRes.json()) as { transactions: LedgerTransaction[] };
            const txs = pubJson.transactions;
            const totalUsd = txs.reduce((acc, t) => acc + Number(t.amount_usd || 0), 0).toFixed(4);
            const avgLat =
              txs.length > 0
                ? Math.round(txs.reduce((acc, t) => acc + t.latency_ms, 0) / txs.length)
                : 0;
            setTransactions(txs);
            setSummary({ total_calls: txs.length, total_usd: totalUsd, avg_latency_ms: avgLat });
          }
        }
      }
    } catch {
      setAuth((prev) => ({ ...prev, loaded: true }));
    } finally {
      clearTimeout(timer);
    }
  }, [view, ledgerFilters]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const requireAuthentication = async () => {
    if (auth.githubConfigured) {
      window.location.assign("/api/auth/github");
    }
    throw new Error("Sign in with GitHub to manage endpoints and API keys.");
  };

  const handleLogout = async () => {
    let logoutOk = false;
    try {
      const res = await fetch("/api/auth/logout", { method: "POST" });
      logoutOk = res.ok;
    } finally {
      setAuth((prev) => ({ ...prev, loaded: true, authenticated: false, user: null }));
      setTenants([]);
      setApiKeys([]);
      setNewApiKey(null);
      setKeyError(null);
      setMobileMenuOpen(false);
      if (view === "admin") navigate("home");
      if (logoutOk) {
        await loadData();
      }
    }
  };

  const toggleKeyScope = (scope: string) => {
    setKeyScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleCreateApiKey = async () => {
    if (creatingKeyRef.current) return;
    setKeyError(null);
    if (!auth.authenticated) {
      if (auth.githubConfigured) {
        window.location.assign("/api/auth/github");
        return;
      }
      setKeyError("Sign in with GitHub to generate scoped API keys.");
      return;
    }
    if (keyScopes.length === 0) {
      setKeyError("Select at least one API key scope.");
      return;
    }
    creatingKeyRef.current = true;
    setCreatingKey(true);
    try {
      const payload: {
        name: string;
        scopes: string[];
        expires_in_days?: number;
      } = {
        name: keyName.trim() || "CLI Deploy Key",
        scopes: keyScopes
      };
      if (expiresInDays) {
        payload.expires_in_days = Number(expiresInDays);
      }
      const res = await fetch("/api/keys", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = (await res.json().catch(() => ({}))) as {
        secret?: string;
        message?: string;
        error?: string;
      };
      if (!res.ok || !data.secret) {
        throw new Error(data.message || data.error || `Failed to create API key (${res.status})`);
      }
      setNewApiKey(data.secret);
      setKeyCopied(false);
      await loadData();
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to create API key.");
    } finally {
      creatingKeyRef.current = false;
      setCreatingKey(false);
    }
  };

  const handleRevokeApiKey = async (id: string) => {
    if (!window.confirm("Revoke this API key? Any CLI or CI job using it will lose access immediately.")) {
      return;
    }
    setKeyError(null);
    setRevokingKeyId(id);
    try {
      const res = await fetch(`/api/keys/${encodeURIComponent(id)}`, { method: "DELETE" });
      if (!res.ok) {
        const data = (await res.json().catch(() => ({}))) as { message?: string; error?: string };
        throw new Error(data.message || data.error || `Failed to revoke API key (${res.status})`);
      }
      await loadData();
    } catch (err) {
      setKeyError(err instanceof Error ? err.message : "Failed to revoke API key.");
    } finally {
      setRevokingKeyId(null);
    }
  };

  const copyNewApiKey = () => {
    if (!newApiKey) return;
    void navigator.clipboard.writeText(newApiKey);
    setKeyCopied(true);
    setTimeout(() => setKeyCopied(false), 1800);
  };

  const handleUpgradeToPro = async () => {
    if (upgradingPlanRef.current) return;
    upgradingPlanRef.current = true;
    setUpgradeMessage(null);
    setUpgradingPlan(true);
    try {
      const res = await fetch("/api/billing/upgrade", { method: "POST" });
      const data = (await res.json().catch(() => ({}))) as {
        checkout_url?: string;
        message?: string;
        error?: string;
      };
      if (data.checkout_url) {
        window.location.assign(data.checkout_url);
        return;
      }
      setUpgradeMessage(data.message || data.error || "Contact joronimo@port4.dev to upgrade to Pro.");
    } catch {
      setUpgradeMessage("Unable to initiate plan upgrade right now.");
    } finally {
      upgradingPlanRef.current = false;
      setUpgradingPlan(false);
    }
  };

  const copyCurl = () => {
    const snippet = `curl -i -X POST https://port4.dev/mcp/demo \\
  -H "Content-Type: application/json" \\
  -H "MCP-Protocol-Version: 2026-07-28" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping"}}'`;
    void navigator.clipboard.writeText(snippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const isAdmin = auth.user?.is_admin === 1;

  return (
    <div className="min-h-screen cf-hero-bg text-[#111827] flex flex-col overflow-x-clip">
      {/* Mobile-First Cloudflare-Style Navbar */}
      <header className="border-b border-zinc-200/80 bg-white/90 backdrop-blur-md sticky top-0 z-30">
        <div className="max-w-5xl mx-auto px-4 sm:px-5 h-16 flex items-center justify-between gap-2">
          <a
            href="/"
            onClick={(e) => {
              e.preventDefault();
              navigate("home");
            }}
            className="flex items-center gap-2.5 min-h-[44px]"
          >
            <img
              src="/port4-logo.png"
              alt="Port4"
              width={32}
              height={32}
              className="w-8 h-8 rounded-lg object-cover border border-zinc-200 bg-white shrink-0"
            />
            <span className="font-bold text-base tracking-tight text-zinc-900">Port4</span>
          </a>

          {/* Desktop Navigation */}
          <nav className="hidden md:flex items-center gap-1.5">
            <NavLink active={view === "home"} href="/" onNavigate={() => navigate("home")} label="Home" />
            <NavLink active={view === "docs"} href="/docs" onNavigate={() => navigate("docs")} label="Docs" />
            <NavLink
              active={view === "dashboard"}
              href="/dashboard"
              onNavigate={() => navigate("dashboard")}
              label="Dashboard"
            />
            {isAdmin && (
              <NavLink
                active={view === "admin"}
                href="/admin"
                onNavigate={() => navigate("admin")}
                label="Admin"
                icon={<ShieldCheck className="w-3.5 h-3.5 text-[#F6821F]" />}
              />
            )}
          </nav>

          {/* Desktop Auth + Mobile Menu Toggle */}
          <div className="flex items-center gap-2">
            <div className="hidden md:flex items-center gap-2">
              {auth.authenticated && auth.user ? (
                <>
                  <span className="inline-flex items-center gap-1.5 font-mono text-[11px] px-2.5 py-1 rounded-lg bg-zinc-100 border border-zinc-200 text-zinc-700">
                    @{auth.user.login}
                    <span
                      className={`px-1.5 py-0.5 rounded text-[10px] font-semibold ${
                        isAdmin
                          ? "bg-[#F6821F]/15 text-[#C25906]"
                          : "bg-zinc-200/80 text-zinc-700"
                      }`}
                    >
                      {isAdmin ? "Admin" : auth.user.plan === "pro" ? "Pro" : "Dev"}
                    </span>
                  </span>
                  <button
                    type="button"
                    onClick={handleLogout}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-300 bg-white px-3 min-h-[36px] text-xs font-medium text-zinc-700 hover:border-[#F6821F] cursor-pointer"
                  >
                    <LogOut className="w-3.5 h-3.5" />
                    Sign out
                  </button>
                </>
              ) : auth.githubConfigured ? (
                <a
                  href="/api/auth/github"
                  className="inline-flex items-center gap-1.5 rounded-lg bg-zinc-900 text-white px-3.5 min-h-[36px] text-xs font-medium hover:bg-zinc-800"
                >
                  <Github className="w-3.5 h-3.5" />
                  Sign in
                </a>
              ) : (
                <button
                  type="button"
                  onClick={async () => {
                    navigate("dashboard");
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-zinc-300 bg-white px-3 min-h-[36px] text-xs font-medium text-zinc-800 hover:border-[#F6821F] cursor-pointer"
                >
                  Dashboard
                </button>
              )}
            </div>

            {/* Mobile Hamburger Button (44x44 touch target) */}
            <button
              type="button"
              aria-label={mobileMenuOpen ? "Close menu" : "Open menu"}
              aria-expanded={mobileMenuOpen}
              onClick={() => setMobileMenuOpen((v) => !v)}
              className="md:hidden inline-flex items-center justify-center w-11 h-11 rounded-lg border border-zinc-200 bg-white text-zinc-700 hover:border-[#F6821F] cursor-pointer"
            >
              {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
          </div>
        </div>

        {/* Mobile Slide-Down Drawer */}
        {mobileMenuOpen && (
          <div className="md:hidden border-t border-zinc-200 bg-white px-4 py-3 flex flex-col gap-1.5 shadow-lg">
            <MobileNavLink active={view === "home"} href="/" onNavigate={() => navigate("home")} label="Home" />
            <MobileNavLink active={view === "docs"} href="/docs" onNavigate={() => navigate("docs")} label="Docs" />
            <MobileNavLink
              active={view === "dashboard"}
              href="/dashboard"
              onNavigate={() => navigate("dashboard")}
              label="Dashboard"
            />
            {isAdmin && (
              <MobileNavLink
                active={view === "admin"}
                href="/admin"
                onNavigate={() => navigate("admin")}
                label="Admin"
              />
            )}

            <div className="pt-2 mt-1 border-t border-zinc-200 flex flex-col gap-2">
              {auth.authenticated && auth.user ? (
                <>
                  <div className="font-mono text-xs text-zinc-600 px-3 py-1">
                    Signed in as <strong className="text-zinc-900">@{auth.user.login}</strong> (
                    {isAdmin ? "Super Admin" : auth.user.plan})
                  </div>
                  <button
                    type="button"
                    onClick={handleLogout}
                    className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-300 bg-white min-h-[44px] text-xs font-medium text-zinc-700"
                  >
                    <LogOut className="w-4 h-4" />
                    Sign out
                  </button>
                </>
              ) : auth.githubConfigured ? (
                <a
                  href="/api/auth/github"
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-zinc-900 text-white min-h-[44px] text-xs font-medium"
                >
                  <Github className="w-4 h-4" />
                  Sign in with GitHub
                </a>
              ) : (
                <button
                  type="button"
                  onClick={async () => {
                    navigate("dashboard");
                  }}
                  className="cf-btn-primary inline-flex items-center justify-center rounded-xl min-h-[44px] text-xs"
                >
                  Open Dashboard
                </button>
              )}
            </div>
          </div>
        )}
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-4 sm:px-5 py-8 sm:py-12 md:py-16 min-w-0">
        {/* Clean, Unpopulated Landing Page */}
        {view === "home" && (
          <div className="flex flex-col items-center text-center gap-10 sm:gap-14 py-4 sm:py-6">
            <div className="max-w-2xl flex flex-col items-center gap-4 sm:gap-5">
              <span className="inline-flex items-center gap-2 text-xs font-medium text-[#C25906] bg-[#F6821F]/10 border border-[#F6821F]/25 px-3 py-1 rounded-full">
                <span className="w-1.5 h-1.5 rounded-full bg-[#F6821F]" />
                Pay-per-call API monetization
              </span>

              <h1 className="text-3xl sm:text-5xl md:text-6xl font-bold tracking-tight text-zinc-900 leading-[1.1]">
                Turn any API into <span className="text-[#F6821F]">Paid MCP.</span>
              </h1>

              <p className="text-sm sm:text-lg text-zinc-600 max-w-lg px-2">
                Monetize your APIs per call with instant USDC payouts and zero subscriptions.
              </p>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-center gap-3 pt-2 w-full sm:w-auto">
                <a
                  href="/dashboard"
                  onClick={(e) => {
                    e.preventDefault();
                    navigate("dashboard");
                  }}
                  className="cf-btn-primary inline-flex items-center justify-center gap-2 rounded-xl px-6 min-h-[46px] text-sm transition"
                >
                  Get Started
                  <ArrowRight className="w-4 h-4" />
                </a>
                <a
                  href="/docs"
                  onClick={(e) => {
                    e.preventDefault();
                    navigate("docs");
                  }}
                  className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-300 bg-white px-6 min-h-[46px] text-sm font-medium text-zinc-800 hover:border-[#F6821F] hover:text-[#C25906] transition"
                >
                  Read Docs
                </a>
              </div>
            </div>

            <div className="w-full grid grid-cols-1 md:grid-cols-3 gap-4 text-left">
              <StepCard
                step="01"
                title="Connect your API"
                body="Link any existing API and get your dedicated Port4 link in seconds."
              />
              <StepCard
                step="02"
                title="Set your price"
                body="Choose how much each call costs and where your payouts go."
              />
              <StepCard
                step="03"
                title="Get paid per call"
                body="AI agents pay automatically on every request with zero friction."
              />
            </div>
          </div>
        )}

        {/* Lazy-loaded Technical Docs */}
        {view === "docs" && (
          <Suspense fallback={<ViewSkeleton />}>
            <Docs featured={featured} onSettled={loadData} />
          </Suspense>
        )}

        {/* Lazy-loaded Developer Dashboard */}
        {view === "dashboard" && (
          <div className="flex flex-col gap-5 min-w-0">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-zinc-200 pb-3">
              <div role="tablist" aria-label="Dashboard sections" className="flex items-center gap-1.5 overflow-x-auto pb-1 sm:pb-0">
                <TabButton
                  active={tab === "endpoints"}
                  onClick={() => setTab("endpoints")}
                  icon={<Layers className="w-3.5 h-3.5" />}
                  label="Endpoints"
                />
                <TabButton
                  active={tab === "ledger"}
                  onClick={() => setTab("ledger")}
                  icon={<ReceiptText className="w-3.5 h-3.5" />}
                  label="Ledger"
                />
                <TabButton
                  active={tab === "deploy"}
                  onClick={() => setTab("deploy")}
                  icon={<TerminalSquare className="w-3.5 h-3.5" />}
                  label="Deploy"
                />
              </div>

              {auth.authenticated && auth.user && (
                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] text-zinc-600">
                  <span>Role:</span>
                  <span className="px-2 py-0.5 rounded bg-zinc-100 border border-zinc-200 text-zinc-900 font-medium">
                    {isAdmin ? "Super Admin" : "Developer"}
                  </span>
                  <span className="px-2 py-0.5 rounded bg-[#F6821F]/10 border border-[#F6821F]/25 text-[#C25906]">
                    {auth.user.plan === "pro" ? "Pro · 1% fee" : "Free · 3% fee"}
                  </span>
                  {auth.user.plan !== "pro" && (
                    <button
                      type="button"
                      disabled={upgradingPlan}
                      onClick={() => void handleUpgradeToPro()}
                      className="px-2.5 py-0.5 rounded bg-zinc-900 text-white hover:bg-zinc-800 text-[10px] cursor-pointer disabled:opacity-60"
                    >
                      {upgradingPlan ? "Opening..." : "Upgrade to Pro (1%)"}
                    </button>
                  )}
                </div>
              )}
            </div>

            {upgradeMessage && (
              <div className="font-mono text-xs bg-amber-50 border border-amber-200 text-amber-900 rounded-xl px-4 py-2.5 flex items-center justify-between gap-2">
                <span>{upgradeMessage}</span>
                <button
                  type="button"
                  onClick={() => setUpgradeMessage(null)}
                  className="text-amber-700 hover:text-amber-950 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            <Suspense fallback={<ViewSkeleton />}>
              {tab === "endpoints" && (
                <EndpointForm
                  tenants={tenants}
                  authenticated={auth.authenticated}
                  onRequireDemoLogin={requireAuthentication}
                  onRefresh={loadData}
                />
              )}

              {tab === "ledger" && (
                <RevenueTable
                  transactions={transactions}
                  summary={summary}
                  authenticated={auth.authenticated}
                  dailySeries={dailySeries}
                  pagination={ledgerPagination}
                  filters={ledgerFilters}
                  onFiltersChange={setLedgerFilters}
                />
              )}

              {tab === "deploy" && (
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
                  <div className="cf-card rounded-2xl p-4 sm:p-5 flex flex-col gap-3 min-w-0">
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-semibold text-zinc-900">Quick Verify</span>
                      <button
                        type="button"
                        onClick={copyCurl}
                        className="inline-flex items-center gap-1.5 font-mono text-xs text-[#C25906] hover:text-[#F6821F] min-h-[36px] px-2 cursor-pointer"
                      >
                        {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                        {copied ? "Copied" : "Copy"}
                      </button>
                    </div>
                    <pre className="font-mono text-[11px] leading-relaxed bg-[#18181B] border border-zinc-800 rounded-xl p-3.5 text-zinc-200 overflow-x-auto">
{`curl -i -X POST https://port4.dev/mcp/demo \\
  -H "Content-Type: application/json" \\
  -H "MCP-Protocol-Version: 2026-07-28" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping"}}'`}
                    </pre>
                  </div>

                  <div className="cf-card rounded-2xl p-4 sm:p-5 flex flex-col gap-3 min-w-0">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-semibold text-zinc-900">Scoped API Keys</span>
                      <button
                        type="button"
                        disabled={creatingKey}
                        onClick={() => void handleCreateApiKey()}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[#F6821F]/40 bg-[#F6821F]/10 px-3 min-h-[40px] sm:min-h-[32px] text-xs font-medium text-[#C25906] hover:bg-[#F6821F]/20 cursor-pointer disabled:opacity-60"
                      >
                        <KeyRound className="w-3.5 h-3.5" />
                        {creatingKey ? "Generating..." : "Generate"}
                      </button>
                    </div>

                    <div className="rounded-xl bg-zinc-50 border border-zinc-200 p-3 flex flex-col gap-2.5">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        <input
                          aria-label="API key name"
                          value={keyName}
                          onChange={(e) => setKeyName(e.target.value)}
                          placeholder="CLI Deploy Key"
                          maxLength={64}
                          className="font-mono text-xs bg-white border border-zinc-300 rounded-lg px-2.5 min-h-[36px] text-zinc-900 focus:outline-none focus:border-[#F6821F]"
                        />
                        <select
                          aria-label="API key expiration"
                          value={expiresInDays}
                          onChange={(e) => setExpiresInDays(e.target.value)}
                          className="font-mono text-xs bg-white border border-zinc-300 rounded-lg px-2.5 min-h-[36px] text-zinc-800 focus:outline-none focus:border-[#F6821F]"
                        >
                          <option value="">No expiration</option>
                          <option value="7">Expires in 7 days</option>
                          <option value="30">Expires in 30 days</option>
                          <option value="90">Expires in 90 days</option>
                          <option value="365">Expires in 365 days</option>
                        </select>
                      </div>
                      <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-zinc-700">
                        <span className="text-zinc-500">Scopes:</span>
                        {(["tenant:read", "tenant:write", "ledger:read"] as const).map((scope) => (
                          <label key={scope} className="inline-flex items-center gap-1.5 cursor-pointer">
                            <input
                              type="checkbox"
                              checked={keyScopes.includes(scope)}
                              onChange={() => toggleKeyScope(scope)}
                              className="accent-[#F6821F]"
                            />
                            <span>{scope}</span>
                          </label>
                        ))}
                      </div>
                    </div>

                    {keyError && (
                      <div
                        role="alert"
                        className="font-mono text-xs text-rose-700 bg-rose-50 border border-rose-200 rounded-xl px-3 py-2"
                      >
                        {keyError}
                      </div>
                    )}

                    {newApiKey && (
                      <div className="font-mono text-xs bg-orange-50/60 border border-[#F6821F]/40 rounded-xl p-3 text-zinc-900 flex flex-col gap-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[10px] font-semibold text-[#C25906]">
                            New API Key (copy now — shown once):
                          </span>
                          <div className="flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={copyNewApiKey}
                              className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-[#F6821F]/35 bg-white text-[10px] text-[#C25906] hover:bg-orange-50 cursor-pointer"
                            >
                              {keyCopied ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                              {keyCopied ? "Copied" : "Copy"}
                            </button>
                            <button
                              type="button"
                              aria-label="Dismiss API key"
                              onClick={() => setNewApiKey(null)}
                              className="p-0.5 text-zinc-500 hover:text-zinc-900 cursor-pointer"
                            >
                              <X className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        </div>
                        <div className="break-all">{newApiKey}</div>
                      </div>
                    )}

                    <div className="flex flex-col gap-2">
                      {apiKeys.length === 0 ? (
                        <div className="font-mono text-xs bg-zinc-50 border border-zinc-200 rounded-xl p-3.5 text-zinc-500">
                          No active API keys. Click Generate to create a scoped key.
                        </div>
                      ) : (
                        apiKeys.map((k) => {
                          const isExpired = Boolean(
                            k.expires_at && Number.isFinite(Date.parse(k.expires_at)) && Date.parse(k.expires_at) <= Date.now()
                          );
                          return (
                            <div
                              key={k.id}
                              className="flex items-center justify-between gap-2 font-mono text-xs bg-zinc-50 border border-zinc-200 rounded-xl px-3 py-2"
                            >
                              <div className="min-w-0">
                                <div className="flex flex-wrap items-center gap-1.5 text-zinc-900 font-medium">
                                  <span className="truncate">{k.name}</span>
                                  <span className="text-zinc-400">·</span>
                                  <span className="text-zinc-500">{k.key_prefix}•••</span>
                                  {isExpired && (
                                    <span className="px-1.5 py-0.5 rounded bg-rose-50 border border-rose-200 text-rose-700 text-[10px]">
                                      Expired
                                    </span>
                                  )}
                                </div>
                                <div className="text-[10px] text-zinc-500">
                                  Scopes: {k.scopes ?? "tenant:read,tenant:write"}
                                </div>
                                <div className="text-[10px] text-zinc-500">
                                  {k.expires_at ? `Expires: ${k.expires_at.slice(0, 10)}` : "No expiration"} ·{" "}
                                  {k.last_used_at ? `Last used: ${k.last_used_at.slice(0, 10)}` : "Never used"}
                                </div>
                              </div>
                              <button
                                type="button"
                                disabled={revokingKeyId === k.id}
                                onClick={() => void handleRevokeApiKey(k.id)}
                                className="px-2.5 py-1 rounded border border-rose-200 bg-rose-50 text-rose-700 text-[11px] hover:bg-rose-100 cursor-pointer shrink-0 disabled:opacity-60"
                              >
                                {revokingKeyId === k.id ? "Revoking..." : "Revoke"}
                              </button>
                            </div>
                          );
                        })
                      )}
                    </div>
                  </div>
                </div>
              )}
            </Suspense>
          </div>
        )}

        {/* Lazy-loaded Super-Admin RBAC Control Center */}
        {view === "admin" && (
          <Suspense fallback={<ViewSkeleton />}>
            <AdminDashboard
              authLoaded={auth.loaded}
              authenticated={auth.authenticated}
              githubConfigured={auth.githubConfigured}
              user={auth.user}
              onGoDashboard={() => navigate("dashboard")}
            />
          </Suspense>
        )}

        {/* Clean Legal Pages */}
        {view === "terms" && (
          <div className="max-w-3xl mx-auto cf-card rounded-2xl p-6 sm:p-8 flex flex-col gap-4">
            <h1 className="text-2xl font-bold text-zinc-900">Terms of Service</h1>
            <p className="text-sm text-zinc-600 leading-relaxed">
              Port4 (<code className="font-mono text-xs">port4.dev</code>) provides a non-custodial
              Model Context Protocol (MCP) and x402 / Tempo MPP payment gateway at the Cloudflare
              Edge. Port4 never custodies developer or agent funds; payments settle directly to
              configured tenant wallets or the Port4 platform treasury during deterministic fee
              cycles (3% Free tier / 1% Pro tier).
            </p>
            <p className="text-sm text-zinc-600 leading-relaxed">
              Developers are responsible for the availability, legality, and accuracy of their
              upstream APIs. Port4 reserves the right to suspend abusive or fraudulent endpoints.
              Questions: <a href="mailto:joronimo@port4.dev" className="text-[#C25906] underline">joronimo@port4.dev</a>.
            </p>
          </div>
        )}

        {view === "privacy" && (
          <div className="max-w-3xl mx-auto cf-card rounded-2xl p-6 sm:p-8 flex flex-col gap-4">
            <h1 className="text-2xl font-bold text-zinc-900">Privacy Policy</h1>
            <p className="text-sm text-zinc-600 leading-relaxed">
              Port4 stores only your GitHub account identifier, login handle, optional email,
              endpoint configuration, encrypted upstream credentials (AES-256-GCM), and settled
              transaction metadata required for financial ledger auditing and rate limiting.
            </p>
            <p className="text-sm text-zinc-600 leading-relaxed">
              API request/response payloads pass transiently through Cloudflare Workers and Dynamic
              Worker sandboxes and are not stored in our database. For data export or deletion
              requests, contact <a href="mailto:joronimo@port4.dev" className="text-[#C25906] underline">joronimo@port4.dev</a>.
            </p>
          </div>
        )}

        {/* Clean 404 Page: "Lost on Port5" */}
        {view === "notfound" && (
          <div className="max-w-lg mx-auto cf-card rounded-2xl p-6 sm:p-10 flex flex-col items-center text-center gap-4 my-6">
            <div className="p-3 rounded-xl bg-[#F6821F]/10 border border-[#F6821F]/25">
              <Compass className="w-6 h-6 text-[#F6821F]" />
            </div>
            <span className="font-mono text-xs font-semibold text-[#C25906] bg-[#F6821F]/10 border border-[#F6821F]/25 px-2.5 py-0.5 rounded-full">
              404
            </span>
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-zinc-900">
              Lost on Port5
            </h1>
            <p className="text-sm text-zinc-600 break-all">
              This page doesn&apos;t exist.{" "}
              <code className="font-mono text-xs bg-zinc-100 border border-zinc-200 px-1.5 py-0.5 rounded text-zinc-700">
                {currentPath}
              </code>
            </p>
            <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3 pt-2 w-full sm:w-auto">
              <a
                href="/"
                onClick={(e) => {
                  e.preventDefault();
                  navigate("home");
                }}
                className="cf-btn-primary inline-flex items-center justify-center gap-2 rounded-xl px-5 min-h-[44px] text-xs"
              >
                <ArrowLeft className="w-3.5 h-3.5" />
                Back to Port4
              </a>
              <a
                href="/docs"
                onClick={(e) => {
                  e.preventDefault();
                  navigate("docs");
                }}
                className="inline-flex items-center justify-center gap-2 rounded-xl border border-zinc-300 bg-white px-5 min-h-[44px] text-xs font-medium text-zinc-800 hover:border-[#F6821F]"
              >
                Read Docs
              </a>
            </div>
          </div>
        )}
      </main>

      <footer className="border-t border-zinc-200 py-6 bg-white/60">
        <div className="max-w-5xl mx-auto px-4 sm:px-5 flex flex-col sm:flex-row items-center justify-between gap-3 font-mono text-[11px] text-zinc-500">
          <span>Port4 · port4.dev · joronimo@port4.dev</span>
          <div className="flex items-center gap-4">
            <a
              href="/docs"
              onClick={(e) => {
                e.preventDefault();
                navigate("docs");
              }}
              className="hover:text-[#F6821F] py-1"
            >
              Docs
            </a>
            <a href="/llms.txt" className="hover:text-[#F6821F] py-1">
              llms.txt
            </a>
            <a
              href="/terms"
              onClick={(e) => {
                e.preventDefault();
                navigate("terms");
              }}
              className="hover:text-[#F6821F] py-1"
            >
              Terms
            </a>
            <a
              href="/privacy"
              onClick={(e) => {
                e.preventDefault();
                navigate("privacy");
              }}
              className="hover:text-[#F6821F] py-1"
            >
              Privacy
            </a>
            <a
              href="https://github.com/Port4-dev/port4-mcp"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-[#F6821F] py-1"
            >
              <Star className="w-3 h-3" />
              Star on GitHub
            </a>
            <a
              href="https://x.com/Port4dotDev"
              target="_blank"
              rel="noreferrer"
              className="hover:text-[#F6821F] py-1"
            >
              X
            </a>
          </div>
        </div>
      </footer>
    </div>
  );
}

function NavLink({
  active,
  href,
  onNavigate,
  label,
  icon
}: {
  active: boolean;
  href: string;
  onNavigate: () => void;
  label: string;
  icon?: React.ReactNode;
}) {
  return (
    <a
      href={href}
      aria-current={active ? "page" : undefined}
      onClick={(e) => {
        e.preventDefault();
        onNavigate();
      }}
      className={`inline-flex items-center gap-1.5 px-3 min-h-[36px] rounded-lg text-xs font-medium transition ${
        active
          ? "text-[#C25906] bg-[#F6821F]/10"
          : "text-zinc-600 hover:text-zinc-900 hover:bg-zinc-100"
      }`}
    >
      {icon}
      {label}
    </a>
  );
}

function MobileNavLink({
  active,
  href,
  onNavigate,
  label
}: {
  active: boolean;
  href: string;
  onNavigate: () => void;
  label: string;
}) {
  return (
    <a
      href={href}
      aria-current={active ? "page" : undefined}
      onClick={(e) => {
        e.preventDefault();
        onNavigate();
      }}
      className={`flex items-center px-3 min-h-[44px] rounded-xl text-sm font-medium transition ${
        active
          ? "text-[#C25906] bg-[#F6821F]/10"
          : "text-zinc-700 hover:bg-zinc-100"
      }`}
    >
      {label}
    </a>
  );
}

function StepCard({ step, title, body }: { step: string; title: string; body: string }) {
  return (
    <div className="cf-card rounded-2xl p-5 flex flex-col gap-2">
      <span className="font-mono text-xs font-semibold text-[#F6821F]">{step}</span>
      <h3 className="text-sm font-semibold text-zinc-900">{title}</h3>
      <p className="text-xs leading-relaxed text-zinc-600">{body}</p>
    </div>
  );
}

function TabButton({
  active,
  onClick,
  icon,
  label
}: {
  active: boolean;
  onClick: () => void;
  icon: React.ReactNode;
  label: string;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={`inline-flex items-center gap-2 px-3.5 min-h-[42px] sm:min-h-[36px] rounded-lg text-xs font-medium whitespace-nowrap transition cursor-pointer ${
        active
          ? "bg-[#F6821F]/10 text-[#C25906] border border-[#F6821F]/35"
          : "text-zinc-600 hover:text-zinc-900 border border-transparent"
      }`}
    >
      {icon}
      {label}
    </button>
  );
}
