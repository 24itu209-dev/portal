import { useCallback, useEffect, useState } from 'react';
import { InternshipPortalView, type PortalSubTab } from './components/InternshipPortalView.tsx';
import { LoginGatewayView } from './components/LoginGatewayView.tsx';
import type { AuthSystemStatus, AuthUser, CourseCategory, PortalInfraConfig } from './types/portal.ts';
import { DEFAULT_INFRA_CONFIG } from './utils/iacGenerators.ts';

export default function App() {
  const [subTab, setSubTab] = useState<PortalSubTab>('courses');
  const [selectedCategory, setSelectedCategory] = useState<'All' | CourseCategory>('All');
  const [config, setConfig] = useState<PortalInfraConfig>(DEFAULT_INFRA_CONFIG);
  const [loadingConfig, setLoadingConfig] = useState(true);

  // In-memory Bearer session state (never stored in localStorage or sessionStorage)
  const [authToken, setAuthToken] = useState<string | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authStatus, setAuthStatus] = useState<AuthSystemStatus | null>(null);
  const [guestPreview, setGuestPreview] = useState(false);

  const fetchAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      if (res.ok) {
        setAuthStatus((await res.json()) as AuthSystemStatus);
      }
    } catch {
      // Ignore offline status error
    }
  }, []);

  useEffect(() => {
    const loadInitial = async () => {
      try {
        const [cfgRes, authRes] = await Promise.all([
          fetch('/api/config'),
          fetch('/api/auth/status'),
        ]);
        if (cfgRes.ok) {
          const data = (await cfgRes.json()) as PortalInfraConfig;
          setConfig(data);
        }
        if (authRes.ok) {
          setAuthStatus((await authRes.json()) as AuthSystemStatus);
        }
      } catch {
        // Retain default configuration if offline
      } finally {
        setLoadingConfig(false);
      }
    };
    void loadInitial();
  }, []);

  const handleAuthenticated = (token: string, user: AuthUser) => {
    setAuthToken(token);
    setAuthUser(user);
    setGuestPreview(false);
    void fetchAuthStatus();
  };

  const handleSignOut = async () => {
    if (authToken) {
      try {
        await fetch('/api/auth/signout', {
          method: 'POST',
          headers: { Authorization: `Bearer ${authToken}` },
        });
      } catch {
        // Ignore network errors on signout
      }
    }
    setAuthToken(null);
    setAuthUser(null);
    setGuestPreview(false);
    setSubTab('courses');
  };

  if (!loadingConfig && !authUser && !guestPreview) {
    return (
      <LoginGatewayView
        config={config}
        authStatus={authStatus}
        onAuthenticated={handleAuthenticated}
        onRefreshStatus={() => void fetchAuthStatus()}
        onContinueAsGuest={(opts) => {
          setGuestPreview(true);
          setSubTab(opts?.subTab ?? 'courses');
          if (opts?.category) {
            setSelectedCategory(opts.category);
          }
        }}
      />
    );
  }

  const navItems: Array<{ id: PortalSubTab; label: string }> = [
    { id: 'courses', label: 'Courses' },
    { id: 'jobs', label: 'Career Jobs' },
    { id: 'advisor', label: 'AI Advisor' },
    { id: 'enrollments', label: 'My Learning' },
    ...(authUser?.role === 'admin' ? [{ id: 'admin' as const, label: 'Admin' }] : []),
  ];

  return (
    <div className="min-h-screen flex flex-col text-slate-100">
      <div className="h-1 w-full bg-gradient-to-r from-sky-400 via-indigo-500 to-emerald-400" />

      {/* Strict 3-Zone Top Bar Contract */}
      <header className="bg-slate-950/80 backdrop-blur-md border-b border-slate-800/80 sticky top-0 z-30">
        <div className="max-w-[1360px] mx-auto px-4 sm:px-8 h-14 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line Wordmark */}
          <a
            href="#courses"
            onClick={(e) => {
              e.preventDefault();
              setSubTab('courses');
            }}
            className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap shrink-0"
          >
            CloudIntern Studio
          </a>

          {/* Zone 2: Clean Single-line Internship Portal Nav Links */}
          <nav
            aria-label="Portal Navigation"
            className="hidden md:flex items-center gap-7 text-sm font-medium"
          >
            {navItems.map((item) => {
              const active = subTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSubTab(item.id)}
                  className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                    active
                      ? 'text-sky-300 border-sky-400 font-semibold'
                      : 'text-slate-400 border-transparent hover:text-white hover:border-slate-600'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 Primary Action */}
          <div className="shrink-0">
            {authUser ? (
              <button
                type="button"
                onClick={() => void handleSignOut()}
                className="px-4 py-2 text-xs font-medium text-slate-200 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sign Out
              </button>
            ) : (
              <button
                type="button"
                onClick={() => setGuestPreview(false)}
                className="px-4 py-2 text-xs font-semibold text-white bg-indigo-600 hover:bg-indigo-500 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                Sign In
              </button>
            )}
          </div>
        </div>

        {/* Mobile Compact Nav Row */}
        <nav
          aria-label="Mobile Navigation"
          className="md:hidden flex items-center gap-4 px-4 py-2 border-t border-slate-800 overflow-x-auto text-xs font-medium"
        >
          {navItems.map((item) => {
            const active = subTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSubTab(item.id)}
                className={`py-1 whitespace-nowrap shrink-0 cursor-pointer ${
                  active ? 'text-sky-300 font-semibold underline underline-offset-4 decoration-sky-400' : 'text-slate-400'
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>
      </header>

      {/* Main Content Container */}
      <main className="flex-1 w-full max-w-[1360px] mx-auto px-4 sm:px-8 py-8">
        {loadingConfig ? (
          <div className="py-16 text-center text-sm text-slate-400">
            Loading Internship Portal...
          </div>
        ) : (
          <InternshipPortalView
            config={config}
            authStatus={authStatus}
            authUser={authUser}
            authToken={authToken}
            onAuthenticated={handleAuthenticated}
            onSignOut={() => void handleSignOut()}
            onRefreshStatus={() => void fetchAuthStatus()}
            controlledSubTab={subTab}
            onControlledSubTabChange={setSubTab}
            controlledCategory={selectedCategory}
            onControlledCategoryChange={setSelectedCategory}
          />
        )}
      </main>

      <footer className="border-t border-slate-800/80 bg-slate-950/75 backdrop-blur-sm">
        <div className="max-w-[1360px] mx-auto px-4 sm:px-8 py-4 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-400">
          <span>
            {config.portalName} · Career & Internship Portal
          </span>
          <span>
            {authUser ? `Signed in as ${authUser.name} (${authUser.email})` : 'Preview Mode · Sign in to enroll and earn certificates'}
          </span>
        </div>
      </footer>
    </div>
  );
}
