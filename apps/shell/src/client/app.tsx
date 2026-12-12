import { createContext, lazy, Suspense, useContext, useEffect, useMemo, useRef, useState } from "react";
import { readSavedLocale, resolveLocale } from "../../../../design/i18n.ts";
import type { ModuleStatus } from "../server/installed.ts";
import { observeSession, onSessionExpired } from "./api.ts";
import type { Area } from "./areas/types.ts";
import { type Locale, messages } from "./i18n.ts";
import { Login } from "./login.tsx";
import { ModulesProvider } from "./modules.tsx";
import { matchRoute } from "./router.ts";
import { type CurrentSession, SessionContext, useSession } from "./session.tsx";
import { overflows } from "./tabs-fade.ts";

/**
 * Where an area puts the controls of the second band. The shell owns the node and the layout; the area fills it with
 * what belongs to it, so a filter bar is the area's business and the shell does not grow a place for each one.
 */
const ControlsSlot = createContext<HTMLDivElement | null>(null);

export function useAreaControls(): HTMLDivElement | null {
  return useContext(ControlsSlot);
}

export function AppView({
  areas,
  modules,
  path,
  locale,
  onLogout,
}: {
  areas: readonly Area[];
  modules: readonly ModuleStatus[];
  path: string;
  locale: Locale;
  onLogout(): void;
}) {
  const strings = messages[locale];
  const session = useSession();
  // The area's controls live in a node of their own, which the shell places in the second band.
  const [controls, setControls] = useState<HTMLDivElement | null>(null);
  const attachControls = (node: HTMLDivElement | null) => setControls(node);
  const [mounted, setMounted] = useState(false);
  // biome-ignore lint/correctness/useExhaustiveDependencies: the node is mounted once; its content is the area's
  useEffect(() => setMounted(true), []);
  const text = (area: Area, key: string) => area.messages[locale][key] ?? key;
  const status = (area: Area) => modules.find((module) => module.id === area.backend);
  // Band one lists every installed module, answering or not: a module that is down is not simply missing.
  const installed = areas
    .filter((area) => status(area)?.installed === true)
    .sort((a, b) => a.order - b.order)
    .map((area) => ({
      area,
      healthy: status(area)?.healthy === true,
      title: text(area, area.title),
      description: text(area, area.description),
      version: status(area)?.version ?? null,
      entries: [...area.nav]
        .sort((a, b) => a.order - b.order)
        .map((entry) => ({
          path: entry.path,
          label: text(area, entry.label),
          hint: entry.hint ? text(area, entry.hint) : null,
        })),
    }));
  const answering = installed.filter((group) => group.healthy);
  const down = installed.filter((group) => !group.healthy);
  // The deepest entry the path is on or under: a card inside the board still belongs to the board.
  const current = answering
    .flatMap((group) => group.entries.map((entry) => ({ group, entry })))
    .filter(({ entry }) => path === entry.path || path.startsWith(`${entry.path}/`))
    .sort((a, b) => b.entry.path.length - a.entry.path.length)[0];
  const matched = areas
    .flatMap((candidate) =>
      candidate.routes.map((route) => ({ area: candidate, route, params: matchRoute(route.path, path) })),
    )
    .find((entry) => entry.params !== null);
  const ready = matched !== undefined && answering.some((group) => group.area === matched.area);
  // biome-ignore lint/correctness/useExhaustiveDependencies: the lazy chunk depends on the matched route and its readiness only
  const Screen = useMemo(() => (matched && ready ? lazy(matched.route.load) : null), [matched?.route, ready]);
  const home = path === "/";
  // The fade on the tabs is only there when the tabs go past the border.
  const tabs = useRef<HTMLElement | null>(null);
  const [faded, setFaded] = useState(false);
  // biome-ignore lint/correctness/useExhaustiveDependencies: the row is measured again when the module or the width changes
  useEffect(() => {
    const node = tabs.current;
    if (node === null) return;
    const measure = () => setFaded(overflows(node.scrollWidth, node.clientWidth));
    measure();
    const observer = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    observer?.observe(node);
    return () => observer?.disconnect();
  }, [current?.group.area.id, current?.entry.path]);
  return (
    <div className="shell">
      <header className="modulebar">
        <a className="brand" href="/">
          <span className="brand-mark" aria-hidden="true" />
          <span className="brand-title">{strings.title}</span>
        </a>
        {/*
          Narrow screens get a selector instead of the links: the same modules, reachable with one tap, and no second line
          of them. It is always in the document and CSS decides which of the two is shown.
        */}
        <label className="module-select">
          <span className="visually-hidden">{strings.modules}</span>
          <select
            value={current?.group.area.id ?? installed[0]?.area.id ?? ""}
            onChange={(event) => {
              const chosen = installed.find((group) => group.area.id === event.target.value);
              const target = chosen?.entries[0]?.path;
              if (target !== undefined) window.location.assign(target);
            }}
          >
            {installed.map((group) => (
              <option value={group.area.id} key={group.area.id} disabled={!group.healthy}>
                {group.title}
                {group.healthy ? "" : ` — ${strings.unhealthy}`}
              </option>
            ))}
          </select>
        </label>
        <nav className="modules" aria-label={strings.modules}>
          {installed.map((group) => {
            const here = current?.group === group;
            const name = group.title;
            // A module that answers needs no badge: the top says something only when something is wrong, and says it in
            // words. A module that does not answer has no screen to open, so it is named, not linked.
            if (!group.healthy)
              return (
                <span className="module-link down" title={`${name}: ${strings.unhealthy}`} key={group.area.id}>
                  <span className="dot down" aria-hidden="true" />
                  <span className="module-link-label">{name}</span>
                  <span className="module-link-state">{strings.unhealthy}</span>
                </span>
              );
            return (
              <a
                className={here ? "module-link current" : "module-link"}
                href={group.entries[0]?.path ?? "/"}
                title={name}
                aria-current={here ? "page" : undefined}
                key={group.area.id}
              >
                <span className="module-link-label">{name}</span>
              </a>
            );
          })}
        </nav>
        <span className="modulebar-spacer" />
        {session && <span className="modulebar-user">{session.username}</span>}
        <button type="button" className="modulebar-signout" onClick={onLogout}>
          {strings.signOut}
        </button>
      </header>
      {/* The second band exists when there is a choice to make: one destination needs no tabs, and Home has none. */}
      {current !== undefined && current.group.entries.length > 1 ? (
        <div className="sectionbar">
          {current ? (
            <nav className={faded ? "tabs faded" : "tabs"} aria-label={current.group.title} ref={tabs}>
              {current.group.entries.map((entry) => (
                <a
                  className={current.entry === entry ? "tab current" : "tab"}
                  href={entry.path}
                  title={entry.hint ?? undefined}
                  aria-current={current.entry === entry ? "page" : undefined}
                  key={entry.path}
                >
                  {entry.label}
                </a>
              ))}
            </nav>
          ) : (
            <span className="sectionbar-label" />
          )}
          <div className="sectionbar-controls" ref={attachControls} hidden={!mounted} />
        </div>
      ) : null}
      <main>
        <ControlsSlot.Provider value={controls}>
          {home ? (
            <Home answering={answering} down={down.map((group) => group.area)} strings={strings} text={text} />
          ) : !matched ? (
            <section className="page">
              <div className="panel">
                <div className="panel-body">
                  <h1>{strings.notFound}</h1>
                  <p>{strings.notFoundDetail}</p>
                  <a className="module-open" href="/">
                    {strings.home}
                  </a>
                </div>
              </div>
            </section>
          ) : Screen ? (
            <Suspense fallback={<div>{strings.loading}</div>}>
              <ModulesProvider modules={modules}>
                <Screen params={matched?.params ?? {}} />
              </ModulesProvider>
            </Suspense>
          ) : (
            <section className="panel">
              <div className="panel-body">
                <h1>{strings.unavailable}</h1>
                <p>{strings.unavailableDetail}</p>
              </div>
            </section>
          )}
        </ControlsSlot.Provider>
      </main>
    </div>
  );
}

/** The modules as cards: what each one is for, whether it answers, its version, and one way in. */
function Home({
  answering,
  down,
  strings,
  text,
}: {
  answering: readonly {
    area: Area;
    healthy: boolean;
    title: string;
    description: string;
    version: string | null;
    entries: { path: string; label: string; hint: string | null }[];
  }[];
  down: readonly Area[];
  strings: (typeof messages)[Locale];
  text: (area: Area, key: string) => string;
}) {
  if (answering.length === 0 && down.length === 0)
    return (
      <section className="home">
        <div className="panel">
          <div className="panel-body">{strings.noModules}</div>
        </div>
      </section>
    );
  return (
    <section className="home">
      <p className="home-intro">{strings.intro}</p>
      <div className="module-grid">
        {answering.map((group) => (
          <article className="module-card" key={group.area.id}>
            <header>
              <h2>{group.title}</h2>
              {group.version && (
                <span className="module-version">
                  {strings.version} {group.version}
                </span>
              )}
            </header>
            <p>{group.description}</p>
            <p className="module-health">{strings.healthy}</p>
            <a className="module-open" href={group.entries[0]?.path ?? "/"}>
              {strings.open}
            </a>
          </article>
        ))}
        {down.map((area) => (
          <article className="module-card module-down" key={area.id}>
            <header>
              <h2>{text(area, area.title)}</h2>
            </header>
            <p className="module-health module-health-down">{strings.moduleDown}</p>
          </article>
        ))}
      </div>
    </section>
  );
}

export function App({ areas }: { areas: readonly Area[] }) {
  const [modules, setModules] = useState<ModuleStatus[]>([]);
  const [error, setError] = useState(false);
  const [session, setSession] = useState<CurrentSession | null | undefined>(undefined);
  const [path, setPath] = useState(window.location.pathname);
  const locale: Locale = resolveLocale(readSavedLocale(), navigator.languages);
  const navigate = (target: string) => {
    window.history.replaceState(null, "", target);
    setPath(target);
  };
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs once on mount; the session is read again only on a page load
  useEffect(() => {
    const controller = new AbortController();
    const expire = () => {
      setSession(null);
      setModules([]);
      setError(false);
      navigate("/login");
    };
    const unsubscribe = onSessionExpired(expire);
    fetch("/auth/me", { credentials: "same-origin", signal: controller.signal })
      .then(async (response) => {
        if (response.status === 401) {
          expire();
          return;
        }
        if (!response.ok) throw new Error("session unavailable");
        if (!controller.signal.aborted) setSession((await response.json()) as CurrentSession);
      })
      .catch(() => {
        if (!controller.signal.aborted) setError(true);
      });
    const change = () => setPath(window.location.pathname);
    window.addEventListener("popstate", change);
    return () => {
      controller.abort();
      unsubscribe();
      window.removeEventListener("popstate", change);
    };
  }, []);
  useEffect(() => {
    if (!session) return;
    const controller = new AbortController();
    fetch("/api/modules", { credentials: "same-origin", signal: controller.signal })
      .then(observeSession)
      .then((response) => {
        if (response.status === 401) return null;
        if (!response.ok) throw new Error("module list unavailable");
        return response.json() as Promise<{ modules: ModuleStatus[] }>;
      })
      .then((value) => {
        if (value) setModules(value.modules);
      })
      .catch(() => {
        if (!controller.signal.aborted) setError(true);
      });
    return () => controller.abort();
  }, [session]);
  const logout = async () => {
    try {
      const response = await fetch("/auth/logout", {
        method: "POST",
        credentials: "same-origin",
        headers: { "x-patrol-request": "1" },
      });
      if (!response.ok) throw new Error("sign out failed");
      setSession(null);
      setModules([]);
      navigate("/login");
    } catch {
      setError(true);
    }
  };
  if (error) return <div role="alert">{messages[locale].loadError}</div>;
  if (session === undefined) return <div>{messages[locale].loading}</div>;
  if (!session)
    return (
      <Login
        locale={locale}
        onLogin={(user) => {
          setSession(user);
          navigate("/");
        }}
      />
    );
  return (
    <SessionContext.Provider value={session}>
      <AppView areas={areas} modules={modules} path={path} locale={locale} onLogout={() => void logout()} />
    </SessionContext.Provider>
  );
}
