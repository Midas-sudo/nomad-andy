import { NavLink, Outlet } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, FlaskConical, LogOut, ScrollText, ShieldCheck } from "lucide-react";
import { api, type Meta, type Session } from "../api";
import { cx } from "./ui";

export function Logo({ size = 28 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <path d="M16 3l11.5 6.5v13L16 29 4.5 22.5v-13z" fill="none" stroke="#00ca8e" strokeWidth="2.4" strokeLinejoin="round" />
      <path d="M12 21.5v-11l8 11v-11" fill="none" stroke="#00ca8e" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

const nav = [
  { to: "/rules", label: "Rules", icon: ShieldCheck },
  { to: "/tester", label: "Access tester", icon: FlaskConical },
  { to: "/audit", label: "Audit log", icon: ScrollText },
  { to: "/health", label: "Health", icon: Activity },
];

/** Picks black or white text so a pill stays readable on the given fill. */
function inkFor(hex: string) {
  const h = hex.replace("#", "");
  const full = h.length === 3 ? h.split("").map((c) => c + c).join("") : h;
  const r = parseInt(full.slice(0, 2), 16);
  const g = parseInt(full.slice(2, 4), 16);
  const b = parseInt(full.slice(4, 6), 16);
  return (r * 299 + g * 587 + b * 114) / 1000 >= 150 ? "#0c0c0e" : "#ffffff";
}

export function EnvPill({ label, color }: { label?: string; color?: string }) {
  if (!label) return null;
  const fill = color || "#f59e0b";
  return (
    <span
      className="shrink-0 whitespace-nowrap rounded-full px-2 py-0.5 text-[11px] font-semibold uppercase leading-4 tracking-wide"
      style={{ backgroundColor: fill, color: inkFor(fill) }}
      title={`Environment: ${label}`}
    >
      {label}
    </span>
  );
}

export function Layout({ session }: { session: Session }) {
  const qc = useQueryClient();
  const meta = useQuery({ queryKey: ["meta"], queryFn: () => api.get<Meta>("/api/meta"), staleTime: Infinity });
  const logout = useMutation({
    mutationFn: () => api.post("/api/logout"),
    onSettled: () => qc.resetQueries({ queryKey: ["session"] }),
  });
  const who = session.identity.name || session.identity.accessorId.slice(0, 8);

  return (
    <div className="flex min-h-full flex-col">
      <header className="border-b-[3px] border-nomad-500 bg-chrome text-white">
        <div className="mx-auto flex h-14 max-w-[1280px] items-center gap-3 px-4 sm:gap-5 sm:px-6">
          <div className="flex shrink-0 items-center gap-2.5">
            <Logo />
            <div className="whitespace-nowrap leading-tight">
              <div className="text-[15px] font-semibold tracking-tight">Nomad Andy</div>
              <div className="text-[11px] text-white/55">Job access control</div>
            </div>
            <EnvPill label={meta.data?.envLabel} color={meta.data?.envColor} />
          </div>
          <nav className="flex h-full min-w-0 items-stretch" aria-label="Primary">
            {nav.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                title={label}
                className={({ isActive }) =>
                  cx(
                    "flex shrink-0 items-center gap-2 whitespace-nowrap border-b-2 px-2.5 text-[14px] transition-colors lg:px-3",
                    isActive ? "border-nomad-500 text-white" : "border-transparent text-white/70 hover:text-white",
                  )
                }
              >
                <Icon size={16} />
                <span className="hidden md:inline">{label}</span>
              </NavLink>
            ))}
          </nav>
          <div className="ml-auto flex min-w-0 items-center gap-3">
            <div className="min-w-0 text-right leading-tight">
              <div className="truncate text-[13px] font-medium" title={who}>
                {who}
              </div>
              <div className="text-[11px] text-white/55">{session.identity.type}</div>
            </div>
            <button
              onClick={() => logout.mutate()}
              aria-label="Sign out"
              className="flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-[5px] border border-white/20 px-2.5 text-[13px] text-white/85 hover:bg-white/10"
            >
              <LogOut size={14} />
              <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </div>
      </header>
      <main className="mx-auto w-full max-w-[1280px] flex-1 px-6 py-7">
        <Outlet />
      </main>
      <footer className="border-t border-line py-4 text-center text-[12px] text-ink-3">Nomad Andy — job-level ACL proxy for Nomad</footer>
    </div>
  );
}
