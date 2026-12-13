import { NavLink, Outlet } from "react-router-dom";
import { useAuth } from "../auth";

const NAV = [
  { to: "/", label: "Chat", admin: false },
  { to: "/dashboard", label: "Dashboard", admin: true },
  { to: "/events", label: "Security events", admin: true },
  { to: "/benchmark", label: "Benchmark", admin: true },
];

export default function Layout() {
  const { user, signOut } = useAuth();
  const items = NAV.filter((n) => !n.admin || user?.role === "admin");
  return (
    <div className="min-h-screen md:flex">
      <aside className="border-b border-slate-200 bg-white md:min-h-screen md:w-60 md:border-b-0 md:border-r">
        <div className="px-4 py-4">
          <div className="text-base font-bold text-indigo-700">Secure Chatbot Gateway</div>
          <div className="text-xs text-slate-500">Prompt-injection firewall</div>
        </div>
        <nav className="flex gap-1 px-2 pb-2 md:flex-col" aria-label="Main">
          {items.map((n) => (
            <NavLink
              key={n.to}
              to={n.to}
              end={n.to === "/"}
              className={({ isActive }) =>
                `rounded-lg px-3 py-2 text-sm font-medium ${isActive ? "bg-indigo-50 text-indigo-700" : "text-slate-600 hover:bg-slate-100"}`
              }
            >
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="border-t border-slate-200 px-4 py-3 text-sm md:absolute md:bottom-0 md:w-60">
          <div className="font-medium">{user?.username}</div>
          <div className="mb-2 text-xs text-slate-500">role: {user?.role}</div>
          <button className="btn btn-secondary w-full" onClick={signOut}>Sign out</button>
        </div>
      </aside>
      <main className="flex-1 p-4 md:p-6">
        <Outlet />
      </main>
    </div>
  );
}
