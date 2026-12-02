import { Navigate, Route, Routes } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, setCsrf, type Session } from "./api";
import { Layout } from "./components/Layout";
import { Spinner } from "./components/ui";
import SignIn from "./pages/SignIn";
import Rules from "./pages/Rules";
import RuleEditor from "./pages/RuleEditor";
import Tester from "./pages/Tester";
import Audit from "./pages/Audit";
import Health from "./pages/Health";

export default function App() {
  const { data, error, isLoading } = useQuery<Session>({
    queryKey: ["session"],
    queryFn: async () => {
      const s = await api.get<Session>("/api/session");
      setCsrf(s.csrfToken);
      return s;
    },
    retry: false,
    staleTime: 60_000,
  });

  if (isLoading) {
    return (
      <div className="flex h-full items-center justify-center">
        <Spinner />
      </div>
    );
  }
  if (!data) {
    const unreachable = error && !(error instanceof ApiError && error.status === 401);
    return <SignIn serverError={unreachable ? (error as Error).message : undefined} />;
  }

  return (
    <Routes>
      <Route element={<Layout session={data} />}>
        <Route index element={<Navigate to="/rules" replace />} />
        <Route path="/rules" element={<Rules />} />
        <Route path="/rules/new" element={<RuleEditor />} />
        <Route path="/rules/:id" element={<RuleEditor />} />
        <Route path="/tester" element={<Tester />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/health" element={<Health />} />
        <Route path="*" element={<Navigate to="/rules" replace />} />
      </Route>
    </Routes>
  );
}
