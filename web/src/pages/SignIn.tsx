import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { api, setCsrf, type Session } from "../api";
import { Logo } from "../components/Layout";
import { Alert, Button, Field, Input } from "../components/ui";

export default function SignIn({ serverError }: { serverError?: string }) {
  const qc = useQueryClient();
  const [token, setToken] = useState("");
  const login = useMutation({
    mutationFn: () => api.post<Session>("/api/login", { token }),
    onSuccess: (s) => {
      setCsrf(s.csrfToken);
      setToken("");
      qc.setQueryData(["session"], s);
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (token.trim()) login.mutate();
  };

  return (
    <div className="flex min-h-full flex-col bg-chrome">
      <div className="h-[3px] bg-nomad-500" />
      <div className="flex flex-1 items-center justify-center p-6">
        <div className="w-full max-w-[420px]">
          <div className="mb-6 flex flex-col items-center text-white">
            <Logo size={52} />
            <h1 className="mt-3 text-[22px] font-semibold tracking-tight">Nomad Andy</h1>
            <p className="text-white/60">Job-level access control for Nomad</p>
          </div>
          <form onSubmit={submit} className="rounded-lg bg-white p-6 shadow-2xl">
            <h2 className="text-[18px] font-semibold">Sign in with a Nomad token</h2>
            <p className="mb-4 mt-1 text-ink-3">
              Paste an ACL token (the secret ID). Access is limited to tokens that hold the admin policy.
            </p>
            <div className="space-y-4">
              <Field label="Nomad ACL token">
                <div className="relative">
                  <KeyRound size={16} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-ink-3" />
                  <Input
                    type="password"
                    autoFocus
                    autoComplete="off"
                    spellCheck={false}
                    className="pl-8 mono"
                    placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                    value={token}
                    onChange={(e) => setToken(e.target.value)}
                  />
                </div>
              </Field>
              {login.isError && <Alert tone="danger" title="Could not sign in">{(login.error as Error).message}</Alert>}
              {serverError && !login.isError && <Alert tone="warning" title="Server problem">{serverError}</Alert>}
              <Button type="submit" variant="primary" className="w-full" disabled={!token.trim() || login.isPending}>
                {login.isPending ? "Signing in…" : "Sign in"}
              </Button>
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
