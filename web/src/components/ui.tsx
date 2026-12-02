import { type ButtonHTMLAttributes, type InputHTMLAttributes, type ReactNode, useEffect, useRef, useState } from "react";
import { AlertCircle, Check, CheckCircle2, ChevronDown, Info, X } from "lucide-react";

export function cx(...c: (string | false | null | undefined)[]) {
  return c.filter(Boolean).join(" ");
}

// ---- buttons --------------------------------------------------------------

type Variant = "primary" | "secondary" | "critical" | "tertiary";
const variants: Record<Variant, string> = {
  primary: "bg-nomad-600 text-white border-nomad-700 hover:bg-nomad-700 active:bg-nomad-800",
  secondary: "bg-white text-ink border-line-strong hover:bg-page active:bg-line",
  critical: "bg-danger-600 text-white border-danger-700 hover:bg-danger-700",
  tertiary: "bg-transparent text-ink-2 border-transparent hover:bg-line/60",
};

export function Button({
  variant = "secondary",
  size = "md",
  className,
  ...p
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant; size?: "sm" | "md" }) {
  return (
    <button
      {...p}
      className={cx(
        "inline-flex items-center justify-center gap-1.5 rounded-[5px] border font-medium transition-colors",
        "disabled:cursor-not-allowed disabled:opacity-50",
        size === "md" ? "h-9 px-3.5 text-[14px]" : "h-7 px-2.5 text-[13px]",
        variants[variant],
        className,
      )}
    />
  );
}

// ---- badges ---------------------------------------------------------------

type Tone = "neutral" | "success" | "danger" | "warning" | "info";
const tones: Record<Tone, string> = {
  neutral: "bg-page text-ink-2 border-line",
  success: "bg-nomad-50 text-nomad-800 border-nomad-100",
  danger: "bg-danger-50 text-danger-700 border-danger-100",
  warning: "bg-warn-50 text-warn-700 border-[#f5dca0]",
  info: "bg-info-50 text-info-700 border-[#cfe0ff]",
};

export function Badge({ tone = "neutral", children, mono }: { tone?: Tone; children: ReactNode; mono?: boolean }) {
  return (
    <span
      className={cx(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-[4px] border px-1.5 py-px text-[12px] font-medium leading-5",
        mono && "mono",
        tones[tone],
      )}
    >
      {children}
    </span>
  );
}

// ---- layout ---------------------------------------------------------------

export function Card({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cx("rounded-md border border-line bg-surface shadow-[0_1px_1px_rgba(0,0,0,0.04)]", className)}>{children}</div>;
}

export function PageHeader({ title, subtitle, actions, crumbs }: { title: string; subtitle?: ReactNode; actions?: ReactNode; crumbs?: ReactNode }) {
  return (
    <div className="mb-5">
      {crumbs && <div className="mb-2 text-[13px] text-ink-3">{crumbs}</div>}
      <div className="flex items-start justify-between gap-4">
        <div>
          <h1 className="text-[24px] font-semibold leading-8 tracking-[-0.01em]">{title}</h1>
          {subtitle && <p className="mt-0.5 max-w-3xl text-ink-3">{subtitle}</p>}
        </div>
        {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      </div>
    </div>
  );
}

export function SectionTitle({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="mb-3">
      <h2 className="text-[16px] font-semibold">{children}</h2>
      {hint && <p className="text-[13px] text-ink-3">{hint}</p>}
    </div>
  );
}

// ---- form -----------------------------------------------------------------

export function Field({ label, hint, children, error }: { label: string; hint?: ReactNode; children: ReactNode; error?: string }) {
  return (
    <label className="block">
      <span className="mb-1 block text-[13px] font-semibold text-ink">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-[12px] text-ink-3">{hint}</span>}
      {error && <span className="mt-1 block text-[12px] text-danger-600">{error}</span>}
    </label>
  );
}

const widthOf = (c?: string) => (c && /(^|\s)w-/.test(c) ? "" : "w-full");

export const inputCls =
  "h-9 rounded-[5px] border border-line-strong bg-white px-2.5 text-[14px] text-ink placeholder:text-ink-3/70 hover:border-ink-3 focus:border-nomad-600 disabled:bg-page";

export function Input(p: InputHTMLAttributes<HTMLInputElement>) {
  return <input {...p} className={cx(inputCls, widthOf(p.className), p.className)} />;
}

export function Select({ children, className, ...p }: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select {...p} className={cx(inputCls, widthOf(className), "pr-7", className)}>
      {children}
    </select>
  );
}

export interface MultiOption {
  value: string;
  label: string;
  group?: string;
}

/** Dropdown with checkboxes. An empty selection means "everything". */
export function MultiSelect({
  options,
  value,
  onChange,
  allLabel,
  noun,
  label,
  className,
}: {
  options: MultiOption[];
  value: string[];
  onChange: (v: string[]) => void;
  allLabel: string;
  noun: string;
  label: string;
  className?: string;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      if (root.current && !root.current.contains(e.target as Node)) setOpen(false);
    };
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setOpen(false);
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", esc);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("keydown", esc);
    };
  }, [open]);

  const toggle = (v: string) => onChange(value.includes(v) ? value.filter((x) => x !== v) : [...value, v]);
  const text =
    value.length === 0 ? allLabel : value.length === 1 ? (options.find((o) => o.value === value[0])?.label ?? value[0]) : `${value.length} ${noun}`;

  let lastGroup: string | undefined;
  return (
    <div ref={root} className={cx("relative", className)}>
      <button
        type="button"
        aria-label={label}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className={cx(inputCls, "flex w-full items-center justify-between gap-2 text-left", value.length > 0 && "border-nomad-600")}
      >
        <span className={cx("truncate", value.length === 0 && "text-ink-2")}>{text}</span>
        <ChevronDown size={15} className="shrink-0 text-ink-3" />
      </button>
      {open && (
        <div role="listbox" aria-multiselectable="true" className="absolute left-0 z-30 mt-1 w-64 rounded-[6px] border border-line-strong bg-white py-1 shadow-lg">
          <div className="flex items-center justify-between px-3 py-1.5 text-[12px] text-ink-3">
            <span>{value.length === 0 ? "Showing all" : `${value.length} selected`}</span>
            <button type="button" className="font-medium text-nomad-700 hover:underline disabled:text-ink-3 disabled:no-underline" disabled={value.length === 0} onClick={() => onChange([])}>
              Clear
            </button>
          </div>
          <div className="max-h-72 overflow-y-auto">
            {options.map((o) => {
              const header = o.group && o.group !== lastGroup ? o.group : null;
              lastGroup = o.group;
              const on = value.includes(o.value);
              return (
                <div key={o.value}>
                  {header && <div className="px-3 pb-0.5 pt-2 text-[11px] font-semibold uppercase tracking-wide text-ink-3">{header}</div>}
                  <button
                    type="button"
                    role="option"
                    aria-selected={on}
                    onClick={() => toggle(o.value)}
                    className="flex w-full items-center gap-2.5 px-3 py-1.5 text-left text-[13.5px] hover:bg-page"
                  >
                    <span className={cx("flex h-4 w-4 shrink-0 items-center justify-center rounded-[3px] border", on ? "border-nomad-700 bg-nomad-600 text-white" : "border-line-strong bg-white")}>
                      {on && <Check size={12} strokeWidth={3} />}
                    </span>
                    {o.label}
                  </button>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={cx(
        "relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-50",
        checked ? "border-nomad-700 bg-nomad-600" : "border-line-strong bg-line",
      )}
    >
      <span className={cx("inline-block h-3.5 w-3.5 rounded-full bg-white shadow transition-transform", checked ? "translate-x-[18px]" : "translate-x-[3px]")} />
    </button>
  );
}

export function Segmented<T extends string>({
  value,
  onChange,
  options,
}: {
  value: T;
  onChange: (v: T) => void;
  options: { value: T; label: string }[];
}) {
  return (
    <div className="inline-flex rounded-[5px] border border-line-strong bg-white p-0.5" role="radiogroup">
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={value === o.value}
          onClick={() => onChange(o.value)}
          className={cx(
            "h-8 rounded-[4px] px-3 text-[13px] font-medium transition-colors",
            value === o.value ? "bg-chrome text-white" : "text-ink-2 hover:bg-page",
          )}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

// ---- feedback ---------------------------------------------------------------

export function Alert({ tone = "info", title, children }: { tone?: "info" | "success" | "danger" | "warning"; title?: string; children?: ReactNode }) {
  const map = {
    info: { cls: "border-[#cfe0ff] bg-info-50", icon: <Info size={18} className="text-info-700" /> },
    success: { cls: "border-nomad-100 bg-nomad-50", icon: <CheckCircle2 size={18} className="text-nomad-700" /> },
    danger: { cls: "border-danger-100 bg-danger-50", icon: <AlertCircle size={18} className="text-danger-600" /> },
    warning: { cls: "border-[#f5dca0] bg-warn-50", icon: <AlertCircle size={18} className="text-warn-700" /> },
  }[tone];
  return (
    <div className={cx("flex gap-2.5 rounded-md border p-3", map.cls)} role={tone === "danger" ? "alert" : undefined}>
      <span className="mt-0.5 shrink-0">{map.icon}</span>
      <div className="min-w-0">
        {title && <div className="font-semibold">{title}</div>}
        {children && <div className="text-ink-2">{children}</div>}
      </div>
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-8 text-ink-3" role="status">
      <span className="h-4 w-4 animate-spin rounded-full border-2 border-line-strong border-t-nomad-600" />
      {label}…
    </div>
  );
}

export function EmptyState({ title, children, action }: { title: string; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="px-6 py-12 text-center">
      <div className="text-[16px] font-semibold">{title}</div>
      {children && <p className="mx-auto mt-1 max-w-md text-ink-3">{children}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function Modal({ title, onClose, children, footer }: { title: string; onClose: () => void; children: ReactNode; footer: ReactNode }) {
  useEffect(() => {
    const h = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", h);
    return () => window.removeEventListener("keydown", h);
  }, [onClose]);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="w-full max-w-md rounded-lg bg-white shadow-2xl"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h2 className="text-[16px] font-semibold">{title}</h2>
          <button onClick={onClose} aria-label="Close" className="rounded p-1 text-ink-3 hover:bg-page">
            <X size={18} />
          </button>
        </div>
        <div className="px-5 py-4 text-ink-2">{children}</div>
        <div className="flex justify-end gap-2 border-t border-line bg-page px-5 py-3 rounded-b-lg">{footer}</div>
      </div>
    </div>
  );
}

// ---- table ------------------------------------------------------------------

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return (
    <th className={cx("border-b border-line bg-page px-4 py-2.5 text-left text-[12px] font-semibold uppercase tracking-wide text-ink-3", className)}>
      {children}
    </th>
  );
}

export function Td({ children, className }: { children?: ReactNode; className?: string }) {
  return <td className={cx("border-b border-line px-4 py-3 align-top", className)}>{children}</td>;
}

export function fmtTime(t: string) {
  const d = new Date(t);
  return isNaN(d.getTime()) ? t : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
}
