import type { ReactNode } from "react";
export function Pill({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: string;
}) {
  return <span className={"pill " + tone}>{children}</span>;
}
export function Notice({ message }: { message: string }) {
  return (
    <p className="notice" role="status" data-testid="notice" hidden={!message}>
      {message}
    </p>
  );
}
export function Field({
  name,
  label: caption,
  type = "text",
  time = false,
  required = true,
}: {
  name: string;
  label: string;
  type?: string;
  time?: boolean;
  required?: boolean;
}) {
  return (
    <label>
      {caption}
      <input
        name={name}
        type={type}
        required={required}
        autoComplete="off"
        maxLength={254}
        placeholder={time ? "YYYY-MM-DDThh:mm:ss.sssZ" : undefined}
      />
    </label>
  );
}
