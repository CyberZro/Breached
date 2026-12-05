import type { Metadata } from "next";
import "./desk.css";
export const metadata: Metadata = {
  title: "Breach Desk · CyberZro",
  description: "Private incident response work queue",
  robots: { index: false, follow: false },
};
export default function Layout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
