import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Adarga Fleet Hub — DDoS & Abuse Protection SOC",
  description:
    "Autonomous Linux VPS DDoS & abuse protection fleet control plane, real-time XDP telemetry, and shared fail-open banlist.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-canvas text-ink antialiased selection:bg-primary/30">
        {children}
      </body>
    </html>
  );
}
