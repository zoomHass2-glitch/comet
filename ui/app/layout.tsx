import "./globals.css";
import type { Metadata } from "next";
import Link from "next/link";
import type { ReactNode } from "react";

export const metadata: Metadata = {
  title: "Comet — Engagement Dashboard",
  description: "Read-only viewer for Comet engagement state",
  robots: { index: false, follow: false },
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-bg text-gray-200 font-sans">
        <div className="flex min-h-screen">
          <aside className="w-56 border-r border-border bg-panel p-4">
            <h1 className="text-lg font-semibold text-accent">Comet</h1>
            <p className="text-xs text-gray-500 mt-1">read-only dashboard</p>
            <nav className="mt-6 space-y-1 text-sm">
              <Link href="/" className="block hover:text-accent">Engagements</Link>
            </nav>
          </aside>
          <div className="flex-1 flex flex-col">
            <header className="border-b border-border px-6 py-3 text-sm text-gray-400">
              127.0.0.1 • read-only • no mutations
            </header>
            <main className="p-6 flex-1">{children}</main>
          </div>
        </div>
      </body>
    </html>
  );
}
