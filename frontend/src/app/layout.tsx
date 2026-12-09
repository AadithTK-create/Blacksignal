import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "BLACKSIGNAL | Security Operations",
    template: "%s | BLACKSIGNAL",
  },
  applicationName: "BLACKSIGNAL",
  description:
    "Security monitoring, threat detection, and incident investigation.",
};

export default function RootLayout({
  children,
}: Readonly<{ children: ReactNode }>) {
  return (
    <html
      lang="en"
      className="dark h-full antialiased"
    >
      <body className="min-h-full bg-background text-foreground">
        {children}
      </body>
    </html>
  );
}
