import type { Metadata } from "next";
import "./globals.css";
import DotField from "./components/DotField";

export const metadata: Metadata = {
  title: "Agentic Security Audit",
  description:
    "Authorized web security testing — enter your own API key and target to scan.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="th">
      <body>
        <DotField />
        {children}
      </body>
    </html>
  );
}
