import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { AuthGate } from "./components/AuthGate";
import { Nav } from "./components/Nav";
import { ServiceProvider } from "./components/ServiceProvider";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: "Aegis VPN",
  description: "Aegis VPN desktop client",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable} font-sans antialiased`}>
        {/*
          One provider owns the connection to the service and the event subscription, so every
          screen reads the same state. Nothing below fetches on its own timer.
        */}
        <ServiceProvider>
          {/*
            The gate wraps the nav as well as the page. Someone who is not signed in should not
            see tabs for screens they cannot use — a Ports tab that leads to "sign in first" is
            worse than no Ports tab.
          */}
          <AuthGate>
            <div className="flex h-screen flex-col">
              <Nav />
              <main className="flex-1 overflow-y-auto px-6 py-6">{children}</main>
            </div>
          </AuthGate>
        </ServiceProvider>
      </body>
    </html>
  );
}
