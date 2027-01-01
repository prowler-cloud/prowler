import "@/styles/globals.css";

import { Metadata } from "next";

import { NotFoundCard } from "@/components/shared/not-found-card";
import { fontMono, fontSans } from "@/config/fonts";
import { siteConfig } from "@/config/site";
import { cn } from "@/lib/utils";

import { Providers } from "./providers";

export const metadata: Metadata = {
  title: `Page not found - ${siteConfig.name}`,
  icons: {
    icon: "/favicon.ico",
  },
};

// The app has two root layouts, so an unknown URL matches neither of them and
// this page has to render its own document.
export default function GlobalNotFound() {
  return (
    <html suppressHydrationWarning lang="en">
      <body
        suppressHydrationWarning
        className={cn(
          "bg-bg-neutral-primary min-h-screen font-sans antialiased",
          fontSans.variable,
          fontMono.variable,
        )}
      >
        <Providers themeProps={{ attribute: "class", defaultTheme: "dark" }}>
          <NotFoundCard />
        </Providers>
      </body>
    </html>
  );
}
