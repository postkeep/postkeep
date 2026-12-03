import type { APIRoute } from "astro";
import install from "../../../llms-install.md?raw";
import { t } from "../lib/copy";
import { SITE } from "../lib/data";
import { repoFile, target } from "../lib/links";

export const GET: APIRoute = ({ site }) => {
  const link = (label: string, path: string) => `[${label}](${new URL(path, site).href})`;
  const page = (id: string) => link(t(id), target(id).href);
  const cloud = "nav.cloud";
  const installTitle = /^# (.+)/.exec(install)?.[1];
  if (!installTitle) throw new Error("llms-install.md: missing title");
  return new Response(`# ${SITE.name}

> ${t("meta.home.description")}

## Key pages
- ${link(SITE.name, "/")}: Project overview.
- ${page("nav.links[2]")}: Setup and reference.
- ${page("footer.columns[2].links[6]")}: Website privacy notice.
- ${page("footer.columns[2].links[5]")}: How to report a vulnerability.
- ${page("footer.columns[2].links[0]")}: GitHub repository.

## Optional
- ${link(`${t(cloud)} pricing`, new URL("/pricing", target(cloud).href).href)}: Plans for the hosted service.
- ${link(`${t(cloud)} guides`, new URL("/guides", target(cloud).href).href)}: Step-by-step guides for connecting your email to an agent app.
- ${link("Connect iCloud Mail to Claude", new URL("/guides/icloud-mail-claude", target(cloud).href).href)}: Set up iCloud Mail in Claude with postkeep Cloud.
- ${link(installTitle, repoFile("llms-install.md"))}: Setup for Cloud or self-hosting.
`, { headers: { "Content-Type": "text/plain; charset=utf-8" } });
};
