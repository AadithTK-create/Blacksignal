import { notFound } from "next/navigation";
import { CollectionPage } from "@/components/collection-page";
import { ReportsPage, SettingsPage, ThreatIntelPage } from "@/components/operations-pages";

const sections = ["alerts", "incidents", "events", "assets", "detections", "audit"] as const;

export default async function SectionPage({
  params,
  searchParams,
}: {
  params: Promise<{ section: string }>;
  searchParams: Promise<{ search?: string; status?: string }>;
}) {
  const [{ section }, filters] = await Promise.all([params, searchParams]);
  if (section === "threat-intel") return <ThreatIntelPage />;
  if (section === "reports") return <ReportsPage />;
  if (section === "settings") return <SettingsPage />;
  if (!sections.includes(section as (typeof sections)[number])) notFound();
  return <CollectionPage kind={section as (typeof sections)[number]} initialSearch={filters.search ?? ""} initialStatus={filters.status ?? ""} />;
}
