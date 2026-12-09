import { notFound } from "next/navigation";
import { RecordDetail } from "@/components/record-detail";

const detailSections = ["alerts", "incidents", "events", "assets"] as const;

export default async function RecordPage({
  params,
}: {
  params: Promise<{ section: string; recordId: string }>;
}) {
  const { section, recordId } = await params;
  if (!detailSections.includes(section as (typeof detailSections)[number])) notFound();
  return <RecordDetail section={section as (typeof detailSections)[number]} recordId={recordId} />;
}
