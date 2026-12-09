import DashboardPage from "@/components/dashboard-page";

// Session verification in AppShell intentionally delays workspace content.
export const instant = false;

export default function Page() {
  return <DashboardPage />;
}
