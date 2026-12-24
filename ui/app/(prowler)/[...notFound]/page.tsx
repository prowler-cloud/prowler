import { notFound } from "next/navigation";

// The app has two root layouts, so an unknown URL matches neither and Next.js
// would render its own bare 404. Catching it here keeps the sidebar and theme.
export default function CatchAllPage() {
  notFound();
}
