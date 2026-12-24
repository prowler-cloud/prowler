import { FileQuestion } from "lucide-react";
import Link from "next/link";

import { Button } from "@/components/shadcn";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/shadcn/card/card";

export default function NotFound() {
  return (
    <div className="flex min-h-screen items-center justify-center p-4">
      <Card variant="base" className="w-full max-w-lg">
        <CardHeader>
          <div className="flex items-start gap-3">
            <FileQuestion
              aria-hidden="true"
              className="text-text-neutral-tertiary mt-0.5 size-5 shrink-0"
            />
            <div className="flex flex-col gap-2">
              <CardTitle className="text-lg">Page not found</CardTitle>
              <CardDescription>
                This page does not exist or is not available in your deployment.
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <Button asChild size="sm">
            <Link href="/">Go to Overview</Link>
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
