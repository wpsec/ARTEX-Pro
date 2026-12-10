import Image from "next/image";

import { APP_CONFIG } from "@/config/app-config";
import { cn } from "@/lib/utils";

export function BrandLogo({ compact = false, className }: { compact?: boolean; className?: string }) {
  return (
    <span className={cn("inline-flex items-center", compact ? "gap-2" : "flex-col gap-4", className)}>
      <Image
        src="/logo.svg"
        alt=""
        width={compact ? 28 : 156}
        height={compact ? 16 : 88}
        loading="eager"
        unoptimized
        className="shrink-0 dark:brightness-125 dark:saturate-75"
      />
      <span
        className={cn(
          "whitespace-nowrap font-semibold tracking-tight",
          compact ? "text-base group-data-[collapsible=icon]:sr-only" : "text-3xl",
        )}
      >
        {APP_CONFIG.name}
      </span>
    </span>
  );
}
