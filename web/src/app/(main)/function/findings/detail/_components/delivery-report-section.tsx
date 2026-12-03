import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { prepareDeveloperDeliveryReport } from "@/lib/delivery-report";

export function DeliveryReportSection({
  content,
  name,
  category,
  summary,
  findingId,
  cvssVector,
  reportEvidenceVersion,
  currentEvidenceVersion,
  stale,
  hasDetailedReport,
}: {
  content?: string;
  name?: string;
  category?: string;
  summary?: string;
  findingId?: string;
  cvssVector?: string;
  reportEvidenceVersion?: number;
  currentEvidenceVersion?: number;
  stale?: boolean;
  hasDetailedReport: boolean;
}) {
  const { markdown: report, issues } = prepareDeveloperDeliveryReport(content ?? "", {
    name,
    category,
    summary,
    findingId,
    cvssVector,
    reportEvidenceVersion,
    currentEvidenceVersion,
    hasDetailedReport,
    stale,
  });
  const checkNotice = issues.length ? `交付检查提示：${issues.join("、")}。` : "";
  const copyText = report;

  return (
    <Card>
      {report ? (
        <CardHeader className="flex-row flex-wrap items-center justify-start gap-2">
          <CopyButton
            text={copyText}
            label="复制交付报告"
            successMessage="已复制交付报告"
          />
        </CardHeader>
      ) : null}
      <CardContent className="space-y-3">
        {report && checkNotice ? (
          <Alert>
            <AlertDescription>{checkNotice}</AlertDescription>
          </Alert>
        ) : null}
        {report ? (
          <Markdown text={report} copyReproductionBlocks />
        ) : (
          <p className="text-muted-foreground text-sm">交付报告尚未保存。</p>
        )}
      </CardContent>
    </Card>
  );
}
