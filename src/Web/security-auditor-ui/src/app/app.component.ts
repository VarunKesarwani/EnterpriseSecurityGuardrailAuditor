import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';

type Review = { decision: string; reviewer: string; reason: string; reviewedAt: string };
type Remediation = { status: string; actor?: string; reason?: string; expiresAt?: string | null; updatedAt?: string };
type RemediationEvent = { status: string; actor: string; reason: string; expiresAt?: string | null; createdAt: string };
type Finding = {
  id: string; ruleId: string; ruleVersion: string; title: string; severity: string;
  description: string; rationale: string; remediation: string; filePath: string;
  line: number | null; resourceId: string; evidence: string; reviewStatus: string;
  review?: Review;
  remediation?: Remediation; remediationHistory?: RemediationEvent[]; workflowDraft?: string; workflowReason?: string; workflowExpiry?: string; workflowBusy?: boolean;
  ai?: { explanation: string; suggestedRemediation: string; model: string; sources?: string[]; unavailableContext?: string[]; promptVersion?: string | null };
  busy?: boolean; reviewReason?: string; reviewBusy?: boolean; pendingDecision?: 'Approved' | 'Rejected';
};
type Scan = {
  scanId: string; baselineVersion: string; riskModel?: string; createdAt?: string;
  resourceCount: number; findingCount: number; riskScore: number; isComplete: boolean;
  findings: Finding[]; diagnostics: { severity: string; code: string; message: string }[];
};
type ScanHistory = {
  scanId: string; createdAt: string; format: string; resourceCount: number;
  findingCount: number; riskScore: number; baselineVersion: string;
};

@Component({
  selector: 'app-root', standalone: true, imports: [CommonModule, FormsModule],
  templateUrl: './app.component.html', styleUrl: './app.component.css',
})
export class AppComponent {
  private readonly http = inject(HttpClient);
  source = `resource "aws_s3_bucket" "customer_data" {
  bucket = "customer-data-prod"
  acl    = "public-read"
}

resource "aws_security_group" "web" {
  name = "web-access"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}`;
  format = 'terraform';
  scanning = false;
  loadingScan = false;
  scan?: Scan;
  scanHistory: ScanHistory[] = [];
  error = '';
  aiConfigured = false;
  model = 'Configured LangChain provider';
  selectedSeverity = 'All severities';
  selectedStatus = 'All remediation statuses';
  searchText = '';
  page = 0;
  readonly pageSize = 10;

  constructor() {
    this.http.get<{ aiConfigured: boolean; model: string }>('/api/demo/config').subscribe({
      next: (config) => { this.aiConfigured = config.aiConfigured; this.model = config.model; },
    });
    this.loadHistory();
  }

  runScan(): void {
    if (!this.source.trim()) { this.error = 'Choose a file or enter infrastructure source before scanning.'; return; }
    this.scanning = true;
    this.error = '';
    this.http.post<Scan>('/api/demo/scan', { format: this.format, source: this.source }).subscribe({
      next: (result) => {
        this.scan = this.withWorkflowDefaults({ ...result, createdAt: new Date().toISOString() });
        this.scanning = false;
        this.resetFilters();
        this.loadHistory();
      },
      error: (response) => {
        this.error = response.error?.error ?? response.error?.detail ?? response.message;
        this.scanning = false;
      },
    });
  }

  onFileSelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) return;
    const extension = file.name.split('.').pop()?.toLowerCase();
    if (file.size > 100_000) { this.error = 'Files must be 100 KB or smaller.'; input.value = ''; return; }
    if (['tf', 'tfvars'].includes(extension ?? '')) this.format = 'terraform';
    else if (['yaml', 'yml', 'json'].includes(extension ?? '')) this.format = 'cloudformation';
    else { this.error = 'Choose a .tf, .tfvars, .yaml, .yml, or .json file.'; input.value = ''; return; }
    const reader = new FileReader();
    reader.onload = () => { this.source = String(reader.result ?? ''); this.error = ''; };
    reader.onerror = () => { this.error = `Could not read ${file.name}.`; };
    reader.readAsText(file);
  }

  loadHistory(): void {
    this.http.get<ScanHistory[]>('/api/demo/scans').subscribe({
      next: (history) => { this.scanHistory = history.slice(0, 12); },
    });
  }

  openScan(item: ScanHistory): void {
    this.loadingScan = true;
    this.error = '';
    this.http.get<Scan>(`/api/demo/scans/${encodeURIComponent(item.scanId)}`).subscribe({
      next: (result) => {
        this.scan = { ...this.withWorkflowDefaults(result), createdAt: item.createdAt };
        this.format = item.format;
        this.loadingScan = false;
        this.resetFilters();
      },
      error: (response) => {
        this.error = response.error?.detail ?? 'Could not load the selected scan.';
        this.loadingScan = false;
      },
    });
  }

  explain(finding: Finding): void {
    finding.busy = true;
    this.http.post<NonNullable<Finding['ai']>>('/api/demo/ai/explain', { finding }).subscribe({
      next: (advice) => { finding.ai = advice; finding.busy = false; },
      error: (response) => {
        this.error = response.error?.detail ?? 'AI request failed. Check the LangChain assistant service configuration.';
        finding.busy = false;
      },
    });
  }

  startReview(finding: Finding, decision: 'Approved' | 'Rejected'): void {
    finding.reviewReason = '';
    finding.pendingDecision = decision;
  }

  cancelReview(finding: Finding): void { finding.pendingDecision = undefined; }

  saveReview(finding: Finding): void {
    const decision = finding.pendingDecision;
    const reason = finding.reviewReason?.trim();
    if (!decision || !reason) return;
    finding.reviewBusy = true;
    this.http.post<Review>(`/api/demo/findings/${encodeURIComponent(finding.id)}/review`, {
      decision, reason, reviewer: 'Security reviewer',
    }).subscribe({
      next: (review) => {
        finding.reviewStatus = decision;
        finding.review = review;
        finding.pendingDecision = undefined;
        finding.reviewBusy = false;
      },
      error: (response) => {
        this.error = response.error?.error ?? 'Review could not be saved.';
        finding.reviewBusy = false;
      },
    });
  }

  saveRemediation(finding: Finding): void {
    const status = finding.workflowDraft ?? finding.remediation?.status ?? 'Open';
    const reason = finding.workflowReason?.trim();
    if (!reason) return;
    finding.workflowBusy = true;
    const expiresAt = ['Accepted Risk', 'Suppressed'].includes(status) ? finding.workflowExpiry || null : null;
    this.http.patch<Remediation>(`/api/demo/findings/${encodeURIComponent(finding.id)}/remediation`, {
      status, reason, actor: 'Security reviewer', expiresAt,
    }).subscribe({
      next: (workflow) => {
        finding.remediationHistory = [...(finding.remediationHistory ?? []), {
          status: workflow.status, actor: workflow.actor ?? 'Security reviewer', reason: workflow.reason ?? reason,
          expiresAt: workflow.expiresAt, createdAt: workflow.updatedAt ?? new Date().toISOString(),
        }];
        finding.remediation = workflow;
        finding.workflowDraft = workflow.status;
        finding.workflowReason = '';
        finding.workflowExpiry = workflow.expiresAt ?? '';
        finding.workflowBusy = false;
      },
      error: (response) => {
        this.error = response.error?.error ?? 'Remediation status could not be saved.';
        finding.workflowBusy = false;
      },
    });
  }

  get filteredFindings(): Finding[] {
    const query = this.searchText.trim().toLowerCase();
    return (this.scan?.findings ?? []).filter((finding) => {
      const severityMatch = this.selectedSeverity === 'All severities' || finding.severity === this.selectedSeverity;
      const workflowStatus = finding.remediation?.status ?? 'Open';
      const statusMatch = this.selectedStatus === 'All remediation statuses' || workflowStatus === this.selectedStatus;
      const searchMatch = !query || [finding.title, finding.ruleId, finding.resourceId, finding.filePath]
        .some((value) => value.toLowerCase().includes(query));
      return severityMatch && statusMatch && searchMatch;
    });
  }

  get visibleFindings(): Finding[] { return this.filteredFindings.slice(this.page * this.pageSize, (this.page + 1) * this.pageSize); }
  get pageCount(): number { return Math.max(1, Math.ceil(this.filteredFindings.length / this.pageSize)); }
  get highCount(): number { return this.countSeverity('Critical') + this.countSeverity('High'); }
  countSeverity(severity: string): number { return this.scan?.findings.filter((finding) => finding.severity === severity).length ?? 0; }
  get pendingCount(): number { return this.scan?.findings.filter((finding) => finding.reviewStatus === 'Pending').length ?? 0; }
  get scanFreshness(): string {
    if (!this.scan?.createdAt) return 'Current scan';
    const ageHours = (Date.now() - new Date(this.scan.createdAt).getTime()) / 3_600_000;
    if (!Number.isFinite(ageHours)) return new Date(this.scan.createdAt).toLocaleString();
    if (ageHours < 1) return 'Scanned less than an hour ago';
    if (ageHours < 24) return `Scanned ${Math.floor(ageHours)}h ago`;
    return `Scanned ${Math.floor(ageHours / 24)}d ago`;
  }

  resetFilters(): void { this.page = 0; this.selectedSeverity = 'All severities'; this.selectedStatus = 'All remediation statuses'; this.searchText = ''; }
  setPage(delta: number): void { this.page = Math.min(Math.max(0, this.page + delta), this.pageCount - 1); }

  exportReport(format: 'json' | 'csv'): void {
    if (!this.scan) return;
    const rows = this.scan.findings;
    const content = format === 'json' ? JSON.stringify({
      scanId: this.scan.scanId, createdAt: this.scan.createdAt, baselineVersion: this.scan.baselineVersion,
      riskModel: this.scan.riskModel ?? 'weighted-findings-v1', riskScore: this.scan.riskScore,
      resourceCount: this.scan.resourceCount, findingCount: this.scan.findingCount,
      isComplete: this.scan.isComplete, diagnostics: this.scan.diagnostics, findings: rows,
    }, null, 2) : this.toCsv(rows);
    const mime = format === 'json' ? 'application/json' : 'text/csv';
    const url = URL.createObjectURL(new Blob([content], { type: `${mime};charset=utf-8` }));
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `security-scan-${this.scan.scanId}.${format}`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  private toCsv(findings: Finding[]): string {
    const fields = ['title', 'severity', 'ruleId', 'ruleVersion', 'resourceId', 'filePath', 'line', 'reviewStatus', 'description', 'remediation'];
    const quote = (value: unknown) => {
      let text = String(value ?? '');
      if (/^[\s]*[=+@-]/.test(text)) text = `'${text}`;
      return `"${text.replaceAll('"', '""')}"`;
    };
    const headers = [...fields, 'workflowStatus', 'workflowReason', 'workflowExpiry'];
    return [headers.join(','), ...findings.map((finding) => [
      ...fields.map((field) => quote(finding[field as keyof Finding])),
      quote(finding.remediation?.status ?? 'Open'), quote(finding.remediation?.reason), quote(finding.remediation?.expiresAt),
    ].join(','))].join('\r\n');
  }

  private withWorkflowDefaults(scan: Scan): Scan {
    return { ...scan, findings: scan.findings.map((finding) => {
      const remediation = finding.remediation ?? { status: 'Open' };
      return { ...finding, remediation, workflowDraft: remediation.status, workflowExpiry: remediation.expiresAt ?? '' };
    }) };
  }
}
