import { CommonModule } from '@angular/common';
import { HttpClient } from '@angular/common/http';
import { Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';

type Finding = { id:string; ruleId:string; ruleVersion:string; title:string; severity:string; description:string; rationale:string; remediation:string; filePath:string; line:number|null; resourceId:string; evidence:string; reviewStatus:string; ai?:{explanation:string;suggestedRemediation:string;model:string;sources?:string[];unavailableContext?:string[];promptVersion?:string|null}; busy?:boolean };
type Scan = { scanId:string; baselineVersion:string; resourceCount:number; findingCount:number; riskScore:number; isComplete:boolean; findings:Finding[]; diagnostics:{severity:string;code:string;message:string}[] };

@Component({ selector:'app-root', standalone:true, imports:[CommonModule,FormsModule], templateUrl:'./app.component.html', styleUrl:'./app.component.css' })
export class AppComponent {
  private http=inject(HttpClient);
  source=`resource "aws_s3_bucket" "customer_data" {\n  bucket = "customer-data-prod"\n  acl    = "public-read"\n}\n\nresource "aws_security_group" "web" {\n  name = "web-access"\n  ingress {\n    from_port   = 22\n    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}`;
  format='terraform'; scanning=false; scan?:Scan; error=''; aiConfigured=false; model='gpt-4o-mini';
  constructor(){this.http.get<{aiConfigured:boolean;model:string}>('/api/demo/config').subscribe({next:x=>{this.aiConfigured=x.aiConfigured;this.model=x.model;},error:()=>{}});}
  runScan(){this.scanning=true;this.error='';this.http.post<Scan>('/api/demo/scan',{format:this.format,source:this.source}).subscribe({next:x=>{this.scan=x;this.scanning=false;},error:e=>{this.error=e.error?.error??e.message;this.scanning=false;}});}
  explain(f:Finding){f.busy=true;this.http.post<NonNullable<Finding['ai']>>('/api/demo/ai/explain',{finding:f}).subscribe({next:x=>{f.ai=x;f.busy=false;},error:e=>{this.error=e.error?.detail??'AI request failed. Check the LangChain assistant service configuration.';f.busy=false;}});}
  review(f:Finding,decision:'Approved'|'Rejected'){const reason=window.prompt(`${decision} reason:`);if(!reason?.trim())return;this.http.post<{reviewer:string;reviewedAt:string}>(`/api/demo/findings/${encodeURIComponent(f.id)}/review`,{decision,reason,reviewer:'Security reviewer'}).subscribe({next:()=>f.reviewStatus=decision,error:e=>this.error=e.error?.error??'Review failed'});}
  get highCount(){return this.scan?.findings.filter(f=>f.severity==='Critical'||f.severity==='High').length??0;}
}
