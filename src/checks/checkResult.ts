export type Severity = 'warning' | 'error';

export interface ScanResult {
  severity: Severity;
  rule: string;
  line: number;
  snippet: string;
}

export interface PrHygieneFinding {
  type: Severity;
  message: string;
}
