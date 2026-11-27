export const MDCAGE_VERSION: '1.0.0';

export type MdCageSeverity = 'critical' | 'high' | 'medium' | 'low';

export interface MdCageErrorCodes {
  INVALID_INPUT: 'MDCAGE_INVALID_INPUT';
  INVALID_OPTIONS: 'MDCAGE_INVALID_OPTIONS';
  INVALID_UTF8: 'MDCAGE_INVALID_UTF8';
  MAX_BYTES: 'MDCAGE_MAX_BYTES';
  MAX_OUTPUT_BYTES: 'MDCAGE_MAX_OUTPUT_BYTES';
  MAX_LINES: 'MDCAGE_MAX_LINES';
  MAX_LINKS: 'MDCAGE_MAX_LINKS';
  MAX_REFERENCE_DEFS: 'MDCAGE_MAX_REFERENCE_DEFS';
  MAX_NESTING_DEPTH: 'MDCAGE_MAX_NESTING_DEPTH';
  MAX_FINDINGS: 'MDCAGE_MAX_FINDINGS';
  UNPAIRED_SURROGATE: 'MDCAGE_UNPAIRED_SURROGATE';
  CONTROL_CHARACTER: 'MDCAGE_CONTROL_CHARACTER';
  ZERO_WIDTH_CHARACTER: 'MDCAGE_ZERO_WIDTH_CHARACTER';
  BIDI_CONTROL: 'MDCAGE_BIDI_CONTROL';
  UNICODE_TAG_CHARACTER: 'MDCAGE_UNICODE_TAG_CHARACTER';
  MID_DOCUMENT_BOM: 'MDCAGE_MID_DOCUMENT_BOM';
  DANGEROUS_LINK_SCHEME: 'MDCAGE_DANGEROUS_LINK_SCHEME';
  EXTERNAL_IMAGE: 'MDCAGE_EXTERNAL_IMAGE';
  PRIVATE_IMAGE_HOST: 'MDCAGE_PRIVATE_IMAGE_HOST';
  IMAGE_HOST_NOT_ALLOWED: 'MDCAGE_IMAGE_HOST_NOT_ALLOWED';
  INVALID_IMAGE_URL: 'MDCAGE_INVALID_IMAGE_URL';
  RAW_HTML_TAG: 'MDCAGE_RAW_HTML_TAG';
  DANGEROUS_HTML_TAG: 'MDCAGE_DANGEROUS_HTML_TAG';
  HTML_EVENT_HANDLER: 'MDCAGE_HTML_EVENT_HANDLER';
  HTML_COMMENT: 'MDCAGE_HTML_COMMENT';
  UNCLOSED_HTML_COMMENT: 'MDCAGE_UNCLOSED_HTML_COMMENT';
  HTML_DECLARATION: 'MDCAGE_HTML_DECLARATION';
  MALFORMED_HTML_TAG: 'MDCAGE_MALFORMED_HTML_TAG';
  MALFORMED_LINK: 'MDCAGE_MALFORMED_LINK';
  HIDDEN_REFERENCE_COMMENT: 'MDCAGE_HIDDEN_REFERENCE_COMMENT';
  UNUSED_REFERENCE_DEFINITION: 'MDCAGE_UNUSED_REFERENCE_DEFINITION';
  DUPLICATE_REFERENCE_DEFINITION: 'MDCAGE_DUPLICATE_REFERENCE_DEFINITION';
  UNCLOSED_FENCED_CODE_BLOCK: 'MDCAGE_UNCLOSED_FENCED_CODE_BLOCK';
  SPOOFED_FENCED_CODE_BLOCK: 'MDCAGE_SPOOFED_FENCED_CODE_BLOCK';
  UNSTABLE_TRANSFORMATION: 'MDCAGE_UNSTABLE_TRANSFORMATION';
}

export const MDCAGE_ERROR_CODES: Readonly<MdCageErrorCodes>;
export const MDCAGE_FINDING_CODES: Readonly<MdCageErrorCodes>;
export const CODE: Readonly<MdCageErrorCodes>;
export const SEVERITY: Readonly<{
  CRITICAL: 'critical';
  HIGH: 'high';
  MEDIUM: 'medium';
  LOW: 'low';
}>;

export type MdCageFindingCode = MdCageErrorCodes[keyof MdCageErrorCodes];
export type MarkdownPresetName = 'strict' | 'agent' | 'docs';

export class MdCageError extends Error {
  constructor(code: MdCageFindingCode, message: string, details?: Record<string, unknown>);
  readonly code: MdCageFindingCode;
  readonly reason: string;
  readonly severity: MdCageSeverity;
  readonly position?: number;
  readonly line?: number;
  readonly column?: number;
  readonly key?: string;
  readonly limit?: number;
  readonly actual?: number;
  readonly findings?: readonly MarkdownFinding[];
  readonly stats?: Readonly<MarkdownStats>;
  toJSON(): Record<string, unknown>;
}

export interface MarkdownPolicyOptions {
  preset?: 'custom' | MarkdownPresetName;
  allowHtml?: boolean;
  allowExternalImages?: boolean;
  allowedImageHosts?: readonly string[];
  allowedSchemes?: readonly string[];
  stripHtmlComments?: boolean;
  stripUnusedReferenceDefinitions?: boolean;
  maxBytes?: number;
  maxOutputBytes?: number;
  maxLines?: number;
  maxLinks?: number;
  maxReferenceDefs?: number;
  maxNestingDepth?: number;
  maxFindings?: number;
}

export type MarkdownPolicy = Readonly<Required<MarkdownPolicyOptions>>;

export interface MarkdownFinding {
  readonly code: MdCageFindingCode;
  readonly severity: MdCageSeverity;
  readonly message: string;
  readonly position: number;
  readonly line: number;
  readonly column: number;
  readonly [key: string]: unknown;
}

export type MarkdownLinkRisk =
  | 'safe'
  | 'blocked-scheme'
  | 'blocked-external-image'
  | 'blocked-private-host'
  | 'blocked-host'
  | 'blocked-resource-limit'
  | 'invalid-url';

export interface MarkdownLink {
  readonly type: 'link' | 'image';
  readonly text: string;
  readonly destination: string;
  readonly scheme: string;
  readonly external: boolean;
  readonly host: string;
  readonly hostIsPrivate: boolean;
  readonly reference: boolean;
  readonly autolink: boolean;
  readonly risk: MarkdownLinkRisk;
  readonly action: 'none' | 'neutralized';
  readonly position: number;
  readonly line: number;
  readonly column: number;
  readonly referenceLabel?: string;
}

export interface MarkdownStats {
  readonly inputBytes: number;
  readonly processedBytes: number;
  readonly outputBytes: number;
  readonly characters: number;
  readonly lines: number;
  readonly links: number;
  readonly images: number;
  readonly autolinks: number;
  readonly referenceLinks: number;
  readonly referenceDefinitions: number;
  readonly fencedCodeBlocks: number;
  readonly inlineCodeSpans: number;
  readonly htmlTags: number;
  readonly htmlComments: number;
  readonly hiddenCharacters: number;
  readonly controlCharacters: number;
  readonly unpairedSurrogates: number;
  readonly maxNestingDepthObserved: number;
  readonly editsApplied: number;
  readonly overlappingEditsDropped: number;
  readonly findingsTruncated: number;
}

export interface MarkdownSanitizeResult {
  readonly markdown: string;
  readonly changed: boolean;
  readonly findings: readonly MarkdownFinding[];
  readonly links: readonly MarkdownLink[];
  readonly stats: Readonly<MarkdownStats>;
}

export interface MarkdownAuditReport {
  readonly safe: boolean;
  readonly findings: readonly MarkdownFinding[];
  readonly links: readonly MarkdownLink[];
  readonly stats: Readonly<MarkdownStats>;
}

export const MARKDOWN_POLICY_PRESETS: Readonly<{
  strict: MarkdownPolicy;
  agent: MarkdownPolicy;
  docs: MarkdownPolicy;
}>;

export function createMarkdownPolicy(options?: MarkdownPolicyOptions | MarkdownPresetName): MarkdownPolicy;
export function sanitizeMarkdown(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): MarkdownSanitizeResult;
export function auditMarkdown(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): MarkdownAuditReport;
export function extractLinks(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): readonly MarkdownLink[];
export function isSafeMarkdown(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): boolean;
export function validateMarkdown(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): boolean;
export function assertSafeMarkdown(input: string, options?: MarkdownPolicyOptions | MarkdownPresetName | MarkdownPolicy): MarkdownAuditReport;

declare const mdcage: Readonly<{
  MDCAGE_VERSION: typeof MDCAGE_VERSION;
  MDCAGE_ERROR_CODES: typeof MDCAGE_ERROR_CODES;
  MDCAGE_FINDING_CODES: typeof MDCAGE_FINDING_CODES;
  CODE: typeof CODE;
  SEVERITY: typeof SEVERITY;
  MARKDOWN_POLICY_PRESETS: typeof MARKDOWN_POLICY_PRESETS;
  MdCageError: typeof MdCageError;
  createMarkdownPolicy: typeof createMarkdownPolicy;
  sanitizeMarkdown: typeof sanitizeMarkdown;
  auditMarkdown: typeof auditMarkdown;
  extractLinks: typeof extractLinks;
  isSafeMarkdown: typeof isSafeMarkdown;
  validateMarkdown: typeof validateMarkdown;
  assertSafeMarkdown: typeof assertSafeMarkdown;
}>;

export default mdcage;
