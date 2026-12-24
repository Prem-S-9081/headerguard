import type { ParseIssue } from "../schemas";

export type InputErrorCode =
  | "INVALID_INPUT_SHAPE"
  | "EMPTY_INPUT"
  | "INPUT_TOO_LARGE"
  | "HEADER_BLOCK_TOO_LARGE"
  | "INVALID_FILE_NAME"
  | "BINARY_CONTENT"
  | "UNSUPPORTED_ENCODING"
  | "NULL_BYTE"
  | "NOT_RFC822"
  | "ENVIRONMENT_UNSUPPORTED"
  | "REPORT_TOO_LARGE"
  | "INTERNAL_ERROR";

/** Safe to show to a user: static message, never echoes input, never carries a stack. */
export interface EngineError {
  readonly code: InputErrorCode;
  readonly message: string;
}

export type Result<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: EngineError };

export const ERROR_MESSAGES: Readonly<Record<InputErrorCode, string>> = {
  INVALID_INPUT_SHAPE: "The input was not in a supported format. Paste raw headers or choose an .eml file.",
  EMPTY_INPUT: "The input is empty.",
  INPUT_TOO_LARGE: "The input is larger than the maximum supported size.",
  HEADER_BLOCK_TOO_LARGE: "The header section is larger than the maximum supported size.",
  INVALID_FILE_NAME: "The file name is not valid.",
  BINARY_CONTENT: "The file looks like binary content, not an email message.",
  UNSUPPORTED_ENCODING: "The text encoding is not supported. Save the message as UTF-8 or ASCII and try again.",
  NULL_BYTE: "The header section contains null bytes, which are not valid in email headers.",
  NOT_RFC822: "The input does not look like email headers (expected lines such as 'From: ...').",
  ENVIRONMENT_UNSUPPORTED: "This environment does not provide the text decoding support HeaderGuard needs.",
  REPORT_TOO_LARGE: "The analysis report exceeds the supported size. No partial report was returned.",
  INTERNAL_ERROR: "The message could not be analyzed safely.",
};

export const fail = (code: InputErrorCode): { ok: false; error: EngineError } => ({
  ok: false,
  error: { code, message: ERROR_MESSAGES[code] },
});

export interface NormalizedInput {
  readonly kind: "raw-headers" | "eml";
  /** Header block only. The message body is never decoded or retained. */
  readonly headerText: string;
  readonly sizeBytes: number;
  /** latin1-fallback means localized fallback for malformed bytes, not whole-block Latin-1. */
  readonly encoding: "utf-8" | "latin1-fallback";
  readonly bodyIgnored: boolean;
  readonly issues: readonly ParseIssue[];
}
