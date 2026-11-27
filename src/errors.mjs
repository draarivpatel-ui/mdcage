import { MDCAGE_ERROR_CODES, mdcageSeverityForCode } from './constants.mjs';

export class MdCageError extends Error {
  constructor(code, message, details) {
    super(code + ': ' + message);
    this.name = 'MdCageError';
    this.code = code;
    this.reason = message;
    this.severity = mdcageSeverityForCode(code);
    if (details && typeof details === 'object') {
      for (const key of Object.keys(details)) {
        if (details[key] === undefined) continue;
        this[key] = details[key];
      }
    }
  }

  toJSON() {
    const output = {
      name: this.name,
      code: this.code,
      severity: this.severity,
      reason: this.reason
    };
    for (const key of ['position', 'line', 'column', 'key', 'limit', 'actual', 'depth', 'scheme', 'host']) {
      if (this[key] !== undefined) output[key] = this[key];
    }
    return output;
  }
}

export function mdcageFail(code, message, details) {
  throw new MdCageError(code, message, details);
}

export function mdcageInvalidOptions(message, key) {
  throw new MdCageError(MDCAGE_ERROR_CODES.INVALID_OPTIONS, message, { key });
}

export function mdcageIsError(value) {
  return value instanceof MdCageError;
}
