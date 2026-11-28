const { DEFAULT_LIMITS } = require('./constants.cjs');
const { ERROR_CODES, makeFinding, throwFirstError } = require('./errors.cjs');
const { keyFindings, scanRawLineSecurity, scanValueSecurity } = require('./security.cjs');

const KEY_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const LINE_PATTERN = /^ *(export +)?([A-Za-z_][A-Za-z0-9_]*) *= *(.*)$/;

function byteLength(text) {
  return Buffer.byteLength(text, 'utf8');
}

function addFinding(findings, finding, limits) {
  if (findings.length < limits.maxFindings) findings.push(finding);
}

function mergeLimits(options) {
  const limits = Object.assign({}, DEFAULT_LIMITS, options.limits || {});
  for (const [key, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value < 1) throw new TypeError('limit ' + key + ' must be a positive safe integer');
  }
  return limits;
}

function decodeInput(input, limits, findings) {
  let bytes = 0;
  let text = null;
  if (typeof input === 'string') {
    bytes = byteLength(input);
    text = input;
  } else if (input instanceof Uint8Array) {
    bytes = input.byteLength;
    if (bytes <= limits.maxBytes) {
      try {
        text = new TextDecoder('utf-8', { fatal: true }).decode(input);
      } catch (error) {
        addFinding(findings, makeFinding(ERROR_CODES.INVALID_ENCODING, 'error', 'input is not valid UTF-8'), limits);
      }
    }
  } else {
    addFinding(findings, makeFinding(ERROR_CODES.INVALID_INPUT, 'error', 'input must be a string or UTF-8 bytes'), limits);
    return null;
  }
  if (bytes > limits.maxBytes) {
    addFinding(findings, makeFinding(ERROR_CODES.INPUT_TOO_LARGE, 'error', 'input exceeds the bounded byte limit'), limits);
    return null;
  }
  return text;
}

function isCommentTerminator(rest, index) {
  return rest[index] === '#' && (index === 0 || rest[index - 1] === ' ');
}

function parseUnquoted(rest) {
  let end = rest.length;
  for (let index = 0; index < rest.length; index += 1) {
    if (isCommentTerminator(rest, index)) {
      end = index;
      break;
    }
  }
  return rest.slice(0, end).replace(/ +$/, '');
}

function trailingIsClean(trailing) {
  return /^ *(#.*)?$/.test(trailing);
}

function plainExpansionTokens(value) {
  const tokens = [];
  for (let index = 0; index < value.length; index += 1) {
    tokens.push({ char: value[index], output: value[index] });
  }
  return tokens;
}

function parseQuoted(lines, startIndex, startColumn, quote, findings, limits) {
  let value = '';
  let rawValue = '';
  let lineIndex = startIndex;
  let column = startColumn;
  let closed = false;
  let trailing = '';
  let invalidEscapeReported = false;
  const expansionTokens = [];

  while (lineIndex < lines.length && !closed) {
    const line = lines[lineIndex];
    while (column < line.length) {
      const ch = line[column];
      if (ch === quote) {
        closed = true;
        trailing = line.slice(column + 1);
        column += 1;
        break;
      }
      if (quote === '"' && ch === '\\') {
        if (column + 1 >= line.length) {
          if (!invalidEscapeReported) {
            addFinding(findings, makeFinding(ERROR_CODES.INVALID_ESCAPE, 'error', 'escape character ends a line', { line: lineIndex + 1 }), limits);
            invalidEscapeReported = true;
          }
          value += '\\';
          rawValue += '\\';
          expansionTokens.push({ char: '\\', output: '\\' });
          column += 1;
          continue;
        }
        const next = line[column + 1];
        const escapes = { n: '\n', r: '\r', t: '\t', '\\': '\\', '"': '"', "'": "'", $: '\\$' };
        if (!Object.prototype.hasOwnProperty.call(escapes, next)) {
          if (!invalidEscapeReported) {
            addFinding(findings, makeFinding(ERROR_CODES.INVALID_ESCAPE, 'error', 'unsupported escape sequence in double-quoted value', { line: lineIndex + 1 }), limits);
            invalidEscapeReported = true;
          }
        } else {
          value += escapes[next];
          if (next === '\\') {
            expansionTokens.push({ char: '\\', output: '\\' });
            expansionTokens.push({ char: '\\', output: '' });
          } else if (next === '$') {
            expansionTokens.push({ char: '\\', output: '\\' });
            expansionTokens.push({ char: '$', output: '$' });
          } else {
            expansionTokens.push({ char: escapes[next], output: escapes[next] });
          }
        }
        rawValue += ch + next;
        column += 2;
        continue;
      }
      value += ch;
      rawValue += ch;
      expansionTokens.push({ char: ch, output: ch });
      column += 1;
    }
    if (!closed) {
      if (lineIndex + 1 >= lines.length) break;
      value += '\n';
      rawValue += '\n';
      expansionTokens.push({ char: '\n', output: '\n' });
      lineIndex += 1;
      column = 0;
    }
  }

  return { value, rawValue, expansionTokens, closed, trailing, endIndex: lineIndex, endLine: lineIndex + 1 };
}

function tokenText(tokens, start, end) {
  let output = '';
  for (let index = start; index < end; index += 1) output += tokens[index].char;
  return output;
}

function keyStartChar(char) {
  const code = char.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function keyBodyChar(char) {
  const code = char.charCodeAt(0);
  return keyStartChar(char) || (code >= 48 && code <= 57);
}

const EXPANSION_SCANNERS = new WeakMap();

function expansionScanner(tokens) {
  const cached = EXPANSION_SCANNERS.get(tokens);
  if (cached) return cached;
  const length = tokens.length;
  const nextClose = new Int32Array(length);
  let close = -1;
  for (let index = length - 1; index >= 0; index -= 1) {
    if (tokens[index].char === '}') close = index;
    nextClose[index] = close;
  }

  const nextNonKey = new Int32Array(length + 1);
  nextNonKey[length] = length;
  for (let index = length - 1; index >= 0; index -= 1) {
    nextNonKey[index] = keyBodyChar(tokens[index].char) ? nextNonKey[index + 1] : index;
  }

  const slashCounts = new Int32Array(length + 1);
  let slashes = 0;
  for (let index = 0; index < length; index += 1) {
    slashCounts[index] = slashes;
    slashes = tokens[index].char === '\\' ? slashes + 1 : 0;
  }
  slashCounts[length] = slashes;

  const scanner = {
    slashesBefore(index) {
      return slashCounts[index];
    },
    bracedReferenceAt(dollarIndex) {
      if (!tokens[dollarIndex] || tokens[dollarIndex].char !== '$') return null;
      if (!tokens[dollarIndex + 1] || tokens[dollarIndex + 1].char !== '{') return null;
      const start = dollarIndex + 2;
      const close = start < length ? nextClose[start] : -1;
      if (close === -1) return { close: -1, name: '', valid: false };
      let name = '';
      let valid = false;
      if (start < close && keyStartChar(tokens[start].char) && nextNonKey[start] >= close) {
        name = tokenText(tokens, start, close);
        valid = KEY_PATTERN.test(name);
      }
      return { close, name, valid };
    }
  };
  EXPANSION_SCANNERS.set(tokens, scanner);
  return scanner;
}

function extractReferences(tokens, key, line, findings, limits) {
  const references = [];
  const seen = new Set();
  const scanner = expansionScanner(tokens);
  for (let index = 0; index < tokens.length; index += 1) {
    if (tokens[index].char !== '$') continue;
    if (scanner.slashesBefore(index) % 2 === 1) continue;
    const reference = scanner.bracedReferenceAt(index);
    if (reference === null) continue;
    if (reference.close === -1) {
      addFinding(findings, makeFinding(ERROR_CODES.INVALID_EXPANSION, 'error', 'unclosed variable expansion reference', { key, line }), limits);
      continue;
    }
    if (!reference.valid) {
      addFinding(findings, makeFinding(ERROR_CODES.INVALID_EXPANSION, 'error', 'variable expansion reference is not a valid key', { key, line }), limits);
    } else if (!seen.has(reference.name)) {
      seen.add(reference.name);
      references.push(reference.name);
    }
  }
  return references;
}

function substituteReferences(tokens, resolver, maxBytes) {
  const scanner = expansionScanner(tokens);
  let output = '';
  let outputBytes = 0;
  let exceeded = false;
  const append = (part) => {
    if (exceeded) return;
    outputBytes += byteLength(part);
    if (outputBytes > maxBytes) {
      exceeded = true;
      output = '';
      return;
    }
    output += part;
  };
  const appendTokenRange = (start, end) => {
    for (let index = start; index < end; index += 1) append(tokens[index].output);
  };
  let index = 0;
  while (index < tokens.length && !exceeded) {
    if (tokens[index].char === '\\') {
      let slashEnd = index;
      while (slashEnd < tokens.length && tokens[slashEnd].char === '\\') slashEnd += 1;
      const slashCount = slashEnd - index;
      const reference = scanner.bracedReferenceAt(slashEnd);
      if (reference !== null && reference.close !== -1 && reference.valid) {
        if (slashCount % 2 === 1) {
          appendTokenRange(index, slashEnd - 1);
          append('${' + reference.name + '}');
          index = reference.close + 1;
        } else {
          appendTokenRange(index, slashEnd);
          index = slashEnd;
        }
        continue;
      }
      appendTokenRange(index, slashEnd);
      index = slashEnd;
      continue;
    }
    if (tokens[index].char === '$') {
      const reference = scanner.bracedReferenceAt(index);
      if (reference !== null && reference.close !== -1 && reference.valid) {
        append(resolver(reference.name));
        index = reference.close + 1;
        continue;
      }
    }
    append(tokens[index].output);
    index += 1;
  }
  return { output, exceeded };
}

function expansionAnalysis(entries, options, limits, findings, expansionSources) {
  const rawValues = new Map();
  const references = new Map();
  for (const entry of entries) {
    const tokens = expansionSources.get(entry) || plainExpansionTokens(entry.value);
    if (!rawValues.has(entry.key)) rawValues.set(entry.key, tokens);
    references.set(entry.key, extractReferences(tokens, entry.key, entry.line, findings, limits));
  }

  const state = new Map();
  const reportedCycles = new Set();
  const visit = (key, path) => {
    const mark = state.get(key);
    if (mark === 'done') return;
    if (mark === 'visiting') {
      const start = path.indexOf(key);
      const cycle = path.slice(start).concat(key);
      const label = cycle.slice().sort().join('|');
      if (!reportedCycles.has(label)) {
        reportedCycles.add(label);
        addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_CIRCULAR, 'error', 'circular variable expansion reference: ' + cycle.join(' -> '), { key, line: entries.find((entry) => entry.key === key)?.line || null }), limits);
      }
      return;
    }
    state.set(key, 'visiting');
    const nextPath = path.concat(key);
    for (const reference of references.get(key) || []) {
      if (rawValues.has(reference)) visit(reference, nextPath);
    }
    state.set(key, 'done');
  };
  for (const key of rawValues.keys()) visit(key, []);
  if (reportedCycles.size > 0) return { references, expanded: new Map(), circular: true };

  const external = options.expansionEnv && typeof options.expansionEnv === 'object' ? options.expansionEnv : {};
  const undefinedReported = new Set();
  for (const [key, refs] of references.entries()) {
    for (const reference of refs) {
      if (!rawValues.has(reference) && !Object.prototype.hasOwnProperty.call(external, reference)) {
        const label = key + '|' + reference;
        if (!undefinedReported.has(label)) {
          undefinedReported.add(label);
          addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_UNDEFINED, 'error', 'variable expansion reference is undefined: ' + reference, { key, line: entries.find((entry) => entry.key === key)?.line || null }), limits);
        }
      }
    }
  }

  const expanded = new Map();
  if (options.expand === false || undefinedReported.size > 0) return { references, expanded, circular: false };
  const memo = new Map();
  const steps = { count: 0 };
  const tooDeep = new Set();
  const tooLarge = new Set();
  const expandKey = (key, depth) => {
    if (memo.has(key)) return memo.get(key);
    if (depth > limits.maxExpansionDepth) {
      if (!tooDeep.has(key)) {
        tooDeep.add(key);
        addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_TOO_DEEP, 'error', 'variable expansion exceeds the bounded depth', { key, line: entries.find((entry) => entry.key === key)?.line || null }), limits);
      }
      return '';
    }
    steps.count += 1;
    if (steps.count > limits.maxExpansionSteps) {
      addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_TOO_LARGE, 'error', 'variable expansion exceeds the bounded step count', { key, line: entries.find((entry) => entry.key === key)?.line || null }), limits);
      return '';
    }
    const source = rawValues.get(key) || [];
    const substituted = substituteReferences(source, (reference) => {
      if (rawValues.has(reference)) return expandKey(reference, depth + 1);
      return Object.prototype.hasOwnProperty.call(external, reference) ? String(external[reference]) : '${' + reference + '}';
    }, limits.maxExpandedLength);
    const output = substituted.output;
    if ((substituted.exceeded || byteLength(output) > limits.maxExpandedLength) && !tooLarge.has(key)) {
      tooLarge.add(key);
      addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_TOO_LARGE, 'error', 'variable expansion exceeds the bounded output length', { key, line: entries.find((entry) => entry.key === key)?.line || null }), limits);
    }
    memo.set(key, output);
    return output;
  };

  for (const key of rawValues.keys()) expanded.set(key, expandKey(key, 0));
  return { references, expanded, circular: false };
}

function scanDotenv(input, options = {}) {
  const limits = mergeLimits(options);
  const findings = [];
  const entries = [];
  const expansionSources = new Map();
  let text = decodeInput(input, limits, findings);
  if (text === null) return { entries, values: Object.create(null), references: new Map(), findings };

  if (options.allowBom !== false && text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '\r' && text[index + 1] !== '\n') {
      addFinding(findings, makeFinding(ERROR_CODES.CR_LINE_ENDING, 'error', 'bare carriage return line ending or smuggled carriage return is forbidden'), limits);
      break;
    }
  }
  const rawLines = text.split('\n');
  if (rawLines.length > limits.maxLines) {
    addFinding(findings, makeFinding(ERROR_CODES.INPUT_TOO_LARGE, 'error', 'input exceeds the bounded line count'), limits);
  }
  const lines = rawLines.map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line));
  for (let index = 0; index < lines.length; index += 1) {
    for (const finding of scanRawLineSecurity(lines[index], index + 1)) addFinding(findings, finding, limits);
  }

  const seenKeys = new Map();
  const seenKeyFold = new Map();
  let entryCount = 0;
  for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
    const lineNumber = lineIndex + 1;
    const line = lines[lineIndex];
    if (/^ *$/.test(line) || /^ *#/.test(line)) continue;
    const match = LINE_PATTERN.exec(line);
    if (!match) {
      addFinding(findings, makeFinding(ERROR_CODES.INVALID_LINE, 'error', 'line is not a strict KEY=value assignment or comment', { line: lineNumber }), limits);
      continue;
    }
    entryCount += 1;
    if (entryCount > limits.maxEntries) {
      addFinding(findings, makeFinding(ERROR_CODES.INPUT_TOO_LARGE, 'error', 'input exceeds the bounded assignment count', { line: lineNumber }), limits);
      continue;
    }
    const exported = match[1] !== undefined;
    const key = match[2];
    const rest = match[3];
    if (byteLength(key) > limits.maxKeyLength) {
      addFinding(findings, makeFinding(ERROR_CODES.INVALID_KEY, 'error', 'key exceeds the bounded length', { key, line: lineNumber }), limits);
    }
    for (const finding of keyFindings(key, lineNumber, options)) addFinding(findings, finding, limits);
    const keyFold = key.toUpperCase();
    if (seenKeys.has(key)) {
      addFinding(findings, makeFinding(ERROR_CODES.DUPLICATE_KEY, 'error', 'duplicate key shadows an earlier assignment', { key, line: lineNumber }), limits);
    } else if (seenKeyFold.has(keyFold)) {
      addFinding(findings, makeFinding(ERROR_CODES.DUPLICATE_KEY, 'error', 'case-variant key shadows an earlier assignment on case-insensitive platforms', { key, line: lineNumber }), limits);
    } else {
      seenKeys.set(key, lineNumber);
      seenKeyFold.set(keyFold, lineNumber);
    }

    let value = '';
    let rawValue = '';
    let expansionTokens = [];
    let quote = 'none';
    let endIndex = lineIndex;
    let endLine = lineNumber;
    if (rest[0] === "'" || rest[0] === '"') {
      quote = rest[0] === "'" ? 'single' : 'double';
      const parsed = parseQuoted(lines, lineIndex, line.length - rest.length + 1, rest[0], findings, limits);
      value = parsed.value;
      rawValue = parsed.rawValue;
      expansionTokens = parsed.expansionTokens;
      endIndex = parsed.endIndex;
      endLine = parsed.endLine;
      if (!parsed.closed) {
        addFinding(findings, makeFinding(ERROR_CODES.QUOTE_SYNTAX, 'error', 'quoted value is not closed', { key, line: lineNumber }), limits);
      }
      if (endIndex !== lineIndex && options.allowMultiline !== true) {
        addFinding(findings, makeFinding(ERROR_CODES.MULTILINE_VALUE, 'error', 'multiline values are disabled by default', { key, line: lineNumber }), limits);
      }
      if (!trailingIsClean(parsed.trailing)) {
        addFinding(findings, makeFinding(ERROR_CODES.QUOTE_SYNTAX, 'error', 'unexpected content after a closed quoted value', { key, line: lineNumber }), limits);
      }
    } else {
      value = parseUnquoted(rest);
      rawValue = value;
      expansionTokens = plainExpansionTokens(value);
    }
    if (byteLength(value) > limits.maxValueLength) {
      addFinding(findings, makeFinding(ERROR_CODES.INPUT_TOO_LARGE, 'error', 'value exceeds the bounded length', { key, line: lineNumber }), limits);
    }
    for (const finding of scanValueSecurity(value, key, lineNumber, options)) addFinding(findings, finding, limits);
    const entry = Object.freeze({ key, value, rawValue, line: lineNumber, endLine, quote, exported });
    expansionSources.set(entry, expansionTokens);
    entries.push(entry);
    lineIndex = endIndex;
  }

  const expansion = expansionAnalysis(entries, options, limits, findings, expansionSources);
  const values = Object.create(null);
  const firstValues = new Map();
  for (const entry of entries) {
    if (!firstValues.has(entry.key)) firstValues.set(entry.key, entry);
  }
  for (const [key, entry] of firstValues.entries()) {
    let finalValue = entry.value;
    if (options.expand !== false && expansion.expanded.has(key)) finalValue = expansion.expanded.get(key);
    if (finalValue !== entry.value) {
      for (const finding of scanValueSecurity(finalValue, key, entry.line, options)) addFinding(findings, finding, limits);
      if (byteLength(finalValue) > limits.maxExpandedLength) {
        addFinding(findings, makeFinding(ERROR_CODES.EXPANSION_TOO_LARGE, 'error', 'expanded value exceeds the bounded length', { key, line: entry.line }), limits);
      }
    }
    values[key] = finalValue;
  }

  return { entries, values, references: expansion.references, findings };
}

function parseDotenv(input, options = {}) {
  const scanned = scanDotenv(input, options);
  throwFirstError(scanned.findings);
  return Object.freeze({
    values: scanned.values,
    entries: scanned.entries,
    references: scanned.references,
  });
}

exports.scanDotenv = scanDotenv;
exports.parseDotenv = parseDotenv;
